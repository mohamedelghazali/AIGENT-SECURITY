#!/usr/bin/env python3
"""AIGENT-SECURITY static review scanner.

Blocks output on high-severity findings with O_NOFOLLOW regular-file safety,
unconditional symlink/FIFO blocking, UTF-16/UTF-32 BOM & heuristic decoding,
fail-closed oversized file reporting, scan-root-relative cache pruning,
bounded multi-line anti-evasion patterns, expanded XXE/SSTI/JWT/deserialization/
redirect rules, inline-comment evasion hardening, secret-scrubbed snippets,
confidence calibration, and control-character sanitization.
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

PATTERNS = [
    (
        "sql_injection",
        re.compile(
            r"(?:execute|executemany|query|raw)\s*\(\s*(?:f[\"'][^;)]{0,400}\{[^;)]{0,400}[\"']|[\"'][^;)]{0,400}[\"']\s*(?:\+|%|\.format\s*\())",
            re.DOTALL,
        ),
        "HIGH",
        "Use parameterized queries.",
    ),
    (
        "command_injection",
        re.compile(
            r"(?:(?:execSync|system|popen|subprocess\.(?:call|run|Popen|check_output|check_call))\s*\([^;)]{0,300}\+|"
            r"subprocess\.(?:call|run|Popen|check_output|check_call)\s*\([^;)]{0,300}\bshell\s*=\s*True\b)",
            re.DOTALL,
        ),
        "HIGH",
        "Use argument arrays with shell=False, never shell string concat.",
    ),
    (
        "child_process_exec",
        re.compile(
            r"\bchild_process\.exec\s*\(\s*(?:`[^`]{0,300}\$\{[^`]{1,200}`|[^,);\n]{1,200}\+)"
        ),
        "HIGH",
        "Use child_process.execFile or spawn with explicit argument arrays.",
    ),
    (
        "eval_usage",
        re.compile(
            r"(?:(?<!\.)\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|getattr\s*\(\s*(?:builtins|__builtins__)\s*,\s*[\"'](?:eval|exec)[\"']\s*\))"
        ),
        "HIGH",
        "Remove dynamic code execution; use a safe parser.",
    ),
    ("pickle_load", re.compile(r"\bpickle\.loads?\s*\("), "HIGH", "Never unpickle untrusted data."),
    (
        "unsafe_deserialization",
        re.compile(r"\b(?:marshal\.loads?\s*\(|jsonpickle\.decode\s*\(|yaml\.unsafe_load\s*\(|shelve\.open\s*\()"),
        "HIGH",
        "Avoid unsafe binary/object deserializers on untrusted input; use strict schema-validated JSON.",
    ),
    ("yaml_unsafe", re.compile(r"\byaml\.load\s*\([^,)]*\)"), "HIGH", "Use yaml.safe_load."),
    (
        "xxe_enabled",
        re.compile(
            r"(?:XMLParser\s*\([^)]{0,200}\bresolve_entities\s*=\s*True\b|"
            r"FEATURE_EXTERNAL_GENERAL_ENTITIES[^;\n]{0,120}\btrue\b|"
            r"setExpandEntityReferences\s*\(\s*true\s*\))"
        ),
        "HIGH",
        "Disable DTDs and external XML entity resolution.",
    ),
    (
        "ssti_template",
        re.compile(
            r"(?:\brender_template_string\s*\(\s*(?:f[\"']|request\.|req\.|[A-Za-z_][A-Za-z0-9_.]*\s*\+)|"
            r"\bjinja2\.Template\s*\(\s*(?:f[\"']|request\.|req\.))"
        ),
        "HIGH",
        "Render static template files with autoescaping; never compile user input as a template.",
    ),
    (
        "jwt_unverified",
        re.compile(
            r"(?:[\"']verify_signature[\"']\s*:\s*False|"
            r"\bjwt\.decode\s*\([^)]{0,240}\bverify\s*=\s*False\b|"
            r"\balgorithms\s*=\s*\[\s*[\"']none[\"']\s*\])"
        ),
        "HIGH",
        "Enforce cryptographic JWT signature verification with an explicit asymmetric/HMAC algorithm allowlist.",
    ),
    ("innerhtml", re.compile(r"\.innerHTML\s*=\s*[^;]+"), "HIGH", "Use textContent or sanitize with DOMPurify."),
    ("dangerous_html", re.compile(r"\bdangerouslySetInnerHTML\b"), "HIGH", "Sanitize before injection."),
    (
        "ssrf",
        re.compile(r"(?:requests\.(?:get|post|request)|fetch|axios\.(?:get|post|request))\s*\(\s*(?:req\.|request\.|params\.)", re.DOTALL),
        "HIGH",
        "Validate URL against allow-list.",
    ),
    (
        "open_redirect",
        re.compile(
            r"\b(?:redirect|HttpResponseRedirect)\s*\(\s*(?:req|request)\.(?:args|query|GET|POST|params)\b"
        ),
        "MEDIUM",
        "Validate redirect destinations against a strict relative-path or host allowlist.",
    ),
    ("path_traversal", re.compile(r"\bopen\s*\([^)]*(?:\+|\{)[^)]*\)"), "MEDIUM", "Resolve and validate against base directory."),
    (
        "tls_disabled",
        re.compile(
            r"(?:verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|"
            r"ssl\._create_unverified_context\s*\(|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0)"
        ),
        "HIGH",
        "Enable certificate verification.",
    ),
    ("weak_crypto", re.compile(r"\b(?:MD5|SHA1|DES|3DES|RC4|ECB)\b"), "HIGH", "Use AES-256-GCM, SHA-256+."),
    ("weak_random", re.compile(r"\b(?:Math\.random|random\.random|rand\(\))"), "MEDIUM", "Use CSPRNG for security values."),
]

RULE_METADATA: dict[str, tuple[str, str, str, str]] = {
    # kind -> (cwe, likelihood, impact, base_confidence)
    "sql_injection": ("CWE-89", "high", "high", "high"),
    "command_injection": ("CWE-78", "high", "critical", "high"),
    "child_process_exec": ("CWE-78", "high", "critical", "high"),
    "eval_usage": ("CWE-95", "medium", "critical", "high"),
    "pickle_load": ("CWE-502", "medium", "critical", "high"),
    "unsafe_deserialization": ("CWE-502", "medium", "critical", "high"),
    "yaml_unsafe": ("CWE-502", "medium", "high", "high"),
    "xxe_enabled": ("CWE-611", "medium", "high", "high"),
    "ssti_template": ("CWE-1336", "high", "critical", "high"),
    "jwt_unverified": ("CWE-347", "high", "high", "high"),
    "innerhtml": ("CWE-79", "medium", "medium", "high"),
    "dangerous_html": ("CWE-79", "medium", "medium", "medium"),
    "ssrf": ("CWE-918", "medium", "high", "high"),
    "open_redirect": ("CWE-601", "medium", "medium", "medium"),
    "path_traversal": ("CWE-22", "medium", "medium", "medium"),
    "tls_disabled": ("CWE-295", "medium", "high", "high"),
    "weak_crypto": ("CWE-327", "medium", "high", "medium"),
    "weak_random": ("CWE-338", "medium", "medium", "medium"),
}

BLOCKER_KINDS = {
    "unsafe_symlink",
    "unsafe_special_file",
    "unreadable_file",
    "oversized_unscanned_file",
}

_INLINE_SECRET_SCRUBBERS = [
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----.*"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})"),
    re.compile(r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{30,})"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/\"'`]+:[^\s@/\"'`]+@[^\s\"'`]+"),
]
_BEARER_SCRUB_RE = re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_CLOSED_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/")

# Only prune non-source VCS/runtime caches relative to the scan root.
# Never skip committed source/artifact directories such as vendor/, dist/, or build/.
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache"}
TERRAFORM_GENERATED_SUBDIRS = {"providers", "modules", "plugins"}
MAX_SCAN_BYTES = 16_000_000

_WIN_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

_SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class ReviewFinding:
    file_path: Path
    rel_path: str
    line: int
    name: str
    severity: str
    hint: str
    fingerprint: str
    verdict: str
    confidence: str
    cwe: str
    likelihood: str
    impact: str
    overall_severity: str
    snippet: str
    file_sha256: str | None
    total_lines: int


def _escape_diag(text: str) -> str:
    """Escape control and Unicode bidi/format characters in diagnostic output."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF or code in {
            0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069,
        }:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _redact_inline_secrets(text: str) -> str:
    """Scrub inline credentials from code snippets so static review evidence never leaks secrets."""
    scrubbed = text
    for pat in _INLINE_SECRET_SCRUBBERS:
        scrubbed = pat.sub("<REDACTED:secret>", scrubbed)
    scrubbed = _BEARER_SCRUB_RE.sub(r"\1<REDACTED:secret>", scrubbed)
    return scrubbed


def _is_reparse_or_symlink(path: Path) -> bool:
    """Detect POSIX/Windows symlinks, NTFS junctions, and reparse points on Python 3.10+."""
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if isinstance(file_attrs, int) and (file_attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT):
        return True
    is_junction = getattr(path, "is_junction", None)
    if is_junction is not None:
        try:
            if is_junction():
                return True
        except OSError:
            return True
    return False


def _decode_content(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="replace")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    if b"\x00" in raw and len(raw) >= 4:
        sample = raw[:4096]
        half = len(sample) // 2
        if half > 0:
            odd_nulls = sample[1::2].count(0) / half
            even_nulls = sample[0::2].count(0) / half
            if odd_nulls >= 0.30 and even_nulls < 0.05:
                return raw.decode("utf-16-le", errors="replace")
            if even_nulls >= 0.30 and odd_nulls < 0.05:
                return raw.decode("utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _read_regular_file_with_digest(file_path: Path) -> tuple[str | None, tuple[str, str] | None, str | None]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(file_path), flags)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", None):
            return None, ("unsafe_symlink", "Symlinks are rejected when opening target files directly."), None
        return None, ("unreadable_file", "File could not be opened safely for static review."), None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, ("unsafe_special_file", "Non-regular files (FIFO/socket/device) are blocked."), None
        if st.st_size > MAX_SCAN_BYTES:
            return None, ("oversized_unscanned_file", "File exceeds 16 MB scan limit; split or audit explicitly."), None
        chunks: list[bytes] = []
        remaining = MAX_SCAN_BYTES + 1
        while remaining > 0:
            block = os.read(fd, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
        if len(raw) > MAX_SCAN_BYTES:
            return None, ("oversized_unscanned_file", "File exceeds 16 MB scan limit; split or audit explicitly."), None
        digest = hashlib.sha256(raw).hexdigest()
        return _decode_content(raw), None, digest
    except OSError:
        return None, ("unreadable_file", "File could not be read safely during static review."), None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_regular_file(file_path: Path) -> tuple[str | None, tuple[str, str] | None]:
    content, err, _ = _read_regular_file_with_digest(file_path)
    return content, err


def _is_terraform_module_dir(directory: Path) -> bool:
    """Return True only when directory contains real Terraform configuration or lock files."""
    try:
        with os.scandir(str(directory)) as entries:
            for entry in entries:
                if entry.name == ".terraform.lock.hcl" or entry.name.endswith((".tf", ".tf.json")):
                    if entry.is_file(follow_symlinks=False):
                        return True
    except OSError:
        return False
    return False


def _iter_entries(root: Path):
    if _is_reparse_or_symlink(root):
        yield root, ("unsafe_symlink", "Target root must not be a symlink or junction.")
        return
    try:
        st = os.lstat(str(root))
    except OSError:
        yield root, ("unreadable_file", "Target path metadata could not be inspected.")
        return
    if stat.S_ISREG(st.st_mode):
        yield root, None
        return
    if not stat.S_ISDIR(st.st_mode):
        yield root, ("unsafe_special_file", "Non-regular special files are blocked during static review.")
        return

    for current_root, dirnames, filenames in os.walk(str(root), topdown=True, followlinks=False):
        current_path = Path(current_root)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            candidate_dir = current_path / dirname
            if _is_reparse_or_symlink(candidate_dir):
                yield candidate_dir, ("unsafe_symlink", "Directory symlinks and junctions are rejected in scanned trees.")
                continue
            if dirname in SKIP_DIRS:
                continue
            if (
                current_path.name == ".terraform"
                and dirname in TERRAFORM_GENERATED_SUBDIRS
                and not _is_reparse_or_symlink(current_path)
                and _is_terraform_module_dir(current_path.parent)
            ):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            candidate_file = current_path / filename
            if _is_reparse_or_symlink(candidate_file):
                yield candidate_file, ("unsafe_symlink", "File symlinks and junctions are rejected in scanned trees.")
                continue
            try:
                entry_stat = os.lstat(str(candidate_file))
            except OSError:
                yield candidate_file, ("unreadable_file", "File metadata could not be read.")
                continue
            if not stat.S_ISREG(entry_stat.st_mode):
                yield candidate_file, ("unsafe_special_file", "Non-regular special files (FIFO/socket/device) are blocked.")
                continue
            yield candidate_file, None


def _files(path: Path):
    return [fp for fp, err in _iter_entries(path) if err is None]


def _normalize_rel_path(root: Path, file_path: Path) -> str:
    try:
        if root.is_file() or file_path == root:
            return file_path.name
        return file_path.relative_to(root).as_posix()
    except ValueError:
        return file_path.name


def _in_scope(rel_path: str, scope_paths: list[str] | None) -> bool:
    if not scope_paths:
        return True
    for scope in scope_paths:
        cleaned = scope.strip().strip("/")
        if not cleaned or cleaned == ".":
            return True
        if rel_path == cleaned or rel_path.startswith(f"{cleaned}/"):
            return True
    return False


def _is_comment_line(line: str) -> bool:
    """Return True only when the entire line is a comment with zero trailing executable code."""
    stripped = line.strip()
    if not stripped:
        return False
    if stripped.startswith(("//", "--")):
        return True
    if stripped.startswith("#") and not stripped.startswith("#!["):
        return True
    if stripped.startswith("/*"):
        remainder = _CLOSED_BLOCK_COMMENT_RE.sub("", stripped).strip()
        if not remainder or remainder.startswith("/*"):
            return True
    return False


def _review_fingerprint(rel_path: str, rule_name: str, normalized_snippet: str) -> str:
    safe_rel = re.sub(r"[^A-Za-z0-9._/+-]", "_", rel_path)
    digest = hashlib.sha256(f"review|{rel_path}|{rule_name}|{normalized_snippet}".encode("utf-8")).hexdigest()[:12]
    return f"aigent.review.{safe_rel}.{rule_name}.{digest}"


def _bounded_overall_severity(raw_severity: str, impact: str) -> str:
    mapped = "high" if raw_severity == "HIGH" else ("medium" if raw_severity == "MEDIUM" else "low")
    if _SEVERITY_ORDER[mapped] > _SEVERITY_ORDER[impact]:
        return impact
    return mapped


def review_detailed(
    path: Path,
    *,
    scope_paths: list[str] | None = None,
) -> tuple[list[ReviewFinding], list[str]]:
    """Return (detailed_findings, out_of_scope_rel_paths) with confidence and verdict separation."""
    detailed: list[ReviewFinding] = []
    out_of_scope: list[str] = []
    seen_fingerprints: set[str] = set()

    def _emit_blocker(file_path: Path, rel_path: str, err_name: str, err_hint: str) -> None:
        fp = _review_fingerprint(rel_path, err_name, err_hint)
        if fp in seen_fingerprints:
            fp = _review_fingerprint(rel_path, err_name, f"{err_hint}#{len(seen_fingerprints)}")
        seen_fingerprints.add(fp)
        detailed.append(
            ReviewFinding(
                file_path=file_path,
                rel_path=rel_path,
                line=1,
                name=err_name,
                severity="HIGH",
                hint=err_hint,
                fingerprint=fp,
                verdict="needs_validation",
                confidence="low",
                cwe="CWE-693",
                likelihood="low",
                impact="medium",
                overall_severity="medium",
                snippet=f"<BLOCKER:{err_name}>",
                file_sha256=None,
                total_lines=1,
            )
        )

    for file_path, precheck_error in _iter_entries(path):
        rel_path = _normalize_rel_path(path, file_path)
        if not _in_scope(rel_path, scope_paths):
            out_of_scope.append(rel_path)
            continue
        if precheck_error is not None:
            err_name, err_hint = precheck_error
            _emit_blocker(file_path, rel_path, err_name, err_hint)
            continue

        content, read_error, digest = _read_regular_file_with_digest(file_path)
        if read_error is not None or content is None:
            err_name, err_hint = read_error or ("unreadable_file", "File could not be read safely.")
            _emit_blocker(file_path, rel_path, err_name, err_hint)
            continue

        lines = content.splitlines()
        total_lines = max(1, len(lines))
        for name, pattern, severity, hint in PATTERNS:
            cwe, likelihood, impact, base_confidence = RULE_METADATA.get(
                name, ("CWE-693", "medium", "high", "medium")
            )
            for match in pattern.finditer(content):
                line_no = content.count("\n", 0, match.start()) + 1
                raw_line = lines[line_no - 1] if line_no <= len(lines) else match.group(0)
                redacted_line = _redact_inline_secrets(" ".join(raw_line.strip().split()))
                snippet = _escape_diag(redacted_line[:200]) or name
                comment_only = _is_comment_line(raw_line)
                verdict = "needs_validation" if comment_only else "confirmed"
                confidence = "low" if comment_only else base_confidence
                overall = _bounded_overall_severity(severity, impact)
                fp = _review_fingerprint(rel_path, name, snippet)
                if fp in seen_fingerprints:
                    fp = _review_fingerprint(rel_path, name, f"{snippet}#{len(seen_fingerprints)}")
                seen_fingerprints.add(fp)
                detailed.append(
                    ReviewFinding(
                        file_path=file_path,
                        rel_path=rel_path,
                        line=max(1, line_no),
                        name=name,
                        severity=severity,
                        hint=hint,
                        fingerprint=fp,
                        verdict=verdict,
                        confidence=confidence,
                        cwe=cwe,
                        likelihood=likelihood,
                        impact=impact,
                        overall_severity=overall,
                        snippet=snippet,
                        file_sha256=digest,
                        total_lines=total_lines,
                    )
                )
    return detailed, sorted(set(out_of_scope))


def review(path: Path):
    detailed, _ = review_detailed(path)
    return [(item.file_path, item.line, item.name, item.severity, item.hint) for item in detailed]


def main() -> int:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else ".").expanduser()
    if not target.exists() and not _is_reparse_or_symlink(target):
        print(f"ERROR: path does not exist: {_escape_diag(str(target))}", file=sys.stderr)
        return 2
    hits = review(target)
    high = [finding for finding in hits if finding[3] == "HIGH"]
    for file_path, line_no, name, severity, hint in hits:
        print(f"{severity}: {_escape_diag(str(file_path))}:{line_no} [{name}] {hint}")
    if high:
        return 1
    print(f"OK: {len(hits)} low/medium findings, no blockers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
