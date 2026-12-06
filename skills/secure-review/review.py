#!/usr/bin/env python3
"""AIGENT-SEC (TSAR) static review scanner.

Blocks output on high-severity findings with O_NOFOLLOW regular-file safety,
unconditional symlink/FIFO blocking, UTF-16/UTF-32 BOM & heuristic decoding,
fail-closed oversized file reporting, scan-root-relative cache pruning, and
bounded multi-line anti-evasion patterns.
"""
from __future__ import annotations

import errno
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
        "eval_usage",
        re.compile(
            r"(?:\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|getattr\s*\(\s*(?:builtins|__builtins__)\s*,\s*[\"'](?:eval|exec)[\"']\s*\))"
        ),
        "HIGH",
        "Remove dynamic code execution; use a safe parser.",
    ),
    ("pickle_load", re.compile(r"\bpickle\.loads?\s*\("), "HIGH", "Never unpickle untrusted data."),
    ("yaml_unsafe", re.compile(r"\byaml\.load\s*\([^,)]*\)"), "HIGH", "Use yaml.safe_load."),
    ("innerhtml", re.compile(r"\.innerHTML\s*=\s*[^;]+"), "HIGH", "Use textContent or sanitize with DOMPurify."),
    ("dangerous_html", re.compile(r"\bdangerouslySetInnerHTML\b"), "HIGH", "Sanitize before injection."),
    (
        "ssrf",
        re.compile(r"(?:requests\.(?:get|post|request)|fetch|axios\.(?:get|post|request))\s*\(\s*(?:req\.|request\.|params\.)", re.DOTALL),
        "HIGH",
        "Validate URL against allow-list.",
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

# Only prune non-source VCS/runtime caches relative to the scan root.
# Never skip committed source/artifact directories such as vendor/, dist/, or build/.
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache"}
TERRAFORM_GENERATED_SUBDIRS = {"providers", "modules", "plugins"}
MAX_SCAN_BYTES = 16_000_000


_WIN_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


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


def _read_regular_file(file_path: Path) -> tuple[str | None, tuple[str, str] | None]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(file_path), flags)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", None):
            return None, ("unsafe_symlink", "Symlinks are rejected when opening target files directly.")
        return None, ("unreadable_file", "File could not be opened safely for static review.")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, ("unsafe_special_file", "Non-regular files (FIFO/socket/device) are blocked.")
        if st.st_size > MAX_SCAN_BYTES:
            return None, ("oversized_unscanned_file", "File exceeds 16 MB scan limit; split or audit explicitly.")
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
            return None, ("oversized_unscanned_file", "File exceeds 16 MB scan limit; split or audit explicitly.")
        return _decode_content(raw), None
    except OSError:
        return None, ("unreadable_file", "File could not be read safely during static review.")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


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
        for dirname in dirnames:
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

        for filename in filenames:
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


def review(path: Path):
    findings = []
    for file_path, precheck_error in _iter_entries(path):
        if precheck_error is not None:
            err_name, err_hint = precheck_error
            findings.append((file_path, 1, err_name, "HIGH", err_hint))
            continue

        content, read_error = _read_regular_file(file_path)
        if read_error is not None or content is None:
            err_name, err_hint = read_error or ("unreadable_file", "File could not be read safely.")
            findings.append((file_path, 1, err_name, "HIGH", err_hint))
            continue

        for name, pattern, severity, hint in PATTERNS:
            for match in pattern.finditer(content):
                line_no = content.count("\n", 0, match.start()) + 1
                findings.append((file_path, line_no, name, severity, hint))
    return findings


def main() -> int:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else ".").expanduser()
    if not target.exists() and not _is_reparse_or_symlink(target):
        print(f"ERROR: path does not exist: {target}", file=sys.stderr)
        return 2
    hits = review(target)
    high = [finding for finding in hits if finding[3] == "HIGH"]
    for file_path, line_no, name, severity, hint in hits:
        print(f"{severity}: {file_path}:{line_no} [{name}] {hint}")
    if high:
        return 1
    print(f"OK: {len(hits)} low/medium findings, no blockers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
