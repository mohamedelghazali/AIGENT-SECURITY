#!/usr/bin/env python3
"""AIGENT-SECURITY Deterministic Security Audit & Evidence Verification Engine.

Provides native deterministic security auditing and cross-artifact verification:
- Canonical RFC 3986 / Unicode NFC coverage-unit IDs (`canonical_coverage_id`)
- Fail-closed scope-boundary validation and explicit `out_of_scope` ledger tracking
- Profile (`quick`, `standard`, `deep`) and wave-budget reservation gates (`deferred`)
- Cross-run SHA-256 source-tree revalidation (`prior_confirmed_same_source` vs changed)
- Strict 3-verdict separation (`confirmed`, `needs_validation` without severity, `rejected`)
- Race-safe `O_NOFOLLOW` directory-descriptor scratch-to-artifact promotion (`promote_scratch_artifact`)
- Cross-artifact & source-existence verifier (`verify_audit_run`) validating schema,
  ledger-to-findings 1-to-1 linkage, component-by-component non-symlink source existence,
  line bounds, rogue artifact absence, and SHA-256 `evidence-manifest.json` integrity
- Standalone installed-package scanner fallback when executed outside a repository tree.
"""
from __future__ import annotations

from dataclasses import dataclass
import datetime
import errno
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import unicodedata

ROOT = Path(__file__).resolve().parents[2]
SKILLS_DIR = ROOT / "skills"
AUDIT_SKILL_DIR = SKILLS_DIR / "security-audit"

MAX_JSON_INPUT_BYTES = 5 * 1024 * 1024
MAX_NESTING_DEPTH = 64
MAX_LEDGER_UNITS = 10_000
MAX_FINDINGS = 1_000
MAX_COLLECTION_ITEMS = 1_000
MAX_PREFLIGHT_VALUES = 500_000
MAX_PROMOTED_FILE_BYTES = 2 * 1024 * 1024
MAX_PROMOTED_TOTAL_BYTES = 8 * 1024 * 1024

REF_FIELDS = ("surface", "boundary", "subsystem", "attack_class")
PROFILES = {"quick", "standard", "deep"}
LEDGER_STATUSES = {
    "planned",
    "not_applicable",
    "out_of_scope",
    "in_progress",
    "covered",
    "candidate",
    "blocked",
    "deferred",
}
PRIOR_STATUSES = {
    "new",
    "prior_confirmed_same_source",
    "prior_confirmed_changed_source",
    "prior_needs_validation",
    "prior_deferred",
    "prior_blocked",
    "prior_out_of_scope",
    "prior_covered_same_source",
    "prior_covered_changed_source",
    "prior_rejected_claim_changed",
    "none",
}
SEVERITY_RANK = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
CONDITION_KINDS = {
    "authentication_level",
    "authorization_role",
    "user_interaction",
    "system_configuration",
    "network_routing",
    "environmental_dependency",
    "data_state",
    "timing_dependency",
    "third_party_dependency",
}
CONFIRMED_FIELDS = {
    "verdict",
    "fingerprint",
    "title",
    "description",
    "root_cause",
    "intended_behavior",
    "trace",
    "evidence",
    "conditions",
    "execution",
    "remediation",
    "severity",
    "confidence",
}
NEEDS_VALIDATION_FIELDS = {
    "verdict",
    "fingerprint",
    "title",
    "description",
    "claimed_root_cause",
    "trace",
    "evidence",
    "blockers",
    "validation_plan",
}
REJECTED_FIELDS = {
    "verdict",
    "fingerprint",
    "title",
    "description",
    "claimed_root_cause",
    "trace",
    "evidence",
    "reason",
}
LEDGER_UNIT_REQUIRED_FIELDS = {
    "coverage_id",
    "canonical_refs",
    "surface",
    "boundary",
    "subsystem",
    "attack_class",
    "starting_paths",
    "ordinary_attack_class_block",
    "selected_companion_blocks",
    "excluded_blocks",
    "prior_status",
    "attempts",
    "wave",
    "status",
    "agent_id",
    "reviewed_paths",
    "local_checks",
    "result_fingerprints",
    "unresolved",
}
ATTEMPT_REQUIRED_FIELDS = {
    "wave",
    "status",
    "agent_id",
    "reviewed_paths",
    "local_checks",
    "result_fingerprints",
    "unresolved",
    "reassignment_reason",
}

FINGERPRINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$")
AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
WINDOWS_RESERVED_AGENT_RE = re.compile(r"^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$")
WINDOWS_RESERVED_COMPONENT_RE = re.compile(
    r"^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])(?:\.|$)",
    re.IGNORECASE,
)
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache"}
TERRAFORM_GENERATED_SUBDIRS = {"providers", "modules", "plugins"}
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


class AuditEngineError(RuntimeError):
    """Raised when an audit input, promotion boundary, or safety check fails."""


def escape_diagnostic_controls(value: object) -> str:
    """Escape ASCII/Unicode control, surrogate, and bidi/format code points."""
    text = str(value)
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
            continue
        cat = unicodedata.category(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or cat in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
            if code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\u{{{code:x}}}")
        else:
            out.append(ch)
    return "".join(out)


def has_valid_unicode_scalars(value: str) -> bool:
    return not any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def has_visible_prose(value: object) -> bool:
    if not isinstance(value, str) or not value or not has_valid_unicode_scalars(value):
        return False
    for ch in value:
        if ch.isspace():
            continue
        cat = unicodedata.category(ch)
        if cat not in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
            return True
    return False


def is_safe_agent_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(AGENT_ID_RE.fullmatch(value))
        and not WINDOWS_RESERVED_AGENT_RE.fullmatch(value)
    )


def is_safe_relative_path(value: object) -> bool:
    if not isinstance(value, str) or not value or value.strip() != value:
        return False
    if not has_valid_unicode_scalars(value):
        return False
    if "\\" in value or ":" in value or value.startswith(("/", "~")):
        return False
    for ch in value:
        if ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F or unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"}:
            return False
    segments = value.split("/")
    for seg in segments:
        if seg in {"", ".", ".."}:
            return False
        if seg.endswith((" ", ".")):
            return False
        if WINDOWS_RESERVED_COMPONENT_RE.match(seg):
            return False
    return True


def is_owned_artifact_path(value: object, agent_id: object) -> bool:
    if not is_safe_agent_id(agent_id) or not is_safe_relative_path(value):
        return False
    assert isinstance(value, str) and isinstance(agent_id, str)
    prefix = f"agents/{agent_id}/artifacts/"
    return value.startswith(prefix) and len(value) > len(prefix)


def encode_canonical_ref(value: str) -> str:
    """RFC 3986 unreserved byte encoding over NFC-normalized UTF-8 text."""
    if not isinstance(value, str) or not value or len(value) > 1024 or value.strip() != value:
        raise AuditEngineError("Invalid canonical reference value")
    if not has_valid_unicode_scalars(value):
        raise AuditEngineError("Canonical reference contains invalid Unicode surrogate")
    if unicodedata.normalize("NFC", value) != value or not has_visible_prose(value):
        raise AuditEngineError("Canonical reference must be NFC-normalized visible text")
    for ch in value:
        if unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"}:
            raise AuditEngineError("Canonical reference contains forbidden control/format character")
    encoded: list[str] = []
    for byte in value.encode("utf-8"):
        unreserved = (
            0x41 <= byte <= 0x5A
            or 0x61 <= byte <= 0x7A
            or 0x30 <= byte <= 0x39
            or byte in {0x2D, 0x2E, 0x5F, 0x7E}
        )
        encoded.append(chr(byte) if unreserved else f"%{byte:02X}")
    return "".join(encoded)


def canonical_coverage_id(refs: dict[str, str]) -> str:
    """Compute lossless canonical coverage ID over surface::boundary::subsystem::attack_class[::lifecycle]."""
    if not isinstance(refs, dict):
        raise AuditEngineError("canonical_refs must be a dict")
    fields = (*REF_FIELDS, "lifecycle") if "lifecycle" in refs else REF_FIELDS
    if set(refs.keys()) != set(fields):
        raise AuditEngineError("canonical_refs has missing or unexpected fields")
    return "::".join(encode_canonical_ref(refs[field]) for field in fields)


def _is_reparse_or_symlink(path: Path) -> bool:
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


def _has_symlink_ancestor_under(root: Path, candidate: Path) -> bool:
    """Return True if root or any path component between root and candidate is a symlink/reparse point."""
    if _is_reparse_or_symlink(root):
        return True
    try:
        rel = candidate.relative_to(root)
    except ValueError:
        return True
    cur = root
    for part in rel.parts:
        cur = cur / part
        if _is_reparse_or_symlink(cur):
            return True
    return False


def _resolve_confined_nofollow(base: Path, rel_path: str) -> Path | None:
    """Resolve rel_path beneath base rejecting any symlinked directory component or leaf."""
    if not is_safe_relative_path(rel_path) or _is_reparse_or_symlink(base):
        return None
    cur = base
    for seg in rel_path.split("/"):
        cur = cur / seg
        if _is_reparse_or_symlink(cur):
            return None
    if not cur.exists():
        return None
    try:
        st = os.lstat(str(cur))
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return cur


def read_regular_bytes_nofollow(path: Path, *, max_bytes: int = MAX_JSON_INPUT_BYTES) -> bytes:
    """Read a regular non-symlink file within byte limit using O_NOFOLLOW."""
    if _is_reparse_or_symlink(path):
        raise AuditEngineError(f"Refusing symlink or reparse point: {escape_diagnostic_controls(path)}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in {getattr(errno, "ELOOP", -1), getattr(errno, "EMLINK", -1)}:
            raise AuditEngineError(f"Refusing symlink input: {escape_diagnostic_controls(path)}") from exc
        raise AuditEngineError(f"Unable to open regular file: {escape_diagnostic_controls(path)}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditEngineError(f"Input must be a regular file: {escape_diagnostic_controls(path)}")
        if st.st_size > max_bytes:
            raise AuditEngineError(f"Input exceeds {max_bytes} byte limit: {escape_diagnostic_controls(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise AuditEngineError(f"Input exceeds {max_bytes} byte limit while reading")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def preflight_json_text(contents: str, *, max_root_items: int) -> None:
    """Enforce nesting depth, matching delimiters, and array item bounds before json.loads."""
    containers: list[dict[str, object]] = []
    in_string = False
    escaped = False
    saw_token = False

    def mark_item() -> None:
        nonlocal saw_token
        saw_token = True
        if not containers:
            return
        top = containers[-1]
        if top["type"] == "array" and top["expects"]:
            top["expects"] = False
            top["items"] = int(top["items"]) + 1
            limit = max_root_items if len(containers) == 1 else MAX_COLLECTION_ITEMS
            if int(top["items"]) > limit:
                raise AuditEngineError(f"JSON array exceeds {limit} item limit")

    for ch in contents:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            mark_item()
            in_string = True
        elif ch in "[{":
            mark_item()
            if len(containers) >= MAX_NESTING_DEPTH:
                raise AuditEngineError(f"JSON exceeds {MAX_NESTING_DEPTH} nesting depth limit")
            containers.append({"type": "array" if ch == "[" else "object", "expects": ch == "[", "items": 0})
        elif ch in "]}":
            expected_type = "array" if ch == "]" else "object"
            if not containers or containers[-1]["type"] != expected_type:
                raise AuditEngineError("Malformed JSON closing delimiter")
            containers.pop()
        elif ch == ",":
            if containers and containers[-1]["type"] == "array":
                containers[-1]["expects"] = True
        elif not ch.isspace():
            mark_item()

    if not saw_token or in_string or containers:
        raise AuditEngineError("Truncated, empty, or unterminated JSON document")


def load_json_safely(path: Path, *, max_root_items: int = MAX_LEDGER_UNITS) -> object:
    raw = read_regular_bytes_nofollow(path, max_bytes=MAX_JSON_INPUT_BYTES)
    try:
        text = raw.decode("utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8")
    except UnicodeDecodeError as exc:
        raise AuditEngineError(f"JSON file is not valid UTF-8: {escape_diagnostic_controls(path)}") from exc
    preflight_json_text(text, max_root_items=max_root_items)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditEngineError(f"Invalid JSON syntax in {escape_diagnostic_controls(path)}") from exc

    # Iterative total-value and object-key scalar validation
    stack = [data]
    visited = 0
    while stack:
        current = stack.pop()
        visited += 1
        if visited > MAX_PREFLIGHT_VALUES:
            raise AuditEngineError(f"JSON document exceeds {MAX_PREFLIGHT_VALUES} value limit")
        if isinstance(current, list):
            stack.extend(current)
        elif isinstance(current, dict):
            if len(current) > MAX_COLLECTION_ITEMS:
                raise AuditEngineError(f"JSON object exceeds {MAX_COLLECTION_ITEMS} field limit")
            for k, v in current.items():
                if not isinstance(k, str) or not has_valid_unicode_scalars(k):
                    raise AuditEngineError("JSON object key contains invalid Unicode surrogate")
                stack.append(v)
    return data


def _open_dir_fd_nofollow(directory: Path) -> int:
    if _is_reparse_or_symlink(directory):
        raise AuditEngineError(f"Directory root must not be a symlink: {escape_diagnostic_controls(directory)}")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(directory), flags)
    except OSError as exc:
        raise AuditEngineError(f"Cannot open directory descriptor: {escape_diagnostic_controls(directory)}") from exc
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise AuditEngineError(f"Not a directory: {escape_diagnostic_controls(directory)}")
    return fd


def promote_scratch_artifact(
    *,
    scratch_root: Path,
    artifacts_root: Path,
    rel_path: str,
    allowlist: set[str],
    per_file_max_bytes: int = MAX_PROMOTED_FILE_BYTES,
    cumulative_max_bytes: int = MAX_PROMOTED_TOTAL_BYTES,
    already_promoted_bytes: int = 0,
) -> dict[str, object]:
    """Trusted host-side race-safe scratch-to-artifact promotion (11-step O_NOFOLLOW gate)."""
    if not is_safe_relative_path(rel_path):
        raise AuditEngineError(f"Unsafe scratch artifact relative path: {escape_diagnostic_controls(rel_path)}")
    if rel_path not in allowlist:
        raise AuditEngineError(f"Artifact path is not in predeclared promotion allowlist: {escape_diagnostic_controls(rel_path)}")
    if per_file_max_bytes < 1 or cumulative_max_bytes < per_file_max_bytes or already_promoted_bytes < 0:
        raise AuditEngineError("Invalid promotion byte bounds")

    segments = rel_path.split("/")
    has_dir_fd = os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
    if not has_dir_fd:
        raise AuditEngineError("OS directory-relative O_NOFOLLOW descriptor protection is unavailable")

    scratch_dir_fd = _open_dir_fd_nofollow(scratch_root)
    artifacts_dir_fd = _open_dir_fd_nofollow(artifacts_root)
    cur_src_dir = scratch_dir_fd
    cur_dst_dir = artifacts_dir_fd
    src_leaf_fd: int | None = None
    dst_leaf_fd: int | None = None
    created_dst_leaf = False
    leaf_name = segments[-1]

    try:
        for comp in segments[:-1]:
            try:
                next_fd = os.open(
                    comp,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=cur_src_dir,
                )
            except OSError as exc:
                raise AuditEngineError(
                    f"Scratch parent component could not be opened no-follow: {escape_diagnostic_controls(comp)}"
                ) from exc
            if cur_src_dir != scratch_dir_fd:
                os.close(cur_src_dir)
            cur_src_dir = next_fd

        src_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        try:
            src_leaf_fd = os.open(leaf_name, src_flags, dir_fd=cur_src_dir)
        except OSError as exc:
            raise AuditEngineError(f"Scratch artifact could not be opened safely: {escape_diagnostic_controls(rel_path)}") from exc

        st_before = os.fstat(src_leaf_fd)
        if not stat.S_ISREG(st_before.st_mode):
            raise AuditEngineError("Scratch artifact must be a regular file")
        if st_before.st_nlink != 1:
            raise AuditEngineError(f"Scratch artifact link count must equal 1, got {st_before.st_nlink}")
        if st_before.st_size > per_file_max_bytes:
            raise AuditEngineError(f"Scratch artifact exceeds {per_file_max_bytes} per-file byte limit")
        if already_promoted_bytes + st_before.st_size > cumulative_max_bytes:
            raise AuditEngineError(f"Scratch artifact exceeds {cumulative_max_bytes} cumulative byte limit")

        chunks: list[bytes] = []
        bytes_read = 0
        while True:
            block = os.read(src_leaf_fd, 65536)
            if not block:
                break
            bytes_read += len(block)
            if bytes_read > per_file_max_bytes or (already_promoted_bytes + bytes_read) > cumulative_max_bytes:
                raise AuditEngineError("Scratch artifact exceeded byte limit during read")
            chunks.append(block)

        st_after = os.fstat(src_leaf_fd)
        if (
            st_after.st_dev != st_before.st_dev
            or st_after.st_ino != st_before.st_ino
            or stat.S_IFMT(st_after.st_mode) != stat.S_IFMT(st_before.st_mode)
            or st_after.st_nlink != 1
            or st_after.st_size != st_before.st_size
            or bytes_read != st_before.st_size
        ):
            raise AuditEngineError("Scratch artifact changed identity, link count, or size during promotion")

        payload = b"".join(chunks)
        digest = hashlib.sha256(payload).hexdigest()

        for comp in segments[:-1]:
            try:
                os.mkdir(comp, 0o755, dir_fd=cur_dst_dir)
            except FileExistsError:
                pass
            try:
                next_dst = os.open(
                    comp,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=cur_dst_dir,
                )
            except OSError as exc:
                raise AuditEngineError("Destination parent component is not a real directory") from exc
            dst_stat = os.fstat(next_dst)
            if not stat.S_ISDIR(dst_stat.st_mode):
                os.close(next_dst)
                raise AuditEngineError("Destination parent component is not a real directory")
            if cur_dst_dir != artifacts_dir_fd:
                os.close(cur_dst_dir)
            cur_dst_dir = next_dst

        dst_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | getattr(os, "O_BINARY", 0)
        )
        try:
            dst_leaf_fd = os.open(leaf_name, dst_flags, 0o644, dir_fd=cur_dst_dir)
            created_dst_leaf = True
        except OSError as exc:
            raise AuditEngineError(f"Destination artifact could not be created exclusively: {escape_diagnostic_controls(rel_path)}") from exc

        try:
            dst_leaf_stat = os.fstat(dst_leaf_fd)
            if not stat.S_ISREG(dst_leaf_stat.st_mode) or dst_leaf_stat.st_nlink != 1:
                raise AuditEngineError("Promoted destination is not an unlinked regular file")

            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(dst_leaf_fd, view[written:])
                if n <= 0:
                    raise AuditEngineError("Short write while promoting artifact")
                written += n
            os.fsync(dst_leaf_fd)
        except BaseException:
            if dst_leaf_fd is not None:
                try:
                    os.close(dst_leaf_fd)
                except OSError:
                    pass
                dst_leaf_fd = None
            if created_dst_leaf:
                try:
                    os.unlink(leaf_name, dir_fd=cur_dst_dir)
                except OSError:
                    pass
            raise

        return {
            "rel_path": rel_path,
            "bytes": bytes_read,
            "sha256": digest,
        }
    finally:
        for fd in (dst_leaf_fd, src_leaf_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if cur_src_dir != scratch_dir_fd:
            try:
                os.close(cur_src_dir)
            except OSError:
                pass
        if cur_dst_dir != artifacts_dir_fd:
            try:
                os.close(cur_dst_dir)
            except OSError:
                pass
        for root_fd in (scratch_dir_fd, artifacts_dir_fd):
            try:
                os.close(root_fd)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Standalone scanner fallback for installed-wheel CLI environments
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _FallbackSecretHit:
    file_path: Path
    rel_path: str
    line: int
    kind: str
    fingerprint: str
    verdict: str
    confidence: str
    cwe: str
    redacted_snippet: str
    file_sha256: str | None
    total_lines: int


@dataclass(frozen=True)
class _FallbackReviewHit:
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


_FALLBACK_SECRET_PATTERNS = {
    "aws_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "anthropic_key": re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    "openai_key": re.compile(r"(?<![A-Za-z0-9])sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})"),
    "github_token": re.compile(r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{30,})"),
    "google_api": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "stripe_key": re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
    "slack_token": re.compile(r"xox[baprs]-[0-9A-Za-z-]{20,}"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "db_url": re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/\"'`]+:[^\s@/\"'`]+@[^\s\"'`]+"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
}

_FALLBACK_REVIEW_PATTERNS = [
    ("sql_injection", re.compile(r"(?:execute|executemany|query|raw)\s*\(\s*(?:f[\"'][^;)]{0,400}\{[^;)]{0,400}[\"']|[\"'][^;)]{0,400}[\"']\s*(?:\+|%|\.format\s*\())", re.DOTALL), "HIGH", "Use parameterized queries.", "CWE-89", "high", "high", "high"),
    ("command_injection", re.compile(r"(?:(?:execSync|system|popen|subprocess\.(?:call|run|Popen|check_output|check_call))\s*\([^;)]{0,300}\+|subprocess\.(?:call|run|Popen|check_output|check_call)\s*\([^;)]{0,300}\bshell\s*=\s*True\b)", re.DOTALL), "HIGH", "Use argument arrays with shell=False, never shell string concat.", "CWE-78", "high", "critical", "high"),
    ("child_process_exec", re.compile(r"\bchild_process\.exec\s*\(\s*(?:`[^`]{0,300}\$\{[^`]{1,200}`|[^,);\n]{1,200}\+)"), "HIGH", "Use child_process.execFile or spawn with explicit argument arrays.", "CWE-78", "high", "critical", "high"),
    ("eval_usage", re.compile(r"(?:(?<!\.)\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\()"), "HIGH", "Remove dynamic code execution; use a safe parser.", "CWE-95", "medium", "critical", "high"),
    ("pickle_load", re.compile(r"\bpickle\.loads?\s*\("), "HIGH", "Never unpickle untrusted data.", "CWE-502", "medium", "critical", "high"),
    ("unsafe_deserialization", re.compile(r"\b(?:marshal\.loads?\s*\(|jsonpickle\.decode\s*\(|yaml\.unsafe_load\s*\(|shelve\.open\s*\()"), "HIGH", "Avoid unsafe binary/object deserializers on untrusted input.", "CWE-502", "medium", "critical", "high"),
    ("xxe_enabled", re.compile(r"(?:XMLParser\s*\([^)]{0,200}\bresolve_entities\s*=\s*True\b|FEATURE_EXTERNAL_GENERAL_ENTITIES[^;\n]{0,120}\btrue\b|setExpandEntityReferences\s*\(\s*true\s*\))"), "HIGH", "Disable DTDs and external XML entity resolution.", "CWE-611", "medium", "high", "high"),
    ("ssti_template", re.compile(r"(?:\brender_template_string\s*\(\s*(?:f[\"']|request\.|req\.|[A-Za-z_][A-Za-z0-9_.]*\s*\+)|\bjinja2\.Template\s*\(\s*(?:f[\"']|request\.|req\.))"), "HIGH", "Render static template files with autoescaping.", "CWE-1336", "high", "critical", "high"),
    ("jwt_unverified", re.compile(r"(?:[\"']verify_signature[\"']\s*:\s*False|\bjwt\.decode\s*\([^)]{0,240}\bverify\s*=\s*False\b|\balgorithms\s*=\s*\[\s*[\"']none[\"']\s*\])"), "HIGH", "Enforce cryptographic JWT signature verification.", "CWE-347", "high", "high", "high"),
    ("tls_disabled", re.compile(r"(?:verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|ssl\._create_unverified_context\s*\()"), "HIGH", "Enable certificate verification.", "CWE-295", "medium", "high", "high"),
    ("weak_crypto", re.compile(r"\b(?:MD5|SHA1|DES|3DES|RC4|ECB)\b"), "HIGH", "Use AES-256-GCM, SHA-256+.", "CWE-327", "medium", "high", "medium"),
]

_FALLBACK_CRYPTO_ALGOS = {
    "AES-GCM": re.compile(r"AES[-_]?GCM", re.I),
    "AES-CBC": re.compile(r"AES[-_]?CBC", re.I),
    "AES-ECB": re.compile(r"AES[-_]?ECB|\bMODE_ECB\b|\bECB\b", re.I),
    "ChaCha20-Poly1305": re.compile(r"ChaCha20[-_]?Poly1305|XChaCha20", re.I),
    "Ed25519": re.compile(r"\bEd25519\b", re.I),
    "ML-KEM": re.compile(r"ML[-_]?KEM|Kyber", re.I),
    "ML-DSA": re.compile(r"ML[-_]?DSA|Dilithium", re.I),
    "SLH-DSA": re.compile(r"SLH[-_]?DSA|SPHINCS\+", re.I),
    "SHA-1": re.compile(r"SHA[-_]?1\b", re.I),
    "SHA-256": re.compile(r"SHA[-_]?256\b", re.I),
    "MD5": re.compile(r"\bMD5\b", re.I),
}
_FALLBACK_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/")


def _fallback_redact(line: str) -> str:
    s = line.strip()
    if _FALLBACK_SECRET_PATTERNS["private_key"].search(s):
        return "<REDACTED:private_key>"
    for k, pat in _FALLBACK_SECRET_PATTERNS.items():
        s = pat.sub(f"<REDACTED:{k}>", s)
    s = re.sub(r"https?://[^\s\"'`<>)\]}]+", "<REDACTED:url_secret>", s)
    s = re.sub(r"[A-Za-z0-9+/=_-]{32,}", "<REDACTED:token>", s)
    return escape_diagnostic_controls(s[:200]) or "<REDACTED:secret>"


def _fallback_is_comment(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if stripped.startswith(("//", "--")) or (stripped.startswith("#") and not stripped.startswith("#![")):
        return True
    if stripped.startswith("/*"):
        rem = _FALLBACK_BLOCK_COMMENT_RE.sub("", stripped).strip()
        if not rem or rem.startswith("/*"):
            return True
    return False


class _StandaloneScanners:
    """Self-contained deterministic scanner provider when running from a standalone wheel."""
    RISKY = {"AES-ECB", "SHA-1", "MD5", "AES-CBC"}

    def __init__(self, regular_files: list[tuple[str, str, int]], target: Path) -> None:
        self._regular_files = regular_files
        self._target = target

    def scan_detailed(self, _target: Path, *, scope_paths: list[str] | None = None):
        out: list[_FallbackSecretHit] = []
        seen: set[str] = set()
        for rel_path, sha, total_lines in self._regular_files:
            if not _path_in_scope(rel_path, scope_paths):
                continue
            fp_disk = self._target if self._target.is_file() else (self._target / rel_path)
            if sha == "oversized":
                fid = f"aigent.secret.{re.sub(r'[^A-Za-z0-9._/+-]', '_', rel_path)}.oversized_unscanned_file.{hashlib.sha256(rel_path.encode()).hexdigest()[:12]}"
                out.append(_FallbackSecretHit(fp_disk, rel_path, 1, "oversized_unscanned_file", fid, "needs_validation", "low", "CWE-693", "<BLOCKER:oversized_unscanned_file>", None, 1))
                continue
            raw = read_regular_bytes_nofollow(fp_disk, max_bytes=16_000_000)
            text = raw.decode("utf-8", errors="replace")
            lines = text.splitlines()
            for kind, pat in _FALLBACK_SECRET_PATTERNS.items():
                for m in pat.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    raw_line = lines[ln - 1] if ln <= len(lines) else ""
                    red = _fallback_redact(raw_line)
                    safe_rel = re.sub(r"[^A-Za-z0-9._/+-]", "_", rel_path)
                    fp = f"aigent.secret.{safe_rel}.{kind}.{hashlib.sha256(f'secret|{rel_path}|{kind}|{red}'.encode()).hexdigest()[:12]}"
                    if fp in seen:
                        continue
                    seen.add(fp)
                    out.append(_FallbackSecretHit(fp_disk, rel_path, ln, kind, fp, "confirmed", "high", "CWE-798", red, sha, max(1, total_lines)))
        return out, []

    def review_detailed(self, _target: Path, *, scope_paths: list[str] | None = None):
        out: list[_FallbackReviewHit] = []
        seen: set[str] = set()
        for rel_path, sha, total_lines in self._regular_files:
            if not _path_in_scope(rel_path, scope_paths) or sha == "oversized":
                continue
            fp_disk = self._target if self._target.is_file() else (self._target / rel_path)
            raw = read_regular_bytes_nofollow(fp_disk, max_bytes=16_000_000)
            text = raw.decode("utf-8", errors="replace")
            lines = text.splitlines()
            for name, pat, sev, hint, cwe, like, imp, base_conf in _FALLBACK_REVIEW_PATTERNS:
                for m in pat.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    raw_line = lines[ln - 1] if ln <= len(lines) else m.group(0)
                    snip = _fallback_redact(" ".join(raw_line.strip().split()))
                    is_comm = _fallback_is_comment(raw_line)
                    verdict = "needs_validation" if is_comm else "confirmed"
                    conf = "low" if is_comm else base_conf
                    safe_rel = re.sub(r"[^A-Za-z0-9._/+-]", "_", rel_path)
                    fp = f"aigent.review.{safe_rel}.{name}.{hashlib.sha256(f'review|{rel_path}|{name}|{snip}'.encode()).hexdigest()[:12]}"
                    if fp in seen:
                        fp = f"{fp[: -12]}{hashlib.sha256(f'{fp}#{len(seen)}'.encode()).hexdigest()[:12]}"
                    seen.add(fp)
                    out.append(_FallbackReviewHit(fp_disk, rel_path, ln, name, sev, hint, fp, verdict, conf, cwe, like, imp, "high" if sev == "HIGH" else "medium", snip, sha, max(1, total_lines)))
        return out, []

    def inventory_detailed(self, _target: Path, *, scope_paths: list[str] | None = None):
        found: dict[str, list[str]] = {}
        for rel_path, sha, _ in self._regular_files:
            if not _path_in_scope(rel_path, scope_paths) or sha == "oversized":
                continue
            fp_disk = self._target if self._target.is_file() else (self._target / rel_path)
            raw = read_regular_bytes_nofollow(fp_disk, max_bytes=16_000_000)
            text = raw.decode("utf-8", errors="replace")
            for algo, pat in _FALLBACK_CRYPTO_ALGOS.items():
                for m in pat.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    found.setdefault(algo, []).append(f"{escape_diagnostic_controls(rel_path)}:{ln}")
        return found, []


def _load_skill_module(module_name: str, file_path: Path):
    if _is_reparse_or_symlink(file_path):
        raise AuditEngineError(f"Refusing symlinked skill module: {escape_diagnostic_controls(file_path)}")
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise AuditEngineError(f"Cannot load skill module: {escape_diagnostic_controls(file_path)}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _resolve_skills_root(target: Path) -> Path | None:
    candidates: list[Path] = []
    for env_var in ("AIGENT_SEC_ROOT", "TSAR_ROOT"):
        env_val = os.environ.get(env_var, "").strip()
        if env_val:
            env_root = Path(env_val).expanduser()
            if _is_reparse_or_symlink(env_root) or not env_root.is_dir():
                raise AuditEngineError(f"{env_var} is missing or a symlink: {escape_diagnostic_controls(env_root)}")
            candidates.append(env_root / "skills")
    candidates.append(SKILLS_DIR)
    target_dir = target if target.is_dir() else target.parent
    candidates.append(target_dir / ".tsar" / "skills")
    candidates.append(Path.cwd() / ".tsar" / "skills")

    for cand in candidates:
        if _is_reparse_or_symlink(cand) or not cand.is_dir():
            continue
        req = (
            cand / "secret-scanner" / "scanner.py",
            cand / "secure-review" / "review.py",
            cand / "crypto-inventory" / "inventory.py",
        )
        if all(p.is_file() and not _is_reparse_or_symlink(p) for p in req):
            return cand
    return None


def _is_terraform_module_dir(directory: Path) -> bool:
    try:
        with os.scandir(str(directory)) as entries:
            for entry in entries:
                if entry.name == ".terraform.lock.hcl" or entry.name.endswith((".tf", ".tf.json")):
                    if entry.is_file(follow_symlinks=False):
                        return True
    except OSError:
        return False
    return False


def discover_repository_files(
    target: Path,
) -> tuple[list[tuple[str, str, int]], list[dict[str, str]]]:
    """Walk target safely and return ([(rel_path, sha256, line_count)], filesystem_blockers)."""
    regular_files: list[tuple[str, str, int]] = []
    blockers: list[dict[str, str]] = []

    if _is_reparse_or_symlink(target):
        blockers.append({"path": escape_diagnostic_controls(target.name or str(target)), "reason": "unsafe_symlink"})
        return regular_files, blockers

    try:
        st = os.lstat(str(target))
    except OSError:
        blockers.append({"path": escape_diagnostic_controls(str(target)), "reason": "unreadable_file"})
        return regular_files, blockers

    if stat.S_ISREG(st.st_mode):
        if not is_safe_relative_path(target.name):
            blockers.append({"path": escape_diagnostic_controls(target.name), "reason": "unsafe_relative_path"})
            return regular_files, blockers
        if st.st_size > 16_000_000:
            regular_files.append((target.name, "oversized", 1))
            return regular_files, blockers
        try:
            raw = read_regular_bytes_nofollow(target, max_bytes=16_000_000)
            digest = hashlib.sha256(raw).hexdigest()
            lines = max(1, len(raw.splitlines()))
            regular_files.append((target.name, digest, lines))
        except AuditEngineError as exc:
            blockers.append({"path": escape_diagnostic_controls(target.name), "reason": str(exc)})
        return regular_files, blockers

    if not stat.S_ISDIR(st.st_mode):
        blockers.append({"path": escape_diagnostic_controls(str(target)), "reason": "unsafe_special_file"})
        return regular_files, blockers

    for current_root, dirnames, filenames in os.walk(str(target), topdown=True, followlinks=False):
        current_path = Path(current_root)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            cand_dir = current_path / dirname
            rel_dir = cand_dir.relative_to(target).as_posix()
            if _is_reparse_or_symlink(cand_dir):
                blockers.append({"path": escape_diagnostic_controls(rel_dir), "reason": "unsafe_symlink"})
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
            cand_file = current_path / filename
            rel_file = cand_file.relative_to(target).as_posix()
            if not is_safe_relative_path(rel_file):
                blockers.append({"path": escape_diagnostic_controls(rel_file), "reason": "unsafe_relative_path"})
                continue
            if _is_reparse_or_symlink(cand_file):
                blockers.append({"path": escape_diagnostic_controls(rel_file), "reason": "unsafe_symlink"})
                continue
            try:
                fst = os.lstat(str(cand_file))
            except OSError:
                blockers.append({"path": escape_diagnostic_controls(rel_file), "reason": "unreadable_file"})
                continue
            if not stat.S_ISREG(fst.st_mode):
                blockers.append({"path": escape_diagnostic_controls(rel_file), "reason": "unsafe_special_file"})
                continue
            if fst.st_size > 16_000_000:
                regular_files.append((rel_file, "oversized", 1))
                continue
            try:
                raw = read_regular_bytes_nofollow(cand_file, max_bytes=16_000_000)
                digest = hashlib.sha256(raw).hexdigest()
                lines = max(1, len(raw.splitlines()))
                regular_files.append((rel_file, digest, lines))
            except AuditEngineError as exc:
                blockers.append({"path": escape_diagnostic_controls(rel_file), "reason": str(exc)})

    regular_files.sort(key=lambda item: item[0])
    return regular_files, blockers


def _subsystem_for_path(rel_path: str) -> str:
    parts = rel_path.split("/")
    return parts[0] if len(parts) > 1 else "root"


def _validate_and_normalize_scopes(scope_paths: list[str] | None) -> list[str] | None:
    """Validate explicit scope_paths fail-closed; reject traversal, empty, or device-name scopes."""
    if not scope_paths:
        return None
    normalized: list[str] = []
    for raw in scope_paths:
        if not isinstance(raw, str) or not raw.strip() or raw.strip() != raw:
            raise AuditEngineError(f"Invalid empty or padded scope path: {escape_diagnostic_controls(raw)}")
        if raw == ".":
            return None
        trimmed = raw.rstrip("/")
        if not is_safe_relative_path(trimmed):
            raise AuditEngineError(f"Unsafe scope path rejected: {escape_diagnostic_controls(raw)}")
        if trimmed not in normalized:
            normalized.append(trimmed)
    return normalized


def _path_in_scope(rel_path: str, scope_paths: list[str] | None) -> bool:
    if not scope_paths:
        return True
    for cleaned in scope_paths:
        if rel_path == cleaned or rel_path.startswith(f"{cleaned}/"):
            return True
    return False


def _companion_blocks_for_paths(paths: list[str]) -> tuple[list[str], list[dict[str, str]]]:
    joined = " ".join(paths).lower()
    selected: list[str] = []
    excluded: list[dict[str, str]] = []
    candidates = [
        ("WEB-PROTOCOL-AND-AUTH.md#jwt-and-session-validation", any(ext in joined for ext in (".py", ".js", ".ts", ".go", ".java", "api", "auth")), "No HTTP/auth/code handler files in subsystem"),
        ("SUPPLY-CHAIN-AND-RELEASE.md#ci-and-release-integrity", any(k in joined for k in ("workflow", "pyproject", "package.json", "dockerfile", ".tf", "scripts")), "No build/CI/packaging manifests in subsystem"),
        ("AI-AND-LLM.md#tool-and-action-boundaries", any(k in joined for k in ("agent", "prompt", "skill", "llm", "mcp", "hook")), "No AI/agent prompt or tool-adapter files in subsystem"),
    ]
    for block, matched, reason in candidates:
        if matched:
            selected.append(block)
        else:
            excluded.append({"block": block, "reason": reason})
    return selected, excluded


def _compute_subsystem_digests(regular_files: list[tuple[str, str, int]]) -> dict[str, str]:
    grouped: dict[str, list[str]] = {}
    for rel_path, sha256, _ in regular_files:
        sub = _subsystem_for_path(rel_path)
        grouped.setdefault(sub, []).append(f"{rel_path}:{sha256}")
    return {
        sub: hashlib.sha256("\n".join(sorted(entries)).encode("utf-8")).hexdigest()
        for sub, entries in sorted(grouped.items())
    }


def _load_prior_subsystem_state(prior_run_dir: Path | None) -> tuple[dict[str, str], dict[str, str]]:
    if prior_run_dir is None:
        return {}, {}
    if _is_reparse_or_symlink(prior_run_dir) or not prior_run_dir.is_dir():
        raise AuditEngineError(f"Prior run directory is missing or a symlink: {escape_diagnostic_controls(prior_run_dir)}")
    meta_path = prior_run_dir / "run-metadata.json"
    ledger_path = prior_run_dir / "coverage-ledger.json"
    if not meta_path.exists() or not ledger_path.exists():
        raise AuditEngineError(f"Prior run directory missing run-metadata.json or coverage-ledger.json: {escape_diagnostic_controls(prior_run_dir)}")
    meta = load_json_safely(meta_path, max_root_items=MAX_COLLECTION_ITEMS)
    ledger = load_json_safely(ledger_path, max_root_items=MAX_LEDGER_UNITS)
    if not isinstance(meta, dict) or not isinstance(ledger, list):
        raise AuditEngineError("Invalid prior run metadata or ledger format")
    digests = meta.get("subsystem_digests", {})
    prior_unit_statuses: dict[str, str] = {}
    for unit in ledger:
        if isinstance(unit, dict) and isinstance(unit.get("coverage_id"), str) and isinstance(unit.get("status"), str):
            prior_unit_statuses[unit["coverage_id"]] = unit["status"]
    return (digests if isinstance(digests, dict) else {}), prior_unit_statuses


def _derive_prior_status(
    coverage_id: str,
    subsystem: str,
    current_digest: str,
    prior_digests: dict[str, str],
    prior_statuses: dict[str, str],
) -> str:
    if not prior_statuses:
        return "none"
    old_status = prior_statuses.get(coverage_id)
    if old_status is None:
        return "new"
    same_source = prior_digests.get(subsystem) == current_digest
    if old_status == "covered":
        return "prior_covered_same_source" if same_source else "prior_covered_changed_source"
    if old_status == "candidate":
        return "prior_confirmed_same_source" if same_source else "prior_confirmed_changed_source"
    if old_status == "deferred":
        return "prior_deferred"
    if old_status == "blocked":
        return "prior_blocked"
    if old_status == "out_of_scope":
        return "prior_out_of_scope"
    return "none"


def _build_secret_finding_record(item, baseline_rejections: dict[str, str]) -> dict[str, object]:
    trace = [
        {
            "kind": "sink",
            "file": item.rel_path,
            "line": item.line,
            "scope": "module",
            "description": f"Secret scanner rule {item.kind} matched at {item.rel_path}:{item.line}.",
        }
    ]
    evidence = [
        {
            "file": item.rel_path,
            "line": item.line,
            "description": f"Redacted context: {item.redacted_snippet}",
        }
    ]
    if item.fingerprint in baseline_rejections:
        return {
            "verdict": "rejected",
            "fingerprint": item.fingerprint,
            "title": f"Suppressed credential candidate ({item.kind}) in {item.rel_path}",
            "description": f"Static secret detector matched {item.kind}, refuted by recorded baseline justification.",
            "claimed_root_cause": f"Potential hardcoded {item.kind} credential in {item.rel_path}.",
            "trace": trace,
            "evidence": evidence,
            "reason": baseline_rejections[item.fingerprint],
        }
    if item.verdict == "needs_validation":
        return {
            "verdict": "needs_validation",
            "fingerprint": item.fingerprint,
            "title": f"Unscanned file blocker ({item.kind}) at {item.rel_path}",
            "description": f"Deterministic secret scan could not inspect {item.rel_path} completely due to {item.kind}.",
            "claimed_root_cause": f"File boundary condition ({item.kind}) prevented complete credential inspection.",
            "trace": trace,
            "evidence": evidence,
            "blockers": [f"Deterministic scanner reported {item.kind} on {item.rel_path}."],
            "validation_plan": {
                "local": f"Inspect {item.rel_path} in an isolated local environment or split oversized/special content into regular source files."
            },
        }
    return {
        "verdict": "confirmed",
        "fingerprint": item.fingerprint,
        "title": f"Hardcoded credential material ({item.kind}) in {item.rel_path}",
        "description": f"Source file {item.rel_path} embeds credential or secret token pattern '{item.kind}' ({item.cwe}).",
        "root_cause": f"Credential material ({item.kind}) is committed directly in source rather than injected from a secret manager or environment variable at runtime.",
        "intended_behavior": "Credentials and signing keys must never be stored in repository source; load them at runtime from an authenticated secret store.",
        "trace": trace,
        "evidence": evidence,
        "conditions": [
            {
                "kind": "data_state",
                "description": "Any principal with read access to the repository or build artifact can extract the embedded token.",
            }
        ],
        "execution": {
            "attacker_perspective": "Repository reader or CI artifact consumer inspecting source tree.",
            "payloads": [f"aigent-sec scan {item.rel_path}"],
            "instructions": [
                f"Run deterministic secret scan against {item.rel_path} in read-only local mode.",
                f"Observe {item.kind} match at line {item.line} (secret bytes redacted).",
            ],
            "observed_result": f"Confirmed {item.kind} credential pattern at {item.rel_path}:{item.line} ({item.redacted_snippet}).",
        },
        "remediation": {
            "strategy": "Rotate/revoke the exposed credential immediately and load replacements from environment variables or a secret manager.",
            "code_changes": [
                {
                    "file_name": item.rel_path,
                    "fixed_code": "os.environ['REQUIRED_SECRET']  # Load from secret store at runtime",
                }
            ],
        },
        "severity": {
            "likelihood": {
                "score": "high" if item.confidence == "high" else "medium",
                "reason": "Credential literal is directly readable in repository source.",
            },
            "impact": {
                "score": "high",
                "reason": "Exposed credentials permit unauthorized access to the backing service or key material.",
            },
            "overall_severity": "high",
        },
        "confidence": {
            "score": item.confidence,
            "reason": f"Deterministic pattern/entropy match for {item.kind} with SHA-256 file provenance.",
        },
    }


def _build_review_finding_record(item, baseline_rejections: dict[str, str]) -> dict[str, object]:
    trace = [
        {
            "kind": "sink",
            "file": item.rel_path,
            "line": item.line,
            "scope": "function_or_module",
            "description": f"Static security rule {item.name} ({item.cwe}) matched at {item.rel_path}:{item.line}.",
        }
    ]
    evidence = [
        {
            "file": item.rel_path,
            "line": item.line,
            "description": f"Source line snippet: {item.snippet}",
        }
    ]
    if item.fingerprint in baseline_rejections:
        return {
            "verdict": "rejected",
            "fingerprint": item.fingerprint,
            "title": f"Refuted static review candidate ({item.name}) in {item.rel_path}",
            "description": f"Rule {item.name} matched {item.rel_path}:{item.line}, refuted by source-backed baseline review.",
            "claimed_root_cause": f"Potential {item.name} ({item.cwe}) sink at {item.rel_path}:{item.line}.",
            "trace": trace,
            "evidence": evidence,
            "reason": baseline_rejections[item.fingerprint],
        }
    if item.verdict == "needs_validation":
        blocker_msg = (
            f"Match occurred on a comment/documentation line in {item.rel_path}:{item.line}; manual context check required."
            if item.name not in {"unsafe_symlink", "unsafe_special_file", "unreadable_file", "oversized_unscanned_file"}
            else f"File boundary blocker ({item.name}) prevented complete static analysis of {item.rel_path}."
        )
        return {
            "verdict": "needs_validation",
            "fingerprint": item.fingerprint,
            "title": f"Unverified {item.name} candidate in {item.rel_path}",
            "description": f"Static rule {item.name} ({item.cwe}) flagged {item.rel_path}:{item.line} but lacks confirmed executable reachability.",
            "claimed_root_cause": f"Potential {item.name} invariant gap: {item.hint}",
            "trace": trace,
            "evidence": evidence,
            "blockers": [blocker_msg],
            "validation_plan": {
                "local": f"Inspect {item.rel_path}:{item.line} and run a bounded local unit test to determine whether untrusted input reaches an executable sink."
            },
        }
    return {
        "verdict": "confirmed",
        "fingerprint": item.fingerprint,
        "title": f"{item.name} ({item.cwe}) in {item.rel_path}",
        "description": f"Dangerous sink or insecure configuration '{item.name}' ({item.cwe}) identified in {item.rel_path}:{item.line}.",
        "root_cause": f"Code invokes an unsafe primitive or weakened security control ({item.name}). {item.hint}",
        "intended_behavior": item.hint,
        "trace": trace,
        "evidence": evidence,
        "conditions": [
            {
                "kind": "system_configuration",
                "description": f"Code path in {item.rel_path} executes with caller-supplied or network-reachable input.",
            }
        ],
        "execution": {
            "attacker_perspective": "Caller or external input source supplying untrusted data to the affected module.",
            "payloads": [f"aigent-sec scan {item.rel_path}"],
            "instructions": [
                f"Inspect {item.rel_path} at line {item.line}.",
                f"Verify dangerous sink '{item.name}' via deterministic static review.",
            ],
            "observed_result": f"Confirmed executable {item.name} pattern at {item.rel_path}:{item.line}: {item.snippet}",
        },
        "remediation": {
            "strategy": item.hint,
            "code_changes": [
                {
                    "file_name": item.rel_path,
                    "fixed_code": f"# Remediate {item.name}: {item.hint}",
                }
            ],
        },
        "severity": {
            "likelihood": {
                "score": item.likelihood,
                "reason": f"Pattern {item.name} appears directly in executable code.",
            },
            "impact": {
                "score": item.impact,
                "reason": f"Exploitation of {item.cwe} ({item.name}) compromises confidentiality, integrity, or execution boundary.",
            },
            "overall_severity": item.overall_severity,
        },
        "confidence": {
            "score": item.confidence,
            "reason": f"Deterministic static sink match for {item.name} on non-comment code line.",
        },
    }


def _load_baseline_rejections(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    data = load_json_safely(path, max_root_items=MAX_FINDINGS)
    if not isinstance(data, dict):
        raise AuditEngineError("Baseline rejections JSON must be an object mapping fingerprint -> reason")
    cleaned: dict[str, str] = {}
    for fp, reason in data.items():
        if not isinstance(fp, str) or not FINGERPRINT_RE.fullmatch(fp):
            raise AuditEngineError(f"Invalid fingerprint in baseline rejections: {escape_diagnostic_controls(fp)}")
        if not isinstance(reason, str) or len(reason.strip()) < 12 or not has_visible_prose(reason):
            raise AuditEngineError(f"Baseline rejection reason for {escape_diagnostic_controls(fp)} must be >= 12 visible characters")
        cleaned[fp] = escape_diagnostic_controls(reason.strip())
    return cleaned


def _ensure_safe_output_dir(output_dir: Path) -> None:
    """Reject symlinked output directories or symlinked existing parent components."""
    cur = Path(output_dir.anchor) if output_dir.is_absolute() else Path.cwd()
    parts = output_dir.parts[1:] if output_dir.is_absolute() else output_dir.parts
    for part in parts:
        if part in {"", "."}:
            continue
        if part == "..":
            raise AuditEngineError(f"Audit output directory must not contain '..': {escape_diagnostic_controls(output_dir)}")
        cur = cur / part
        if _is_reparse_or_symlink(cur):
            raise AuditEngineError(f"Audit output path component is a symlink: {escape_diagnostic_controls(cur)}")
    if output_dir.exists():
        if not output_dir.is_dir():
            raise AuditEngineError(f"Audit output path is not a directory: {escape_diagnostic_controls(output_dir)}")
        if any(output_dir.iterdir()):
            raise AuditEngineError(f"Audit output directory must be new or empty: {escape_diagnostic_controls(output_dir)}")


def run_deterministic_audit(
    target: Path,
    output_dir: Path,
    *,
    profile: str = "standard",
    scope_paths: list[str] | None = None,
    budget: int | None = None,
    prior_run_dir: Path | None = None,
    baseline_rejections_path: Path | None = None,
) -> dict[str, object]:
    """Execute deterministic coverage-led security audit and emit verified run artifacts."""
    if profile not in PROFILES:
        raise AuditEngineError(f"Unsupported profile: {escape_diagnostic_controls(profile)}")
    if budget is not None and (isinstance(budget, bool) or not isinstance(budget, int) or budget < 1):
        raise AuditEngineError("Budget must be a positive integer when specified")
    if _is_reparse_or_symlink(target):
        raise AuditEngineError(f"Audit target must not be a symlink or junction: {escape_diagnostic_controls(target)}")
    if not target.exists() or not (target.is_dir() or target.is_file()):
        raise AuditEngineError(f"Audit target does not exist: {escape_diagnostic_controls(target)}")

    normalized_scopes = _validate_and_normalize_scopes(scope_paths)
    _ensure_safe_output_dir(output_dir)

    baseline_rejections = _load_baseline_rejections(baseline_rejections_path)
    prior_digests, prior_statuses = _load_prior_subsystem_state(prior_run_dir)

    regular_files, fs_blockers = discover_repository_files(target)
    if not regular_files and not fs_blockers:
        raise AuditEngineError("Target contains no regular files to audit")

    # Fail-closed scope verification: every declared scope_path must match >=1 regular file
    if normalized_scopes:
        for sp in normalized_scopes:
            if not any(_path_in_scope(rel_path, [sp]) for rel_path, _, _ in regular_files):
                raise AuditEngineError(
                    f"Scope path matched zero regular files in target (fail-closed): {escape_diagnostic_controls(sp)}"
                )

    subsystem_digests = _compute_subsystem_digests(regular_files)
    source_tree_sha256 = hashlib.sha256(
        "\n".join(f"{rel}:{sha}" for rel, sha, _ in regular_files).encode("utf-8")
    ).hexdigest()

    subsystem_files: dict[str, list[str]] = {}
    for rel_path, _, _ in regular_files:
        subsystem_files.setdefault(_subsystem_for_path(rel_path), []).append(rel_path)

    output_dir.mkdir(parents=True, exist_ok=True)
    agent_id = "deterministic-scanner"
    agent_root = output_dir / "agents" / agent_id
    scratch_root = agent_root / "scratch"
    artifacts_root = agent_root / "artifacts"
    scratch_root.mkdir(parents=True, exist_ok=True)
    artifacts_root.mkdir(parents=True, exist_ok=True)

    try:
        skills_root = _resolve_skills_root(target)
        if skills_root is not None:
            secret_mod = _load_skill_module("aigent_secret_scanner", skills_root / "secret-scanner" / "scanner.py")
            review_mod = _load_skill_module("aigent_secure_review", skills_root / "secure-review" / "review.py")
            crypto_mod = _load_skill_module("aigent_crypto_inventory", skills_root / "crypto-inventory" / "inventory.py")
        else:
            standalone = _StandaloneScanners(regular_files, target)
            secret_mod = standalone
            review_mod = standalone
            crypto_mod = standalone

        mandatory_reserve = 2 if profile == "quick" else 3
        available_unit_slots: int | None = None
        if budget is not None:
            available_unit_slots = max(0, budget - mandatory_reserve)

        unit_specs: list[dict[str, object]] = []
        for subsystem, paths in sorted(subsystem_files.items()):
            in_scope_paths = [p for p in paths if _path_in_scope(p, normalized_scopes)]
            out_scope = len(in_scope_paths) == 0
            for attack_class, ordinary_block in (
                ("Cryptography and secrets", "ATTACK-CLASSES.md#cryptography-and-secrets"),
                ("Injection and unsafe primitives", "ATTACK-CLASSES.md#injection"),
            ):
                refs = {
                    "surface": unicodedata.normalize("NFC", f"repository/{subsystem}"),
                    "boundary": unicodedata.normalize("NFC", "untrusted-input-and-source-integrity"),
                    "subsystem": unicodedata.normalize("NFC", subsystem),
                    "attack_class": unicodedata.normalize("NFC", attack_class),
                }
                cid = canonical_coverage_id(refs)
                unit_paths = paths if out_scope else in_scope_paths
                selected_comp, excluded_comp = _companion_blocks_for_paths(unit_paths)
                prior_status = _derive_prior_status(
                    cid,
                    subsystem,
                    subsystem_digests.get(subsystem, ""),
                    prior_digests,
                    prior_statuses,
                )
                unit_specs.append(
                    {
                        "coverage_id": cid,
                        "canonical_refs": refs,
                        "surface": refs["surface"],
                        "boundary": refs["boundary"],
                        "subsystem": refs["subsystem"],
                        "attack_class": refs["attack_class"],
                        "starting_paths": sorted(unit_paths)[:MAX_COLLECTION_ITEMS],
                        "ordinary_attack_class_block": ordinary_block,
                        "selected_companion_blocks": selected_comp,
                        "excluded_blocks": excluded_comp,
                        "prior_status": prior_status,
                        "out_of_scope": out_scope,
                    }
                )

        unit_specs.sort(key=lambda u: str(u["coverage_id"]))

        scheduled_ids: set[str] = set()
        used_slots = 0
        for spec in unit_specs:
            if spec["out_of_scope"]:
                continue
            if available_unit_slots is not None and used_slots >= available_unit_slots:
                continue
            scheduled_ids.add(str(spec["coverage_id"]))
            used_slots += 1

        scheduled_paths: set[str] = set()
        for spec in unit_specs:
            if str(spec["coverage_id"]) in scheduled_ids:
                scheduled_paths.update(spec["starting_paths"])  # type: ignore[arg-type]

        secret_hits, _ = secret_mod.scan_detailed(target, scope_paths=normalized_scopes)
        review_hits, _ = review_mod.review_detailed(target, scope_paths=normalized_scopes)
        crypto_found, crypto_unscanned = crypto_mod.inventory_detailed(target, scope_paths=normalized_scopes)

        regular_path_set = {rel for rel, _, _ in regular_files}
        seen_blocker_keys = {(b["path"], b["reason"]) for b in fs_blockers}
        valid_secret_hits = []
        for hit in secret_hits:
            if hit.kind in {"unsafe_symlink", "unsafe_special_file", "unreadable_file"} and hit.rel_path not in regular_path_set:
                key = (escape_diagnostic_controls(hit.rel_path), hit.kind)
                if key not in seen_blocker_keys:
                    seen_blocker_keys.add(key)
                    fs_blockers.append({"path": key[0], "reason": key[1]})
                continue
            if hit.rel_path in scheduled_paths:
                valid_secret_hits.append(hit)

        valid_review_hits = []
        for hit in review_hits:
            if hit.name in {"unsafe_symlink", "unsafe_special_file", "unreadable_file"} and hit.rel_path not in regular_path_set:
                key = (escape_diagnostic_controls(hit.rel_path), hit.name)
                if key not in seen_blocker_keys:
                    seen_blocker_keys.add(key)
                    fs_blockers.append({"path": key[0], "reason": key[1]})
                continue
            if hit.rel_path in scheduled_paths:
                valid_review_hits.append(hit)

        telemetry_payload = {
            "agent_id": agent_id,
            "profile": profile,
            "regular_file_count": len(regular_files),
            "scheduled_unit_count": len(scheduled_ids),
            "secret_candidates": len(valid_secret_hits),
            "review_candidates": len(valid_review_hits),
            "crypto_algorithms": sorted(crypto_found.keys()),
            "crypto_risky": sorted(a for a in crypto_found if a in crypto_mod.RISKY),
            "crypto_unscanned_count": len(crypto_unscanned),
        }
        scratch_telemetry = scratch_root / "scan-telemetry.json"
        scratch_telemetry.write_text(json.dumps(telemetry_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        promoted = promote_scratch_artifact(
            scratch_root=scratch_root,
            artifacts_root=artifacts_root,
            rel_path="scan-telemetry.json",
            allowlist={"scan-telemetry.json"},
        )
    finally:
        shutil.rmtree(scratch_root, ignore_errors=True)

    local_artifact_rel = f"agents/{agent_id}/artifacts/{promoted['rel_path']}"

    findings_by_fp: dict[str, dict[str, object]] = {}
    unit_active_fps: dict[tuple[str, str], list[str]] = {}

    for hit in valid_secret_hits:
        rec = _build_secret_finding_record(hit, baseline_rejections)
        fp = str(rec["fingerprint"])
        findings_by_fp[fp] = rec
        if rec["verdict"] in {"confirmed", "needs_validation"}:
            sub = _subsystem_for_path(hit.rel_path)
            unit_active_fps.setdefault((sub, "Cryptography and secrets"), []).append(fp)

    for hit in valid_review_hits:
        rec = _build_review_finding_record(hit, baseline_rejections)
        fp = str(rec["fingerprint"])
        findings_by_fp[fp] = rec
        if rec["verdict"] in {"confirmed", "needs_validation"}:
            sub = _subsystem_for_path(hit.rel_path)
            attack_cls = (
                "Cryptography and secrets"
                if hit.name in {"weak_crypto", "weak_random", "tls_disabled", "jwt_unverified"}
                else "Injection and unsafe primitives"
            )
            unit_active_fps.setdefault((sub, attack_cls), []).append(fp)

    findings_list = [findings_by_fp[fp] for fp in sorted(findings_by_fp.keys())]

    ledger: list[dict[str, object]] = []
    deferred_count = 0
    out_of_scope_count = 0
    for spec in unit_specs:
        cid = str(spec["coverage_id"])
        subsystem = str(spec["subsystem"])
        attack_cls = str(spec["attack_class"])
        starting = list(spec["starting_paths"])  # type: ignore[arg-type]

        if spec["out_of_scope"]:
            out_of_scope_count += 1
            scope_desc = ", ".join(normalized_scopes or [])
            ledger.append(
                {
                    "coverage_id": cid,
                    "canonical_refs": spec["canonical_refs"],
                    "surface": spec["surface"],
                    "boundary": spec["boundary"],
                    "subsystem": subsystem,
                    "attack_class": attack_cls,
                    "starting_paths": starting,
                    "ordinary_attack_class_block": spec["ordinary_attack_class_block"],
                    "selected_companion_blocks": spec["selected_companion_blocks"],
                    "excluded_blocks": spec["excluded_blocks"],
                    "prior_status": spec["prior_status"],
                    "attempts": [],
                    "wave": 1,
                    "status": "out_of_scope",
                    "agent_id": None,
                    "reviewed_paths": [],
                    "local_checks": [],
                    "result_fingerprints": [],
                    "unresolved": [f"Excluded by explicit audit scope_paths ({scope_desc})"],
                }
            )
            continue

        if cid not in scheduled_ids:
            deferred_count += 1
            ledger.append(
                {
                    "coverage_id": cid,
                    "canonical_refs": spec["canonical_refs"],
                    "surface": spec["surface"],
                    "boundary": spec["boundary"],
                    "subsystem": subsystem,
                    "attack_class": attack_cls,
                    "starting_paths": starting,
                    "ordinary_attack_class_block": spec["ordinary_attack_class_block"],
                    "selected_companion_blocks": spec["selected_companion_blocks"],
                    "excluded_blocks": spec["excluded_blocks"],
                    "prior_status": spec["prior_status"],
                    "attempts": [],
                    "wave": 1,
                    "status": "deferred",
                    "agent_id": None,
                    "reviewed_paths": [],
                    "local_checks": [],
                    "result_fingerprints": [],
                    "unresolved": ["budget_cannot_reserve_critics_and_validation"],
                }
            )
            continue

        fps = sorted(set(unit_active_fps.get((subsystem, attack_cls), [])))
        status = "candidate" if fps else "covered"
        invariant_desc = (
            "No hardcoded secrets, weak primitives, or unverified TLS/JWT configurations in subsystem"
            if attack_cls == "Cryptography and secrets"
            else "No unparameterized queries, shell/template/code injections, XXE, SSRF, or unsafe deserialization in subsystem"
        )
        result_desc = (
            f"Identified {len(fps)} candidate/confirmed finding(s) requiring remediation or validation."
            if fps
            else f"Inspected {len(starting)} regular file(s) deterministically; zero invariant violations detected."
        )
        checks = [
            {
                "agent_id": agent_id,
                "reviewed_paths": starting,
                "invariant": invariant_desc,
                "method": "source",
                "result": result_desc,
                "artifact": None,
            },
            {
                "agent_id": agent_id,
                "reviewed_paths": starting,
                "invariant": f"Recorded deterministic scanner & CBOM telemetry for {subsystem}",
                "method": "local",
                "result": f"Promoted verified telemetry digest {promoted['sha256'][:16]}",
                "artifact": local_artifact_rel,
            },
        ]
        ledger.append(
            {
                "coverage_id": cid,
                "canonical_refs": spec["canonical_refs"],
                "surface": spec["surface"],
                "boundary": spec["boundary"],
                "subsystem": subsystem,
                "attack_class": attack_cls,
                "starting_paths": starting,
                "ordinary_attack_class_block": spec["ordinary_attack_class_block"],
                "selected_companion_blocks": spec["selected_companion_blocks"],
                "excluded_blocks": spec["excluded_blocks"],
                "prior_status": spec["prior_status"],
                "attempts": [],
                "wave": 1,
                "status": status,
                "agent_id": agent_id,
                "reviewed_paths": starting,
                "local_checks": checks,
                "result_fingerprints": fps,
                "unresolved": [],
            }
        )

    ledger.sort(key=lambda u: str(u["coverage_id"]))

    confirmed_findings = [f for f in findings_list if f["verdict"] == "confirmed"]
    needs_validation_findings = [f for f in findings_list if f["verdict"] == "needs_validation"]
    rejected_findings = [f for f in findings_list if f["verdict"] == "rejected"]

    is_incomplete = bool(deferred_count > 0 or fs_blockers or profile == "quick")
    run_status = "incomplete" if is_incomplete else "complete"
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

    run_metadata = {
        "schema": "aigent-security-audit/v1",
        "generated_at": now_iso,
        "target": escape_diagnostic_controls(str(target.resolve())),
        "profile": profile,
        "scope_paths": normalized_scopes or [],
        "budget": budget,
        "mandatory_budget_reserve": mandatory_reserve,
        "run_status": run_status,
        "fail_closed": True,
        "source_tree_sha256": source_tree_sha256,
        "regular_file_count": len(regular_files),
        "subsystem_digests": subsystem_digests,
        "filesystem_blockers": fs_blockers,
        "summary": {
            "coverage_units_total": len(ledger),
            "covered": sum(1 for u in ledger if u["status"] == "covered"),
            "candidate": sum(1 for u in ledger if u["status"] == "candidate"),
            "out_of_scope": out_of_scope_count,
            "deferred": deferred_count,
            "confirmed_findings": len(confirmed_findings),
            "needs_validation_findings": len(needs_validation_findings),
            "rejected_findings": len(rejected_findings),
            "filesystem_blockers": len(fs_blockers),
        },
        "crypto_inventory": {
            "algorithms": {k: len(v) for k, v in sorted(crypto_found.items())},
            "risky": sorted(a for a in crypto_found if a in crypto_mod.RISKY),
            "missing_pq": not any(a in crypto_found for a in ("ML-KEM", "ML-DSA", "SLH-DSA")),
        },
    }

    arch_lines = [
        "# Target Security Architecture & Reconnaissance",
        "",
        f"- Target SHA-256 Tree Digest: `{source_tree_sha256}`",
        f"- Profile: `{profile}` (Run status: `{run_status}`)",
        f"- Regular Files Inspected: `{len(regular_files)}` across `{len(subsystem_files)}` subsystem(s)",
        f"- Explicit Scope: `{', '.join(normalized_scopes) if normalized_scopes else 'full-repository'}`",
        "",
        "## Discovered Subsystems",
        "",
    ]
    for sub, paths in sorted(subsystem_files.items()):
        arch_lines.append(f"- `{sub}`: {len(paths)} file(s), digest `{subsystem_digests[sub][:16]}`")

    report_lines = [
        "# AIGENT-SECURITY Deterministic Audit Report",
        "",
        f"- Run Status: **{run_status.upper()}** (Profile: `{profile}`)",
        f"- Source Tree SHA-256: `{source_tree_sha256}`",
        f"- Confirmed Findings: **{len(confirmed_findings)}**",
        f"- Needs Validation (Unscored): **{len(needs_validation_findings)}**",
        f"- Rejected / Baseline Suppressed: **{len(rejected_findings)}**",
        f"- Out-of-Scope Units: **{out_of_scope_count}** | Deferred Units: **{deferred_count}**",
        "",
    ]
    if is_incomplete:
        report_lines.extend(
            [
                "## Incomplete / Scoped Coverage Disclosure",
                "",
                f"- Profile `{profile}` or budget/filesystem constraints left `{deferred_count}` deferred unit(s) and `{len(fs_blockers)}` filesystem blocker(s). Early or scoped stops are never treated as complete coverage.",
                "",
            ]
        )
    report_lines.extend(["## Confirmed Findings Summary", ""])
    if confirmed_findings:
        for item in confirmed_findings:
            sev = item["severity"]["overall_severity"]  # type: ignore[index]
            conf = item["confidence"]["score"]  # type: ignore[index]
            report_lines.append(
                f"- **[{sev.upper()} | confidence={conf}]** `{item['fingerprint']}` — {escape_diagnostic_controls(item['title'])}"
            )
    else:
        report_lines.append("- None.")

    detail_lines = ["# Confirmed Findings Detail", ""]
    if confirmed_findings:
        for item in confirmed_findings:
            sev = item["severity"]["overall_severity"]  # type: ignore[index]
            conf = item["confidence"]["score"]  # type: ignore[index]
            detail_lines.extend(
                [
                    f"## {escape_diagnostic_controls(item['title'])}",
                    f"- Fingerprint: `{item['fingerprint']}`",
                    f"- Overall Severity: `{sev}` | Confidence: `{conf}`",
                    f"- Root Cause: {escape_diagnostic_controls(item['root_cause'])}",
                    f"- Remediation: {escape_diagnostic_controls(item['remediation']['strategy'])}",  # type: ignore[index]
                    "",
                ]
            )
    else:
        detail_lines.append("No confirmed findings.")

    nv_lines = ["# Needs Validation & Filesystem Blockers", ""]
    if fs_blockers:
        nv_lines.append("## Filesystem / Symlink Blockers (Fail-Closed)")
        for blk in fs_blockers:
            nv_lines.append(f"- `{blk['path']}`: `{blk['reason']}`")
        nv_lines.append("")
    if needs_validation_findings:
        nv_lines.append("## Unscored Candidates Requiring Validation")
        for item in needs_validation_findings:
            nv_lines.extend(
                [
                    f"### {escape_diagnostic_controls(item['title'])}",
                    f"- Fingerprint: `{item['fingerprint']}` (No severity assigned until validated)",
                    f"- Claimed Root Cause: {escape_diagnostic_controls(item['claimed_root_cause'])}",
                    f"- Blockers: {'; '.join(escape_diagnostic_controls(b) for b in item['blockers'])}",  # type: ignore[union-attr]
                    f"- Safe Local Validation Plan: {escape_diagnostic_controls(item['validation_plan']['local'])}",  # type: ignore[index]
                    "",
                ]
            )
    elif not fs_blockers:
        nv_lines.append("No unresolved validation candidates or filesystem blockers.")

    files_to_write: dict[str, str] = {
        "run-metadata.json": json.dumps(run_metadata, indent=2, sort_keys=True) + "\n",
        "architecture.md": "\n".join(arch_lines) + "\n",
        "coverage-ledger.json": json.dumps(ledger, indent=2) + "\n",
        "findings.json": json.dumps(findings_list, indent=2) + "\n",
        "REPORT.md": "\n".join(report_lines) + "\n",
        "FINDINGS-DETAIL.md": "\n".join(detail_lines) + "\n",
        "NEEDS-VALIDATION.md": "\n".join(nv_lines) + "\n",
    }
    for rel_name, text_content in files_to_write.items():
        (output_dir / rel_name).write_text(text_content, encoding="utf-8")

    manifest_entries: dict[str, dict[str, object]] = {}
    for rel_name in sorted([*files_to_write.keys(), local_artifact_rel]):
        raw_bytes = read_regular_bytes_nofollow(output_dir / rel_name, max_bytes=MAX_JSON_INPUT_BYTES)
        manifest_entries[rel_name] = {
            "bytes": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }
    manifest_payload = {
        "schema": "aigent-security-evidence-manifest/v1",
        "generated_at": now_iso,
        "source_tree_sha256": source_tree_sha256,
        "artifacts": manifest_entries,
    }
    (output_dir / "evidence-manifest.json").write_text(
        json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    verification = verify_audit_run(output_dir, target_root=target)
    return {
        "run_metadata": run_metadata,
        "verification": verification,
    }


def _validate_findings_python(findings: object) -> list[str]:
    errors: list[str] = []
    if not isinstance(findings, list):
        return ["findings.json: expected top-level array"]
    if len(findings) > MAX_FINDINGS:
        return [f"findings.json: exceeds {MAX_FINDINGS} finding limit"]

    seen_fps: dict[str, int] = {}
    prev_fp: str | None = None
    for idx, item in enumerate(findings):
        base = f"findings[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{base}: expected object")
            continue
        fp = item.get("fingerprint")
        if not isinstance(fp, str) or not FINGERPRINT_RE.fullmatch(fp):
            errors.append(f"{base}.fingerprint: invalid fingerprint")
        else:
            if fp in seen_fps:
                errors.append(f"{base}.fingerprint: duplicate of findings[{seen_fps[fp]}]")
            else:
                seen_fps[fp] = idx
            if prev_fp is not None and prev_fp > fp:
                errors.append(f"{base}.fingerprint: findings must be sorted lexicographically")
            prev_fp = fp

        for field, expected_keys in (
            ("trace", {"kind", "file", "line", "scope", "description"}),
            ("evidence", {"file", "line", "description"}),
        ):
            arr = item.get(field)
            if not isinstance(arr, list) or len(arr) == 0:
                errors.append(f"{base}.{field}: expected non-empty array")
                continue
            seen_entries: set[str] = set()
            for e_idx, entry in enumerate(arr):
                if not isinstance(entry, dict):
                    errors.append(f"{base}.{field}[{e_idx}]: expected object")
                    continue
                extra_e = set(entry.keys()) - expected_keys
                missing_e = expected_keys - set(entry.keys())
                if extra_e or missing_e:
                    errors.append(f"{base}.{field}[{e_idx}]: invalid keys")
                if not is_safe_relative_path(entry.get("file")):
                    errors.append(f"{base}.{field}[{e_idx}].file: unsafe relative path")
                line = entry.get("line")
                if not isinstance(line, int) or isinstance(line, bool) or line < 1:
                    errors.append(f"{base}.{field}[{e_idx}].line: expected integer >= 1")
                if not has_visible_prose(entry.get("description")):
                    errors.append(f"{base}.{field}[{e_idx}].description: expected visible prose")
                if field == "trace" and not has_visible_prose(entry.get("scope")):
                    errors.append(f"{base}.trace[{e_idx}].scope: expected visible prose")
                canon = json.dumps(entry, sort_keys=True, ensure_ascii=True)
                if canon in seen_entries:
                    errors.append(f"{base}.{field}[{e_idx}]: duplicate entry")
                seen_entries.add(canon)

        trace = item.get("trace")
        if isinstance(trace, list) and len(trace) == 1 and isinstance(trace[0], dict):
            if trace[0].get("kind") not in {"entrypoint", "sink"}:
                errors.append(f"{base}.trace[0].kind: single-entry trace must be entrypoint or sink")
        elif isinstance(trace, list) and len(trace) > 1:
            if isinstance(trace[0], dict) and trace[0].get("kind") != "entrypoint":
                errors.append(f"{base}.trace[0].kind: must begin with entrypoint")
            if isinstance(trace[-1], dict) and trace[-1].get("kind") != "sink":
                errors.append(f"{base}.trace[-1].kind: must end with sink")
            for mid_idx, mid in enumerate(trace[1:-1], 1):
                if isinstance(mid, dict) and mid.get("kind") != "propagation":
                    errors.append(f"{base}.trace[{mid_idx}].kind: intermediate trace entry must be propagation")

        verdict = item.get("verdict")
        if verdict == "confirmed":
            extra = set(item.keys()) - CONFIRMED_FIELDS
            missing = CONFIRMED_FIELDS - set(item.keys())
            if extra:
                errors.append(f"{base}: unexpected field(s) {sorted(escape_diagnostic_controls(k) for k in extra)}")
            if missing:
                errors.append(f"{base}: missing required field(s) {sorted(missing)}")
            for prose_key in ("title", "description", "root_cause", "intended_behavior"):
                if prose_key in item and not has_visible_prose(item.get(prose_key)):
                    errors.append(f"{base}.{prose_key}: expected visible prose")
            conds = item.get("conditions")
            if not isinstance(conds, list):
                errors.append(f"{base}.conditions: expected array")
            else:
                for c_idx, cond in enumerate(conds):
                    if not isinstance(cond, dict) or set(cond.keys()) != {"kind", "description"} or cond.get("kind") not in CONDITION_KINDS or not has_visible_prose(cond.get("description")):
                        errors.append(f"{base}.conditions[{c_idx}]: invalid condition")
            exe = item.get("execution")
            if not isinstance(exe, dict) or set(exe.keys()) != {"attacker_perspective", "payloads", "instructions", "observed_result"}:
                errors.append(f"{base}.execution: invalid execution object")
            else:
                if not has_visible_prose(exe.get("attacker_perspective")) or not has_visible_prose(exe.get("observed_result")):
                    errors.append(f"{base}.execution: attacker_perspective and observed_result require visible prose")
                payloads = exe.get("payloads")
                instr = exe.get("instructions")
                if not isinstance(payloads, list) or not payloads or not all(isinstance(p, str) for p in payloads):
                    errors.append(f"{base}.execution.payloads: expected non-empty string array")
                if not isinstance(instr, list) or not instr or not all(has_visible_prose(s) for s in instr):
                    errors.append(f"{base}.execution.instructions: expected non-empty visible prose array")
            rem = item.get("remediation")
            if not isinstance(rem, dict) or not set(rem.keys()).issubset({"strategy", "code_changes"}) or not has_visible_prose(rem.get("strategy")):
                errors.append(f"{base}.remediation: invalid remediation object")
            elif "code_changes" in rem:
                cc = rem.get("code_changes")
                if not isinstance(cc, list):
                    errors.append(f"{base}.remediation.code_changes: expected array")
                else:
                    for ch_idx, chg in enumerate(cc):
                        if not isinstance(chg, dict) or set(chg.keys()) != {"file_name", "fixed_code"} or not is_safe_relative_path(chg.get("file_name")) or not isinstance(chg.get("fixed_code"), str):
                            errors.append(f"{base}.remediation.code_changes[{ch_idx}]: invalid code_change")
            sev = item.get("severity")
            if not isinstance(sev, dict) or set(sev.keys()) != {"likelihood", "impact", "overall_severity"}:
                errors.append(f"{base}.severity: invalid severity object")
            else:
                overall = sev.get("overall_severity")
                like_obj = sev.get("likelihood")
                imp_obj = sev.get("impact")
                if (
                    not isinstance(like_obj, dict)
                    or set(like_obj.keys()) != {"score", "reason"}
                    or like_obj.get("score") not in SEVERITY_RANK
                    or not has_visible_prose(like_obj.get("reason"))
                    or not isinstance(imp_obj, dict)
                    or set(imp_obj.keys()) != {"score", "reason"}
                    or imp_obj.get("score") not in SEVERITY_RANK
                    or not has_visible_prose(imp_obj.get("reason"))
                    or overall not in SEVERITY_RANK
                ):
                    errors.append(f"{base}.severity: invalid likelihood, impact, or overall_severity")
                elif SEVERITY_RANK[overall] > SEVERITY_RANK[imp_obj["score"]]:
                    errors.append(f"{base}.severity.overall_severity: cannot exceed impact '{imp_obj['score']}'")
            conf = item.get("confidence")
            if not isinstance(conf, dict) or set(conf.keys()) != {"score", "reason"} or conf.get("score") not in {"low", "medium", "high"} or not has_visible_prose(conf.get("reason")):
                errors.append(f"{base}.confidence: invalid confidence object")
        elif verdict == "needs_validation":
            extra = set(item.keys()) - NEEDS_VALIDATION_FIELDS
            missing = NEEDS_VALIDATION_FIELDS - set(item.keys())
            if extra:
                errors.append(f"{base}: unexpected field(s) {sorted(escape_diagnostic_controls(k) for k in extra)}")
            if missing:
                errors.append(f"{base}: missing required field(s) {sorted(missing)}")
            for prose_key in ("title", "description", "claimed_root_cause"):
                if prose_key in item and not has_visible_prose(item.get(prose_key)):
                    errors.append(f"{base}.{prose_key}: expected visible prose")
            blks = item.get("blockers")
            if not isinstance(blks, list) or not blks or not all(has_visible_prose(b) for b in blks):
                errors.append(f"{base}.blockers: expected non-empty visible prose array")
            plan = item.get("validation_plan")
            if not isinstance(plan, dict) or not set(plan.keys()).issubset({"local", "deployment"}) or not (has_visible_prose(plan.get("local")) or has_visible_prose(plan.get("deployment"))):
                errors.append(f"{base}.validation_plan: requires visible local or deployment plan")
            elif ("local" in plan and not has_visible_prose(plan.get("local"))) or ("deployment" in plan and not has_visible_prose(plan.get("deployment"))):
                errors.append(f"{base}.validation_plan: plan values must be visible prose")
        elif verdict == "rejected":
            extra = set(item.keys()) - REJECTED_FIELDS
            missing = REJECTED_FIELDS - set(item.keys())
            if extra:
                errors.append(f"{base}: unexpected field(s) {sorted(escape_diagnostic_controls(k) for k in extra)}")
            if missing:
                errors.append(f"{base}: missing required field(s) {sorted(missing)}")
            for req in ("title", "description", "claimed_root_cause", "reason"):
                if req in item and not has_visible_prose(item.get(req)):
                    errors.append(f"{base}.{req}: expected visible prose")
        else:
            errors.append(f"{base}.verdict: unsupported verdict {escape_diagnostic_controls(verdict)}")
    return errors


def _validate_checks_and_ownership(unit: dict[str, object], base: str, errors: list[str]) -> None:
    checks = unit.get("local_checks")
    reviewed = unit.get("reviewed_paths")
    if not isinstance(checks, list):
        errors.append(f"{base}.local_checks: expected array")
        return
    owned_paths: set[str] = set()
    for c_idx, chk in enumerate(checks):
        c_base = f"{base}.local_checks[{c_idx}]"
        if not isinstance(chk, dict) or set(chk.keys()) != {"agent_id", "reviewed_paths", "invariant", "method", "result", "artifact"}:
            errors.append(f"{c_base}: invalid check object")
            continue
        if not is_safe_agent_id(chk.get("agent_id")):
            errors.append(f"{c_base}.agent_id: invalid agent_id")
        c_paths = chk.get("reviewed_paths")
        if not isinstance(c_paths, list) or not c_paths or not all(is_safe_relative_path(p) for p in c_paths):
            errors.append(f"{c_base}.reviewed_paths: expected non-empty safe relative paths")
        else:
            owned_paths.update(c_paths)
        if not has_visible_prose(chk.get("invariant")) or not has_visible_prose(chk.get("result")):
            errors.append(f"{c_base}: invariant and result require visible prose")
        method = chk.get("method")
        artifact = chk.get("artifact")
        if method == "source":
            if artifact is not None:
                errors.append(f"{c_base}.artifact: source check must use null")
        elif method == "local":
            if not is_owned_artifact_path(artifact, chk.get("agent_id")):
                errors.append(f"{c_base}.artifact: local check requires owned artifact beneath agents/<agent_id>/artifacts/")
        else:
            errors.append(f"{c_base}.method: expected source or local")

    if isinstance(reviewed, list) and all(isinstance(p, str) for p in reviewed):
        agg_set = set(reviewed)
        if agg_set != owned_paths:
            errors.append(f"{base}.reviewed_paths: must equal exact union of local_checks reviewed_paths")


def _validate_ledger_python(ledger: object) -> list[str]:
    errors: list[str] = []
    if not isinstance(ledger, list):
        return ["coverage-ledger.json: expected top-level array"]
    if len(ledger) > MAX_LEDGER_UNITS:
        return [f"coverage-ledger.json: exceeds {MAX_LEDGER_UNITS} unit limit"]

    seen_ids: set[str] = set()
    prev_id: str | None = None
    for idx, unit in enumerate(ledger):
        base = f"ledger[{idx}]"
        if not isinstance(unit, dict):
            errors.append(f"{base}: expected object")
            continue
        missing_u = LEDGER_UNIT_REQUIRED_FIELDS - set(unit.keys())
        if missing_u:
            errors.append(f"{base}: missing required field(s) {sorted(missing_u)}")
        cid = unit.get("coverage_id")
        refs = unit.get("canonical_refs")
        if not isinstance(cid, str) or not has_visible_prose(cid):
            errors.append(f"{base}.coverage_id: invalid coverage_id")
        else:
            if cid in seen_ids:
                errors.append(f"{base}.coverage_id: duplicate coverage ID")
            seen_ids.add(cid)
            if prev_id is not None and prev_id > cid:
                errors.append(f"{base}.coverage_id: units must be sorted lexicographically")
            prev_id = cid
        if isinstance(refs, dict):
            try:
                expected = canonical_coverage_id(refs)
                if cid != expected:
                    errors.append(f"{base}.coverage_id: expected canonical ID '{expected}'")
            except AuditEngineError as exc:
                errors.append(f"{base}.canonical_refs: {exc}")
        else:
            errors.append(f"{base}.canonical_refs: expected object")

        status = unit.get("status")
        if status not in LEDGER_STATUSES:
            errors.append(f"{base}.status: invalid status {escape_diagnostic_controls(status)}")
            continue
        if unit.get("prior_status") not in PRIOR_STATUSES:
            errors.append(f"{base}.prior_status: invalid prior_status")
        wave = unit.get("wave")
        if not isinstance(wave, int) or isinstance(wave, bool) or wave < 1:
            errors.append(f"{base}.wave: expected positive integer")

        starting = unit.get("starting_paths")
        if not isinstance(starting, list) or not starting or not all(is_safe_relative_path(p) for p in starting):
            errors.append(f"{base}.starting_paths: expected non-empty safe relative path list")

        reviewed = unit.get("reviewed_paths", [])
        checks = unit.get("local_checks", [])
        fps = unit.get("result_fingerprints", [])
        unresolved = unit.get("unresolved", [])
        attempts = unit.get("attempts", [])
        agent = unit.get("agent_id")

        if not isinstance(reviewed, list) or not all(is_safe_relative_path(p) for p in reviewed):
            errors.append(f"{base}.reviewed_paths: invalid path list")
        if not isinstance(fps, list) or not all(isinstance(f, str) and FINGERPRINT_RE.fullmatch(f) for f in fps):
            errors.append(f"{base}.result_fingerprints: invalid fingerprint list")
        if not isinstance(unresolved, list) or not all(has_visible_prose(u) for u in unresolved):
            errors.append(f"{base}.unresolved: invalid unresolved list")

        _validate_checks_and_ownership(unit, base, errors)

        # Validate archived attempts wave ordering and fresh owner isolation
        prior_owners: set[str] = set()
        prior_artifacts: set[str] = set()
        prev_wave = 0
        if not isinstance(attempts, list):
            errors.append(f"{base}.attempts: expected array")
        else:
            for a_idx, att in enumerate(attempts):
                a_base = f"{base}.attempts[{a_idx}]"
                if not isinstance(att, dict) or not ATTEMPT_REQUIRED_FIELDS.issubset(set(att.keys())):
                    errors.append(f"{a_base}: invalid attempt object")
                    continue
                a_wave = att.get("wave")
                if not isinstance(a_wave, int) or isinstance(a_wave, bool) or a_wave <= prev_wave or (isinstance(wave, int) and a_wave >= wave):
                    errors.append(f"{a_base}.wave: archived waves must strictly increase and precede current wave")
                else:
                    prev_wave = a_wave
                a_owner = att.get("agent_id")
                if not is_safe_agent_id(a_owner) or a_owner in prior_owners:
                    errors.append(f"{a_base}.agent_id: archived attempt requires fresh safe agent_id")
                else:
                    prior_owners.add(str(a_owner))
                if not has_visible_prose(att.get("reassignment_reason")):
                    errors.append(f"{a_base}.reassignment_reason: expected visible prose")
                _validate_checks_and_ownership(att, a_base, errors)
                for chk in att.get("local_checks", []):
                    if isinstance(chk, dict) and isinstance(chk.get("artifact"), str):
                        if chk["artifact"] in prior_artifacts:
                            errors.append(f"{a_base}: reused artifact across attempts")
                        prior_artifacts.add(chk["artifact"])

        if is_safe_agent_id(agent) and str(agent) in prior_owners:
            errors.append(f"{base}.agent_id: live owner must be fresh after archived attempts")
        if isinstance(checks, list):
            for chk in checks:
                if isinstance(chk, dict) and isinstance(chk.get("artifact"), str) and chk["artifact"] in prior_artifacts:
                    errors.append(f"{base}.local_checks: archived artifact cannot be reused in live wave")

        if status != "candidate" and isinstance(fps, list) and len(fps) > 0:
            errors.append(f"{base}.result_fingerprints: non-candidate unit must have empty result_fingerprints")

        if status in {"out_of_scope", "deferred", "not_applicable"}:
            if agent is not None:
                errors.append(f"{base}.agent_id: {status} unit must be unassigned (null)")
            if reviewed or checks:
                errors.append(f"{base}: {status} unit must have empty reviewed_paths and local_checks")
            if not unresolved:
                errors.append(f"{base}.unresolved: {status} unit requires explicit reason")
        elif status == "planned":
            if agent is not None or reviewed or checks or unresolved:
                errors.append(f"{base}: planned unit must be unassigned with empty evidence")
        elif status == "in_progress":
            if not is_safe_agent_id(agent) or reviewed or checks or unresolved:
                errors.append(f"{base}: in_progress unit requires safe agent_id and empty terminal arrays")
        elif status in {"covered", "candidate", "blocked"}:
            if not is_safe_agent_id(agent):
                errors.append(f"{base}.agent_id: requires canonical lowercase agent ID")
            if not reviewed or not checks:
                errors.append(f"{base}: {status} unit requires non-empty reviewed_paths and local_checks")
            if status == "covered" and unresolved:
                errors.append(f"{base}.unresolved: covered unit must have empty unresolved array")
            if status == "candidate" and not fps:
                errors.append(f"{base}.result_fingerprints: candidate unit requires linked fingerprints")
            if status == "blocked" and not unresolved:
                errors.append(f"{base}.unresolved: blocked unit requires unresolved blockers")
    return errors


def _run_node_validators(audit_dir: Path) -> tuple[bool, list[str]]:
    """Run bundled Node schema validators when Node and validator scripts are available."""
    node_bin = shutil.which("node")
    findings_validator = AUDIT_SKILL_DIR / "validate-findings.cjs"
    ledger_validator = AUDIT_SKILL_DIR / "validate-coverage-ledger.cjs"
    if not node_bin or not findings_validator.is_file() or not ledger_validator.is_file():
        return False, []

    errors: list[str] = []
    for validator, target_file, label in (
        (findings_validator, audit_dir / "findings.json", "validate-findings.cjs"),
        (ledger_validator, audit_dir / "coverage-ledger.json", "validate-coverage-ledger.cjs"),
    ):
        proc = subprocess.run(
            [node_bin, str(validator), str(target_file)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            errors.append(f"{label} failed: {escape_diagnostic_controls(detail)}")
    return True, errors


def _resolve_target_file_lines(target_root: Path, rel_path: str, cache: dict[str, int | None]) -> int | None:
    if rel_path in cache:
        return cache[rel_path]
    if not is_safe_relative_path(rel_path) or _is_reparse_or_symlink(target_root):
        cache[rel_path] = None
        return None
    if target_root.is_file():
        cand = target_root if target_root.name == rel_path else None
    else:
        cand = _resolve_confined_nofollow(target_root, rel_path)
    if cand is None:
        cache[rel_path] = None
        return None
    try:
        st = os.lstat(str(cand))
        if st.st_size > 16_000_000:
            # Oversized sentinel regular file allows only line 1
            cache[rel_path] = -1
            return -1
        raw = read_regular_bytes_nofollow(cand, max_bytes=16_000_000)
    except (OSError, AuditEngineError):
        cache[rel_path] = None
        return None
    line_count = max(1, len(raw.splitlines()))
    cache[rel_path] = line_count
    return line_count


def verify_audit_run(audit_dir: Path, *, target_root: Path | None = None) -> dict[str, object]:
    """Verify schema validity, cross-artifact linkage, source file/line bounds, and SHA-256 manifest."""
    errors: list[str] = []
    if _is_reparse_or_symlink(audit_dir) or not audit_dir.is_dir():
        return {
            "status": "FAIL",
            "node_validators_executed": False,
            "errors": [f"Audit directory is missing or a symlink: {escape_diagnostic_controls(audit_dir)}"],
        }

    required_files = (
        "run-metadata.json",
        "architecture.md",
        "coverage-ledger.json",
        "findings.json",
        "REPORT.md",
        "FINDINGS-DETAIL.md",
        "NEEDS-VALIDATION.md",
        "evidence-manifest.json",
    )
    for req in required_files:
        if _resolve_confined_nofollow(audit_dir, req) is None:
            errors.append(f"Missing or unsafe required artifact: {req}")

    if errors:
        return {"status": "FAIL", "node_validators_executed": False, "errors": errors}

    try:
        run_meta = load_json_safely(audit_dir / "run-metadata.json", max_root_items=MAX_COLLECTION_ITEMS)
        ledger = load_json_safely(audit_dir / "coverage-ledger.json", max_root_items=MAX_LEDGER_UNITS)
        findings = load_json_safely(audit_dir / "findings.json", max_root_items=MAX_FINDINGS)
        manifest = load_json_safely(audit_dir / "evidence-manifest.json", max_root_items=MAX_COLLECTION_ITEMS)
    except AuditEngineError as exc:
        return {"status": "FAIL", "node_validators_executed": False, "errors": [str(exc)]}

    errors.extend(_validate_findings_python(findings))
    errors.extend(_validate_ledger_python(ledger))
    node_ran, node_errors = _run_node_validators(audit_dir)
    errors.extend(node_errors)

    # 1. Verify evidence-manifest.json SHA-256 digests AND reverse-audit agents/ for unindexed/rogue files
    if not isinstance(manifest, dict) or not isinstance(manifest.get("artifacts"), dict):
        errors.append("evidence-manifest.json: missing artifacts map")
    else:
        if isinstance(run_meta, dict) and manifest.get("source_tree_sha256") != run_meta.get("source_tree_sha256"):
            errors.append("evidence-manifest.json: source_tree_sha256 does not match run-metadata.json")
        artifacts_map = manifest["artifacts"]
        for req in required_files[:-1]:
            if req not in artifacts_map:
                errors.append(f"evidence-manifest.json: missing required entry '{req}'")
        for rel_art, meta_entry in artifacts_map.items():
            if not is_safe_relative_path(rel_art) or not isinstance(meta_entry, dict):
                errors.append(f"evidence-manifest.json: invalid entry {escape_diagnostic_controls(rel_art)}")
                continue
            art_path = _resolve_confined_nofollow(audit_dir, rel_art)
            if art_path is None:
                errors.append(f"evidence-manifest.json: artifact missing or symlinked: {escape_diagnostic_controls(rel_art)}")
                continue
            try:
                raw_bytes = read_regular_bytes_nofollow(art_path, max_bytes=MAX_JSON_INPUT_BYTES)
                actual_sha = hashlib.sha256(raw_bytes).hexdigest()
                if actual_sha != meta_entry.get("sha256") or len(raw_bytes) != meta_entry.get("bytes"):
                    errors.append(f"evidence-manifest.json: SHA-256 or byte-size mismatch for {escape_diagnostic_controls(rel_art)}")
            except AuditEngineError as exc:
                errors.append(str(exc))

        # Reverse scan audit_dir/agents to reject unpromoted scratch remnants, symlinks, or unindexed rogue artifacts
        agents_dir = audit_dir / "agents"
        if agents_dir.exists() or _is_reparse_or_symlink(agents_dir):
            if _is_reparse_or_symlink(agents_dir) or not agents_dir.is_dir():
                errors.append("audit_dir/agents: must be a real non-symlink directory")
            else:
                for cur_root, dnames, fnames in os.walk(str(agents_dir), topdown=True, followlinks=False):
                    cur_p = Path(cur_root)
                    kept: list[str] = []
                    for dn in sorted(dnames):
                        dp = cur_p / dn
                        rel_d = dp.relative_to(audit_dir).as_posix()
                        if _is_reparse_or_symlink(dp):
                            errors.append(f"audit_dir/{escape_diagnostic_controls(rel_d)}: symlink directory forbidden in agents tree")
                            continue
                        if dn == "scratch":
                            errors.append(f"audit_dir/{escape_diagnostic_controls(rel_d)}: uncleaned scratch directory forbidden in verified audit")
                            continue
                        kept.append(dn)
                    dnames[:] = kept
                    for fn in sorted(fnames):
                        fp_disk = cur_p / fn
                        rel_f = fp_disk.relative_to(audit_dir).as_posix()
                        if _is_reparse_or_symlink(fp_disk):
                            errors.append(f"audit_dir/{escape_diagnostic_controls(rel_f)}: symlink artifact forbidden")
                        elif rel_f not in artifacts_map:
                            errors.append(f"audit_dir/{escape_diagnostic_controls(rel_f)}: unindexed rogue file absent from evidence-manifest.json")

    # 2. Cross-validate findings.json <-> coverage-ledger.json & local check artifacts
    if isinstance(findings, list) and isinstance(ledger, list):
        active_finding_fps = {
            item["fingerprint"]
            for item in findings
            if isinstance(item, dict)
            and isinstance(item.get("fingerprint"), str)
            and item.get("verdict") in {"confirmed", "needs_validation"}
        }
        ledger_linked_fps: set[str] = set()
        for idx, unit in enumerate(ledger):
            if not isinstance(unit, dict):
                continue
            if unit.get("status") == "candidate":
                for fp in unit.get("result_fingerprints", []):
                    if isinstance(fp, str):
                        ledger_linked_fps.add(fp)
                        if fp not in active_finding_fps:
                            errors.append(
                                f"ledger[{idx}].result_fingerprints: '{escape_diagnostic_controls(fp)}' does not resolve to an active confirmed/needs_validation finding in findings.json"
                            )
            for c_idx, check in enumerate(unit.get("local_checks", [])):
                if isinstance(check, dict) and check.get("method") == "local":
                    art = check.get("artifact")
                    if not isinstance(art, str) or not is_owned_artifact_path(art, check.get("agent_id")):
                        errors.append(f"ledger[{idx}].local_checks[{c_idx}].artifact: invalid owned artifact path")
                    else:
                        if _resolve_confined_nofollow(audit_dir, art) is None:
                            errors.append(
                                f"ledger[{idx}].local_checks[{c_idx}].artifact: local artifact missing or traverses symlink: {escape_diagnostic_controls(art)}"
                            )
                        if isinstance(manifest, dict) and isinstance(manifest.get("artifacts"), dict):
                            if art not in manifest["artifacts"]:
                                errors.append(
                                    f"ledger[{idx}].local_checks[{c_idx}].artifact: local artifact missing from evidence-manifest.json: {escape_diagnostic_controls(art)}"
                                )

        orphan_fps = sorted(active_finding_fps - ledger_linked_fps)
        for fp in orphan_fps:
            errors.append(
                f"findings.json: active finding '{escape_diagnostic_controls(fp)}' is not linked by any candidate unit in coverage-ledger.json"
            )

    # 3. Verify run-metadata.json fail-closed status consistency
    if isinstance(run_meta, dict) and isinstance(ledger, list):
        if run_meta.get("fail_closed") is not True:
            errors.append("run-metadata.json: fail_closed must be true")
        incomplete_statuses = {"planned", "in_progress", "blocked", "deferred"}
        has_incomplete_unit = any(isinstance(u, dict) and u.get("status") in incomplete_statuses for u in ledger)
        has_fs_blockers = bool(run_meta.get("filesystem_blockers"))
        if (has_incomplete_unit or has_fs_blockers or run_meta.get("profile") == "quick") and run_meta.get("run_status") == "complete":
            errors.append("run-metadata.json: run_status cannot be 'complete' when units are incomplete/deferred, filesystem blockers exist, or profile is 'quick'")

    # 4. Fail-closed source-grounded file existence & line-bound verification against target_root
    resolved_target: Path | None = None
    if target_root is not None:
        if _is_reparse_or_symlink(target_root) or not target_root.exists():
            errors.append(f"Target root does not exist or is a symlink: {escape_diagnostic_controls(target_root)}")
        else:
            resolved_target = target_root
    elif isinstance(run_meta, dict) and isinstance(run_meta.get("target"), str):
        candidate_target = Path(run_meta["target"])
        if _is_reparse_or_symlink(candidate_target) or not candidate_target.exists():
            errors.append(
                f"run-metadata.json: recorded target does not exist or is a symlink: {escape_diagnostic_controls(candidate_target)}"
            )
        else:
            resolved_target = candidate_target
    else:
        errors.append("run-metadata.json: missing valid target path for source verification")

    if resolved_target is not None:
        line_cache: dict[str, int | None] = {}
        if isinstance(findings, list):
            for idx, item in enumerate(findings):
                if not isinstance(item, dict):
                    continue
                for field in ("trace", "evidence"):
                    for e_idx, entry in enumerate(item.get(field, [])):
                        if not isinstance(entry, dict):
                            continue
                        f_rel = entry.get("file")
                        line_no = entry.get("line")
                        if isinstance(f_rel, str):
                            max_lines = _resolve_target_file_lines(resolved_target, f_rel, line_cache)
                            if max_lines is None:
                                errors.append(
                                    f"findings[{idx}].{field}[{e_idx}].file: '{escape_diagnostic_controls(f_rel)}' does not exist as a non-symlink regular file in target"
                                )
                            elif max_lines == -1:
                                if line_no != 1:
                                    errors.append(
                                        f"findings[{idx}].{field}[{e_idx}].line: oversized file '{escape_diagnostic_controls(f_rel)}' must use sentinel line 1"
                                    )
                            elif isinstance(line_no, int) and line_no > max_lines:
                                errors.append(
                                    f"findings[{idx}].{field}[{e_idx}].line: line {line_no} exceeds file length {max_lines} in '{escape_diagnostic_controls(f_rel)}'"
                                )
                rem = item.get("remediation")
                if isinstance(rem, dict) and isinstance(rem.get("code_changes"), list):
                    for c_idx, chg in enumerate(rem["code_changes"]):
                        if isinstance(chg, dict) and isinstance(chg.get("file_name"), str):
                            f_rel = chg["file_name"]
                            if _resolve_target_file_lines(resolved_target, f_rel, line_cache) is None:
                                errors.append(
                                    f"findings[{idx}].remediation.code_changes[{c_idx}].file_name: '{escape_diagnostic_controls(f_rel)}' does not exist in target"
                                )
        if isinstance(ledger, list):
            for idx, unit in enumerate(ledger):
                if not isinstance(unit, dict):
                    continue
                for field in ("starting_paths", "reviewed_paths"):
                    for p_idx, p_rel in enumerate(unit.get(field, [])):
                        if isinstance(p_rel, str):
                            if _resolve_target_file_lines(resolved_target, p_rel, line_cache) is None:
                                errors.append(
                                    f"ledger[{idx}].{field}[{p_idx}]: '{escape_diagnostic_controls(p_rel)}' does not exist as a non-symlink regular file in target"
                                )

    return {
        "status": "PASS" if not errors else "FAIL",
        "node_validators_executed": node_ran,
        "errors": errors[:100],
    }
