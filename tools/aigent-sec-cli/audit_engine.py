#!/usr/bin/env python3
"""AIGENT-SECURITY Deterministic Security Audit & Evidence Verification Engine.

Bridges deterministic static/secret/cryptographic analysis with structured,
tamper-evident audit artifacts:
- Canonical RFC 3986 / Unicode NFC coverage-unit IDs (`canonical_coverage_id`)
- Explicit scope-boundary enforcement (`out_of_scope` recorded transparently, never hidden)
- Profile (`quick`, `standard`, `deep`) and wave-budget reservation gates (`deferred`)
- Cross-run SHA-256 source-tree revalidation (`prior_confirmed_same_source` vs changed)
- Strict 3-verdict separation (`confirmed`, `needs_validation` without severity, `rejected`)
- Race-safe `O_NOFOLLOW` directory-descriptor scratch-to-artifact promotion (`promote_scratch_artifact`)
- Cross-artifact & source-existence verifier (`verify_audit_run`) validating schema,
  ledger-to-findings 1-to-1 linkage, non-symlink source existence, line bounds,
  and SHA-256 `evidence-manifest.json` integrity.
"""
from __future__ import annotations

import datetime
import errno
import hashlib
import importlib.util
import json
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
        cat = unicodedata.category(ch)
        if (
            code <= 0x1F
            or 0x7F <= code <= 0x9F
            or 0xD800 <= code <= 0xDFFF
            or cat in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        ):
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


def encode_canonical_ref(value: str) -> str:
    """RFC 3986 unreserved byte encoding over NFC-normalized UTF-8 text."""
    if not isinstance(value, str) or not value or len(value) > 1024 or value.strip() != value:
        raise AuditEngineError("Invalid canonical reference value")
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
    """Compute lossless canonical coverage ID identical to validate-coverage-ledger.cjs."""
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
    """Enforce nesting depth and array item bounds before json.loads."""
    containers: list[dict[str, object]] = []
    in_string = False
    escaped = False

    def mark_item() -> None:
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
            if not containers:
                raise AuditEngineError("Malformed JSON closing delimiter")
            containers.pop()
        elif ch == ",":
            if containers and containers[-1]["type"] == "array":
                containers[-1]["expects"] = True
        elif not ch.isspace():
            mark_item()

    if in_string or containers:
        raise AuditEngineError("Truncated or unterminated JSON document")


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

    # Iterative total-value cap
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
            stack.extend(current.values())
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
    if per_file_max_bytes < 1 or cumulative_max_bytes < per_file_max_bytes:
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

    try:
        # Walk parent components in scratch_root via dir_fd no-follow
        for comp in segments[:-1]:
            next_fd = os.open(
                comp,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=cur_src_dir,
            )
            if cur_src_dir != scratch_dir_fd:
                os.close(cur_src_dir)
            cur_src_dir = next_fd

        # Open source leaf no-follow and nonblocking
        leaf_name = segments[-1]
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

        # Walk/create destination parent components exclusively via dir_fd no-follow
        for comp in segments[:-1]:
            try:
                os.mkdir(comp, 0o755, dir_fd=cur_dst_dir)
            except FileExistsError:
                pass
            next_dst = os.open(
                comp,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=cur_dst_dir,
            )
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
        except OSError as exc:
            raise AuditEngineError(f"Destination artifact could not be created exclusively: {escape_diagnostic_controls(rel_path)}") from exc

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


def _load_skill_module(module_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise AuditEngineError(f"Cannot load skill module: {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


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


def _path_in_scope(rel_path: str, scope_paths: list[str] | None) -> bool:
    if not scope_paths:
        return True
    for raw in scope_paths:
        cleaned = raw.strip().strip("/")
        if not cleaned or cleaned == ".":
            return True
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
    meta_path = prior_run_dir / "run-metadata.json"
    ledger_path = prior_run_dir / "coverage-ledger.json"
    if not meta_path.exists() or not ledger_path.exists():
        raise AuditEngineError(f"Prior run directory missing run-metadata.json or coverage-ledger.json: {prior_run_dir}")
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
            "attacker_perspective": "Caller or upstream input source supplying untrusted data to the affected module.",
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
            "reason": f"Deterministic AST/regex sink match for {item.name} on non-comment code line.",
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
            raise AuditEngineError(f"Baseline rejection reason for {fp} must be >= 12 visible characters")
        cleaned[fp] = reason.strip()
    return cleaned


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
        raise AuditEngineError(f"Unsupported profile: {profile}")
    if budget is not None and budget < 1:
        raise AuditEngineError("Budget must be a positive integer when specified")
    if _is_reparse_or_symlink(target):
        raise AuditEngineError(f"Audit target must not be a symlink or junction: {escape_diagnostic_controls(target)}")
    if not target.exists() or not (target.is_dir() or target.is_file()):
        raise AuditEngineError(f"Audit target does not exist: {escape_diagnostic_controls(target)}")
    if output_dir.exists() and any(output_dir.iterdir()):
        raise AuditEngineError(f"Audit output directory must be new or empty: {escape_diagnostic_controls(output_dir)}")

    baseline_rejections = _load_baseline_rejections(baseline_rejections_path)
    prior_digests, prior_statuses = _load_prior_subsystem_state(prior_run_dir)

    regular_files, fs_blockers = discover_repository_files(target)
    if not regular_files and not fs_blockers:
        raise AuditEngineError("Target contains no regular files to audit")

    subsystem_digests = _compute_subsystem_digests(regular_files)
    source_tree_sha256 = hashlib.sha256(
        "\n".join(f"{rel}:{sha}" for rel, sha, _ in regular_files).encode("utf-8")
    ).hexdigest()

    # Group regular files by subsystem
    subsystem_files: dict[str, list[str]] = {}
    for rel_path, _, _ in regular_files:
        subsystem_files.setdefault(_subsystem_for_path(rel_path), []).append(rel_path)

    # Prepare output directory & agent scratch/artifacts roots for race-safe promotion
    output_dir.mkdir(parents=True, exist_ok=True)
    agent_id = "deterministic-scanner"
    agent_root = output_dir / "agents" / agent_id
    scratch_root = agent_root / "scratch"
    artifacts_root = agent_root / "artifacts"
    scratch_root.mkdir(parents=True, exist_ok=True)
    artifacts_root.mkdir(parents=True, exist_ok=True)

    # Load deterministic scanners
    secret_mod = _load_skill_module("aigent_secret_scanner", SKILLS_DIR / "secret-scanner" / "scanner.py")
    review_mod = _load_skill_module("aigent_secure_review", SKILLS_DIR / "secure-review" / "review.py")
    crypto_mod = _load_skill_module("aigent_crypto_inventory", SKILLS_DIR / "crypto-inventory" / "inventory.py")

    # Determine budget reservation: reserve critic (1 for quick, 2 for standard/deep) + validation (1)
    mandatory_reserve = 2 if profile == "quick" else 3
    available_unit_slots: int | None = None
    if budget is not None:
        available_unit_slots = max(0, budget - mandatory_reserve)

    # Build planned units across discovered subsystems (2 units per subsystem: secrets+crypto, static-sinks)
    unit_specs: list[dict[str, object]] = []
    for subsystem, paths in sorted(subsystem_files.items()):
        in_scope_paths = [p for p in paths if _path_in_scope(p, scope_paths)]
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
            unit_Paths = paths if out_scope else in_scope_paths
            selected_comp, excluded_comp = _companion_blocks_for_paths(unit_Paths)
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
                    "starting_paths": sorted(unit_Paths)[:MAX_COLLECTION_ITEMS],
                    "ordinary_attack_class_block": ordinary_block,
                    "selected_companion_blocks": selected_comp,
                    "excluded_blocks": excluded_comp,
                    "prior_status": prior_status,
                    "out_of_scope": out_scope,
                }
            )

    # Sort deterministically by coverage_id
    unit_specs.sort(key=lambda u: str(u["coverage_id"]))

    # Determine which in-scope units are budgeted vs deferred
    scheduled_ids: set[str] = set()
    used_slots = 0
    for spec in unit_specs:
        if spec["out_of_scope"]:
            continue
        if available_unit_slots is not None and used_slots >= available_unit_slots:
            continue
        scheduled_ids.add(str(spec["coverage_id"]))
        used_slots += 1

    # Determine active scan paths from scheduled units
    scheduled_paths: set[str] = set()
    for spec in unit_specs:
        if str(spec["coverage_id"]) in scheduled_ids:
            scheduled_paths.update(spec["starting_paths"])  # type: ignore[arg-type]

    secret_hits, _ = secret_mod.scan_detailed(target, scope_paths=scope_paths)
    review_hits, _ = review_mod.review_detailed(target, scope_paths=scope_paths)
    crypto_found, crypto_unscanned = crypto_mod.inventory_detailed(target)

    # Filter hits to scheduled regular-file paths (symlink/special blockers go to fs_blockers)
    regular_path_set = {rel for rel, _, _ in regular_files}
    valid_secret_hits = []
    for hit in secret_hits:
        if hit.kind in {"unsafe_symlink", "unsafe_special_file", "unreadable_file"} and hit.rel_path not in regular_path_set:
            fs_blockers.append({"path": escape_diagnostic_controls(hit.rel_path), "reason": hit.kind})
            continue
        if hit.rel_path in scheduled_paths:
            valid_secret_hits.append(hit)

    valid_review_hits = []
    for hit in review_hits:
        if hit.name in {"unsafe_symlink", "unsafe_special_file", "unreadable_file"} and hit.rel_path not in regular_path_set:
            fs_blockers.append({"path": escape_diagnostic_controls(hit.rel_path), "reason": hit.name})
            continue
        if hit.rel_path in scheduled_paths:
            valid_review_hits.append(hit)

    # Write telemetry into scratch and promote via race-safe O_NOFOLLOW descriptor promotion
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
    shutil.rmtree(scratch_root, ignore_errors=True)
    local_artifact_rel = f"agents/{agent_id}/artifacts/{promoted['rel_path']}"

    # Build findings records and map active candidate fingerprints to coverage units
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

    # Construct coverage-ledger.json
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
            scope_desc = ", ".join(scope_paths or [])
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
        "scope_paths": scope_paths or [],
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

    # Write Markdown reports & JSON artifacts
    arch_lines = [
        "# Target Security Architecture & Reconnaissance",
        "",
        f"- Target SHA-256 Tree Digest: `{source_tree_sha256}`",
        f"- Profile: `{profile}` (Run status: `{run_status}`)",
        f"- Regular Files Inspected: `{len(regular_files)}` across `{len(subsystem_files)}` subsystem(s)",
        f"- Explicit Scope: `{', '.join(scope_paths) if scope_paths else 'full-repository'}`",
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

    # Emit SHA-256 evidence-manifest.json over all retained artifacts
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

        for field in ("trace", "evidence"):
            arr = item.get(field)
            if not isinstance(arr, list) or len(arr) == 0:
                errors.append(f"{base}.{field}: expected non-empty array")
                continue
            for e_idx, entry in enumerate(arr):
                if not isinstance(entry, dict):
                    errors.append(f"{base}.{field}[{e_idx}]: expected object")
                    continue
                if not is_safe_relative_path(entry.get("file")):
                    errors.append(f"{base}.{field}[{e_idx}].file: unsafe relative path")
                line = entry.get("line")
                if not isinstance(line, int) or isinstance(line, bool) or line < 1:
                    errors.append(f"{base}.{field}[{e_idx}].line: expected integer >= 1")
                if not has_visible_prose(entry.get("description")):
                    errors.append(f"{base}.{field}[{e_idx}].description: expected visible prose")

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
            for req in ("title", "description", "root_cause", "intended_behavior", "conditions", "execution", "remediation", "severity", "confidence"):
                if req not in item:
                    errors.append(f"{base}: missing required field '{req}'")
            for forbidden in ("claimed_root_cause", "blockers", "validation_plan", "reason"):
                if forbidden in item:
                    errors.append(f"{base}: confirmed finding must not contain '{forbidden}'")
            sev = item.get("severity")
            if isinstance(sev, dict):
                overall = sev.get("overall_severity")
                impact = sev.get("impact", {}).get("score") if isinstance(sev.get("impact"), dict) else None
                if overall in SEVERITY_RANK and impact in SEVERITY_RANK:
                    if SEVERITY_RANK[overall] > SEVERITY_RANK[impact]:
                        errors.append(f"{base}.severity.overall_severity: cannot exceed impact '{impact}'")
                else:
                    errors.append(f"{base}.severity: invalid overall_severity or impact score")
            conf = item.get("confidence")
            if not isinstance(conf, dict) or conf.get("score") not in {"low", "medium", "high"} or not has_visible_prose(conf.get("reason")):
                errors.append(f"{base}.confidence: invalid confidence object")
        elif verdict == "needs_validation":
            for req in ("title", "description", "claimed_root_cause", "blockers", "validation_plan"):
                if req not in item:
                    errors.append(f"{base}: missing required field '{req}'")
            for forbidden in ("severity", "execution", "remediation", "reason", "root_cause"):
                if forbidden in item:
                    errors.append(f"{base}: needs_validation finding must not contain '{forbidden}'")
            plan = item.get("validation_plan")
            if not isinstance(plan, dict) or not (has_visible_prose(plan.get("local")) or has_visible_prose(plan.get("deployment"))):
                errors.append(f"{base}.validation_plan: requires visible local or deployment plan")
        elif verdict == "rejected":
            for req in ("title", "description", "claimed_root_cause", "reason"):
                if req not in item or (req != "trace" and not has_visible_prose(item.get(req))):
                    errors.append(f"{base}: missing or empty '{req}'")
            for forbidden in ("severity", "execution", "remediation", "blockers", "validation_plan", "root_cause"):
                if forbidden in item:
                    errors.append(f"{base}: rejected finding must not contain '{forbidden}'")
        else:
            errors.append(f"{base}.verdict: unsupported verdict {escape_diagnostic_controls(verdict)}")
    return errors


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

        starting = unit.get("starting_paths")
        if not isinstance(starting, list) or not starting or not all(is_safe_relative_path(p) for p in starting):
            errors.append(f"{base}.starting_paths: expected non-empty safe relative path list")

        reviewed = unit.get("reviewed_paths", [])
        checks = unit.get("local_checks", [])
        fps = unit.get("result_fingerprints", [])
        unresolved = unit.get("unresolved", [])
        agent = unit.get("agent_id")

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
    """Run upstream validate-findings.cjs and validate-coverage-ledger.cjs when Node is installed."""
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
    if not is_safe_relative_path(rel_path):
        cache[rel_path] = None
        return None
    if target_root.is_file():
        cand = target_root if target_root.name == rel_path else (target_root.parent / "__missing__")
    else:
        cand = target_root
        for seg in rel_path.split("/"):
            cand = cand / seg
            if _is_reparse_or_symlink(cand):
                cache[rel_path] = None
                return None
    if not cand.exists() or _is_reparse_or_symlink(cand):
        cache[rel_path] = None
        return None
    try:
        raw = read_regular_bytes_nofollow(cand, max_bytes=16_000_001)
    except AuditEngineError:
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
        p = audit_dir / req
        if not p.exists() or _is_reparse_or_symlink(p):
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

    # 1. Verify evidence-manifest.json SHA-256 digests over every retained artifact
    if not isinstance(manifest, dict) or not isinstance(manifest.get("artifacts"), dict):
        errors.append("evidence-manifest.json: missing artifacts map")
    else:
        artifacts_map = manifest["artifacts"]
        for req in required_files[:-1]:
            if req not in artifacts_map:
                errors.append(f"evidence-manifest.json: missing required entry '{req}'")
        for rel_art, meta_entry in artifacts_map.items():
            if not is_safe_relative_path(rel_art) or not isinstance(meta_entry, dict):
                errors.append(f"evidence-manifest.json: invalid entry {escape_diagnostic_controls(rel_art)}")
                continue
            art_path = audit_dir
            symlink_component = False
            for seg in rel_art.split("/"):
                art_path = art_path / seg
                if _is_reparse_or_symlink(art_path):
                    symlink_component = True
                    break
            if symlink_component or not art_path.exists():
                errors.append(f"evidence-manifest.json: artifact missing or symlinked: {escape_diagnostic_controls(rel_art)}")
                continue
            try:
                raw_bytes = read_regular_bytes_nofollow(art_path, max_bytes=MAX_JSON_INPUT_BYTES)
                actual_sha = hashlib.sha256(raw_bytes).hexdigest()
                if actual_sha != meta_entry.get("sha256") or len(raw_bytes) != meta_entry.get("bytes"):
                    errors.append(f"evidence-manifest.json: SHA-256 or byte-size mismatch for {escape_diagnostic_controls(rel_art)}")
            except AuditEngineError as exc:
                errors.append(str(exc))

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
                    if not isinstance(art, str) or not is_safe_relative_path(art):
                        errors.append(f"ledger[{idx}].local_checks[{c_idx}].artifact: invalid path")
                    else:
                        art_full = audit_dir / art
                        if not art_full.exists() or _is_reparse_or_symlink(art_full):
                            errors.append(
                                f"ledger[{idx}].local_checks[{c_idx}].artifact: local artifact does not exist on disk: {escape_diagnostic_controls(art)}"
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

    # 4. Source-grounded file existence & line-bound verification against target_root
    resolved_target = target_root
    if resolved_target is None and isinstance(run_meta, dict) and isinstance(run_meta.get("target"), str):
        candidate_target = Path(run_meta["target"])
        if candidate_target.exists():
            resolved_target = candidate_target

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
                            elif isinstance(line_no, int) and line_no > max_lines:
                                # Allow oversized (>16MB) sentinel files only at line 1
                                cand_path = resolved_target if resolved_target.is_file() else (resolved_target / f_rel)
                                is_oversized = cand_path.exists() and not _is_reparse_or_symlink(cand_path) and cand_path.stat().st_size > 16_000_000
                                if not (is_oversized and line_no == 1):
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
                            cand_path = resolved_target if resolved_target.is_file() else (resolved_target / p_rel)
                            if _is_reparse_or_symlink(cand_path) or not cand_path.is_file():
                                errors.append(
                                    f"ledger[{idx}].{field}[{p_idx}]: '{escape_diagnostic_controls(p_rel)}' does not exist as a non-symlink regular file in target"
                                )

    return {
        "status": "PASS" if not errors else "FAIL",
        "node_validators_executed": node_ran,
        "errors": errors[:100],
    }
