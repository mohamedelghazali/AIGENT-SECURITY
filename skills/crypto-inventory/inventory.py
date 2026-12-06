#!/usr/bin/env python3
"""AIGENT-SECURITY crypto inventory: detect cryptographic algorithms in code.

Enforces O_NOFOLLOW regular-file safety, rejects symlinks/junctions/special files,
decodes UTF-8/UTF-16/UTF-32 BOMs, scans vendor/dist/build trees (pruning only
scan-root-relative VCS/runtime caches), honors explicit scope_paths, and surfaces
unscanned blockers explicitly.
"""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import re
import stat
import sys

ALGOS = {
    "AES-GCM": re.compile(r"AES[-_]?GCM", re.I),
    "AES-CBC": re.compile(r"AES[-_]?CBC", re.I),
    "AES-ECB": re.compile(r"AES[-_]?ECB|\bMODE_ECB\b|\bECB\b", re.I),
    "ChaCha20-Poly1305": re.compile(r"ChaCha20[-_]?Poly1305|XChaCha20", re.I),
    "RSA": re.compile(r"\bRSA\b", re.I),
    "ECDSA": re.compile(r"\bECDSA\b", re.I),
    "Ed25519": re.compile(r"\bEd25519\b", re.I),
    "ML-KEM": re.compile(r"ML[-_]?KEM|Kyber", re.I),
    "ML-DSA": re.compile(r"ML[-_]?DSA|Dilithium", re.I),
    "SLH-DSA": re.compile(r"SLH[-_]?DSA|SPHINCS\+", re.I),
    "Argon2": re.compile(r"\bArgon2(id)?\b", re.I),
    "bcrypt": re.compile(r"\bbcrypt\b", re.I),
    "scrypt": re.compile(r"\bscrypt\b", re.I),
    "PBKDF2": re.compile(r"\bPBKDF2\b", re.I),
    "SHA-1": re.compile(r"SHA[-_]?1\b", re.I),
    "SHA-256": re.compile(r"SHA[-_]?256\b", re.I),
    "SHA-384": re.compile(r"SHA[-_]?384\b", re.I),
    "SHA-512": re.compile(r"SHA[-_]?512\b", re.I),
    "MD5": re.compile(r"\bMD5\b", re.I),
}

RISKY = {"AES-ECB", "SHA-1", "MD5", "AES-CBC"}

SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache"}
TERRAFORM_GENERATED_SUBDIRS = {"providers", "modules", "plugins"}
MAX_SCAN_BYTES = 16_000_000
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def _escape_diag(text: str) -> str:
    """Escape terminal control and bidi/format characters in diagnostic locations."""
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


def _read_regular_file(file_path: Path) -> tuple[str | None, str | None]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(file_path), flags)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", None):
            return None, "unsafe_symlink"
        return None, "unreadable_file"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "unsafe_special_file"
        if st.st_size > MAX_SCAN_BYTES:
            return None, "oversized_unscanned_file"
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
            return None, "oversized_unscanned_file"
        return _decode_content(raw), None
    except OSError:
        return None, "unreadable_file"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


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


def _iter_entries(root: Path):
    if _is_reparse_or_symlink(root):
        yield root, "unsafe_symlink"
        return
    try:
        st = os.lstat(str(root))
    except OSError:
        yield root, "unreadable_file"
        return
    if stat.S_ISREG(st.st_mode):
        yield root, None
        return
    if not stat.S_ISDIR(st.st_mode):
        yield root, "unsafe_special_file"
        return

    for current_root, dirnames, filenames in os.walk(str(root), topdown=True, followlinks=False):
        current_path = Path(current_root)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            candidate_dir = current_path / dirname
            if _is_reparse_or_symlink(candidate_dir):
                yield candidate_dir, "unsafe_symlink"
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
                yield candidate_file, "unsafe_symlink"
                continue
            try:
                entry_stat = os.lstat(str(candidate_file))
            except OSError:
                yield candidate_file, "unreadable_file"
                continue
            if not stat.S_ISREG(entry_stat.st_mode):
                yield candidate_file, "unsafe_special_file"
                continue
            yield candidate_file, None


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


def inventory_detailed(
    path: Path,
    *,
    scope_paths: list[str] | None = None,
) -> tuple[dict[str, list[str]], list[dict[str, str]]]:
    """Return (algorithms_map, unscanned_blockers) with O_NOFOLLOW safety and optional scope filtering."""
    found: dict[str, list[str]] = {}
    unscanned: list[dict[str, str]] = []
    for file_path, precheck_error in _iter_entries(path):
        rel_path = _normalize_rel_path(path, file_path)
        if not _in_scope(rel_path, scope_paths):
            continue
        if precheck_error is not None:
            unscanned.append({"path": _escape_diag(str(file_path)), "reason": precheck_error})
            continue
        text, read_error = _read_regular_file(file_path)
        if read_error is not None or text is None:
            unscanned.append({"path": _escape_diag(str(file_path)), "reason": read_error or "unreadable_file"})
            continue
        safe_path = _escape_diag(str(file_path))
        for algo, pat in ALGOS.items():
            for match in pat.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                found.setdefault(algo, []).append(f"{safe_path}:{line}")
    return found, unscanned


def inventory(path: Path) -> dict[str, list[str]]:
    found, _ = inventory_detailed(path)
    return found


def main() -> int:
    target = Path(sys.argv[1]).expanduser() if len(sys.argv) > 1 else Path(".")
    if not target.exists() and not _is_reparse_or_symlink(target):
        print(f"ERROR: path does not exist: {_escape_diag(str(target))}", file=sys.stderr)
        return 2
    found, unscanned = inventory_detailed(target)
    pqc_present = any(algo in found for algo in ("ML-KEM", "ML-DSA", "SLH-DSA"))
    report = {
        "algorithms": {k: {"count": len(v), "locations": v[:10]} for k, v in sorted(found.items())},
        "risky": sorted(a for a in found if a in RISKY),
        "missing_pq": not pqc_present,
        "unscanned_files": unscanned,
        "fail_closed_clean": len(unscanned) == 0,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
