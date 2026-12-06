#!/usr/bin/env python3
"""AIGENT-SEC (TSAR) secret scanner.

Blocks on detected credentials with O_NOFOLLOW regular-file enforcement,
unconditional symlink/FIFO blocking, UTF-16/UTF-32 BOM & heuristic decoding,
fail-closed oversized file reporting, scan-root-relative cache pruning, JSON/dict
secret-context matching, and URL userinfo/query/fragment/webhook scanning.
"""
from __future__ import annotations

import errno
import math
import os
from pathlib import Path
import re
import stat
import sys
import urllib.parse

PATTERNS = {
    "aws_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "openai_key": re.compile(r"sk-[A-Za-z0-9]{20,}"),
    "anthropic_key": re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    "github_token": re.compile(r"ghp_[A-Za-z0-9]{36}"),
    "google_api": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "stripe_key": re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
    "slack_token": re.compile(r"xox[baprs]-[0-9A-Za-z-]{20,}"),
    "slack_webhook": re.compile(
        r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"
    ),
    "discord_webhook": re.compile(
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,}/[A-Za-z0-9_-]{30,}"
    ),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "db_url": re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/\"'`]+:[^\s@/\"'`]+@[^\s\"'`]+"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
}

# Only prune non-source VCS/runtime caches relative to the scan root.
# Never skip committed source/artifact directories such as vendor/, dist/, or build/.
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache"}
TERRAFORM_GENERATED_SUBDIRS = {"providers", "modules", "plugins"}
MAX_SCAN_BYTES = 16_000_000

URL_RE = re.compile(r"https?://[^\s\"'`<>)\]}]+", re.IGNORECASE)
DUMMY_AWS_TEST_VALUE = "AKIAIOS" + "FODNN7EXAMPLE"
DUMMY_PEM_HEADER = "-----BEGIN " + "PRIVATE KEY-----"
TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
# Matches plain assignments, compound env names (AWS_SECRET_ACCESS_KEY =), and JSON/dict quoted keys ("api_key":).
SECRET_CONTEXT_RE = re.compile(
    r"(?i)[A-Za-z0-9_-]{0,24}(?:secret|token|api[_-]?key|apikey|password|passwd|pwd|credential|authorization|"
    r"client[_-]?secret|private[_-]?key|access[_-]?key)[A-Za-z0-9_-]{0,24}[\"'`]*\s*[:=]"
)
SECRET_QUERY_KEY_RE = re.compile(
    r"(?i)^(?:api[_-]?key|apikey|token|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"secret|client[_-]?secret|password|passwd|pwd|sig|signature|credential|private[_-]?key|key)$"
)
WEBHOOK_PATH_HINT_RE = re.compile(r"(?i)/(?:webhooks?|hooks|services)/")
PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:\$\{[^}]+\}|<[^>]+>|\{\{[^}]+\}\}|YOUR_[A-Z0-9_]+|REDACTED|CHANGEME|example|test|dummy|placeholder|password|pass)$",
    re.IGNORECASE,
)


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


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
    """Yield (file_path, precheck_error_or_none) rejecting all symlinks and special files."""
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
        for dirname in dirnames:
            candidate_dir = current_path / dirname
            if _is_reparse_or_symlink(candidate_dir):
                # Reject all symlinks/junctions (including symlinks disguised as SKIP_DIRS or .terraform).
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

        for filename in filenames:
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


def _files(path: Path):
    return [fp for fp, err in _iter_entries(path) if err is None]


def _is_known_test_fixture(path: Path, line: str) -> bool:
    # Suppress only documented dummy literals in test source files; never skip a whole directory.
    return (
        "tests" in path.parts
        and path.name.startswith("test_")
        and (DUMMY_AWS_TEST_VALUE in line or (DUMMY_PEM_HEADER in line and "AAAA" in line))
    )


def _check_kv_pairs(pairs: list[tuple[str, str]]) -> bool:
    for key, value in pairs:
        cleaned = value.strip()
        if not cleaned or PLACEHOLDER_VALUE_RE.match(cleaned):
            continue
        if SECRET_QUERY_KEY_RE.match(key) and (
            (len(cleaned) >= 16 and entropy(cleaned) >= 3.3) or len(cleaned) >= 24
        ):
            return True
        if len(cleaned) >= 32 and entropy(cleaned) >= 4.5:
            return True
    return False


def _scan_url_secrets(line: str) -> list[str]:
    hits: list[str] = []
    for match in URL_RE.finditer(line):
        raw_url = match.group(0).rstrip(".,;:!?)")
        try:
            parsed = urllib.parse.urlsplit(raw_url)
        except ValueError:
            continue
        try:
            username = urllib.parse.unquote(parsed.username or "")
            password = urllib.parse.unquote(parsed.password or "")
        except ValueError:
            username, password = "", ""
        if password and not PLACEHOLDER_VALUE_RE.match(password):
            hits.append("url_userinfo_secret")
        elif len(username) >= 20 and not PLACEHOLDER_VALUE_RE.match(username) and entropy(username) >= 4.0:
            hits.append("url_userinfo_secret")

        if parsed.query and _check_kv_pairs(urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)):
            hits.append("url_query_secret")
        if parsed.fragment and "=" in parsed.fragment and _check_kv_pairs(
            urllib.parse.parse_qsl(parsed.fragment, keep_blank_values=False)
        ):
            hits.append("url_fragment_secret")
        if WEBHOOK_PATH_HINT_RE.search(parsed.path):
            segments = [seg for seg in parsed.path.split("/") if seg]
            for seg in segments[-2:]:
                if len(seg) >= 24 and not PLACEHOLDER_VALUE_RE.match(seg) and entropy(seg) >= 4.2:
                    hits.append("url_webhook_secret")
                    break
    return hits


def scan(path: Path):
    findings = []
    for file_path, precheck_error in _iter_entries(path):
        if precheck_error is not None:
            findings.append((file_path, 1, precheck_error))
            continue

        content, read_error = _read_regular_file(file_path)
        if read_error is not None or content is None:
            findings.append((file_path, 1, read_error or "unreadable_file"))
            continue

        lines = content.splitlines()
        matched_line_kinds: set[tuple[int, str]] = set()
        for name, pattern in PATTERNS.items():
            for match in pattern.finditer(content):
                line_no = content.count("\n", 0, match.start()) + 1
                line = lines[line_no - 1] if line_no <= len(lines) else ""
                if _is_known_test_fixture(file_path, line):
                    continue
                key = (line_no, name)
                if key not in matched_line_kinds:
                    matched_line_kinds.add(key)
                    findings.append((file_path, line_no, name))

        for line_no, line in enumerate(lines, 1):
            if _is_known_test_fixture(file_path, line):
                continue
            for url_kind in _scan_url_secrets(line):
                if url_kind == "url_webhook_secret" and (
                    (line_no, "slack_webhook") in matched_line_kinds
                    or (line_no, "discord_webhook") in matched_line_kinds
                ):
                    continue
                if url_kind == "url_userinfo_secret" and (line_no, "db_url") in matched_line_kinds:
                    continue
                key = (line_no, url_kind)
                if key not in matched_line_kinds:
                    matched_line_kinds.add(key)
                    findings.append((file_path, line_no, url_kind))

            without_urls = URL_RE.sub(" ", line)
            if not SECRET_CONTEXT_RE.search(without_urls):
                continue
            for candidate in TOKEN_RE.findall(without_urls):
                if entropy(candidate) >= 4.5:
                    key = (line_no, "high_entropy")
                    if key not in matched_line_kinds:
                        matched_line_kinds.add(key)
                        findings.append((file_path, line_no, "high_entropy"))
    return findings


def main() -> int:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else ".").expanduser()
    if not target.exists() and not _is_reparse_or_symlink(target):
        print(f"ERROR: path does not exist: {target}", file=sys.stderr)
        return 2
    hits = scan(target)
    if hits:
        for file_path, line_no, kind in hits:
            print(f"BLOCK: {file_path}:{line_no} [{kind}]")
        return 1
    print("OK: no secrets detected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
