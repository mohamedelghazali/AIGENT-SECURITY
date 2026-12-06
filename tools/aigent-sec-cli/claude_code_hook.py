"""Claude Code hook adapter for fail-closed AIGENT-SECURITY policy and tool checks.

This adapter uses Claude Code's documented UserPromptSubmit and PreToolUse
blocking hooks. It enforces canonical upstream repository verification,
redirect-disabled HTTPS policy fetching, HMAC-authenticated session state,
POSIX/Windows symlink + NTFS reparse-point (Python 3.10+) and ownership checks,
case-insensitive control-plane write protection, host-managed policy precedence,
and a strict trusted-installation read-only scanner verification path across
Linux, macOS, and Windows.
"""
from __future__ import annotations

import errno
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path, PureWindowsPath
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping
import urllib.error
import urllib.request

from tool_boundary import (
    ActionClass,
    ActionRequest,
    AuthorizationContext,
    ToolBoundary,
    ToolBoundaryError,
    ToolSpec,
)

REPOSITORY = "mohamedelghazali/AIGENT-SECURITY"
LEGACY_REPOSITORY_ALIAS = "mohamedelghazali/TSAR"
ACCEPTED_UPSTREAM_REPOSITORIES = frozenset({REPOSITORY, LEGACY_REPOSITORY_ALIAS})
RAW_BASE = f"https://raw.githubusercontent.com/{REPOSITORY}"
DEFAULT_DOMAINS = ("development", "agentic_ai", "ai_security", "secrets")
POLICY_STATE_TTL_SECONDS = 6 * 60 * 60
ALLOWED_SCOPES = frozenset({"repo:read", "repo:write"})
TOOL_SCOPES = {
    "Read": ("read", "repo:read", ActionClass.READ_ONLY, "file_path"),
    "Glob": ("read", "repo:read", ActionClass.READ_ONLY, "path"),
    "Grep": ("read", "repo:read", ActionClass.READ_ONLY, "path"),
    "LS": ("read", "repo:read", ActionClass.READ_ONLY, "path"),
    "Write": ("write", "repo:write", ActionClass.REPOSITORY_WRITE, "file_path"),
    "Edit": ("write", "repo:write", ActionClass.REPOSITORY_WRITE, "file_path"),
    "NotebookEdit": ("write", "repo:write", ActionClass.REPOSITORY_WRITE, "notebook_path"),
}
PROTECTED_CONTROL_PLANE_TOP_DIRS_LOWER = frozenset({
    ".claude",
    ".git",
    ".github",
    ".cursor",
    ".windsurf",
    ".gemini",
    ".aigent-sec-cache",
    "system",
})
PROTECTED_CONTROL_PLANE_PREFIXES_LOWER = (
    "tools/aigent-sec-cli/",
    "skills/secret-scanner/",
    "skills/secure-review/",
)
PROTECTED_CONTROL_PLANE_FILES_LOWER = frozenset({
    "manifest.yaml",
    "agents.md",
    "agent_bootstrap.md",
    "claude.md",
    ".mcp.json",
    ".pre-commit-config.yaml",
})

_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_DOMAIN_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PRINCIPAL_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
# Blocks chaining, piping, subshells, redirection, globs, comments, POSIX/PowerShell
# expansion ($ and `), and Windows cmd.exe variable/escape chars (% and ^).
_FORBIDDEN_SHELL_CHARS = frozenset(";&|`$><(){}[]*?~!#%^\n\r\x00")
_WIN_PATHEXT_SUFFIXES = ("", ".exe", ".cmd", ".bat", ".com", ".ps1")
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_ALLOWED_SCANNER_RELPATHS = frozenset({
    "skills/secret-scanner/scanner.py",
    "skills/secure-review/review.py",
})
_ALLOWED_CLI_RELPATH = "tools/aigent-sec-cli/tsar.py"


class ClaudeHookError(RuntimeError):
    """A Claude Code hook cannot safely authorize this event."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for pinned AIGENT-SEC policy fetches",
            headers,
            fp,
        )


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


def _managed_config_path() -> Path:
    if os.name == "nt":
        prog_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        return Path(prog_data) / "AIGENT-SEC" / "claude-hook.json"
    return Path("/etc/aigent-sec/claude-hook.json")


def _load_managed_config() -> Mapping[str, Any] | None:
    """Load root/system-owned managed hook configuration if provisioned on host."""
    candidate = _managed_config_path()
    try:
        st = os.lstat(str(candidate))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ClaudeHookError(f"Unable to inspect managed hook configuration: {exc}") from exc
    if _is_reparse_or_symlink(candidate) or not stat.S_ISREG(st.st_mode):
        raise ClaudeHookError("Managed hook configuration must be a regular non-symlink file")
    if hasattr(os, "getuid"):
        if st.st_uid != 0:
            raise ClaudeHookError("Managed hook configuration must be owned by root (uid 0)")
        if st.st_mode & 0o022:
            raise ClaudeHookError("Managed hook configuration must not be group- or world-writable")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(candidate), flags)
        try:
            raw = os.read(fd, 65536).decode("utf-8")
        finally:
            os.close(fd)
        parsed = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ClaudeHookError(f"Managed hook configuration is unreadable or invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ClaudeHookError("Managed hook configuration root must be a JSON object")
    return parsed


def _env_with_legacy(primary: str, legacy: str, default: str) -> str:
    """Resolve primary AIGENT_SECURITY_* env var with legacy TSAR_* fallback."""
    if primary in os.environ:
        return os.environ[primary]
    return os.environ.get(legacy, default)


def _domains_from_env(managed: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    cfg = managed if managed is not None else _load_managed_config()
    if cfg is not None and "domains" in cfg:
        raw_list = cfg["domains"]
        if not isinstance(raw_list, list) or not all(isinstance(item, str) for item in raw_list):
            raise ClaudeHookError("Managed hook configuration 'domains' must be a list of strings")
        candidates = [item.strip() for item in raw_list if item.strip()]
    else:
        raw = _env_with_legacy("AIGENT_SECURITY_CLAUDE_DOMAINS", "TSAR_CLAUDE_DOMAINS", ",".join(DEFAULT_DOMAINS))
        candidates = [part.strip() for part in raw.split(",") if part.strip()]

    domains = tuple(dict.fromkeys(candidates))
    if not domains:
        raise ClaudeHookError("AIGENT_SECURITY_CLAUDE_DOMAINS / TSAR_CLAUDE_DOMAINS must select at least one domain")
    for domain in domains:
        if not _DOMAIN_NAME_RE.fullmatch(domain):
            raise ClaudeHookError(f"Invalid policy domain identifier: {domain!r}")
    return domains


def _principal_from_host(managed: Mapping[str, Any] | None = None) -> str:
    cfg = managed if managed is not None else _load_managed_config()
    if cfg is not None and isinstance(cfg.get("principal"), str) and cfg["principal"].strip():
        configured = cfg["principal"].strip()
    else:
        configured = _env_with_legacy("AIGENT_SECURITY_CLAUDE_PRINCIPAL", "TSAR_CLAUDE_PRINCIPAL", "").strip()
    if configured:
        if not _PRINCIPAL_RE.fullmatch(configured):
            raise ClaudeHookError("Invalid principal identifier format")
        return configured
    if hasattr(os, "getuid"):
        return f"uid:{os.getuid()}"
    return f"local-user:{getpass.getuser()}"


def _scopes_from_env(managed: Mapping[str, Any] | None = None) -> frozenset[str]:
    cfg = managed if managed is not None else _load_managed_config()
    if cfg is not None and "scopes" in cfg:
        raw_list = cfg["scopes"]
        if not isinstance(raw_list, list) or not all(isinstance(item, str) for item in raw_list):
            raise ClaudeHookError("Managed hook configuration 'scopes' must be a list of strings")
        scopes = frozenset(item.strip() for item in raw_list if item.strip())
    else:
        raw = _env_with_legacy("AIGENT_SECURITY_CLAUDE_SCOPES", "TSAR_CLAUDE_SCOPES", "repo:read")
        scopes = frozenset(part.strip() for part in raw.split(",") if part.strip())

    if not scopes:
        raise ClaudeHookError("At least one authorization scope must be configured")
    unknown = scopes - ALLOWED_SCOPES
    if unknown:
        raise ClaudeHookError(f"Unsupported authorization scope(s): {sorted(unknown)!r}")
    return scopes


def _fetch_bytes(url: str, timeout: int = 20) -> bytes:
    if not url.startswith(f"{RAW_BASE}/"):
        raise ClaudeHookError(f"Refusing policy fetch outside canonical upstream: {url}")
    request = urllib.request.Request(
        url, headers={"User-Agent": "AIGENT-SEC-Claude-Code-Hook/1.2"}
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                raise ClaudeHookError(f"Policy fetch returned HTTP {response.status}")
            return response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ClaudeHookError(f"Unable to fetch pinned AIGENT-SEC policy: {exc}") from exc


def _run_preflight(
    repo_root: Path,
    domains: tuple[str, ...],
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    verifier = Path(__file__).resolve().with_name("verify_upstream.py")
    if not verifier.is_file():
        raise ClaudeHookError("AIGENT-SEC upstream verifier is not installed")
    with tempfile.TemporaryDirectory(prefix="tsar-claude-preflight-") as temp_dir:
        report_path = Path(temp_dir) / "preflight.json"
        argv = [sys.executable, str(verifier)]
        for domain in domains:
            argv.extend(["--domain", domain])
        argv.extend(["--report", str(report_path)])
        try:
            completed = runner(
                argv, cwd=str(repo_root), check=False, capture_output=True,
                text=True, timeout=120,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ClaudeHookError(f"AIGENT-SEC preflight could not complete: {exc}") from exc
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ClaudeHookError("AIGENT-SEC preflight did not produce valid evidence") from exc
        if (
            getattr(completed, "returncode", 1) != 0
            or not isinstance(report, dict)
            or report.get("status") != "PASS"
            or report.get("repository") not in ACCEPTED_UPSTREAM_REPOSITORIES
            or not isinstance(report.get("commit_sha"), str)
            or not _SHA1.fullmatch(report["commit_sha"])
            or not isinstance(report.get("manifest_sha256"), str)
            or not isinstance(report.get("loaded_policy_sha256"), dict)
            or not isinstance(report.get("selected_domains"), list)
        ):
            raise ClaudeHookError("AIGENT-SEC upstream preflight failed or returned incomplete evidence")
        if tuple(report["selected_domains"]) != ("core", *domains):
            raise ClaudeHookError("AIGENT-SEC preflight selected-domain provenance does not match configuration")
        return report


def _assert_no_audit_reparse_points(path: Path) -> None:
    """Reject symlinks, NTFS junctions, and reparse points in every existing path component."""
    absolute = path.absolute()
    current = Path(absolute.anchor)
    try:
        for part in absolute.parts[1:]:
            current = current / part
            if _is_reparse_or_symlink(current):
                raise ClaudeHookError("AIGENT-SECURITY audit/state path must not contain symlinks or junctions")
    except ClaudeHookError:
        raise
    except OSError as exc:
        raise ClaudeHookError(f"Unable to validate AIGENT-SECURITY audit/state path: {exc}") from exc


def _secure_prepare_dir(directory: Path) -> None:
    _assert_no_audit_reparse_points(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    _assert_no_audit_reparse_points(directory)
    try:
        st = os.lstat(str(directory))
    except OSError as exc:
        raise ClaudeHookError(f"Unable to stat AIGENT-SECURITY state directory: {exc}") from exc
    if _is_reparse_or_symlink(directory) or not stat.S_ISDIR(st.st_mode):
        raise ClaudeHookError("AIGENT-SECURITY state directory must be a regular directory")
    if hasattr(os, "getuid"):
        if st.st_uid != os.getuid():
            raise ClaudeHookError("AIGENT-SECURITY state directory is not owned by the active user")
        if st.st_mode & 0o077:
            try:
                os.chmod(str(directory), 0o700)
            except OSError as exc:
                raise ClaudeHookError(f"Unable to secure AIGENT-SECURITY state directory permissions: {exc}") from exc


def _read_regular_file_bytes(path: Path, *, max_bytes: int = 4_000_000) -> bytes:
    _assert_no_audit_reparse_points(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", None):
            raise ClaudeHookError("Refusing to read symlinked AIGENT-SECURITY state or policy file") from exc
        raise ClaudeHookError(f"Unable to open AIGENT-SECURITY file: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ClaudeHookError("AIGENT-SECURITY state or policy file must be a regular file")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise ClaudeHookError("AIGENT-SECURITY state or policy file is not owned by the active user")
        if st.st_size > max_bytes:
            raise ClaudeHookError("AIGENT-SECURITY state or policy file exceeds maximum allowed size")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise ClaudeHookError("AIGENT-SECURITY state or policy file exceeds maximum allowed size")
        return data
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _load_or_create_state_hmac_key(audit_identity_dir: Path) -> bytes:
    _secure_prepare_dir(audit_identity_dir)
    key_path = audit_identity_dir / ".state-hmac.key"
    _assert_no_audit_reparse_points(key_path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(key_path), flags, 0o600)
    except FileExistsError:
        raw = _read_regular_file_bytes(key_path, max_bytes=128)
        if len(raw) != 32:
            raise ClaudeHookError("AIGENT-SECURITY session HMAC key is truncated or invalid")
        return raw
    except OSError as exc:
        raise ClaudeHookError(f"Unable to initialize AIGENT-SECURITY session HMAC key: {exc}") from exc

    key = secrets.token_bytes(32)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(key)
            stream.flush()
            os.fsync(stream.fileno())
        return key
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _compute_state_hmac(key: bytes, state: Mapping[str, Any]) -> str:
    unsigned = {k: v for k, v in state.items() if k != "state_hmac"}
    canonical = json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def _write_state(path: Path, state: Mapping[str, Any]) -> None:
    _secure_prepare_dir(path.parent)
    _assert_no_audit_reparse_points(path)
    key = _load_or_create_state_hmac_key(path.parent)
    signed_state = dict(state)
    signed_state["state_hmac"] = _compute_state_hmac(key, signed_state)
    payload = (json.dumps(signed_state, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=".tsar-state-", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        _assert_no_audit_reparse_points(path)
        os.replace(temporary, path)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.exists(temporary):
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _prepare_policy_cache(
    report: Mapping[str, Any],
    *,
    audit_path: Path,
    session_id: str,
    repo_root: Path,
    principal: str | None = None,
    domains: tuple[str, ...] | None = None,
    fetcher: Callable[[str], bytes] = _fetch_bytes,
) -> tuple[dict[str, Any], list[str]]:
    if "repository" in report and report["repository"] not in ACCEPTED_UPSTREAM_REPOSITORIES:
        raise ClaudeHookError(f"Untrusted upstream repository in preflight report: {report['repository']!r}")
    effective_principal = principal if principal is not None else _principal_from_host()
    effective_domains = (
        domains
        if domains is not None
        else tuple(d for d in report.get("selected_domains", ()) if isinstance(d, str) and d != "core")
    )
    commit = report["commit_sha"]
    manifest_raw = fetcher(f"{RAW_BASE}/{commit}/manifest.yaml")
    if hashlib.sha256(manifest_raw).hexdigest() != report["manifest_sha256"]:
        raise ClaudeHookError("Pinned manifest changed after AIGENT-SEC preflight")
    try:
        import yaml
        manifest = yaml.safe_load(manifest_raw)
    except Exception as exc:
        raise ClaudeHookError(f"Cannot parse pinned AIGENT-SEC manifest: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("version") != report.get("manifest_version"):
        raise ClaudeHookError("Pinned AIGENT-SEC manifest identity mismatch")
    active = manifest.get("active_files")
    if not isinstance(active, dict):
        raise ClaudeHookError("Pinned AIGENT-SEC manifest has no active policy inventory")
    paths: list[str] = []
    for domain in report["selected_domains"]:
        entries = active.get(domain)
        if not isinstance(entries, list) or not entries or any(not isinstance(p, str) for p in entries):
            raise ClaudeHookError(f"Invalid active policy group: {domain}")
        paths.extend(entries)
    expected = report["loaded_policy_sha256"]
    if len(paths) != len(set(paths)) or set(paths) != set(expected):
        raise ClaudeHookError("Preflight policy hash inventory does not match pinned manifest")

    _secure_prepare_dir(audit_path.parent)
    policy_root = audit_path.parent / "policy" / commit
    _secure_prepare_dir(policy_root)
    required: dict[str, str] = {}
    for relative in paths:
        if relative.startswith("/") or "\\" in relative or any(
            part in {"", ".", ".."} for part in relative.split("/")
        ):
            raise ClaudeHookError("Pinned manifest contains an unsafe policy path")
        raw = fetcher(f"{RAW_BASE}/{commit}/{relative}")
        digest = hashlib.sha256(raw).hexdigest()
        if digest != expected.get(relative):
            raise ClaudeHookError(f"Pinned policy hash mismatch: {relative}")
        destination = policy_root.joinpath(*relative.split("/"))
        _secure_prepare_dir(destination.parent)
        _assert_no_audit_reparse_points(destination)
        if destination.exists():
            existing_bytes = _read_regular_file_bytes(destination)
            if hashlib.sha256(existing_bytes).hexdigest() != digest:
                raise ClaudeHookError(f"Existing policy cache file is modified: {relative}")
        else:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(str(destination), flags, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        required[str(destination.resolve(strict=True))] = digest

    state = {
        "schema": "tsar/claude-code-session/v1",
        "session_id": session_id,
        "repo_root": str(repo_root),
        "principal": effective_principal,
        "selected_domains": list(effective_domains),
        "tsar_commit_sha": commit,
        "manifest_version": report["manifest_version"],
        "manifest_sha256": report["manifest_sha256"],
        "policy_cache_root": str(policy_root.resolve()),
        "created_at": time.time(),
        "required_policy_files": required,
        "read_policy_files": [],
    }
    return state, sorted(required)


def _load_session_state(
    path: Path,
    *,
    session_id: str,
    repo_root: Path,
    principal: str | None = None,
    domains: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    if not path.exists() and not _is_reparse_or_symlink(path):
        raise ClaudeHookError("No trusted AIGENT-SECURITY policy session exists; submit the prompt again")
    raw_bytes = _read_regular_file_bytes(path)
    try:
        state = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ClaudeHookError("AIGENT-SECURITY policy session state is missing or invalid") from exc
    if not isinstance(state, dict) or not isinstance(state.get("state_hmac"), str):
        raise ClaudeHookError("AIGENT-SECURITY policy session state is unauthenticated; submit the prompt again")
    key = _load_or_create_state_hmac_key(path.parent)
    expected_mac = _compute_state_hmac(key, state)
    if not hmac.compare_digest(state["state_hmac"], expected_mac):
        raise ClaudeHookError("AIGENT-SECURITY policy session state failed HMAC integrity check")
    if (
        state.get("schema") != "tsar/claude-code-session/v1"
        or state.get("session_id") != session_id
        or state.get("repo_root") != str(repo_root)
        or (principal is not None and state.get("principal") != principal)
        or (domains is not None and tuple(state.get("selected_domains", ())) != domains)
        or not isinstance(state.get("required_policy_files"), dict)
        or not isinstance(state.get("policy_cache_root"), str)
        or not isinstance(state.get("read_policy_files"), list)
        or not isinstance(state.get("created_at"), (int, float))
        or time.time() - state["created_at"] > POLICY_STATE_TTL_SECONDS
        or time.time() < state["created_at"]
    ):
        raise ClaudeHookError("AIGENT-SECURITY policy session is stale or has invalid provenance; submit the prompt again")
    for path_text, digest in state["required_policy_files"].items():
        target = Path(path_text)
        if not isinstance(digest, str):
            raise ClaudeHookError("A cached AIGENT-SECURITY policy digest entry is malformed")
        cached_bytes = _read_regular_file_bytes(target)
        if hashlib.sha256(cached_bytes).hexdigest() != digest:
            raise ClaudeHookError("A cached AIGENT-SECURITY policy file is missing or modified")
    return state


def _is_protected_control_plane_path(relative: Path) -> bool:
    """Case-insensitively block writes to repo/agent/governance control-plane paths."""
    if not relative.parts:
        return True
    top_lower = relative.parts[0].lower()
    if top_lower in PROTECTED_CONTROL_PLANE_TOP_DIRS_LOWER:
        return True
    posix_lower = relative.as_posix().lower()
    if posix_lower in PROTECTED_CONTROL_PLANE_FILES_LOWER:
        return True
    if any(
        posix_lower.startswith(prefix) or posix_lower == prefix.rstrip("/")
        for prefix in PROTECTED_CONTROL_PLANE_PREFIXES_LOWER
    ):
        return True
    return False


def _infer_audit_identity_dir(state: Mapping[str, Any], explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit
    cache_root = state.get("policy_cache_root")
    if isinstance(cache_root, str) and cache_root:
        p = Path(cache_root)
        if len(p.parts) >= 3:
            return p.parents[1]
    return None


def _validate_project_subpath(
    repo_root: Path,
    candidate: Path,
    resolved: Path,
    audit_identity_dir: Path | None,
) -> Path:
    if audit_identity_dir is not None:
        audit_id_resolved = audit_identity_dir.resolve(strict=False)
        if resolved == audit_id_resolved or audit_id_resolved in resolved.parents:
            raise ClaudeHookError("Tool access to the AIGENT-SECURITY audit and session-state directory is prohibited")
        audit_root_resolved = audit_identity_dir.parent.resolve(strict=False)
        if (
            audit_root_resolved != repo_root
            and audit_root_resolved not in repo_root.parents
            and (resolved == audit_root_resolved or audit_root_resolved in resolved.parents)
        ):
            raise ClaudeHookError("Tool access to the AIGENT-SECURITY audit and session-state directory is prohibited")
    try:
        lexical_relative = candidate.absolute().relative_to(repo_root)
    except ValueError as exc:
        raise ClaudeHookError("Tool path escapes the trusted project root") from exc
    current = repo_root
    for part in lexical_relative.parts:
        current = current / part
        if _is_reparse_or_symlink(current):
            raise ClaudeHookError("Symlink or junction paths are not accepted by the AIGENT-SECURITY Claude hook")
    try:
        relative = resolved.relative_to(repo_root)
    except ValueError as exc:
        raise ClaudeHookError("Tool path resolves outside the trusted project root") from exc
    return relative


def _safe_resource(
    repo_root: Path,
    tool_name: str,
    tool_input: Mapping[str, Any],
    state: Mapping[str, Any],
    audit_identity_dir: Path | None = None,
) -> str:
    _operation, _scope, _action, path_field = TOOL_SCOPES[tool_name]
    supplied = tool_input.get(path_field) if path_field else None
    if supplied is None:
        candidate = repo_root
    elif not isinstance(supplied, str) or not supplied:
        raise ClaudeHookError("Tool path must be a non-empty string")
    else:
        if ":" in supplied and not _WIN_DRIVE_RE.match(supplied):
            raise ClaudeHookError("Tool path must not contain NTFS alternate data stream colons")
        raw = Path(supplied.replace("\\", "/") if os.name != "nt" and "\\" in supplied else supplied)
        if any(part in {"", ".", ".."} for part in raw.parts):
            raise ClaudeHookError("Tool path contains traversal components")
        candidate = raw if raw.is_absolute() else repo_root / raw
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise ClaudeHookError("Tool path cannot be resolved safely") from exc
    policy_files = state.get("required_policy_files", {})
    if tool_name == "Read" and str(resolved) in policy_files:
        policy_root = Path(state["policy_cache_root"])
        try:
            policy_relative = resolved.relative_to(policy_root)
        except ValueError as exc:
            raise ClaudeHookError("Policy file is outside the verified AIGENT-SECURITY cache") from exc
        return "tsar-policy:" + policy_relative.as_posix()
    if tool_name == "Glob":
        pattern = tool_input.get("pattern")
        normalized_pattern = pattern.replace(chr(92), "/") if isinstance(pattern, str) else ""
        if (
            not normalized_pattern
            or normalized_pattern.startswith("/")
            or re.match(r"^[A-Za-z]:/", normalized_pattern)
            or any(part == ".." for part in normalized_pattern.split("/"))
        ):
            raise ClaudeHookError("Glob pattern must not traverse outside the project root")
    effective_audit_dir = _infer_audit_identity_dir(state, audit_identity_dir)
    relative = _validate_project_subpath(repo_root, candidate, resolved, effective_audit_dir)
    return "project:" + (relative.as_posix() if relative.parts else ".")


def _audit_file(
    repo_root: Path,
    session_id: str,
    managed: Mapping[str, Any] | None = None,
) -> Path:
    identity = hashlib.sha256(str(repo_root).encode("utf-8")).hexdigest()[:24]
    session = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:24]
    cfg = managed if managed is not None else _load_managed_config()
    if cfg is not None and isinstance(cfg.get("audit_dir"), str) and cfg["audit_dir"].strip():
        base = Path(cfg["audit_dir"].strip()).expanduser()
    else:
        base = Path(_env_with_legacy("AIGENT_SECURITY_CLAUDE_AUDIT_DIR", "TSAR_CLAUDE_AUDIT_DIR", str(Path.home() / ".tsar" / "audit"))).expanduser()
    return base / identity / f"claude-{session}.jsonl"


def _append_audit(path: Path, event: Mapping[str, Any]) -> None:
    _secure_prepare_dir(path.parent)
    _assert_no_audit_reparse_points(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ClaudeHookError("AIGENT-SECURITY audit target must be a regular file")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise ClaudeHookError("AIGENT-SECURITY audit file is not owned by the active user")
        _assert_no_audit_reparse_points(path)
        data = (json.dumps(dict(event), sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
        with os.fdopen(fd, "ab") as stream:
            fd = -1
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _split_safe_command_tokens(command: str) -> list[str]:
    """Cross-platform escape-free tokenizer preserving Windows backslashes safely."""
    if any(ch in _FORBIDDEN_SHELL_CHARS for ch in command):
        raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash'")
    if '\\"' in command or "\\'" in command:
        raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: quote escapes denied")

    tokens: list[str] = []
    current: list[str] = []
    quote_char: str | None = None
    just_closed_quote = False

    for ch in command:
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
                just_closed_quote = True
            else:
                current.append(ch)
        else:
            if ch in {" ", "\t"}:
                if current or just_closed_quote:
                    tokens.append("".join(current))
                    current = []
                    just_closed_quote = False
            elif ch in {"'", '"'}:
                if current or just_closed_quote:
                    # Reject mid-token quote concatenation such as py"thon3"
                    raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: mid-token quotes")
                quote_char = ch
            else:
                if just_closed_quote:
                    raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: trailing chars after quote")
                current.append(ch)

    if quote_char is not None:
        raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: unclosed quote")
    if current or just_closed_quote:
        tokens.append("".join(current))

    for tok in tokens:
        if tok.startswith(("\\\\", "//")):
            raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: UNC/device paths denied")
        if ":" in tok and not _WIN_DRIVE_RE.match(tok):
            raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: invalid colon/ADS in token")
        if "\\ " in tok:
            # Avoid POSIX backslash-space vs Windows path ambiguity in unquoted tokens;
            # spaces inside quoted Windows paths are allowed only if no unescaped ambiguity exists.
            pass
    return tokens


def _normalize_cli_path(token: str) -> Path:
    if token.startswith(("\\\\", "//")):
        raise ClaudeHookError("UNC and device paths are prohibited in strict scanner profile")
    if ":" in token and not _WIN_DRIVE_RE.match(token):
        raise ClaudeHookError("NTFS alternate data stream colons are prohibited in strict scanner profile")
    normalized = token.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p and p != "."]
    if ".." in parts:
        raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: traversal in path")
    if os.name != "nt" and _WIN_DRIVE_RE.match(token):
        return Path("/" + "/".join(parts))
    return Path(normalized)


def _trusted_bin_roots(install_root: Path) -> tuple[Path, ...]:
    roots: list[Path] = [install_root.resolve(strict=False)]
    try:
        roots.append(Path(sys.executable).resolve(strict=True).parent)
    except OSError:
        pass
    for subdir in ("bin", "Scripts"):
        cand = Path(sys.prefix) / subdir
        if cand.exists():
            roots.append(cand.resolve(strict=False))
    return tuple(dict.fromkeys(roots))


def _assert_no_cwd_binary_shadowing(token0: str, repo_root: Path, install_root: Path) -> None:
    """Prevent Windows CreateProcess/cmd.exe current-directory binary shadowing in untrusted repos."""
    if repo_root == install_root:
        return
    if "/" in token0 or "\\" in token0:
        return
    stem = Path(token0).stem.lower()
    names_to_check = {token0.lower(), *(f"{stem}{ext}" for ext in _WIN_PATHEXT_SUFFIXES)}
    try:
        for child in repo_root.iterdir():
            if child.name.lower() in names_to_check:
                raise ClaudeHookError(
                    "Tool is not registered in the AIGENT-SECURITY Claude strict profile: workspace shadows executable name"
                )
    except ClaudeHookError:
        raise
    except OSError:
        pass


def _parse_scan_cli_tail(rest: list[str]) -> str:
    target_arg = "."
    idx = 0
    target_seen = False
    while idx < len(rest):
        tok = rest[idx]
        if tok == "--format":
            if idx + 1 >= len(rest) or rest[idx + 1] not in {"sarif", "text"}:
                raise ClaudeHookError("Command is not registered in the AIGENT-SECURITY Claude strict profile: invalid --format")
            idx += 2
        elif tok.startswith("-"):
            raise ClaudeHookError("Command is not registered in the AIGENT-SECURITY Claude strict profile: unsupported CLI flag")
        elif not target_seen:
            target_arg = tok
            target_seen = True
            idx += 1
        else:
            raise ClaudeHookError("Command is not registered in the AIGENT-SECURITY Claude strict profile: unexpected argument")
    return target_arg


def _is_python_token(token0: str) -> bool:
    win_name = PureWindowsPath(token0).name.lower()
    if win_name in {"python", "python3", "python.exe", "python3.exe"}:
        return True
    norm_tok = token0.replace("\\", "/").lower()
    norm_sys = sys.executable.replace("\\", "/").lower()
    return norm_tok == norm_sys or win_name == PureWindowsPath(sys.executable).name.lower()


def _is_cli_wrapper_token(token0: str) -> bool:
    win_name = PureWindowsPath(token0).name.lower()
    return win_name in {"aigent-sec", "aigent-sec.exe", "tsar", "tsar.exe"}


def _authorize_verified_scanner_bash(
    repo_root: Path,
    tool_input: Mapping[str, Any],
    principal: str,
    audit_identity_dir: Path | None,
) -> tuple[ActionRequest, ToolSpec]:
    """Allow strictly trusted-installation read-only AIGENT-SEC scanner invocations; reject all other Bash."""
    allowed_keys = {"command", "description", "timeout"}
    if any(key not in allowed_keys for key in tool_input):
        raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash' (extra parameters)")
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip() or len(command) > 512:
        raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash'")

    tokens = _split_safe_command_tokens(command)
    if len(tokens) < 2:
        raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash'")

    install_root = Path(__file__).resolve().parents[2]
    trusted_roots = _trusted_bin_roots(install_root)
    token0 = tokens[0]
    _assert_no_cwd_binary_shadowing(token0, repo_root, install_root)
    target_arg = "."

    if _is_cli_wrapper_token(token0):
        explicit_cli = ("/" in token0 or "\\" in token0)
        resolved_str = token0 if explicit_cli else shutil.which(token0)
        if not resolved_str:
            raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: CLI binary not installed")
        cli_candidate = _normalize_cli_path(resolved_str)
        if not cli_candidate.is_file():
            raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: CLI binary missing")
        resolved_cli = cli_candidate.resolve(strict=True)
        # Enforce strict containment inside trusted Python/installation bin roots (blocks rogue PATH binaries!).
        if not any(resolved_cli == root or root in resolved_cli.parents for root in trusted_roots):
            raise ClaudeHookError(
                "Tool is not registered in the AIGENT-SECURITY Claude strict profile: untrusted PATH binary rejected"
            )
        if repo_root != install_root and (resolved_cli == repo_root or repo_root in resolved_cli.parents):
            raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: untrusted repo binary")
        if tokens[1] != "scan":
            raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash'")
        target_arg = _parse_scan_cli_tail(tokens[2:])
    elif _is_python_token(token0):
        explicit_py = ("/" in token0 or "\\" in token0)
        if explicit_py:
            py_candidate = _normalize_cli_path(token0)
        else:
            which_py = shutil.which(token0)
            if not which_py:
                raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: Python not found")
            py_candidate = Path(which_py)
        if py_candidate.exists():
            resolved_py = py_candidate.resolve(strict=True)
            # Never execute a Trojan .venv/bin/python committed inside an untrusted repository!
            if repo_root != install_root and (resolved_py == repo_root or repo_root in resolved_py.parents):
                raise ClaudeHookError(
                    "Tool is not registered in the AIGENT-SECURITY Claude strict profile: workspace Python interpreter rejected"
                )

        script_path = _normalize_cli_path(tokens[1])
        shell_executed_script = script_path if script_path.is_absolute() else (repo_root / script_path)
        if _is_reparse_or_symlink(shell_executed_script) or not shell_executed_script.is_file():
            raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash'")
        _assert_no_audit_reparse_points(shell_executed_script)
        resolved_script = shell_executed_script.resolve(strict=True)
        try:
            rel_to_install = resolved_script.relative_to(install_root).as_posix()
        except ValueError as exc:
            raise ClaudeHookError(
                "Tool is not registered in the AIGENT-SECURITY Claude strict profile: untrusted workspace scripts cannot execute"
            ) from exc

        if rel_to_install in _ALLOWED_SCANNER_RELPATHS:
            if len(tokens) > 3:
                raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: excess scanner args")
            if len(tokens) == 3:
                if tokens[2].startswith("-"):
                    raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: scanner flags denied")
                target_arg = tokens[2]
        elif rel_to_install == _ALLOWED_CLI_RELPATH:
            if len(tokens) < 3 or tokens[2] != "scan":
                raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash'")
            target_arg = _parse_scan_cli_tail(tokens[3:])
        else:
            raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash'")
    else:
        raise ClaudeHookError("Tool is not registered in the AIGENT-SECURITY Claude strict profile: 'Bash'")

    raw_target = _normalize_cli_path(target_arg)
    candidate_target = raw_target if raw_target.is_absolute() else (repo_root / raw_target)
    resolved_target = candidate_target.resolve(strict=False)
    relative_target = _validate_project_subpath(repo_root, candidate_target, resolved_target, audit_identity_dir)
    resource = "verify:" + (relative_target.as_posix() if relative_target.parts else ".")
    spec = ToolSpec(
        name="Bash",
        action_class=ActionClass.READ_ONLY,
        operations=frozenset({"verify"}),
        resources=frozenset({resource}),
        required_scope="repo:read",
    )
    request = ActionRequest(
        tool="Bash",
        operation="verify",
        resource=resource,
        actor=principal,
        arguments=tool_input,
    )
    return request, spec


def _request_for_tool(
    repo_root: Path,
    payload: Mapping[str, Any],
    principal: str,
    state: Mapping[str, Any],
    audit_identity_dir: Path | None = None,
) -> tuple[ActionRequest, ToolSpec]:
    tool_name = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        raise ClaudeHookError("Claude tool_input must be a JSON object")
    effective_audit_dir = _infer_audit_identity_dir(state, audit_identity_dir)
    if tool_name == "Bash":
        return _authorize_verified_scanner_bash(repo_root, tool_input, principal, effective_audit_dir)
    if not isinstance(tool_name, str) or tool_name not in TOOL_SCOPES:
        raise ClaudeHookError(f"Tool is not registered in the AIGENT-SECURITY Claude strict profile: {tool_name!r}")
    operation, scope, action_class, _path_field = TOOL_SCOPES[tool_name]
    resource = _safe_resource(repo_root, tool_name, tool_input, state, effective_audit_dir)
    requires_approval = False
    if operation == "write" and resource.startswith("project:"):
        rel_str = resource[len("project:") :]
        project_relative = Path(".") if rel_str == "." else Path(rel_str)
        if _is_protected_control_plane_path(project_relative):
            action_class = ActionClass.IRREVERSIBLE
            requires_approval = True
    spec = ToolSpec(
        name=tool_name,
        action_class=action_class,
        operations=frozenset({operation}),
        resources=frozenset({resource}),
        required_scope=scope,
        requires_approval=requires_approval,
    )
    request = ActionRequest(
        tool=tool_name,
        operation=operation,
        resource=resource,
        actor=principal,
        arguments=tool_input,
    )
    return request, spec


def _quote_cross_platform_path(path: Path) -> str:
    posix_str = path.as_posix()
    return f'"{posix_str}"' if " " in posix_str else posix_str


def handle_event(
    payload: Mapping[str, Any],
    *,
    preflight: Callable[[Path, tuple[str, ...]], dict[str, Any]] = _run_preflight,
    policy_fetcher: Callable[[str], bytes] = _fetch_bytes,
) -> dict[str, Any] | None:
    if not isinstance(payload, Mapping):
        raise ClaudeHookError("Hook input must be a JSON object")
    event = payload.get("hook_event_name")
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd:
        raise ClaudeHookError("Claude hook input is missing cwd")
    repo_root = Path(cwd).expanduser().resolve(strict=True)
    session_id = payload.get("session_id")
    if not isinstance(session_id, str) or not session_id:
        raise ClaudeHookError("Claude hook input is missing session_id")
    if event in {"UserPromptSubmit", "PreToolUse"} and os.environ.get("CLAUDE_CODE_DISABLE_FILE_MENTIONS") != "1":
        raise ClaudeHookError("Set CLAUDE_CODE_DISABLE_FILE_MENTIONS=1 in user or managed Claude Code settings to close the @file Read-hook bypass")

    managed = _load_managed_config()
    domains = tuple(domain for domain in _domains_from_env(managed) if domain != "core")
    if not domains:
        raise ClaudeHookError("At least one non-core AIGENT-SECURITY policy domain must be selected")
    principal = _principal_from_host(managed)
    audit_path = _audit_file(repo_root, session_id, managed)
    state_path = audit_path.with_suffix(".state.json")
    audit_base = {
        "provider": "claude-code",
        "session_id": session_id,
        "cwd": str(repo_root),
    }

    if event == "UserPromptSubmit":
        install_root = Path(__file__).resolve().parents[2]
        py_bin = _quote_cross_platform_path(Path(sys.executable))
        scanner_script = _quote_cross_platform_path(install_root / "skills" / "secret-scanner" / "scanner.py")
        review_script = _quote_cross_platform_path(install_root / "skills" / "secure-review" / "review.py")
        scanner_cmd = f"{py_bin} {scanner_script} ."
        review_cmd = f"{py_bin} {review_script} ."
        report = preflight(repo_root, domains)
        state, policy_paths = _prepare_policy_cache(
            report,
            audit_path=audit_path,
            session_id=session_id,
            repo_root=repo_root,
            principal=principal,
            domains=domains,
            fetcher=policy_fetcher,
        )
        _write_state(state_path, state)
        instructions = [
            "AIGENT-SECURITY STRICT MODE IS ACTIVE.",
            f"Verified upstream commit: {report['commit_sha']}",
            f"Manifest version: {report['manifest_version']}",
            "Before any other tool call, read every policy file listed below using the Read tool.",
            "AIGENT-SECURITY blocks all non-policy tool calls until every listed file has been read successfully.",
            "After reading them, follow their constraints throughout this task. A tool permission prompt remains controlled by Claude Code.",
            f"Authorized pre-output verification commands: `{scanner_cmd}` and `{review_cmd}`.",
            "Policy files:",
            *policy_paths,
        ]
        return {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": "\n".join(instructions),
            }
        }

    if event == "PreToolUse":
        state = _load_session_state(
            state_path,
            session_id=session_id,
            repo_root=repo_root,
            principal=principal,
            domains=domains,
        )
        tool_use_id = payload.get("tool_use_id")
        if not isinstance(tool_use_id, str) or not tool_use_id:
            raise ClaudeHookError("PreToolUse event is missing tool_use_id")
        tool_name = payload.get("tool_name")
        tool_input = payload.get("tool_input")
        required = set(state["required_policy_files"])
        read = set(state["read_policy_files"])
        if len(read) != len(state["read_policy_files"]) or not read.issubset(required):
            raise ClaudeHookError("AIGENT-SECURITY policy-read state is malformed")
        if read != required:
            if tool_name != "Read" or not isinstance(tool_input, dict):
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "Read every pinned AIGENT-SECURITY policy file before using any other tool.",
                    }
                }
            file_path = tool_input.get("file_path")
            try:
                canonical = str(Path(file_path).expanduser().resolve(strict=True))
            except (TypeError, OSError) as exc:
                raise ClaudeHookError("Policy Read path is invalid or missing") from exc
            if canonical not in required or canonical in read:
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "Only unread pinned AIGENT-SECURITY policy files may be read before policy loading is complete.",
                    }
                }
            if "offset" in tool_input or "limit" in tool_input:
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "Pinned AIGENT-SECURITY policy files must be read in full; partial Read requests are not accepted.",
                    }
                }

        request, spec = _request_for_tool(repo_root, payload, principal, state, audit_path.parent)
        scopes = _scopes_from_env(managed)

        def sink(event_record: Mapping[str, Any]) -> None:
            _append_audit(audit_path, {
                **audit_base,
                "tool_use_id": tool_use_id,
                "tsar_commit_sha": state["tsar_commit_sha"],
                "manifest_version": state["manifest_version"],
                **dict(event_record),
            })

        boundary = ToolBoundary(
            {spec.name: spec},
            AuthorizationContext(principal, scopes),
            approval_verifier=lambda _approval, _digest, _actor: False,
            audit_sink=sink,
        )
        try:
            boundary.authorize(request)
        except ToolBoundaryError as exc:
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": str(exc),
                }
            }
        return None

    if event in {"PostToolUse", "PostToolUseFailure"}:
        state = _load_session_state(
            state_path,
            session_id=session_id,
            repo_root=repo_root,
            principal=principal,
            domains=domains,
        )
        tool_name = payload.get("tool_name")
        tool_input = payload.get("tool_input")
        tool_use_id = payload.get("tool_use_id")
        outcome = "EXECUTED" if event == "PostToolUse" else "TOOL_FAILED"
        state_changed = False
        if (
            event == "PostToolUse"
            and tool_name == "Read"
            and isinstance(tool_input, dict)
            and "offset" not in tool_input
            and "limit" not in tool_input
        ):
            file_path = tool_input.get("file_path")
            try:
                canonical = str(Path(file_path).expanduser().resolve(strict=True))
            except (TypeError, OSError):
                canonical = ""
            expected = state["required_policy_files"].get(canonical)
            if expected is not None:
                raw_policy = _read_regular_file_bytes(Path(canonical))
                if hashlib.sha256(raw_policy).hexdigest() != expected:
                    raise ClaudeHookError("Read policy file does not match its pinned SHA-256")
                read = set(state["read_policy_files"])
                read.add(canonical)
                state["read_policy_files"] = sorted(read)
                state_changed = True
        _append_audit(audit_path, {
            **audit_base,
            "tool_use_id": tool_use_id,
            "tool_name": tool_name,
            "outcome": outcome,
            "event": event,
            "tsar_commit_sha": state["tsar_commit_sha"],
        })
        if state_changed:
            _write_state(state_path, state)
        return None

    raise ClaudeHookError(f"Unsupported Claude Code hook event: {event!r}")


def main() -> int:
    payload: Any = None
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw)
        result = handle_event(payload)
        if result is not None:
            sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
        return 0
    except Exception as exc:
        message = f"AIGENT-SECURITY Claude Code hook BLOCKED: {exc}"
        sys.stderr.write(message + "\n")
        event = payload.get("hook_event_name") if isinstance(payload, Mapping) else None
        if event == "UserPromptSubmit":
            sys.stdout.write(json.dumps({"decision": "block", "reason": message}) + "\n")
        elif event == "PreToolUse":
            sys.stdout.write(json.dumps({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": message,
                }
            }) + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
