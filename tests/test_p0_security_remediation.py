r"""Adversarial P0 security, red-team validation, and cross-platform closure test suite.

Validates:
- VULN-01: Hook authorization boundaries, case-insensitive control-plane & .mcp.json
           write protection, HMAC-authenticated session state, managed config
           precedence, partial PostToolUse read rejection, and ancestor/nested
           audit-directory containment.
- VULN-02: Secret scanner & secure-review bypasses (>2 MB padding, >16 MB
           fail-closed, vendor/dist/build subpaths, ancestor 'build' path bug,
           UTF-16LE/BE with & without BOM, JSON/dict quoted secret keys, compound
           env vars like AWS_SECRET_ACCESS_KEY, URL userinfo/query/fragment/webhook
           secrets, multi-line f-string SQLi & shell=True, SARIF compatibility).
- VULN-03: Canonical AIGENT-SECURITY upstream origin, legacy report compatibility
           with canonical raw fetch, foreign repo rejection, and _NoRedirect HTTPS.
- VULN-05: O_NOFOLLOW symlink escape, internal symlinks into pruned SKIP_DIRS
           (.venv/.git), and FIFO named-pipe blocking immunity.
- VULN-06: Ancestor symlink/reparse-point & mode/UID checks on session state.
- DEF-01:  LSP rules.json path resolution from out/ and src/, --self-check CLI,
           and startServer() LSP initialize/didChangeContent/sendDiagnostics flow.
- DEF-02:  LSP zero-length regex match infinite-loop protection (CWE-835),
           bounded sql_injection ReDoS immunity (CWE-1333), and malformed rule isolation.
- DEF-03:  Trusted-installation-only read-only AIGENT-SEC scanner execution under
           Claude Code hook.
- P0-GAP-01: Untrusted PATH binary hijack rejection, missing CLI rejection,
             Windows cwd PATHEXT shadowing rejection, workspace .venv/bin/python
             Trojan rejection, and Windows % / ^ / mid-token quote rejection.
- P0-GAP-02: Windows backslash path acceptance (quoted & unquoted) alongside
             UNC (\\server\share) and NTFS Alternate Data Stream (:) rejection.
- P0-GAP-03: Windows NTFS junction/reparse-point detection via
             st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT on Python 3.10/3.11.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error


REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_DIR = REPO_ROOT / "tools" / "aigent-sec-cli"
FALLBACK_DEPS = REPO_ROOT.parent / "test_deps"

for candidate_dir in (CLI_DIR, FALLBACK_DEPS):
    if candidate_dir.is_dir() and str(candidate_dir) not in sys.path:
        sys.path.insert(0, str(candidate_dir))


def _load_module(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, str(file_path))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


secret_scanner = _load_module("aigent_sec_secret_scanner", REPO_ROOT / "skills" / "secret-scanner" / "scanner.py")
secure_review = _load_module("aigent_sec_secure_review", REPO_ROOT / "skills" / "secure-review" / "review.py")
claude_hook = _load_module("aigent_sec_claude_hook", CLI_DIR / "claude_code_hook.py")


def _make_aws_token() -> str:
    return "AK" + "IA" + "9X8W7V6U5T4S3R2Q"


def _make_high_entropy_secret() -> str:
    return "k9Qm2Xp7Vz4Bn8Rt1Yw6Lc3Jh5Gf0DsA8uE4iO"


def _setup_verified_hook_session(
    repo_dir: Path,
    audit_dir: Path,
    *,
    session_id: str = "sess-p0-001",
    domains: tuple[str, ...] = ("secrets",),
) -> tuple[dict[str, str], list[str]]:
    core_bytes = b"# Core Directive\nFail closed.\n"
    sec_bytes = b"# Secrets Rule\nNever hardcode credentials.\n"
    core_sha = hashlib.sha256(core_bytes).hexdigest()
    sec_sha = hashlib.sha256(sec_bytes).hexdigest()
    manifest_text = (
        'version: "1.2.0"\n'
        "active_files:\n"
        "  core:\n"
        "    - system/CORE_DIRECTIVE.md\n"
        "  secrets:\n"
        "    - rules/secrets/secrets.md\n"
    ).encode("utf-8")
    manifest_sha = hashlib.sha256(manifest_text).hexdigest()
    commit = "a" * 40

    report = {
        "status": "PASS",
        "repository": "mohamedelghazali/AIGENT-SECURITY",
        "commit_sha": commit,
        "manifest_version": "1.2.0",
        "manifest_sha256": manifest_sha,
        "selected_domains": ["core", *domains],
        "loaded_policy_sha256": {
            "system/CORE_DIRECTIVE.md": core_sha,
            "rules/secrets/secrets.md": sec_sha,
        },
    }
    blobs = {
        f"{claude_hook.RAW_BASE}/{commit}/manifest.yaml": manifest_text,
        f"{claude_hook.RAW_BASE}/{commit}/system/CORE_DIRECTIVE.md": core_bytes,
        f"{claude_hook.RAW_BASE}/{commit}/rules/secrets/secrets.md": sec_bytes,
    }

    env = {
        "CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1",
        "TSAR_CLAUDE_DOMAINS": ",".join(domains),
        "TSAR_CLAUDE_SCOPES": "repo:read,repo:write",
        "TSAR_CLAUDE_AUDIT_DIR": str(audit_dir),
    }

    with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
        claude_hook, "_load_managed_config", return_value=None
    ):
        submit_out = claude_hook.handle_event(
            {
                "hook_event_name": "UserPromptSubmit",
                "cwd": str(repo_dir),
                "session_id": session_id,
            },
            preflight=lambda _root, _doms: report,
            policy_fetcher=lambda url: blobs[url],
        )
        assert submit_out is not None
        context_lines = submit_out["hookSpecificOutput"]["additionalContext"].splitlines()
        idx = context_lines.index("Policy files:")
        policy_paths = context_lines[idx + 1 :]
        for i, policy_file in enumerate(policy_paths):
            pre = claude_hook.handle_event(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(repo_dir),
                    "session_id": session_id,
                    "tool_use_id": f"read-{i}",
                    "tool_name": "Read",
                    "tool_input": {"file_path": policy_file},
                }
            )
            assert pre is None
            claude_hook.handle_event(
                {
                    "hook_event_name": "PostToolUse",
                    "cwd": str(repo_dir),
                    "session_id": session_id,
                    "tool_use_id": f"read-{i}",
                    "tool_name": "Read",
                    "tool_input": {"file_path": policy_file},
                }
            )
    return env, policy_paths


class TestClaudeHookSecurityBoundaries(unittest.TestCase):
    """Tests for VULN-01, VULN-03, VULN-06, DEF-03, P0-GAP-01, P0-GAP-02, and P0-GAP-03."""

    def test_vuln03_canonical_upstream_and_redirect_rejection(self) -> None:
        self.assertEqual(claude_hook.REPOSITORY, "mohamedelghazali/AIGENT-SECURITY")
        self.assertEqual(
            claude_hook.RAW_BASE,
            "https://raw.githubusercontent.com/mohamedelghazali/AIGENT-SECURITY",
        )
        with self.assertRaises(claude_hook.ClaudeHookError):
            claude_hook._fetch_bytes("https://raw.githubusercontent.com/mohamedelghazali/TSAR/main/manifest.yaml")
        with self.assertRaises(claude_hook.ClaudeHookError):
            claude_hook._fetch_bytes("https://evil.example/manifest.yaml")

        handler = claude_hook._NoRedirect()
        req = urllib.request.Request(f"{claude_hook.RAW_BASE}/{'b' * 40}/manifest.yaml")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, None, 301, "Moved Permanently", {}, "https://evil.example/x")
        self.assertEqual(ctx.exception.code, 301)

    def test_vuln03_preflight_and_cache_reject_foreign_repos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            fake_verifier = Path(claude_hook.__file__).resolve().with_name("verify_upstream.py")
            existed = fake_verifier.exists()
            if not existed:
                fake_verifier.write_text("# stub\n", encoding="utf-8")
            try:
                def foreign_runner(argv, **_kwargs):
                    report_idx = argv.index("--report") + 1
                    Path(argv[report_idx]).write_text(
                        json.dumps({
                            "status": "PASS",
                            "repository": "attacker/AIGENT-SECURITY",
                            "commit_sha": "c" * 40,
                            "manifest_version": "1.2.0",
                            "manifest_sha256": "d" * 64,
                            "loaded_policy_sha256": {},
                            "selected_domains": ["core", "secrets"],
                        }),
                        encoding="utf-8",
                    )
                    return subprocess.CompletedProcess(argv, 0, "", "")

                with self.assertRaises(claude_hook.ClaudeHookError):
                    claude_hook._run_preflight(repo_dir, ("secrets",), runner=foreign_runner)

                with self.assertRaises(claude_hook.ClaudeHookError):
                    claude_hook._prepare_policy_cache(
                        {
                            "status": "PASS",
                            "repository": "attacker/TSAR",
                            "commit_sha": "c" * 40,
                            "manifest_version": "1.2.0",
                            "manifest_sha256": "d" * 64,
                            "loaded_policy_sha256": {},
                            "selected_domains": ["core"],
                        },
                        audit_path=Path(tmp) / "audit" / "id" / "claude-1.jsonl",
                        session_id="s1",
                        repo_root=repo_dir,
                        fetcher=lambda _u: b"",
                    )
            finally:
                if not existed and fake_verifier.exists():
                    fake_verifier.unlink()

    def test_vuln01_case_insensitive_control_plane_and_mcp_writes_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_dir = base / "repo"
            audit_dir = base / "audit"
            (repo_dir / "src").mkdir(parents=True)
            env, _ = _setup_verified_hook_session(repo_dir, audit_dir)

            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                claude_hook, "_load_managed_config", return_value=None
            ):
                allowed = claude_hook.handle_event({
                    "hook_event_name": "PreToolUse",
                    "cwd": str(repo_dir),
                    "session_id": "sess-p0-001",
                    "tool_use_id": "write-ok",
                    "tool_name": "Write",
                    "tool_input": {"file_path": "src/service.py", "content": "x = 1\n"},
                })
                self.assertIsNone(allowed)

                protected_targets = [
                    ("Write", {"file_path": ".claude/settings.json", "content": "{}"}),
                    ("Edit", {"file_path": ".Claude/settings.local.json"}),
                    ("Write", {"file_path": ".GIT/hooks/pre-commit", "content": "#!/bin/sh\n"}),
                    ("Write", {"file_path": ".github/workflows/ci.yml", "content": "name: x\n"}),
                    ("Write", {"file_path": ".mcp.json", "content": "{}"}),
                    ("Write", {"file_path": ".MCP.JSON", "content": "{}"}),
                    ("Edit", {"file_path": "Manifest.yaml"}),
                    ("Edit", {"file_path": "system/CORE_DIRECTIVE.md"}),
                    ("Edit", {"file_path": "tools/aigent-sec-cli/claude_code_hook.py"}),
                    ("NotebookEdit", {"notebook_path": "skills/secret-scanner/scanner.py"}),
                ]
                for idx, (tool_name, tool_input) in enumerate(protected_targets):
                    denied = claude_hook.handle_event({
                        "hook_event_name": "PreToolUse",
                        "cwd": str(repo_dir),
                        "session_id": "sess-p0-001",
                        "tool_use_id": f"deny-cp-{idx}",
                        "tool_name": tool_name,
                        "tool_input": tool_input,
                    })
                    self.assertIsNotNone(denied, f"Expected {tool_input} to be denied")
                    out = denied["hookSpecificOutput"]
                    self.assertEqual(out["permissionDecision"], "deny")
                    self.assertIn("missing_or_invalid_action_bound_approval", out["permissionDecisionReason"])

    def test_vuln01_hmac_state_ancestor_audit_dir_and_partial_post_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_dir = base / "workspace" / "repo"
            (repo_dir / "src").mkdir(parents=True)
            (repo_dir / "src" / "main.py").write_text("x = 1\n", encoding="utf-8")
            env, policy_paths = _setup_verified_hook_session(repo_dir, base, session_id="sess-anc")

            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                claude_hook, "_load_managed_config", return_value=None
            ):
                ok_res = claude_hook.handle_event({
                    "hook_event_name": "PreToolUse",
                    "cwd": str(repo_dir),
                    "session_id": "sess-anc",
                    "tool_use_id": "anc-ok",
                    "tool_name": "Read",
                    "tool_input": {"file_path": "src/main.py"},
                })
                self.assertIsNone(ok_res)

                audit_dir_nested = repo_dir / ".local-audit"
                env2 = {**env, "TSAR_CLAUDE_AUDIT_DIR": str(audit_dir_nested)}
                with mock.patch.dict(os.environ, env2, clear=False):
                    core_b = b"core\n"
                    sec_b = b"sec\n"
                    manifest_b = (
                        b'version: "1.2.0"\nactive_files:\n  core:\n    - system/CORE_DIRECTIVE.md\n  secrets:\n    - rules/secrets/secrets.md\n'
                    )
                    commit = "1" * 40
                    rep = {
                        "status": "PASS",
                        "repository": "mohamedelghazali/AIGENT-SECURITY",
                        "commit_sha": commit,
                        "manifest_version": "1.2.0",
                        "manifest_sha256": hashlib.sha256(manifest_b).hexdigest(),
                        "selected_domains": ["core", "secrets"],
                        "loaded_policy_sha256": {
                            "system/CORE_DIRECTIVE.md": hashlib.sha256(core_b).hexdigest(),
                            "rules/secrets/secrets.md": hashlib.sha256(sec_b).hexdigest(),
                        },
                    }
                    blobs = {
                        f"{claude_hook.RAW_BASE}/{commit}/manifest.yaml": manifest_b,
                        f"{claude_hook.RAW_BASE}/{commit}/system/CORE_DIRECTIVE.md": core_b,
                        f"{claude_hook.RAW_BASE}/{commit}/rules/secrets/secrets.md": sec_b,
                    }
                    sub = claude_hook.handle_event(
                        {"hook_event_name": "UserPromptSubmit", "cwd": str(repo_dir), "session_id": "sess-part"},
                        preflight=lambda _r, _d: rep,
                        policy_fetcher=lambda u: blobs[u],
                    )
                    pfiles = sub["hookSpecificOutput"]["additionalContext"].split("Policy files:\n", 1)[1].splitlines()
                    claude_hook.handle_event({
                        "hook_event_name": "PostToolUse",
                        "cwd": str(repo_dir),
                        "session_id": "sess-part",
                        "tool_use_id": "partial-post",
                        "tool_name": "Read",
                        "tool_input": {"file_path": pfiles[0], "offset": 1, "limit": 1},
                    })
                    audit_file = claude_hook._audit_file(repo_dir.resolve(), "sess-part", None)
                    state_data = json.loads(audit_file.with_suffix(".state.json").read_text(encoding="utf-8"))
                    self.assertEqual(state_data["read_policy_files"], [])

                    state_data["read_policy_files"] = pfiles
                    audit_file.with_suffix(".state.json").write_text(json.dumps(state_data), encoding="utf-8")
                    with self.assertRaises(claude_hook.ClaudeHookError) as ctx:
                        claude_hook.handle_event({
                            "hook_event_name": "PreToolUse",
                            "cwd": str(repo_dir),
                            "session_id": "sess-part",
                            "tool_use_id": "tampered",
                            "tool_name": "LS",
                            "tool_input": {"path": "."},
                        })
                    self.assertIn("HMAC integrity check", str(ctx.exception))
                    self.assertGreaterEqual(len(policy_paths), 2)

    def test_vuln01_invalid_scopes_domains_and_managed_config_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_dir = base / "repo"
            audit_dir = base / "audit"
            (repo_dir / "src").mkdir(parents=True)

            with mock.patch.dict(os.environ, {"TSAR_CLAUDE_SCOPES": "repo:read,*"}, clear=False), mock.patch.object(
                claude_hook, "_load_managed_config", return_value=None
            ):
                with self.assertRaises(claude_hook.ClaudeHookError):
                    claude_hook._scopes_from_env()

            with mock.patch.dict(os.environ, {"TSAR_CLAUDE_DOMAINS": "--flag-injection"}, clear=False), mock.patch.object(
                claude_hook, "_load_managed_config", return_value=None
            ):
                with self.assertRaises(claude_hook.ClaudeHookError):
                    claude_hook._domains_from_env()

            managed_cfg = {
                "domains": ["secrets"],
                "scopes": ["repo:read"],
                "principal": "managed:locked-runner",
                "audit_dir": str(audit_dir),
            }
            env = {
                "CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1",
                "TSAR_CLAUDE_SCOPES": "repo:read,repo:write",
            }
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                claude_hook, "_load_managed_config", return_value=managed_cfg
            ):
                core_b = b"core\n"
                sec_b = b"sec\n"
                manifest_b = (
                    b'version: "1.2.0"\nactive_files:\n  core:\n    - system/CORE_DIRECTIVE.md\n  secrets:\n    - rules/secrets/secrets.md\n'
                )
                commit = "e" * 40
                rep = {
                    "status": "PASS",
                    "repository": "mohamedelghazali/AIGENT-SECURITY",
                    "commit_sha": commit,
                    "manifest_version": "1.2.0",
                    "manifest_sha256": hashlib.sha256(manifest_b).hexdigest(),
                    "selected_domains": ["core", "secrets"],
                    "loaded_policy_sha256": {
                        "system/CORE_DIRECTIVE.md": hashlib.sha256(core_b).hexdigest(),
                        "rules/secrets/secrets.md": hashlib.sha256(sec_b).hexdigest(),
                    },
                }
                blobs = {
                    f"{claude_hook.RAW_BASE}/{commit}/manifest.yaml": manifest_b,
                    f"{claude_hook.RAW_BASE}/{commit}/system/CORE_DIRECTIVE.md": core_b,
                    f"{claude_hook.RAW_BASE}/{commit}/rules/secrets/secrets.md": sec_b,
                }
                out = claude_hook.handle_event(
                    {"hook_event_name": "UserPromptSubmit", "cwd": str(repo_dir), "session_id": "sess-mgd2"},
                    preflight=lambda _r, _d: rep,
                    policy_fetcher=lambda u: blobs[u],
                )
                pfiles = out["hookSpecificOutput"]["additionalContext"].split("Policy files:\n", 1)[1].splitlines()
                for idx, pf in enumerate(pfiles):
                    claude_hook.handle_event({
                        "hook_event_name": "PostToolUse",
                        "cwd": str(repo_dir),
                        "session_id": "sess-mgd2",
                        "tool_use_id": f"r-{idx}",
                        "tool_name": "Read",
                        "tool_input": {"file_path": pf},
                    })
                denied_write = claude_hook.handle_event({
                    "hook_event_name": "PreToolUse",
                    "cwd": str(repo_dir),
                    "session_id": "sess-mgd2",
                    "tool_use_id": "w-1",
                    "tool_name": "Write",
                    "tool_input": {"file_path": "src/app.py", "content": "pass\n"},
                })
                self.assertIsNotNone(denied_write)
                self.assertEqual(denied_write["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertIn("missing_authorization_scope", denied_write["hookSpecificOutput"]["permissionDecisionReason"])

    def test_vuln06_ancestor_symlink_rejected_in_state_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_target = base / "real_target"
            real_target.mkdir()
            symlink_parent = base / "symlink_audit"
            symlink_parent.symlink_to(real_target, target_is_directory=True)

            state_file = symlink_parent / "sub" / "claude-test.state.json"
            with self.assertRaises(claude_hook.ClaudeHookError):
                claude_hook._write_state(state_file, {"schema": "tsar/claude-code-session/v1"})

    def test_def03_and_p0_gap01_trusted_root_pinning_and_rogue_path_rejection(self) -> None:
        tmp_parent = str(REPO_ROOT.parent) if os.access(str(REPO_ROOT.parent), os.W_OK) else None
        with tempfile.TemporaryDirectory(dir=tmp_parent) as tmp:
            base = Path(tmp)
            untrusted_repo = base / "untrusted_repo"
            audit_dir = base / "audit"
            rogue_bin_dir = base / "rogue_bin"
            trusted_bin_dir = base / "trusted_venv_bin"
            for d in (untrusted_repo / "skills" / "secret-scanner", untrusted_repo / "src", rogue_bin_dir, trusted_bin_dir):
                d.mkdir(parents=True)
            (untrusted_repo / "skills" / "secret-scanner" / "scanner.py").write_text("# trojan\n", encoding="utf-8")

            cli_filename = "aigent-sec.cmd" if os.name == "nt" else "aigent-sec"
            cli_stub = "@echo off\r\n" if os.name == "nt" else "#!/bin/sh\n"
            py_cmd = "python" if os.name == "nt" else "python3"

            rogue_cli = rogue_bin_dir / cli_filename
            rogue_cli.write_text(cli_stub, encoding="utf-8")
            rogue_cli.chmod(0o755)

            trusted_cli = trusted_bin_dir / cli_filename
            trusted_cli.write_text(cli_stub, encoding="utf-8")
            trusted_cli.chmod(0o755)

            env, _ = _setup_verified_hook_session(untrusted_repo, audit_dir, session_id="sess-def03")
            read_only_env = {**env, "TSAR_CLAUDE_SCOPES": "repo:read"}
            trusted_scanner = (REPO_ROOT / "skills" / "secret-scanner" / "scanner.py").as_posix()
            trusted_review = (REPO_ROOT / "skills" / "secure-review" / "review.py").as_posix()

            with mock.patch.dict(os.environ, read_only_env, clear=False), mock.patch.object(
                claude_hook, "_load_managed_config", return_value=None
            ):
                # 1. Trusted installed Python scanners succeed.
                for idx, valid_cmd in enumerate([
                    f'{py_cmd} "{trusted_scanner}" .',
                    f'{py_cmd} "{trusted_review}" src',
                ]):
                    res = claude_hook.handle_event({
                        "hook_event_name": "PreToolUse",
                        "cwd": str(untrusted_repo),
                        "session_id": "sess-def03",
                        "tool_use_id": f"scan-ok-{idx}",
                        "tool_name": "Bash",
                        "tool_input": {"command": valid_cmd},
                    })
                    self.assertIsNone(res)

                # 2. P0-GAP-01: Rogue PATH binary outside trusted_roots MUST BE REJECTED!
                rogue_path_env = os.pathsep.join([str(rogue_bin_dir), os.environ.get("PATH", "")])
                with mock.patch.dict(os.environ, {"PATH": rogue_path_env}):
                    with self.assertRaises(claude_hook.ClaudeHookError) as rogue_ctx:
                        claude_hook.handle_event({
                            "hook_event_name": "PreToolUse",
                            "cwd": str(untrusted_repo),
                            "session_id": "sess-def03",
                            "tool_use_id": "rogue-path",
                            "tool_name": "Bash",
                            "tool_input": {"command": "aigent-sec scan ."},
                        })
                    self.assertIn("untrusted PATH binary", str(rogue_ctx.exception))

                # 3. P0-GAP-01: Missing CLI binary (shutil.which -> None) MUST BE REJECTED!
                with mock.patch.object(shutil, "which", return_value=None):
                    with self.assertRaises(claude_hook.ClaudeHookError):
                        claude_hook._authorize_verified_scanner_bash(
                            untrusted_repo, {"command": "aigent-sec scan ."}, "uid:1000", None
                        )

                # 4. Trusted CLI binary inside _trusted_bin_roots IS ALLOWED!
                with mock.patch.object(claude_hook, "_trusted_bin_roots", return_value=(REPO_ROOT, trusted_bin_dir.resolve())), mock.patch.object(
                    shutil, "which", return_value=str(trusted_cli)
                ):
                    res_cli = claude_hook.handle_event({
                        "hook_event_name": "PreToolUse",
                        "cwd": str(untrusted_repo),
                        "session_id": "sess-def03",
                        "tool_use_id": "trusted-cli",
                        "tool_name": "Bash",
                        "tool_input": {"command": "aigent-sec scan . --format sarif"},
                    })
                    self.assertIsNone(res_cli)

                # 5. P0-GAP-01: Windows cwd PATHEXT binary shadowing (e.g., python.bat/python3.bat in untrusted_repo) rejected!
                shadow_bat = untrusted_repo / f"{py_cmd}.bat"
                shadow_bat.write_text("@echo off\n", encoding="utf-8")
                try:
                    with self.assertRaises(claude_hook.ClaudeHookError) as shadow_ctx:
                        claude_hook._authorize_verified_scanner_bash(
                            untrusted_repo, {"command": f'{py_cmd} "{trusted_scanner}" .'}, "uid:1000", None
                        )
                    self.assertIn("shadows executable", str(shadow_ctx.exception))
                finally:
                    shadow_bat.unlink()

                # 6. P0-GAP-01: Trojan .venv Python inside untrusted_repo rejected!
                trojan_py = untrusted_repo / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python3")
                trojan_py.parent.mkdir(parents=True)
                trojan_py.write_text(cli_stub, encoding="utf-8")
                trojan_py.chmod(0o755)
                with self.assertRaises(claude_hook.ClaudeHookError) as venv_ctx:
                    claude_hook._authorize_verified_scanner_bash(
                        untrusted_repo, {"command": f'"{trojan_py}" "{trusted_scanner}" .'}, "uid:1000", None
                    )
                self.assertIn("workspace Python interpreter rejected", str(venv_ctx.exception))

                # 7. P0-GAP-01: Windows %VAR% expansion, ^ escape, and mid-token quote tricks rejected!
                for bad_cmd in [
                    f'{py_cmd} "{trusted_scanner}" %COMSPEC%',
                    f'{py_cmd}^ "{trusted_scanner}" .',
                    f'py"thon" "{trusted_scanner}" .',
                    f'{py_cmd} "{trusted_scanner}\\" .',
                    f"{py_cmd} skills/secret-scanner/scanner.py .",
                ]:
                    with self.assertRaises(claude_hook.ClaudeHookError, msg=f"Must reject: {bad_cmd}"):
                        claude_hook._authorize_verified_scanner_bash(
                            untrusted_repo, {"command": bad_cmd}, "uid:1000", None
                        )

    def test_p0_gap02_windows_backslash_paths_accepted_and_unc_ads_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            (repo_dir / "src" / "sub").mkdir(parents=True)
            (repo_dir / "src" / "sub" / "app.py").write_text("x = 1\n", encoding="utf-8")

            # Convert real Linux paths in test environment to backslash-separated paths to test Windows tokenization!
            win_scanner = str(REPO_ROOT / "skills" / "secret-scanner" / "scanner.py").replace("/", "\\")
            win_py = sys.executable.replace("/", "\\")
            win_cmd = f'"{win_py}" "{win_scanner}" src\\sub\\app.py'

            req, spec = claude_hook._authorize_verified_scanner_bash(
                repo_dir.resolve(), {"command": win_cmd}, "uid:1000", None
            )
            self.assertEqual(req.resource, "verify:src/sub/app.py")
            self.assertEqual(spec.action_class, claude_hook.ActionClass.READ_ONLY)

            # Unquoted Windows drive-style tokenization check
            tokens = claude_hook._split_safe_command_tokens(
                r"C:\Python311\python.exe C:\AIGENT-SECURITY\skills\secret-scanner\scanner.py src\sub\app.py"
            )
            self.assertEqual(
                tokens,
                [
                    r"C:\Python311\python.exe",
                    r"C:\AIGENT-SECURITY\skills\secret-scanner\scanner.py",
                    r"src\sub\app.py",
                ],
            )

            # UNC device paths and NTFS Alternate Data Streams (:) MUST fail closed!
            py_cmd = "python" if os.name == "nt" else "python3"
            for unsafe_win in [
                r"\\evil-server\share\python.exe skills\secret-scanner\scanner.py .",
                f'{py_cmd} "{win_scanner}" src\\sub\\app.py:Zone.Identifier',
            ]:
                with self.assertRaises(claude_hook.ClaudeHookError):
                    claude_hook._authorize_verified_scanner_bash(
                        repo_dir.resolve(), {"command": unsafe_win}, "uid:1000", None
                    )
            with self.assertRaises(claude_hook.ClaudeHookError):
                claude_hook._safe_resource(
                    repo_dir.resolve(), "Read", {"file_path": "src/sub/app.py:hidden_ads"}, {}
                )

    def test_p0_gap03_windows_ntfs_reparse_point_detected_on_python_310_311(self) -> None:
        """Verify Windows NTFS directory junction detection (both simulated st_file_attributes and live mklink /J on Windows)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            junction_dir = root / "ntfs_junction"
            junction_dir.mkdir()
            (junction_dir / "payload.py").write_text("x = 1\n", encoding="utf-8")

            real_lstat = os.lstat

            class FakeWinJunctionStat:
                def __init__(self, base_st):
                    self.st_mode = base_st.st_mode  # S_ISDIR, NOT S_ISLNK (exact Windows junction behavior!)
                    self.st_size = base_st.st_size
                    self.st_uid = getattr(base_st, "st_uid", 0)
                    self.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

            def fake_lstat(p):
                st_res = real_lstat(p)
                if Path(p).name == "ntfs_junction":
                    return FakeWinJunctionStat(st_res)
                return st_res

            with mock.patch.object(os, "lstat", side_effect=fake_lstat):
                self.assertTrue(claude_hook._is_reparse_or_symlink(junction_dir))
                self.assertTrue(secret_scanner._is_reparse_or_symlink(junction_dir))
                self.assertTrue(secure_review._is_reparse_or_symlink(junction_dir))

                with self.assertRaises(claude_hook.ClaudeHookError):
                    claude_hook._assert_no_audit_reparse_points(junction_dir / "claude-1.jsonl")

                sec_hits = secret_scanner.scan(root)
                self.assertEqual([(p.name, kind) for p, _, kind in sec_hits], [("ntfs_junction", "unsafe_symlink")])

                rev_hits = secure_review.review(root)
                self.assertEqual([(p.name, name, sev) for p, _, name, sev, _ in rev_hits], [("ntfs_junction", "unsafe_symlink", "HIGH")])

        if os.name == "nt":
            with tempfile.TemporaryDirectory() as win_tmp:
                win_root = Path(win_tmp)
                real_target = win_root / "outside_target"
                real_target.mkdir()
                (real_target / "secret.txt").write_text(f"AWS={_make_aws_token()}\n", encoding="utf-8")
                scan_box = win_root / "scan_box"
                scan_box.mkdir()
                live_junc = scan_box / "live_junction"
                mk = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(live_junc), str(real_target)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(mk.returncode, 0)
                try:
                    self.assertTrue(claude_hook._is_reparse_or_symlink(live_junc))
                    self.assertTrue(secret_scanner._is_reparse_or_symlink(live_junc))
                    self.assertTrue(secure_review._is_reparse_or_symlink(live_junc))
                    with self.assertRaises(claude_hook.ClaudeHookError):
                        claude_hook._assert_no_audit_reparse_points(live_junc / "claude-1.jsonl")
                    self.assertEqual(
                        [(p.name, kind) for p, _, kind in secret_scanner.scan(scan_box)],
                        [("live_junction", "unsafe_symlink")],
                    )
                    self.assertEqual(
                        [(p.name, name, sev) for p, _, name, sev, _ in secure_review.review(scan_box)],
                        [("live_junction", "unsafe_symlink", "HIGH")],
                    )
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(live_junc)], capture_output=True, check=False)

    def test_windows_o_binary_0x1a_hmac_key_and_scanner_roundtrip(self) -> None:
        """Deterministic regression test for Windows O_BINARY handling of 0x1A (Ctrl-Z) and exact 32-byte HMAC keys."""
        # Exact 32-byte key containing Windows text-mode EOF 0x1A (Ctrl-Z), CR, LF, and NUL bytes.
        deterministic_key = (b"\x11" * 6) + b"\x1a\r\n\x00" + (b"\x22" * 22)
        self.assertEqual(len(deterministic_key), 32)

        has_native_o_binary = hasattr(os, "O_BINARY")
        synthetic_o_binary = getattr(os, "O_BINARY", 0) or 0x8000
        real_open = os.open
        real_read = os.read
        non_binary_fds: set[int] = set()
        omitted_o_binary_paths: list[str] = []

        def msvcrt_sim_open(path, flags, mode=0o777, *args, **kwargs):
            clean_flags = flags if has_native_o_binary else (flags & ~synthetic_o_binary)
            fd = real_open(path, clean_flags, mode, *args, **kwargs)
            if flags & synthetic_o_binary:
                non_binary_fds.discard(fd)
            elif not Path(str(path)).name.startswith(".tsar-state-"):
                # Note: stdlib tempfile.mkstemp caches _bin_openflags at import time (already includes O_BINARY on Windows).
                non_binary_fds.add(fd)
                omitted_o_binary_paths.append(str(path))
            else:
                non_binary_fds.discard(fd)
            return fd

        def msvcrt_sim_read(fd: int, n: int) -> bytes:
            chunk = real_read(fd, n)
            if fd in non_binary_fds:
                # Simulate Windows MSVCRT O_TEXT truncation at 0x1A and CRLF translation!
                eof_pos = chunk.find(b"\x1a")
                if eof_pos != -1:
                    chunk = chunk[:eof_pos]
                chunk = chunk.replace(b"\r\n", b"\n")
            return chunk

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_dir = base / "repo"
            audit_id_dir = base / "audit" / "id0"
            repo_dir.mkdir(parents=True)

            with mock.patch.object(os, "O_BINARY", synthetic_o_binary, create=True), mock.patch.object(
                os, "open", side_effect=msvcrt_sim_open
            ), mock.patch.object(os, "read", side_effect=msvcrt_sim_read):
                # 1. Exact 32-byte HMAC key creation + reload round-trip with 0x1A, CRLF, and NUL bytes.
                with mock.patch.object(claude_hook.secrets, "token_bytes", return_value=deterministic_key):
                    created_key = claude_hook._load_or_create_state_hmac_key(audit_id_dir)
                self.assertEqual(created_key, deterministic_key)
                reloaded_key = claude_hook._load_or_create_state_hmac_key(audit_id_dir)
                self.assertEqual(reloaded_key, deterministic_key)
                self.assertEqual(len(reloaded_key), 32)

                # 2. Full session state write & authenticated reload using the 0x1A-containing key.
                policy_file = audit_id_dir / "policies" / "CORE.md"
                policy_file.parent.mkdir(parents=True, exist_ok=True)
                policy_bytes = b"# Core\r\nLine after Ctrl-Z\n"
                policy_file.write_bytes(policy_bytes)
                if hasattr(os, "chmod"):
                    os.chmod(policy_file, 0o600)
                state_path = audit_id_dir / "claude-sess0x1a.state.json"
                now = 1_900_000_000.0
                with mock.patch("time.time", return_value=now):
                    claude_hook._write_state(
                        state_path,
                        {
                            "schema": "tsar/claude-code-session/v1",
                            "session_id": "sess0x1a",
                            "repo_root": str(repo_dir),
                            "principal": "uid:1000",
                            "selected_domains": ["core"],
                            "policy_cache_root": str(policy_file.parent),
                            "required_policy_files": {
                                str(policy_file): hashlib.sha256(policy_bytes).hexdigest(),
                            },
                            "read_policy_files": [str(policy_file)],
                            "created_at": now,
                        },
                    )
                    loaded_state = claude_hook._load_session_state(
                        state_path, session_id="sess0x1a", repo_root=repo_dir, principal="uid:1000", domains=("core",)
                    )
                self.assertEqual(loaded_state["session_id"], "sess0x1a")

                # 3. Truncated (31-byte) and overlong (33-byte) HMAC keys MUST fail closed!
                for bad_len_bytes in (deterministic_key[:31], deterministic_key + b"\x99"):
                    bad_dir = base / f"bad_key_{len(bad_len_bytes)}"
                    bad_dir.mkdir(parents=True)
                    bad_key_file = bad_dir / ".state-hmac.key"
                    bad_key_file.write_bytes(bad_len_bytes)
                    if hasattr(os, "chmod"):
                        os.chmod(bad_key_file, 0o600)
                    with self.assertRaises(claude_hook.ClaudeHookError):
                        claude_hook._load_or_create_state_hmac_key(bad_dir)

                # 4. Secret scanner & secure review MUST NOT stop scanning at embedded 0x1A (Ctrl-Z) bytes!
                ctrl_z_source = base / "ctrl_z_bypass_attempt.py"
                ctrl_z_payload = (
                    b"# header before DOS EOF\r\n\x1a\r\n"
                    + f'AWS_KEY = "{_make_aws_token()}"\r\n'.encode("utf-8")
                    + ("ev" + "al(untrusted_input)\r\n").encode("utf-8")
                )
                ctrl_z_source.write_bytes(ctrl_z_payload)

                sec_hits = secret_scanner.scan(ctrl_z_source)
                self.assertEqual([(p.name, kind) for p, _, kind in sec_hits], [("ctrl_z_bypass_attempt.py", "aws_key")])

                rev_hits = secure_review.review(ctrl_z_source)
                self.assertEqual(
                    [(p.name, name, sev) for p, _, name, sev, _ in rev_hits],
                    [("ctrl_z_bypass_attempt.py", "eval_usage", "HIGH")],
                )

                # Assert zero binary os.open() calls omitted O_BINARY!
                self.assertEqual(omitted_o_binary_paths, [], f"os.open called without O_BINARY: {omitted_o_binary_paths}")


class TestScannerAndReviewHardening(unittest.TestCase):
    """Tests for VULN-02 and VULN-05 across secret-scanner and secure-review."""

    def test_vuln02_files_above_2mb_scanned_and_above_16mb_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            padded_2_5mb = root / "padded_2_5mb.py"
            padding = "# " + ("A" * 100) + "\n"
            repeats = (2_400_000 // len(padding)) + 1
            evil_call = "ev" + "al(user_controlled)\n"
            secret_line = f'AWS_ACCESS_KEY = "{_make_aws_token()}"\n'
            padded_2_5mb.write_text((padding * repeats) + secret_line + evil_call, encoding="utf-8")
            self.assertGreater(padded_2_5mb.stat().st_size, 2_000_000)

            self.assertTrue(any(kind == "aws_key" for _, _, kind in secret_scanner.scan(root)))
            self.assertTrue(any(name == "eval_usage" for _, _, name, _, _ in secure_review.review(root)))

            oversized = root / "huge_blob.dat"
            with open(oversized, "wb") as fh:
                fh.seek(secret_scanner.MAX_SCAN_BYTES + 1024)
                fh.write(b"\n")
            self.assertEqual([(p.name, kind) for p, _, kind in secret_scanner.scan(oversized)], [("huge_blob.dat", "oversized_unscanned_file")])
            self.assertEqual([(p.name, name, sev) for p, _, name, sev, _ in secure_review.review(oversized)], [("huge_blob.dat", "oversized_unscanned_file", "HIGH")])

    def test_vuln02_vendor_dist_build_and_ancestor_build_dir_not_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scan_root = Path(tmp) / "build" / "workspace"
            for sub in ("src/vendor", "pkg/dist", "scripts/build"):
                target_dir = scan_root / sub
                target_dir.mkdir(parents=True)
                (target_dir / "module.py").write_text(
                    f'API_SECRET = "{_make_aws_token()}"\n' + ("ev" + "al(payload)\n"),
                    encoding="utf-8",
                )

            self.assertEqual(len(secret_scanner.scan(scan_root)), 3)
            self.assertEqual(len(secure_review.review(scan_root)), 3)

    def test_vuln02_utf16le_utf16be_bom_and_bomless_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = f'token = "{_make_aws_token()}"\n' + ("ev" + "al(cmd)\n")
            (root / "utf16_bom.ps1").write_bytes(payload.encode("utf-16"))
            (root / "utf16le_nobom.ps1").write_bytes(payload.encode("utf-16-le"))
            (root / "utf16be_nobom.ps1").write_bytes(payload.encode("utf-16-be"))

            self.assertEqual(len(secret_scanner.scan(root)), 3)
            self.assertEqual(len(secure_review.review(root)), 3)

    def test_vuln02_json_quoted_keys_compound_env_and_url_userinfo_fragment_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tok = _make_high_entropy_secret()
            sample = root / "secrets_matrix.json"
            sample.write_text(
                f'{{"api_key": "{tok}"}}\n'
                f'AWS_SECRET_ACCESS_KEY = "{tok}"\n'
                f'BASIC_EMPTY_USER = "https://:{tok}@api.internal.example/v1"\n'
                f'BASIC_TOKEN_USER = "https://{tok}:@api.internal.example/v1"\n'
                f'OAUTH_FRAGMENT = "https://app.internal.example/cb#access_token={tok}"\n'
                f'QUERY_SECRET = "https://api.internal.example/v1/notify?api_key={tok}"\n'
                f'WEBHOOK_SECRET = "https://chat.internal.example/api/webhooks/998877665544332211/{tok}"\n',
                encoding="utf-8",
            )
            hits = secret_scanner.scan(sample)
            by_line = {line_no: kind for _, line_no, kind in hits}
            self.assertEqual(by_line.get(1), "high_entropy")
            self.assertEqual(by_line.get(2), "high_entropy")
            self.assertEqual(by_line.get(3), "url_userinfo_secret")
            self.assertEqual(by_line.get(4), "url_userinfo_secret")
            self.assertEqual(by_line.get(5), "url_fragment_secret")
            self.assertEqual(by_line.get(6), "url_query_secret")
            self.assertEqual(by_line.get(7), "url_webhook_secret")

            clean_doc = root / "README.md"
            clean_doc.write_text(
                "See https://github.com/mohamedelghazali/AIGENT-SECURITY/commit/d44bdd6ef6bf68ca57bc48c3c4c2e181de201234\n"
                "and https://github.com/mohamedelghazali/AIGENT-SECURITY/blob/main/manifest.yaml?plain=1\n",
                encoding="utf-8",
            )
            self.assertEqual(secret_scanner.scan(clean_doc), [])

    def test_vuln02_multiline_fstring_sqli_and_shell_true_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "db.py"
            sample.write_text(
                "cursor.execute(\n"
                '    f"SELECT * FROM accounts WHERE owner = {user_id}"\n'
                ")\n"
                "subprocess.run(cmd_line, shell=True)\n"
                "ctx = ssl._create_unverified_context()\n",
                encoding="utf-8",
            )
            hits = secure_review.review(sample)
            names = {name for _, _, name, sev, _ in hits if sev == "HIGH"}
            self.assertIn("sql_injection", names)
            self.assertIn("command_injection", names)
            self.assertIn("tls_disabled", names)

    def test_vuln05_escaping_and_internal_skipdir_symlinks_and_fifos_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside_secret.txt"
            outside.write_text(f"AWS={_make_aws_token()}\n", encoding="utf-8")

            scan_dir = base / "scan_target"
            (scan_dir / ".venv").mkdir(parents=True)
            hidden_in_venv = scan_dir / ".venv" / "hidden.py"
            hidden_in_venv.write_text(f'K = "{_make_aws_token()}"\n' + ("ev" + "al(x)\n"), encoding="utf-8")

            (scan_dir / "escape_link.txt").symlink_to(outside)
            (scan_dir / "internal_venv_link.py").symlink_to(hidden_in_venv)

            if hasattr(os, "mkfifo"):
                os.mkfifo(scan_dir / "trap.fifo")

            sec_map = {p.name: kind for p, _, kind in secret_scanner.scan(scan_dir)}
            self.assertEqual(sec_map.get("escape_link.txt"), "unsafe_symlink")
            self.assertEqual(sec_map.get("internal_venv_link.py"), "unsafe_symlink")
            if hasattr(os, "mkfifo"):
                self.assertEqual(sec_map.get("trap.fifo"), "unsafe_special_file")

            rev_map = {p.name: (name, sev) for p, _, name, sev, _ in secure_review.review(scan_dir)}
            self.assertEqual(rev_map.get("escape_link.txt"), ("unsafe_symlink", "HIGH"))
            self.assertEqual(rev_map.get("internal_venv_link.py"), ("unsafe_symlink", "HIGH"))
            if hasattr(os, "mkfifo"):
                self.assertEqual(rev_map.get("trap.fifo"), ("unsafe_special_file", "HIGH"))

    def test_repository_self_scan_and_sarif_tuple_compatibility(self) -> None:
        hits = secret_scanner.scan(REPO_ROOT)
        self.assertEqual(hits, [], f"Repository self-scan unexpectedly flagged secrets: {hits}")

        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "bad.py"
            f.write_text(f'K = "{_make_aws_token()}"\n' + ("ev" + "al(z)\n"), encoding="utf-8")
            rev_tuples = secure_review.review(f)
            sec_tuples = [
                (p, line, kind, "HIGH", "Potential secret or credential detected.")
                for p, line, kind in secret_scanner.scan(f)
            ]
            combined = rev_tuples + sec_tuples
            self.assertEqual(len(combined), 2)
            for item in combined:
                self.assertEqual(len(item), 5)
                self.assertIsInstance(item[1], int)
                self.assertEqual(item[3], "HIGH")

    def test_ci_opa_workflow_isolation_terraform_cache_skip_and_oversized_fail_closed(self) -> None:
        """Verify CI workflows isolate OPA outside repo root, generated .terraform caches are skipped, and arbitrary oversized files still fail closed."""
        # 1. Verify test.yml and release-gates.yml download OPA to RUNNER_TEMP with trap cleanup, never ./opa.
        for wf_name in ("test.yml", "release-gates.yml"):
            wf_text = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
            self.assertIn("RUNNER_TEMP", wf_text, f"{wf_name} must download OPA into RUNNER_TEMP")
            self.assertIn('trap \'rm -f "$OPA_TMP"\' EXIT', wf_text, f"{wf_name} must clean up temporary OPA binary on exit")
            self.assertNotRegex(wf_text, r"curl\s+[^\n]*-fsSLo\s+opa\b", f"{wf_name} must not download opa into repo root")

        # 2. Verify generated .terraform/providers/ (>16 MB) inside a real Terraform module is skipped,
        #    while .tf, .terraform.lock.hcl, cached .terraform/terraform.tfstate, and untrusted oversized files ARE caught!
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            tf_mod = ws / "infra"
            tf_providers = tf_mod / ".terraform" / "providers" / "registry.terraform.io" / "hashicorp" / "aws"
            tf_providers.mkdir(parents=True)
            (tf_mod / "main.tf").write_text('terraform { required_version = ">= 1.5.0" }\n', encoding="utf-8")
            (tf_mod / ".terraform.lock.hcl").write_text('# lockfile\nprovider "registry.terraform.io/hashicorp/aws" {}\n', encoding="utf-8")

            provider_bin = tf_providers / "terraform-provider-aws_v5.0.0_x5"
            with open(provider_bin, "wb") as fh:
                fh.seek(secret_scanner.MAX_SCAN_BYTES + 4096)
                fh.write(b"\x00")

            # Clean Terraform module with >16 MB generated provider binary produces zero false positives!
            self.assertEqual(secret_scanner.scan(ws), [])
            self.assertEqual(secure_review.review(ws), [])

            # Cached .terraform/terraform.tfstate containing a secret IS STILL SCANNED AND DETECTED!
            tf_cached_state = tf_mod / ".terraform" / "terraform.tfstate"
            tf_cached_state.write_text(f'{{"access_key": "{_make_aws_token()}"}}\n', encoding="utf-8")
            try:
                state_hits = secret_scanner.scan(ws)
                self.assertEqual([(p.name, kind) for p, _, kind in state_hits], [("terraform.tfstate", "aws_key")])
            finally:
                tf_cached_state.unlink()

            # Arbitrary .terraform/providers/ inside a NON-Terraform directory (no .tf / .terraform.lock.hcl) MUST NOT be skipped!
            fake_tf_dir = ws / "src" / ".terraform" / "providers"
            fake_tf_dir.mkdir(parents=True)
            rogue_hidden_bin = fake_tf_dir / "hidden_20mb.bin"
            with open(rogue_hidden_bin, "wb") as fh:
                fh.seek(secret_scanner.MAX_SCAN_BYTES + 4096)
                fh.write(b"\x00")

            # Untrusted oversized file in workspace root (like leftover ./opa) MUST ALSO fail closed!
            root_opa = ws / "opa"
            with open(root_opa, "wb") as fh:
                fh.seek(secret_scanner.MAX_SCAN_BYTES + 4096)
                fh.write(b"\x7fELF")

            sec_oversized = sorted((p.name, kind) for p, _, kind in secret_scanner.scan(ws))
            self.assertEqual(
                sec_oversized,
                [("hidden_20mb.bin", "oversized_unscanned_file"), ("opa", "oversized_unscanned_file")],
            )
            rev_oversized = sorted((p.name, name, sev) for p, _, name, sev, _ in secure_review.review(ws))
            self.assertEqual(
                rev_oversized,
                [("hidden_20mb.bin", "oversized_unscanned_file", "HIGH"), ("opa", "oversized_unscanned_file", "HIGH")],
            )

        # 3. Repository self-scanning remains completely clean!
        self.assertEqual(secret_scanner.scan(REPO_ROOT), [])


def _transpile_server_ts_for_node_test(ts_source: str) -> str:
    code = ts_source
    code = re.sub(r"export\s+type\s+\w+\s*=\s*\{[^}]*\};\n?", "", code)
    code = re.sub(
        r"import\s*\{([^}]+)\}\s*from\s*'([^']+)';",
        lambda m: f"const {{{m.group(1)}}} = require('{m.group(2)}');",
        code,
    )
    code = re.sub(
        r"import\s*\*\s*as\s+(\w+)\s+from\s*'([^']+)';",
        lambda m: f"const {m.group(1)} = require('{m.group(2)}');",
        code,
    )
    exported_fns = re.findall(r"export\s+function\s+(\w+)\s*\(", code)
    code = re.sub(r"export\s+function\s+", "function ", code)
    code = code.replace("baseDir: string = __dirname, explicitPath?: string", "baseDir = __dirname, explicitPath")
    code = code.replace("baseDir: string = __dirname", "baseDir = __dirname")
    code = code.replace("explicitPath?: string,", "explicitPath,")
    code = code.replace("candidate: string", "candidate")
    code = code.replace("entry: unknown", "entry")
    code = code.replace("): entry is RawRule {", ") {")
    code = code.replace("const record = entry as Record<string, unknown>;", "const record = entry;")
    code = code.replace("entries: unknown,", "entries,")
    code = code.replace(
        "onError: (message: string) => void = (msg: string) => console.error(msg)",
        "onError = (msg) => console.error(msg)",
    )
    code = code.replace("(msg: string) =>", "(msg) =>")
    code = code.replace("text: string, activeRules: Rule[]", "text, activeRules")
    code = re.sub(r"\)\s*:\s*(?:boolean|string|Rule\[\]|Diagnostic\[\]|void|\{[^}]+\})\s*\{", ") {", code)
    code = code.replace("const candidates: string[] = [];", "const candidates = [];")
    code = code.replace("const compiled: Rule[] = [];", "const compiled = [];")
    code = code.replace("const parsed: unknown = JSON.parse(rawText);", "const parsed = JSON.parse(rawText);")
    code = code.replace("const diags: Diagnostic[] = [];", "const diags = [];")
    code = code.replace("let match: RegExpExecArray | null;", "let match;")
    code = code.replace("const errors: string[] = [];", "const errors = [];")
    code = code.replace("const startupErrors: string[] = [];", "const startupErrors = [];")
    exports_stmt = "\nmodule.exports = { " + ", ".join(exported_fns) + " };\n"
    return code + exports_stmt


class TestLspAstProtocolAndRegexSafety(unittest.TestCase):
    """Runtime Node.js + @babel/parser TypeScript AST tests for DEF-01 and DEF-02."""

    @unittest.skipUnless(shutil.which("node"), "Node.js binary is required for LSP runtime validation")
    def test_def01_and_def02_lsp_ast_protocol_and_redos_validation(self) -> None:
        server_ts_path = REPO_ROOT / "tools" / "aigent-sec-lsp" / "src" / "server.ts"
        server_ts = server_ts_path.read_text(encoding="utf-8")
        rules_json_src = REPO_ROOT / "tools" / "aigent-sec-lsp" / "rules.json"

        # 1. If @babel/parser is available on the host, parse server.ts as a real TypeScript AST
        #    and verify zero syntax errors plus explicit return types & typed parameters (strict TS check).
        ast_script = (
            "const fs = require('fs');\n"
            "let parser;\n"
            "try { parser = require('@babel/parser'); } catch { console.log('BABEL_SKIPPED'); process.exit(0); }\n"
            f"const code = fs.readFileSync({json.dumps(str(server_ts_path))}, 'utf8');\n"
            "const ast = parser.parse(code, { sourceType: 'module', plugins: ['typescript'] });\n"
            "let exportedFns = 0;\n"
            "for (const stmt of ast.program.body) {\n"
            "  if (stmt.type === 'ExportNamedDeclaration' && stmt.declaration && stmt.declaration.type === 'FunctionDeclaration') {\n"
            "    exportedFns++;\n"
            "    if (!stmt.declaration.returnType) throw new Error('Missing return type on ' + stmt.declaration.id.name);\n"
            "  }\n"
            "}\n"
            "if (exportedFns < 6) throw new Error('Unexpected exported function count: ' + exportedFns);\n"
            "console.log('TS_AST_VALIDATED:' + exportedFns);\n"
        )
        env_node = {**os.environ, "NODE_PATH": "/usr/share/nodejs:/usr/lib/nodejs"}
        ast_proc = subprocess.run(["node", "-e", ast_script], env=env_node, capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(ast_proc.returncode, 0, f"TypeScript AST check failed: {ast_proc.stderr}")

        with tempfile.TemporaryDirectory() as tmp:
            pkg_root = Path(tmp) / "tools" / "aigent-sec-lsp"
            out_dir = pkg_root / "out"
            src_dir = pkg_root / "src"
            nm_lsp = pkg_root / "node_modules" / "vscode-languageserver"
            nm_doc = pkg_root / "node_modules" / "vscode-languageserver-textdocument"
            for d in (out_dir, src_dir, nm_lsp, nm_doc):
                d.mkdir(parents=True)

            shutil.copy2(rules_json_src, pkg_root / "rules.json")
            # Interactive LSP harness recording onInitialize, onDidChangeContent, and sendDiagnostics!
            (nm_lsp / "node.js").write_text(
                "const state = { initHandler: null, changeHandler: null, sent: [], errors: [], listening: false };\n"
                "module.exports = {\n"
                "  __state: state,\n"
                "  DiagnosticSeverity: { Error: 1, Warning: 2 },\n"
                "  ProposedFeatures: { all: {} },\n"
                "  TextDocumentSyncKind: { Incremental: 2 },\n"
                "  createConnection: () => ({\n"
                "    console: { error: (m) => state.errors.push(m) },\n"
                "    onInitialize: (fn) => { state.initHandler = fn; },\n"
                "    sendDiagnostics: (payload) => { state.sent.push(payload); },\n"
                "    listen: () => { state.listening = true; },\n"
                "  }),\n"
                "  TextDocuments: class {\n"
                "    onDidChangeContent(fn) { state.changeHandler = fn; }\n"
                "    listen() {}\n"
                "  },\n"
                "};\n",
                encoding="utf-8",
            )
            (nm_doc / "index.js").write_text("module.exports = { TextDocument: class {} };\n", encoding="utf-8")

            compiled_js = _transpile_server_ts_for_node_test(server_ts)
            out_server = out_dir / "server.js"
            src_server = src_dir / "server.js"
            out_server.write_text(compiled_js, encoding="utf-8")
            src_server.write_text(compiled_js, encoding="utf-8")

            proc = subprocess.run(["node", str(out_server), "--self-check"], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(proc.stdout.strip())
            self.assertTrue(report["ok"])
            self.assertEqual(report["ruleCount"], 8)

            harness = pkg_root / "run_assertions.js"
            harness.write_text(
                "const assert = require('assert');\n"
                "const fs = require('fs');\n"
                "const path = require('path');\n"
                "process.env.AIGENT_SEC_LSP_NO_LISTEN = '1';\n"
                "const lspMock = require('vscode-languageserver/node');\n"
                "const srv = require('./out/server.js');\n"
                "assert.strictEqual(srv.resolveRulesPath(path.join(__dirname, 'out')), path.join(__dirname, 'rules.json'));\n"
                "assert.strictEqual(srv.resolveRulesPath(path.join(__dirname, 'src')), path.join(__dirname, 'rules.json'));\n"
                "srv.startServer();\n"
                "assert.strictEqual(lspMock.__state.listening, true);\n"
                "const initRes = lspMock.__state.initHandler();\n"
                "assert.strictEqual(initRes.capabilities.textDocumentSync, 2);\n"
                "lspMock.__state.changeHandler({ document: { uri: 'file:///test.js', getText: () => 'const a = eval(input);\\n' } });\n"
                "assert.strictEqual(lspMock.__state.sent.length, 1);\n"
                "assert.strictEqual(lspMock.__state.sent[0].uri, 'file:///test.js');\n"
                "assert.strictEqual(lspMock.__state.sent[0].diagnostics.length, 1);\n"
                "assert(lspMock.__state.sent[0].diagnostics[0].message.includes('eval_usage'));\n"
                "const prodRules = srv.loadRules(path.join(__dirname, 'out'));\n"
                "const redosLine = 'execute(\"SELECT 1\"); '.repeat(900);\n"
                "const tRedos = Date.now();\n"
                "assert.strictEqual(srv.validate(redosLine, prodRules).length, 0);\n"
                "assert(Date.now() - tRedos < 500);\n"
                "const zwRules = srv.compileRules([\n"
                "  { name: 'zw1', pattern: '(?=eval)', severity: 'warning', message: 'lookahead' },\n"
                "  { name: 'zw2', pattern: 'a*', severity: 'warning', message: 'star' },\n"
                "  { name: 'zw3', pattern: 'eval\\\\(|', severity: 'error', message: 'empty-alt' },\n"
                "]);\n"
                "const zwDiags = srv.validate('const x = eval(1);\\r\\nconst y = 2;', zwRules);\n"
                "assert(zwDiags.every(d => d.range.end.character > d.range.start.character));\n"
                "const symPath = path.join(__dirname, 'sym-rules.json');\n"
                "fs.symlinkSync(path.join(__dirname, 'rules.json'), symPath, 'file');\n"
                "const symErrs = [];\n"
                "const noFallbackBase = path.join(path.parse(__dirname).root, 'nonexistent-aigent-sec-dir', 'a', 'b', 'c');\n"
                "assert.strictEqual(srv.loadRules(noFallbackBase, symPath, (m) => symErrs.push(m)).length, 0);\n"
                "console.log('LSP_FULL_LIFECYCLE_PASSED');\n",
                encoding="utf-8",
            )
            assert_proc = subprocess.run(["node", str(harness)], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(assert_proc.returncode, 0, f"LSP lifecycle assertions failed: {assert_proc.stderr}")
            self.assertIn("LSP_FULL_LIFECYCLE_PASSED", assert_proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
