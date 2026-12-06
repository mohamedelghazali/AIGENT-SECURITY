"""Comprehensive unit, adversarial, and installed-package tests for AIGENT-SECURITY audit engine and scanners."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unicodedata

import pytest

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "tools" / "aigent-sec-cli" / "tsar.py"
ORCH = ROOT / "tools" / "aigent-sec-orchestrator" / "orchestrator.py"
REPORT = ROOT / "tools" / "aigent-sec-report" / "generate.py"

sys.path.insert(0, str(ROOT / "tools" / "aigent-sec-cli"))
import audit_engine  # noqa: E402


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_canonical_coverage_id_matches_js_validator_encoding():
    node = shutil.which("node")
    refs = {
        "surface": unicodedata.normalize("NFC", "api/v1::auth%20gateway"),
        "boundary": unicodedata.normalize("NFC", "unauthenticated -> tenant-store"),
        "subsystem": unicodedata.normalize("NFC", "auth_service/é"),
        "attack_class": unicodedata.normalize("NFC", "Injection & SSRF"),
        "lifecycle": unicodedata.normalize("NFC", "token-refresh"),
    }
    py_id = audit_engine.canonical_coverage_id(refs)
    assert "::" in py_id
    if node:
        js_code = (
            "const v = require('./skills/security-audit/validate-coverage-ledger.cjs');"
            f"console.log(v.canonicalCoverageId({json.dumps(refs)}));"
        )
        proc = subprocess.run([node, "-e", js_code], cwd=ROOT, capture_output=True, text=True, check=True)
        assert py_id == proc.stdout.strip()


def test_canonical_coverage_id_rejects_nfd_surrogates_and_controls():
    nfd = unicodedata.normalize("NFD", "café")
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.encode_canonical_ref(nfd)
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.encode_canonical_ref("bad\u202econtrol")
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.encode_canonical_ref("surrogate\ud800val")


def test_safe_relative_path_rejects_traversal_and_reserved_names():
    assert audit_engine.is_safe_relative_path("src/api/handler.py")
    assert not audit_engine.is_safe_relative_path("../secret.py")
    assert not audit_engine.is_safe_relative_path("src/../../etc/passwd")
    assert not audit_engine.is_safe_relative_path("/etc/passwd")
    assert not audit_engine.is_safe_relative_path("C:\\Windows\\win.ini")
    assert not audit_engine.is_safe_relative_path("src/con.txt")
    assert not audit_engine.is_safe_relative_path("src/nul")
    assert not audit_engine.is_safe_relative_path("src/com1.log")
    assert not audit_engine.is_safe_relative_path("src/trailing.")
    assert not audit_engine.is_safe_relative_path("src/bad\u202ename.py")


def test_promote_scratch_artifact_enforces_nofollow_hardlinks_and_bounds(tmp_path):
    scratch = tmp_path / "scratch"
    artifacts = tmp_path / "artifacts"
    scratch.mkdir()
    artifacts.mkdir()

    valid = scratch / "sub" / "result.json"
    valid.parent.mkdir()
    valid.write_text('{"ok": true}\n', encoding="utf-8")

    res = audit_engine.promote_scratch_artifact(
        scratch_root=scratch,
        artifacts_root=artifacts,
        rel_path="sub/result.json",
        allowlist={"sub/result.json"},
    )
    assert res["bytes"] == len('{"ok": true}\n')
    assert (artifacts / "sub" / "result.json").read_text(encoding="utf-8") == '{"ok": true}\n'

    # Exclusive creation prevents overwriting an already-promoted artifact
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="sub/result.json",
            allowlist={"sub/result.json"},
        )

    # Reject unallowlisted artifact
    other = scratch / "unlisted.txt"
    other.write_text("data", encoding="utf-8")
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="unlisted.txt",
            allowlist={"sub/result.json"},
        )

    # Reject symlinked leaf file
    sym = scratch / "link.txt"
    sym.symlink_to(other)
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="link.txt",
            allowlist={"link.txt"},
        )

    # Reject symlinked parent directory inside scratch
    ext_dir = tmp_path / "ext_dir"
    ext_dir.mkdir()
    (ext_dir / "nested.txt").write_text("secret", encoding="utf-8")
    (scratch / "sym_dir").symlink_to(ext_dir)
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="sym_dir/nested.txt",
            allowlist={"sym_dir/nested.txt"},
        )

    # Reject hard-linked file (st_nlink > 1)
    hard = scratch / "hard.txt"
    os.link(other, hard)
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="hard.txt",
            allowlist={"hard.txt"},
        )

    # Reject per-file and cumulative oversized bounds
    big = scratch / "big.bin"
    big.write_bytes(b"x" * 128)
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="big.bin",
            allowlist={"big.bin"},
            per_file_max_bytes=64,
            cumulative_max_bytes=1024,
        )
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="big.bin",
            allowlist={"big.bin"},
            per_file_max_bytes=256,
            cumulative_max_bytes=300,
            already_promoted_bytes=200,
        )


def test_promote_scratch_artifact_detects_toctou_and_rolls_back_partial_writes(tmp_path, monkeypatch):
    scratch = tmp_path / "scratch"
    artifacts = tmp_path / "artifacts"
    scratch.mkdir()
    artifacts.mkdir()
    src = scratch / "race.json"
    src.write_text('{"step": 1}\n', encoding="utf-8")

    # 1. Simulate TOCTOU mutation between initial fstat and post-read fstat
    real_read = os.read

    mutated_once = False

    def mutating_read(fd: int, n: int) -> bytes:
        nonlocal mutated_once
        chunk = real_read(fd, n)
        if not chunk and not mutated_once:
            mutated_once = True
            with src.open("ab") as fh:
                fh.write(b"mutated")
        return chunk

    monkeypatch.setattr(os, "read", mutating_read)
    with pytest.raises(audit_engine.AuditEngineError, match="changed identity, link count, or size"):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="race.json",
            allowlist={"race.json"},
        )
    assert not (artifacts / "race.json").exists()
    monkeypatch.undo()

    # 2. Simulate interrupted/failed os.write after destination creation -> partial file must be unlinked
    clean_src = scratch / "atomic.json"
    clean_src.write_text('{"atomic": true}\n', encoding="utf-8")

    def failing_write(_fd: int, _buf) -> int:
        raise OSError("simulated disk write failure")

    monkeypatch.setattr(os, "write", failing_write)
    with pytest.raises(OSError, match="simulated disk write failure"):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="atomic.json",
            allowlist={"atomic.json"},
        )
    assert not (artifacts / "atomic.json").exists()


def test_expanded_secure_review_rules_and_comment_evasion_resistance(tmp_path):
    review_mod = _load_mod("test_rev_expanded", ROOT / "skills" / "secure-review" / "review.py")
    sample = tmp_path / "vuln_handlers.py"
    sample.write_text(
        "# Historical note: eval(old_code) was removed\n"
        "/*pure block comment mentioning eval(x)*/\n"
        "/* inline comment attempt */ eval(attacker_code)\n"
        "*ptr = system(cmd + user_arg)\n"
        "from lxml import etree\n"
        "parser = etree.XMLParser(resolve_entities=True)\n"
        "obj = marshal.loads(payload)\n"
        "page = render_template_string(request.args['tpl'])\n"
        "claims = jwt.decode(token, key, algorithms=['none'])\n"
        "resp = redirect(request.args.get('next'))\n",
        encoding="utf-8",
    )
    js_sample = tmp_path / "exec.js"
    js_sample.write_text(
        "const child_process = require('child_process');\n"
        "child_process.exec(`ls ${userDir}`);\n"
        "const ok = /^abc$/.exec(input);\n",
        encoding="utf-8",
    )

    detailed, out_scope = review_mod.review_detailed(tmp_path)
    assert out_scope == []
    by_line = {(item.rel_path, item.line, item.name): item for item in detailed}

    # Pure comments -> needs_validation + low confidence
    assert by_line[("vuln_handlers.py", 1, "eval_usage")].verdict == "needs_validation"
    assert by_line[("vuln_handlers.py", 2, "eval_usage")].verdict == "needs_validation"

    # Inline block-comment evasion & pointer dereference -> MUST remain confirmed + high confidence
    assert by_line[("vuln_handlers.py", 3, "eval_usage")].verdict == "confirmed"
    assert by_line[("vuln_handlers.py", 3, "eval_usage")].confidence == "high"
    assert by_line[("vuln_handlers.py", 4, "command_injection")].verdict == "confirmed"

    # RegExp .exec() on line 3 of exec.js must NOT trigger eval_usage
    assert not any(item.rel_path == "exec.js" and item.name == "eval_usage" for item in detailed)
    assert by_line[("exec.js", 2, "child_process_exec")].verdict == "confirmed"


def test_zero_secret_leakage_across_multi_secret_lines_reviews_reports_and_sarif(tmp_path):
    target = tmp_path / "leak_check_repo"
    (target / "svc").mkdir(parents=True)
    secret_aws = "AKIAIOS" + "FODNN7EXAMPLE"
    secret_stripe = "sk_live_" + "Z9Y8X7W6V5U4T3" + "S2R1Q0P9O8N7M6"
    secret_openai = "sk-proj-" + "AbCdEfGhIjKlMnO" + "pQrStUvWxYz1234"
    secret_gh = "github_pat_" + "11ABCDEFG012345" + "6789abcdefghijklm"

    # Put multiple secrets on one line AND embed a live secret inside a jwt_unverified review line
    (target / "svc" / "config.py").write_text(
        f'AWS="{secret_aws}" OPENAI="{secret_openai}" GH="{secret_gh}"\n'
        f'claims = jwt.decode(tok, "{secret_stripe}", algorithms=["none"])\n',
        encoding="utf-8",
    )

    audit_dir = tmp_path / "audit_out"
    sarif_out = tmp_path / "out.sarif"
    html_out = tmp_path / "report.html"
    json_out = tmp_path / "report.json"

    r_audit = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "audit",
            str(target),
            "--output-dir",
            str(audit_dir),
            "--sarif",
            str(sarif_out),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert r_audit.returncode == 1
    r_html = subprocess.run(
        [sys.executable, str(REPORT), str(target), "--format", "html", "--output", str(html_out), "--audit-dir", str(audit_dir)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert r_html.returncode == 0
    r_json = subprocess.run(
        [sys.executable, str(REPORT), str(target), "--format", "json", "--output", str(json_out), "--audit-dir", str(audit_dir)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert r_json.returncode == 0

    blobs = [
        r_audit.stdout,
        r_audit.stderr,
        sarif_out.read_text(encoding="utf-8"),
        html_out.read_text(encoding="utf-8"),
        json_out.read_text(encoding="utf-8"),
    ]
    for artifact_file in audit_dir.rglob("*"):
        if artifact_file.is_file():
            blobs.append(artifact_file.read_text(encoding="utf-8"))

    for secret_val in (secret_aws, secret_stripe, secret_openai, secret_gh):
        for blob in blobs:
            assert secret_val not in blob, f"Secret value leaked into output artifact: {secret_val[:8]}..."


def test_scanner_and_review_escape_terminal_control_characters():
    scanner_mod = _load_mod("test_scan_esc", ROOT / "skills" / "secret-scanner" / "scanner.py")
    escaped = scanner_mod._escape_diag("bad\x1b]52;c;pwn\x07\u202efile.py")
    assert "\x1b" not in escaped
    assert "\u202e" not in escaped
    assert "\\u001b" in escaped
    assert "\\u202e" in escaped


def test_crypto_inventory_scans_vendor_build_and_honors_scope_and_symlinks(tmp_path):
    crypto_mod = _load_mod("test_crypto_hardened", ROOT / "skills" / "crypto-inventory" / "inventory.py")
    nested = tmp_path / "build" / "vendor"
    other_scope = tmp_path / "build" / "other"
    nested.mkdir(parents=True)
    other_scope.mkdir(parents=True)
    (nested / "legacy_cipher.py").write_text("digest = MD5(data)\n", encoding="utf-8")
    (other_scope / "pqc.py").write_text("kem = ML_KEM_768()\n", encoding="utf-8")
    outside = tmp_path / "secret.txt"
    outside.write_text("Ed25519", encoding="utf-8")
    (nested / "symlink.py").symlink_to(outside)

    found_all, unscanned = crypto_mod.inventory_detailed(tmp_path / "build")
    assert "MD5" in found_all
    assert "ML-KEM" in found_all
    assert "Ed25519" not in found_all
    assert any(u["reason"] == "unsafe_symlink" for u in unscanned)

    found_scoped, _ = crypto_mod.inventory_detailed(tmp_path / "build", scope_paths=["vendor"])
    assert "MD5" in found_scoped
    assert "ML-KEM" not in found_scoped


def test_audit_scope_validation_fails_closed_on_traversal_or_vacuous_scope(tmp_path):
    target = tmp_path / "repo"
    (target / "api").mkdir(parents=True)
    (target / "api" / "v1.py").write_text("x = 1\n", encoding="utf-8")

    with pytest.raises(audit_engine.AuditEngineError, match="Unsafe scope path"):
        audit_engine.run_deterministic_audit(target, tmp_path / "out1", scope_paths=["../etc"])

    with pytest.raises(audit_engine.AuditEngineError, match="matched zero regular files"):
        audit_engine.run_deterministic_audit(target, tmp_path / "out2", scope_paths=["nonexistent_module"])

    # Reject symlinked output_dir
    real_out = tmp_path / "real_out"
    real_out.mkdir()
    sym_out = tmp_path / "sym_out"
    sym_out.symlink_to(real_out)
    with pytest.raises(audit_engine.AuditEngineError, match="symlink"):
        audit_engine.run_deterministic_audit(target, sym_out)


def test_audit_scope_budget_prior_run_and_baseline_rejections(tmp_path):
    target = tmp_path / "multi_repo"
    (target / "billing").mkdir(parents=True)
    (target / "admin").mkdir(parents=True)
    (target / "billing" / "pay.py").write_text("x = eval(user_expr)\n", encoding="utf-8")
    (target / "admin" / "panel.py").write_text("import os\n", encoding="utf-8")

    run1 = tmp_path / "run1"
    o1 = audit_engine.run_deterministic_audit(target, run1, scope_paths=["billing"])
    assert o1["verification"]["status"] == "PASS"
    ledger1 = json.loads((run1 / "coverage-ledger.json").read_text(encoding="utf-8"))
    admin_units = [u for u in ledger1 if u["subsystem"] == "admin"]
    assert len(admin_units) == 2
    assert all(u["status"] == "out_of_scope" and u["agent_id"] is None and u["unresolved"] for u in admin_units)

    findings1 = json.loads((run1 / "findings.json").read_text(encoding="utf-8"))
    fp = findings1[0]["fingerprint"]

    # Short rejection reason (<12 chars) must fail closed
    short_rej = tmp_path / "short_rej.json"
    short_rej.write_text(json.dumps({fp: "too short"}), encoding="utf-8")
    with pytest.raises(audit_engine.AuditEngineError, match=">= 12 visible characters"):
        audit_engine.run_deterministic_audit(target, tmp_path / "run_bad_rej", baseline_rejections_path=short_rej)

    rej_file = tmp_path / "rejections.json"
    rej_file.write_text(
        json.dumps({fp: "Refuted in isolated test fixture; expression parser replaced safely."}),
        encoding="utf-8",
    )
    run2 = tmp_path / "run2"
    o2 = audit_engine.run_deterministic_audit(
        target,
        run2,
        prior_run_dir=run1,
        baseline_rejections_path=rej_file,
    )
    assert o2["verification"]["status"] == "PASS"
    assert o2["run_metadata"]["summary"]["confirmed_findings"] == 0
    assert o2["run_metadata"]["summary"]["rejected_findings"] == 1
    ledger2 = json.loads((run2 / "coverage-ledger.json").read_text(encoding="utf-8"))
    billing_inj = [u for u in ledger2 if u["subsystem"] == "billing" and "Injection" in u["attack_class"]][0]
    assert billing_inj["prior_status"] == "prior_confirmed_same_source"

    (target / "billing" / "pay.py").write_text("x = 42\n", encoding="utf-8")
    run3 = tmp_path / "run3"
    o3 = audit_engine.run_deterministic_audit(target, run3, prior_run_dir=run2)
    ledger3 = json.loads((run3 / "coverage-ledger.json").read_text(encoding="utf-8"))
    billing_units3 = [u for u in ledger3 if u["subsystem"] == "billing"]
    assert all(u["prior_status"] == "prior_covered_changed_source" for u in billing_units3)

    run4 = tmp_path / "run4"
    o4 = audit_engine.run_deterministic_audit(target, run4, profile="standard", budget=4)
    assert o4["verification"]["status"] == "PASS"
    assert o4["run_metadata"]["run_status"] == "incomplete"
    assert o4["run_metadata"]["summary"]["deferred"] == 3


def test_audit_verify_adversarial_tampering_symlinks_rogue_files_and_malformed_json(tmp_path):
    target = tmp_path / "repo"
    (target / "app").mkdir(parents=True)
    (target / "app" / "main.py").write_text("res = eval(req_data)\n", encoding="utf-8")

    audit_dir = tmp_path / "audit"
    audit_engine.run_deterministic_audit(target, audit_dir)
    assert audit_engine.verify_audit_run(audit_dir, target_root=target)["status"] == "PASS"

    # 1. Inject an unindexed rogue file inside agents/deterministic-scanner/artifacts/
    rogue = audit_dir / "agents" / "deterministic-scanner" / "artifacts" / "rogue.json"
    rogue.write_text("{}", encoding="utf-8")
    res_rogue = audit_engine.verify_audit_run(audit_dir, target_root=target)
    assert res_rogue["status"] == "FAIL"
    assert any("unindexed rogue file" in e for e in res_rogue["errors"])
    rogue.unlink()

    # 2. Inject a lingering scratch/ directory inside agents/deterministic-scanner/
    lingering_scratch = audit_dir / "agents" / "deterministic-scanner" / "scratch"
    lingering_scratch.mkdir()
    res_scratch = audit_engine.verify_audit_run(audit_dir, target_root=target)
    assert res_scratch["status"] == "FAIL"
    assert any("uncleaned scratch directory" in e for e in res_scratch["errors"])
    lingering_scratch.rmdir()

    # 3. Replace target subdirectory with a symlink pointing outside target_root
    ext_app = tmp_path / "ext_app"
    ext_app.mkdir()
    (ext_app / "main.py").write_text("res = eval(req_data)\n", encoding="utf-8")
    shutil.rmtree(target / "app")
    (target / "app").symlink_to(ext_app)
    res_sym_target = audit_engine.verify_audit_run(audit_dir, target_root=target)
    assert res_sym_target["status"] == "FAIL"
    assert any("does not exist as a non-symlink regular file" in e for e in res_sym_target["errors"])
    (target / "app").unlink()
    (target / "app").mkdir()
    (target / "app" / "main.py").write_text("res = eval(req_data)\n", encoding="utf-8")

    # 4. Tamper run-metadata.json target to non-existent path AND re-hash manifest -> must STILL fail closed!
    meta_path = audit_dir / "run-metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["target"] = str(tmp_path / "missing_target_dir")
    meta_bytes = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
    meta_path.write_bytes(meta_bytes)
    manifest_path = audit_dir / "evidence-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["run-metadata.json"] = {
        "bytes": len(meta_bytes),
        "sha256": hashlib.sha256(meta_bytes).hexdigest(),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    res_missing_target = audit_engine.verify_audit_run(audit_dir)
    assert res_missing_target["status"] == "FAIL"
    assert any("recorded target does not exist" in e for e in res_missing_target["errors"])

    # 5. Malformed JSON delimiter, excessive nesting, and lone-surrogate prose checks
    with pytest.raises(audit_engine.AuditEngineError, match="Malformed JSON closing delimiter"):
        audit_engine.preflight_json_text("[}", max_root_items=10)
    with pytest.raises(audit_engine.AuditEngineError, match="nesting depth limit"):
        audit_engine.preflight_json_text("[" * 70 + "]" * 70, max_root_items=10)
    bad_finding = json.loads((audit_dir / "findings.json").read_text(encoding="utf-8"))
    bad_finding[0]["unexpected_extra"] = True
    bad_finding[0]["title"] = "\ud800"
    py_errs = audit_engine._validate_findings_python(bad_finding)
    assert any("unexpected field" in e for e in py_errs)
    assert any("title: expected visible prose" in e for e in py_errs)


def test_installed_wheel_cli_executes_standalone_outside_repository(tmp_path):
    cli_src = tmp_path / "cli_src"
    shutil.copytree(
        ROOT / "tools" / "aigent-sec-cli",
        cli_src,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "build", "dist", "*.egg-info"),
    )
    wheel_dir = tmp_path / "dist"
    wheel_dir.mkdir()

    # Prefer fast local build when setuptools is installed in host Python; otherwise use standard PEP 517 build isolation (Python 3.12+ CI).
    built = False
    if importlib.util.find_spec("setuptools") is not None:
        r_fast = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--no-build-isolation",
                "--no-deps",
                str(cli_src),
                "-w",
                str(wheel_dir),
            ],
            capture_output=True,
            text=True,
        )
        built = r_fast.returncode == 0 and len(list(wheel_dir.glob("tsar_cli-*.whl"))) == 1
    if not built:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--no-deps",
                str(cli_src),
                "-w",
                str(wheel_dir),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    wheels = list(wheel_dir.glob("tsar_cli-*.whl"))
    assert len(wheels) == 1

    install_dir = tmp_path / "installed_pkg"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--target",
            str(install_dir),
            str(wheels[0]),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    bin_candidates = [
        install_dir / "bin" / "aigent-sec",
        install_dir / "Scripts" / "aigent-sec.exe",
        install_dir / "bin" / "aigent-sec.exe",
    ]
    cli_bin = next((c for c in bin_candidates if c.is_file()), None)
    cli_cmd_prefix = [str(cli_bin)] if cli_bin is not None else [sys.executable, "-m", "tsar"]
    env_isolated = dict(os.environ)
    env_isolated["PYTHONPATH"] = str(install_dir)

    ext_work = tmp_path / "external_workspace"
    (ext_work / "service").mkdir(parents=True)
    (ext_work / "service" / "handler.py").write_text("val = eval(untrusted)\n", encoding="utf-8")

    audit_out = ext_work / "audit_out"
    sarif_out = ext_work / "audit.sarif"
    r_audit = subprocess.run(
        [*cli_cmd_prefix, "audit", str(ext_work / "service"), "--output-dir", str(audit_out), "--sarif", str(sarif_out)],
        cwd=ext_work,
        env=env_isolated,
        capture_output=True,
        text=True,
    )
    assert r_audit.returncode == 1, r_audit.stdout + r_audit.stderr
    audit_payload = json.loads(r_audit.stdout)
    assert audit_payload["verification"]["status"] == "PASS"
    assert audit_payload["run_metadata"]["summary"]["confirmed_findings"] == 1
    assert sarif_out.is_file()

    r_verify = subprocess.run(
        [*cli_cmd_prefix, "audit-verify", str(audit_out), "--target", str(ext_work / "service")],
        cwd=ext_work,
        env=env_isolated,
        capture_output=True,
        text=True,
    )
    assert r_verify.returncode == 0, r_verify.stdout + r_verify.stderr

    scan_sarif = ext_work / "scan.sarif"
    r_scan = subprocess.run(
        [*cli_cmd_prefix, "scan", str(ext_work / "service"), "--format", "sarif", "--output", str(scan_sarif)],
        cwd=ext_work,
        env=env_isolated,
        capture_output=True,
        text=True,
    )
    assert r_scan.returncode == 1, r_scan.stdout + r_scan.stderr
    assert scan_sarif.is_file()


def test_orchestrator_and_report_integrate_audit_verification(tmp_path):
    target = tmp_path / "clean_app"
    (target / "svc").mkdir(parents=True)
    (target / "svc" / "handler.py").write_text("VALUE = 1\n", encoding="utf-8")
    audit_dir = tmp_path / "audit_clean"
    audit_engine.run_deterministic_audit(target, audit_dir)

    orch_out = tmp_path / "orch.json"
    r_orch = subprocess.run(
        [
            sys.executable,
            str(ORCH),
            str(target),
            "--include",
            "secrets,review,cbom,audit-validators",
            "--audit-dir",
            str(audit_dir),
            "--format",
            "json",
            "--output",
            str(orch_out),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert r_orch.returncode == 0, r_orch.stdout + r_orch.stderr
    orch_data = json.loads(orch_out.read_text(encoding="utf-8"))
    step_names = {s["name"] for s in orch_data["steps"]}
    assert {"secrets", "review", "cbom", "audit-validators", "audit-verify"} == step_names

    rep_out = tmp_path / "rep.json"
    r_rep = subprocess.run(
        [
            sys.executable,
            str(REPORT),
            str(target),
            "--format",
            "json",
            "--output",
            str(rep_out),
            "--audit-dir",
            str(audit_dir),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert r_rep.returncode == 0, r_rep.stdout + r_rep.stderr
    rep_data = json.loads(rep_out.read_text(encoding="utf-8"))
    assert rep_data["audit_verification"]["status"] == "PASS"
    assert len(rep_data["provenance"]["source_tree_sha256"]) == 64
