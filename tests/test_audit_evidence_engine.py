"""Tests for AIGENT-SECURITY deterministic audit engine, expanded rules, and cross-artifact verification."""
from __future__ import annotations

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


def test_canonical_coverage_id_matches_nodejs_validator():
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


def test_canonical_coverage_id_rejects_nfd_and_controls():
    nfd = unicodedata.normalize("NFD", "café")
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.encode_canonical_ref(nfd)
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.encode_canonical_ref("bad\u202econtrol")


def test_safe_relative_path_rejects_traversal_and_windows_reserved():
    assert audit_engine.is_safe_relative_path("src/api/handler.py")
    assert not audit_engine.is_safe_relative_path("../secret.py")
    assert not audit_engine.is_safe_relative_path("/etc/passwd")
    assert not audit_engine.is_safe_relative_path("src/con.txt")
    assert not audit_engine.is_safe_relative_path("src/nul")
    assert not audit_engine.is_safe_relative_path("src/trailing.")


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

    # Reject symlinked file
    sym = scratch / "link.txt"
    sym.symlink_to(other)
    with pytest.raises(audit_engine.AuditEngineError):
        audit_engine.promote_scratch_artifact(
            scratch_root=scratch,
            artifacts_root=artifacts,
            rel_path="link.txt",
            allowlist={"link.txt"},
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

    # Reject oversized file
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


def test_expanded_secure_review_rules_and_comment_calibration(tmp_path):
    review_mod = _load_mod("test_rev_expanded", ROOT / "skills" / "secure-review" / "review.py")
    sample = tmp_path / "vuln_handlers.py"
    sample.write_text(
        "# Historical note: eval(old_code) was removed\n"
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
        "child_process.exec(`ls ${userDir}`);\n",
        encoding="utf-8",
    )

    detailed, out_scope = review_mod.review_detailed(tmp_path)
    assert out_scope == []
    names = {item.name for item in detailed}
    assert {
        "eval_usage",
        "xxe_enabled",
        "unsafe_deserialization",
        "ssti_template",
        "jwt_unverified",
        "open_redirect",
        "child_process_exec",
    }.issubset(names)

    # Comment-only eval hit is downgraded to needs_validation + low confidence
    eval_hits = [item for item in detailed if item.name == "eval_usage"]
    assert len(eval_hits) == 1
    assert eval_hits[0].verdict == "needs_validation"
    assert eval_hits[0].confidence == "low"

    # Executable XXE & SSTI hits are confirmed + high confidence
    xxe_hits = [item for item in detailed if item.name == "xxe_enabled"]
    assert xxe_hits[0].verdict == "confirmed"
    assert xxe_hits[0].confidence == "high"


def test_scanner_and_review_escape_terminal_control_characters():
    scanner_mod = _load_mod("test_scan_esc", ROOT / "skills" / "secret-scanner" / "scanner.py")
    escaped = scanner_mod._escape_diag("bad\x1b]52;c;pwn\x07\u202efile.py")
    assert "\x1b" not in escaped
    assert "\u202e" not in escaped
    assert "\\u001b" in escaped
    assert "\\u202e" in escaped


def test_crypto_inventory_scans_vendor_build_and_rejects_symlinks(tmp_path):
    crypto_mod = _load_mod("test_crypto_hardened", ROOT / "skills" / "crypto-inventory" / "inventory.py")
    # Even inside a parent path named 'build', committed vendor/ files must be scanned
    nested = tmp_path / "build" / "vendor"
    nested.mkdir(parents=True)
    (nested / "legacy_cipher.py").write_text("digest = MD5(data)\n", encoding="utf-8")
    outside = tmp_path / "secret.txt"
    outside.write_text("Ed25519", encoding="utf-8")
    (nested / "symlink.py").symlink_to(outside)

    found, unscanned = crypto_mod.inventory_detailed(tmp_path / "build")
    assert "MD5" in found
    assert "Ed25519" not in found
    assert any(u["reason"] == "unsafe_symlink" for u in unscanned)


def test_cli_audit_clean_and_verify_pass_with_node_validators(tmp_path):
    target = tmp_path / "repo"
    (target / "auth").mkdir(parents=True)
    (target / "auth" / "service.py").write_text("import hmac\n\ndef verify(a: bytes, b: bytes) -> bool:\n    return hmac.compare_digest(a, b)\n", encoding="utf-8")

    out_dir = tmp_path / "audit_out"
    r = subprocess.run(
        [sys.executable, str(CLI), "audit", str(target), "--output-dir", str(out_dir)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    payload = json.loads(r.stdout)
    assert payload["verification"]["status"] == "PASS"
    if shutil.which("node"):
        assert payload["verification"]["node_validators_executed"] is True
    assert payload["run_metadata"]["run_status"] == "complete"
    assert payload["run_metadata"]["summary"]["confirmed_findings"] == 0

    vr = subprocess.run(
        [sys.executable, str(CLI), "audit-verify", str(out_dir), "--target", str(target)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert vr.returncode == 0, vr.stdout + vr.stderr


def test_cli_audit_separates_confirmed_needs_validation_and_sarif(tmp_path):
    target = tmp_path / "vuln_repo"
    (target / "api").mkdir(parents=True)
    dummy_stripe = "sk_live_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4"
    (target / "api" / "app.py").write_text(
        f'STRIPE = "{dummy_stripe}"\n'
        "# Comment-only mention: eval(x)\n"
        "claims = jwt.decode(tok, secret, algorithms=['none'])\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "audit_vuln"
    sarif_path = tmp_path / "audit.sarif"
    r = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "audit",
            str(target),
            "--output-dir",
            str(out_dir),
            "--sarif",
            str(sarif_path),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    # Fail-closed exit 1 when confirmed findings exist, while verification is PASS
    assert r.returncode == 1, r.stdout + r.stderr
    payload = json.loads(r.stdout)
    assert payload["verification"]["status"] == "PASS"
    summary = payload["run_metadata"]["summary"]
    assert summary["confirmed_findings"] == 2
    assert summary["needs_validation_findings"] == 1

    # Ensure raw secret literal never leaks into findings.json or REPORT.md
    findings_raw = (out_dir / "findings.json").read_text(encoding="utf-8")
    report_raw = (out_dir / "REPORT.md").read_text(encoding="utf-8")
    assert dummy_stripe not in findings_raw
    assert dummy_stripe not in report_raw

    # SARIF contains ONLY confirmed findings (not needs_validation) with codeFlows
    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    results = sarif_doc["runs"][0]["results"]
    assert len(results) == 2
    assert all(res["properties"]["verdict"] == "confirmed" for res in results)
    assert all("codeFlows" in res for res in results)
    assert sarif_doc["runs"][0]["properties"]["auditSummary"]["needs_validation"] == 1


def test_audit_scope_budget_prior_run_and_baseline_rejections(tmp_path):
    target = tmp_path / "multi_repo"
    (target / "billing").mkdir(parents=True)
    (target / "admin").mkdir(parents=True)
    (target / "billing" / "pay.py").write_text("x = eval(user_expr)\n", encoding="utf-8")
    (target / "admin" / "panel.py").write_text("import os\n", encoding="utf-8")

    # 1. Scoped audit: admin must be recorded transparently as out_of_scope
    run1 = tmp_path / "run1"
    o1 = audit_engine.run_deterministic_audit(target, run1, scope_paths=["billing"])
    assert o1["verification"]["status"] == "PASS"
    ledger1 = json.loads((run1 / "coverage-ledger.json").read_text(encoding="utf-8"))
    admin_units = [u for u in ledger1 if u["subsystem"] == "admin"]
    assert len(admin_units) == 2
    assert all(u["status"] == "out_of_scope" and u["agent_id"] is None and u["unresolved"] for u in admin_units)

    # 2. Baseline rejection with >=12-char reason transitions finding to rejected
    findings1 = json.loads((run1 / "findings.json").read_text(encoding="utf-8"))
    fp = findings1[0]["fingerprint"]
    rej_file = tmp_path / "rejections.json"
    rej_file.write_text(
        json.dumps({fp: "Refuted in isolated test fixture; expression parser replaced upstream."}),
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

    # Modify billing/pay.py and verify prior_status flips to changed_source
    (target / "billing" / "pay.py").write_text("x = 42\n", encoding="utf-8")
    run3 = tmp_path / "run3"
    o3 = audit_engine.run_deterministic_audit(target, run3, prior_run_dir=run2)
    ledger3 = json.loads((run3 / "coverage-ledger.json").read_text(encoding="utf-8"))
    billing_units3 = [u for u in ledger3 if u["subsystem"] == "billing"]
    assert all(u["prior_status"] == "prior_covered_changed_source" for u in billing_units3)

    # 3. Tight budget reserves critic + validation first and defers unreached units
    run4 = tmp_path / "run4"
    o4 = audit_engine.run_deterministic_audit(target, run4, profile="standard", budget=4)
    assert o4["verification"]["status"] == "PASS"
    assert o4["run_metadata"]["run_status"] == "incomplete"
    assert o4["run_metadata"]["summary"]["deferred"] == 3


def test_audit_verify_catches_tampering_hallucinated_paths_and_orphans(tmp_path):
    target = tmp_path / "repo"
    (target / "app").mkdir(parents=True)
    (target / "app" / "main.py").write_text("res = eval(req_data)\n", encoding="utf-8")

    audit_dir = tmp_path / "audit"
    audit_engine.run_deterministic_audit(target, audit_dir)
    assert audit_engine.verify_audit_run(audit_dir, target_root=target)["status"] == "PASS"

    # 1. Mutate findings.json line number out of bounds AND update manifest to test source-line check
    findings_path = audit_dir / "findings.json"
    findings = json.loads(findings_path.read_text(encoding="utf-8"))
    findings[0]["trace"][0]["line"] = 999
    findings_path.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    # Without manifest update -> fails SHA-256 manifest AND line-bound check
    res_tampered = audit_engine.verify_audit_run(audit_dir, target_root=target)
    assert res_tampered["status"] == "FAIL"
    assert any("SHA-256" in err for err in res_tampered["errors"])
    assert any("exceeds file length" in err for err in res_tampered["errors"])

    # 2. Orphan finding not linked in coverage-ledger.json
    ledger_path = audit_dir / "coverage-ledger.json"
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    for unit in ledger:
        if unit["status"] == "candidate":
            unit["status"] = "covered"
            unit["result_fingerprints"] = []
    ledger_path.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    res_orphan = audit_engine.verify_audit_run(audit_dir, target_root=target)
    assert res_orphan["status"] == "FAIL"
    assert any("not linked by any candidate unit" in err for err in res_orphan["errors"])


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
