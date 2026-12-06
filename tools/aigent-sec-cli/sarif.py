"""SARIF 2.1.0 emitter for AIGENT-SECURITY scanner and structured audit findings."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

CWE_MAP = {
    "sql_injection": "CWE-89",
    "command_injection": "CWE-78",
    "child_process_exec": "CWE-78",
    "eval_usage": "CWE-95",
    "pickle_load": "CWE-502",
    "unsafe_deserialization": "CWE-502",
    "yaml_unsafe": "CWE-502",
    "xxe_enabled": "CWE-611",
    "ssti_template": "CWE-1336",
    "jwt_unverified": "CWE-347",
    "innerhtml": "CWE-79",
    "dangerous_html": "CWE-79",
    "ssrf": "CWE-918",
    "open_redirect": "CWE-601",
    "path_traversal": "CWE-22",
    "tls_disabled": "CWE-295",
    "weak_crypto": "CWE-327",
    "weak_random": "CWE-338",
    "aws_key": "CWE-798",
    "anthropic_key": "CWE-798",
    "google_api": "CWE-798",
    "stripe_key": "CWE-798",
    "slack_token": "CWE-798",
    "slack_webhook": "CWE-798",
    "discord_webhook": "CWE-798",
    "db_url": "CWE-798",
    "jwt": "CWE-798",
    "openai_key": "CWE-798",
    "github_token": "CWE-798",
    "private_key": "CWE-798",
    "high_entropy": "CWE-798",
    "url_userinfo_secret": "CWE-798",
    "url_query_secret": "CWE-798",
    "url_fragment_secret": "CWE-798",
    "url_webhook_secret": "CWE-798",
    "unsafe_symlink": "CWE-59",
    "unsafe_special_file": "CWE-693",
    "unreadable_file": "CWE-693",
    "oversized_unscanned_file": "CWE-693",
}

_AUDIT_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
}


def _resolve_driver_version() -> str:
    version_file = Path(__file__).resolve().parents[2] / "VERSION"
    if version_file.is_file():
        val = version_file.read_text(encoding="utf-8").strip()
        if val:
            return val
    try:
        from importlib.metadata import version as pkg_version
        return pkg_version("tsar-cli")
    except Exception:
        return "1.3.0"


def emit(findings, out_path: Path):
    rules = {}
    results = []
    for f, line, kind, sev, hint in findings:
        cwe = CWE_MAP.get(kind, "CWE-693")
        rule_id = f"tsar/{kind}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": kind,
                "shortDescription": {"text": hint},
                "properties": {"tags": [cwe, "security"]},
            }
        fp_seed = f"{f}|{kind}|{hint}"
        partial_fp = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16]
        results.append({
            "ruleId": rule_id,
            "level": "error" if sev == "HIGH" else "warning",
            "message": {"text": hint},
            "partialFingerprints": {
                "primaryLocationLineHash": partial_fp,
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f)},
                    "region": {"startLine": line},
                }
            }],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AIGENT-SECURITY",
                "version": _resolve_driver_version(),
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    out_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")


def emit_from_audit_findings(findings_json: Path, out_path: Path) -> dict[str, int]:
    """Emit SARIF 2.1.0 strictly from confirmed audit findings with codeFlows and confidence."""
    from audit_engine import load_json_safely, _validate_findings_python, AuditEngineError

    data = load_json_safely(findings_json, max_root_items=1000)
    val_errors = _validate_findings_python(data)
    if val_errors:
        raise AuditEngineError(f"Refusing to emit SARIF from invalid findings.json: {val_errors[0]}")

    rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    counts = {"confirmed": 0, "needs_validation": 0, "rejected": 0}

    assert isinstance(data, list)
    for item in data:
        verdict = item["verdict"]
        counts[verdict] = counts.get(verdict, 0) + 1
        if verdict != "confirmed":
            # Priority separation: needs_validation and rejected never enter severity-bearing SARIF results
            continue

        fp = item["fingerprint"]
        rule_id = f"aigent-audit/{fp.split('.')[-2] if '.' in fp else 'confirmed'}"
        overall_sev = item["severity"]["overall_severity"]
        conf_score = item["confidence"]["score"]
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.split("/", 1)[1],
                "shortDescription": {"text": item["title"]},
                "properties": {
                    "tags": ["security", "aigent-security-audit"],
                    "precision": conf_score,
                },
            }

        trace = item["trace"]
        sink = trace[-1]
        thread_locations = [
            {
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {"uri": step["file"]},
                        "region": {"startLine": step["line"]},
                    },
                    "message": {"text": f"[{step['kind']}] {step['description']}"},
                }
            }
            for step in trace
        ]
        results.append({
            "ruleId": rule_id,
            "level": _AUDIT_LEVEL_MAP.get(overall_sev, "warning"),
            "message": {
                "text": f"{item['description']} Remediation: {item['remediation']['strategy']}"
            },
            "partialFingerprints": {
                "aigentSecurityFingerprint": fp,
            },
            "properties": {
                "verdict": "confirmed",
                "overallSeverity": overall_sev,
                "confidence": conf_score,
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": sink["file"]},
                    "region": {"startLine": sink["line"]},
                }
            }],
            "codeFlows": [{
                "threadFlows": [{"locations": thread_locations}],
            }],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AIGENT-SECURITY",
                "version": _resolve_driver_version(),
                "rules": list(rules.values()),
            }},
            "properties": {
                "auditSummary": counts,
            },
            "results": results,
        }],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return counts
