"""SARIF 2.1.0 emitter for AIGENT-SECURITY findings."""
import json
from pathlib import Path

CWE_MAP = {
    "sql_injection": "CWE-89",
    "command_injection": "CWE-78",
    "eval_usage": "CWE-95",
    "pickle_load": "CWE-502",
    "innerhtml": "CWE-79",
    "dangerous_html": "CWE-79",
    "ssrf": "CWE-918",
    "path_traversal": "CWE-22",
    "tls_disabled": "CWE-295",
    "weak_crypto": "CWE-327",
    "weak_random": "CWE-338",
    "aws_key": "CWE-798",
    "anthropic_key": "CWE-798",
    "google_api": "CWE-798",
    "stripe_key": "CWE-798",
    "db_url": "CWE-798",
    "jwt": "CWE-798",
    "openai_key": "CWE-798",
    "github_token": "CWE-798",
    "private_key": "CWE-798",
    "high_entropy": "CWE-798",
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
        results.append({
            "ruleId": rule_id,
            "level": "error" if sev == "HIGH" else "warning",
            "message": {"text": hint},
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
    out_path.write_text(json.dumps(sarif, indent=2))
