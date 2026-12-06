#!/usr/bin/env python3
"""AIGENT-SECURITY report generator: escaped HTML and structured JSON with SHA-256 provenance."""
import argparse
import datetime
import hashlib
import html
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SKILLS = ROOT / "skills"
CLI_DIR = ROOT / "tools" / "aigent-sec-cli"

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AIGENT-SECURITY Security Report</title>
<style>
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 40px; color: #1a1a1a; }
h1 { border-bottom: 2px solid #333; padding-bottom: 8px; }
h2 { margin-top: 40px; border-bottom: 1px solid #ddd; padding-bottom: 4px; }
table { border-collapse: collapse; width: 100%; margin-top: 12px; }
th, td { border: 1px solid #ccc; padding: 6px 10px; text-align: left; font-size: 13px; }
th { background: #f4f4f4; }
.sev-high { color: #b00020; font-weight: 600; }
.sev-medium { color: #b36b00; }
.sev-low { color: #33691e; }
.meta { color: #666; font-size: 12px; }
.summary { background: #f9f9f9; padding: 12px; border-left: 4px solid #333; margin: 16px 0; }
</style>
</head>
<body>
<h1>AIGENT-SECURITY Security Report</h1>
<p class="meta">Generated: {generated} &middot; Manifest version: {manifest_version} &middot; Target: {target}</p>
<p class="meta">Scanner execution: {scanner_status} &middot; Source tree SHA-256: {source_tree_sha256}</p>
<div class="summary">
<strong>Summary:</strong> {high} high, {medium} medium, {low} low findings, {secrets} secrets detected ({confirmed_count} confirmed, {needs_validation_count} needs_validation).
</div>
<h2>Secrets</h2>
{secrets_table}
<h2>Secure Review Findings</h2>
{review_table}
<h2>Crypto Inventory (CBOM)</h2>
{cbom_table}
{audit_section}
</body>
</html>
"""

def run_scanner(script: Path, target: str) -> tuple[str, int]:
    try:
        result = subprocess.run(
            [sys.executable, str(script), target],
            capture_output=True, text=True, timeout=600, check=False,
        )
        return result.stdout + result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "ERROR: scanner timed out after 600 seconds", 124
    except OSError as exc:
        return f"ERROR: unable to execute scanner: {exc}", 127

def read_manifest_version() -> str:
    import yaml
    data = yaml.safe_load((ROOT / "manifest.yaml").read_text(encoding="utf-8"))
    return str(data.get("version", "unknown"))

def parse_secrets(output: str) -> list[dict]:
    rows = []
    pattern = re.compile(r"^BLOCK:\s+(.*):(\d+)\s+\[([^]]+)\]\s*$")
    for line in output.splitlines():
        match = pattern.match(line)
        if match:
            rows.append({"location": f"{match.group(1)}:{match.group(2)}", "kind": match.group(3)})
    return rows

def parse_review(output: str) -> list[dict]:
    rows = []
    pattern = re.compile(r"^(HIGH|MEDIUM|LOW):\s+(.*):(\d+)\s+\[([^]]+)\]\s*(.*)$")
    for line in output.splitlines():
        match = pattern.match(line)
        if match:
            rows.append({
                "severity": match.group(1),
                "location": f"{match.group(2)}:{match.group(3)}",
                "kind": match.group(4),
                "detail": match.group(5),
            })
    return rows

def parse_cbom(output: str) -> dict:
    try:
        return json.loads(output)
    except json.JSONDecodeError:
        return {}

def render_table(rows: list[dict], columns: list[str]) -> str:
    if not rows:
        return "<p>None.</p>"
    head = "".join(f"<th>{html.escape(column, quote=True)}</th>" for column in columns)
    body = []
    for row in rows:
        cells = []
        for column in columns:
            value = str(row.get(column.lower(), ""))
            cls = ""
            if column.lower() == "severity":
                severity = value.lower()
                if severity in {"high", "medium", "low"}:
                    cls = f' class="sev-{severity}"'
            cells.append(f"<td{cls}>{html.escape(value, quote=True)}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    return "<table><thead><tr>" + head + "</tr></thead><tbody>" + "".join(body) + "</tbody></table>"

def render_cbom(cbom: dict) -> str:
    algorithms = cbom.get("algorithms", {})
    if not algorithms:
        return "<p>No algorithms detected.</p>"
    rows = [
        {
            "algorithm": str(name),
            "count": str(info.get("count", 0)),
            "risky": "yes" if name in cbom.get("risky", []) else "no",
        }
        for name, info in algorithms.items()
    ]
    return render_table(rows, ["Algorithm", "Count", "Risky"])

def _status_label(code: int) -> str:
    if code == 0:
        return "completed"
    if code == 1:
        return "completed_with_findings"
    return f"execution_error_{code}"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _collect_structured_provenance(target: str) -> dict:
    target_path = Path(target).expanduser()
    if not target_path.exists():
        return {
            "source_tree_sha256": "",
            "regular_file_count": 0,
            "confirmed_count": 0,
            "needs_validation_count": 0,
            "fingerprints": [],
        }
    sys.path.insert(0, str(CLI_DIR))
    from audit_engine import discover_repository_files

    reg_files, _ = discover_repository_files(target_path)
    tree_sha = hashlib.sha256(
        "\n".join(f"{rel}:{sha}" for rel, sha, _ in reg_files).encode("utf-8")
    ).hexdigest()
    secret_mod = _load_mod("report_secret_mod", SKILLS / "secret-scanner" / "scanner.py")
    review_mod = _load_mod("report_review_mod", SKILLS / "secure-review" / "review.py")
    s_hits, _ = secret_mod.scan_detailed(target_path)
    r_hits, _ = review_mod.review_detailed(target_path)
    confirmed = sum(1 for h in s_hits if h.verdict == "confirmed") + sum(1 for h in r_hits if h.verdict == "confirmed")
    needs_val = sum(1 for h in s_hits if h.verdict == "needs_validation") + sum(1 for h in r_hits if h.verdict == "needs_validation")
    fps = sorted({*(h.fingerprint for h in s_hits), *(h.fingerprint for h in r_hits)})
    return {
        "source_tree_sha256": tree_sha,
        "regular_file_count": len(reg_files),
        "confirmed_count": confirmed,
        "needs_validation_count": needs_val,
        "fingerprints": fps,
    }


def collect(target: str, audit_dir: str | None = None) -> dict:
    secret_output, secret_rc = run_scanner(SKILLS / "secret-scanner" / "scanner.py", target)
    review_output, review_rc = run_scanner(SKILLS / "secure-review" / "review.py", target)
    cbom_output, cbom_rc = run_scanner(SKILLS / "crypto-inventory" / "inventory.py", target)
    provenance = _collect_structured_provenance(target)
    payload = {
        "secrets": parse_secrets(secret_output),
        "review": parse_review(review_output),
        "cbom": parse_cbom(cbom_output),
        "provenance": provenance,
        "scanner_status": {
            "secret_scanner": _status_label(secret_rc),
            "secure_review": _status_label(review_rc),
            "crypto_inventory": _status_label(cbom_rc),
        },
        "scanner_output": {
            "secret_scanner": secret_output,
            "secure_review": review_output,
            "crypto_inventory": cbom_output,
        },
        "scanner_exit_codes": {
            "secret_scanner": secret_rc,
            "secure_review": review_rc,
            "crypto_inventory": cbom_rc,
        },
    }
    if audit_dir:
        sys.path.insert(0, str(CLI_DIR))
        from audit_engine import verify_audit_run, load_json_safely, AuditEngineError

        audit_path = Path(audit_dir).expanduser()
        ver = verify_audit_run(audit_path, target_root=Path(target).expanduser())
        payload["audit_verification"] = ver
        if ver["status"] == "PASS":
            try:
                payload["audit_metadata"] = load_json_safely(audit_path / "run-metadata.json", max_root_items=1000)
            except AuditEngineError:
                pass
    return payload

def generate_html(target: str, data: dict | None = None) -> str:
    data = data if data is not None else collect(target)
    review = data["review"]
    counts = {severity: sum(1 for row in review if row["severity"] == severity)
              for severity in ("HIGH", "MEDIUM", "LOW")}
    prov = data.get("provenance", {})
    audit_html = ""
    if "audit_verification" in data:
        av = data["audit_verification"]
        status_txt = html.escape(str(av.get("status", "UNKNOWN")), quote=True)
        audit_html = f"<h2>Audit Evidence Verification</h2><p>Verification status: <strong>{status_txt}</strong></p>"
    values = {
        "generated": html.escape(datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), quote=True),
        "manifest_version": html.escape(read_manifest_version(), quote=True),
        "target": html.escape(str(target), quote=True),
        "scanner_status": html.escape(json.dumps(data["scanner_status"], sort_keys=True), quote=True),
        "source_tree_sha256": html.escape(str(prov.get("source_tree_sha256", ""))[:16] or "n/a", quote=True),
        "high": counts["HIGH"], "medium": counts["MEDIUM"], "low": counts["LOW"],
        "secrets": len(data["secrets"]),
        "confirmed_count": prov.get("confirmed_count", 0),
        "needs_validation_count": prov.get("needs_validation_count", 0),
        "secrets_table": render_table(data["secrets"], ["Location", "Kind"]),
        "review_table": render_table(review, ["Severity", "Location", "Kind", "Detail"]),
        "cbom_table": render_cbom(data["cbom"]),
        "audit_section": audit_html,
    }
    rendered = HTML_TEMPLATE
    for key, value in values.items():
        rendered = rendered.replace("{" + key + "}", str(value))
    return rendered

def main() -> int:
    parser = argparse.ArgumentParser(description="Generate AIGENT-SECURITY security report")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--format", choices=["html", "json"], default="html")
    parser.add_argument("--output", default="tsar-report.html")
    parser.add_argument("--audit-dir", default=None, help="Optional audit run directory to verify and include")
    args = parser.parse_args()

    data = collect(args.path, audit_dir=args.audit_dir)
    report = {
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "manifest_version": read_manifest_version(),
        "target": args.path,
        "provenance": data["provenance"],
        "secrets": data["secrets"],
        "review": data["review"],
        "cbom": data["cbom"],
        "scanner_status": data["scanner_status"],
        "scanner_exit_codes": data["scanner_exit_codes"],
        "scanner_output": data["scanner_output"],
    }
    if "audit_verification" in data:
        report["audit_verification"] = data["audit_verification"]
    if "audit_metadata" in data:
        report["audit_metadata"] = data["audit_metadata"]

    if args.format == "html":
        output = generate_html(args.path, data)
    else:
        output = json.dumps(report, indent=2)
    Path(args.output).write_text(output, encoding="utf-8")
    print(f"Report written to {args.output}")
    if "audit_verification" in data and data["audit_verification"].get("status") != "PASS":
        return 2
    # Findings are reportable; only scanner execution errors produce a non-zero report status.
    return 2 if any(code not in (0, 1) for code in data["scanner_exit_codes"].values()) else 0

if __name__ == "__main__":
    raise SystemExit(main())
