# AIGENT-SECURITY Orchestrator

Runs all AIGENT-SECURITY checks in a single pipeline and emits unified reports.

## Steps
- `lint`: validate AIGENT-SECURITY rules and manifest.
- `secrets`: scan for hardcoded secrets.
- `review`: static security review.
- `cbom`: cryptographic inventory.
- `compliance`: verify compliance mapping references (soc2, iso27001, pci-dss, hipaa, gdpr).

## Usage
```bash
python tools/aigent-sec-orchestrator/orchestrator.py . --format markdown --output aigent-security-orchestrator.md
python tools/aigent-sec-orchestrator/orchestrator.py . --format json --output aigent-security-orchestrator.json
```

## CI Integration
```yaml
- name: AIGENT-SECURITY orchestrator
  run: |
    python tools/aigent-sec-orchestrator/orchestrator.py . \
      --format markdown \
      --output aigent-security-orchestrator.md
- uses: actions/upload-artifact@c2acdedd35a8824a1552c7137f8c18288c3ea469
  with:
    name: aigent-security-orchestrator
    path: aigent-security-orchestrator.md
```

## Exit Codes
- 0: all steps passed.
- 1: at least one step failed.
- 2: tooling error.

## Design
- Deterministic: same inputs produce same outputs.
- No network calls except compliance fetch (optional).
- No side effects on the target project.
- JSON output machine-parseable for downstream tooling.
