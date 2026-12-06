# Deterministic Security Audit & Cross-Artifact Evidence Architecture

AIGENT-SECURITY provides a multi-layered security auditing architecture combining guided multi-phase code review (`skills/security-audit/`) with native deterministic execution and cross-artifact verification (`tools/aigent-sec-cli/audit_engine.py`), exposed through `aigent-sec audit` and `aigent-sec audit-verify`.

## Architectural Guarantees

### 1. Deterministic Coverage Ledger & Fail-Closed Scope Boundaries
Every discovered repository subsystem is mapped into canonical RFC 3986 percent-encoded coverage IDs over Unicode NFC tuples (`surface::boundary::subsystem::attack_class[::lifecycle]`), producing collision-free, deterministically ordered ledger identifiers.

- **Fail-Closed Scope Validation & Transparent Exclusions**: Every `--scope <subpath>` argument is validated against path-traversal, control-character, and reserved-device-name rules and must match at least one regular file in the target (preventing vacuous zero-file audits). Excluded subsystems remain visible in `coverage-ledger.json` with `status: "out_of_scope"`, `agent_id: null`, and explicit `unresolved` provenance.
- **Budget & Profile Reservation**: Before scheduling deterministic waves, `audit_engine` reserves critic and validation capacity (`2` slots for `quick`, `3` slots for `standard`/`deep`). Unreachable units are recorded as `status: "deferred"` with reason `budget_cannot_reserve_critics_and_validation`, forcing `run_status: "incomplete"`.
- **Cross-Run Source Diffing**: Passing `--prior-run <dir>` compares per-subsystem SHA-256 regular-file trees against `run-metadata.json`, classifying units as `prior_covered_same_source`, `prior_covered_changed_source`, `prior_confirmed_same_source`, or `prior_confirmed_changed_source`.

### 2. Three-Verdict Priority Separation, Redaction & Confidence Calibration
Findings emitted into `findings.json` strictly separate proven issues from blocked or refuted leads while scrubbing credential literals across all snippets, logs, and SARIF flows:

- `confirmed`: Requires executable non-comment source proof (or structured secret token), ordered `trace` (`entrypoint`/`propagation`/`sink`), multi-pattern redacted `evidence`, `conditions`, target-neutral local `execution`, minimal `remediation`, `severity` (`overall_severity <= impact.score`), and calibrated `confidence` (`high` or `medium`).
- `needs_validation`: Used for pure comment-line static matches or regular-file boundary blockers (`oversized_unscanned_file`). Carries **no severity**, **no execution**, and **no remediation**, preventing unverified leads from inflating vulnerability counts while preserving explicit `blockers` and `validation_plan.local`. Inline block comments followed by executable code (`/* note */ eval(x)`) remain classified as `confirmed`.
- `rejected`: Produced only when `--baseline-rejections <json>` supplies an explicit source-backed `reason` (`>= 12` visible characters) keyed by stable root-cause `fingerprint`.

### 3. Race-Safe Scratch-to-Artifact Promotion
`promote_scratch_artifact()` implements an 11-step host-side promotion gate using retained POSIX directory descriptors (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`) and directory-relative `dir_fd` operations:

- Rejects unallowlisted paths, traversal segments, Windows reserved device names, symlinks, FIFOs/devices, and hard-linked files (`st_nlink != 1`).
- Enforces per-file (`2 MiB`) and cumulative (`8 MiB`) byte caps before and during reads, repeats `fstat` to detect TOCTOU file replacement or size mutation, creates destination files with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, unlinks partial files on write failure, `fsync`s, and returns SHA-256 provenance.

### 4. Cross-Artifact & Source-Grounded Verification (`aigent-sec audit-verify`)
`verify_audit_run()` verifies audit integrity across schema, disk state, and target source files:

1. Enforces streaming JSON preflight limits (`5 MiB` cap, `64` nesting depth, matching delimiters, `500,000` value cap), strict field-level schema validation (`additionalProperties: false` parity), and bundled Node validator execution when `node` is installed.
2. Re-hashes every artifact recorded in `evidence-manifest.json` via component-by-component `O_NOFOLLOW` traversal AND reverse-scans `agents/` to reject uncleaned `scratch/` directories, symlinks, or unindexed rogue files.
3. Enforces bidirectional 1-to-1 linkage between `coverage-ledger.json` `candidate` `result_fingerprints` and active `confirmed` / `needs_validation` records in `findings.json`.
4. Verifies fail-closed target existence, component-by-component `O_NOFOLLOW` regular-file confinement, and `1 <= line <= file_line_count` bounds for every `trace`, `evidence`, `remediation.code_changes`, `starting_paths`, and `reviewed_paths` reference.

## Assurance Boundaries & Limitations
- Deterministic regex/context scanners (`secret-scanner`, `secure-review`, `crypto-inventory`, and the standalone wheel fallback) detect concrete sink patterns, credential formats, entropy anomalies, and weak cryptographic primitives, but **cannot** prove multi-step business-logic or cross-service authorization flaws without human or deep source-guided review.
- `evidence-manifest.json` detects local accidental or post-run artifact mutation relative to the manifest, but local disk files remain replaceable as a set unless anchored via `aigent-sec lifecycle-evidence` (detached Ed25519 reviewer attestation) and `aigent-sec lifecycle-anchor` (external WORM storage).
