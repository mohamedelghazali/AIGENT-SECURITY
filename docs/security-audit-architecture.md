# Deterministic Security Audit & Cross-Artifact Evidence Architecture

AIGENT-SECURITY integrates two complementary layers for repository security auditing:

1. **Agentic Audit Skill (`skills/security-audit/`)**: Upstream Cloudflare Security Audit Skill (`MIT`, preserved verbatim per `THIRD_PARTY_NOTICES.md`) providing structured 6-phase agentic reconnaissance, hunting, coverage-critic, validation, and Node schema validators (`validate-findings.cjs`, `validate-coverage-ledger.cjs`).
2. **Native Deterministic Audit & Cross-Artifact Verification Engine (`tools/aigent-sec-cli/audit_engine.py`)**: Pure-Python deterministic execution, scope/budget enforcement, race-safe `O_NOFOLLOW` artifact promotion, and source-grounded cross-artifact verification exposed via `aigent-sec audit` and `aigent-sec audit-verify`.

## Architectural Guarantees

### 1. Deterministic Coverage Ledger & Explicit Scope Boundaries
Every discovered subsystem is mapped into canonical RFC 3986 percent-encoded coverage IDs over Unicode NFC tuples (`surface::boundary::subsystem::attack_class[::lifecycle]`), producing byte-identical IDs to `validate-coverage-ledger.cjs`.

- **No Silent Exclusions**: When `--scope <subpath>` is supplied, out-of-scope repository subsystems remain visible in `coverage-ledger.json` with `status: "out_of_scope"`, `agent_id: null`, and explicit `unresolved` provenance.
- **Budget & Profile Reservation**: Before scheduling deterministic waves, `audit_engine` reserves critic and validation capacity (`2` slots for `quick`, `3` slots for `standard`/`deep`). Unreachable units are recorded as `status: "deferred"` with reason `budget_cannot_reserve_critics_and_validation`, forcing `run_status: "incomplete"`.
- **Cross-Run Source Diffing**: Passing `--prior-run <dir>` compares per-subsystem SHA-256 regular-file trees against `run-metadata.json`, classifying units as `prior_covered_same_source`, `prior_covered_changed_source`, `prior_confirmed_same_source`, or `prior_confirmed_changed_source`.

### 2. Three-Verdict Priority Separation & Confidence Calibration
Findings emitted into `findings.json` strictly separate proven issues from blocked or refuted leads:

- `confirmed`: Requires executable non-comment source proof (or structured secret token), ordered `trace` (`entrypoint`/`propagation`/`sink`), redacted `evidence`, `conditions`, target-neutral local `execution`, minimal `remediation`, `severity` (`overall_severity <= impact.score`), and calibrated `confidence` (`high` or `medium`).
- `needs_validation`: Used for comment-only static matches or regular-file boundary blockers (`oversized_unscanned_file`). Carries **no severity**, **no execution**, and **no remediation**, preventing unverified leads from inflating vulnerability counts while preserving explicit `blockers` and `validation_plan.local`.
- `rejected`: Produced only when `--baseline-rejections <json>` supplies an explicit source-backed `reason` (`>= 12` visible characters) keyed by stable root-cause `fingerprint`.

### 3. Race-Safe Scratch-to-Artifact Promotion
`promote_scratch_artifact()` implements an 11-step host-side promotion gate using retained POSIX directory descriptors (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`) and directory-relative `dir_fd` operations:

- Rejects unallowlisted paths, traversal segments, Windows reserved device names, symlinks, FIFOs/devices, and hard-linked files (`st_nlink != 1`).
- Enforces per-file (`2 MiB`) and cumulative (`8 MiB`) byte caps before and during reads, repeats `fstat` to detect TOCTOU file replacement or size mutation, creates destination files with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, `fsync`s, and returns SHA-256 provenance.

### 4. Cross-Artifact & Source-Grounded Verification (`aigent-sec audit-verify`)
Standalone schema checks validate individual JSON files in isolation; `verify_audit_run()` closes cross-file and hallucinated-path gaps by verifying:

1. Upstream Node validators (`validate-findings.cjs`, `validate-coverage-ledger.cjs`) when `node` is installed, plus native Python structural/semantic checks (`5 MiB` cap, `64` nesting depth, `500,000` value cap).
2. `evidence-manifest.json` SHA-256 digests and exact byte lengths over `run-metadata.json`, `architecture.md`, `coverage-ledger.json`, `findings.json`, Markdown reports, and all promoted `agents/<agent_id>/artifacts/*` files.
3. Bidirectional 1-to-1 linkage between `coverage-ledger.json` `candidate` `result_fingerprints` and active `confirmed` / `needs_validation` records in `findings.json`.
4. `O_NOFOLLOW` regular-file existence and `1 <= line <= file_line_count` bounds inside the target repository for every `trace`, `evidence`, `remediation.code_changes`, `starting_paths`, and `reviewed_paths` reference.

## Assurance Boundaries & Limitations
- Deterministic regex/context scanners (`secret-scanner`, `secure-review`, `crypto-inventory`) detect concrete sink patterns, credential formats, entropy anomalies, and weak cryptographic primitives, but **cannot** prove multi-step business-logic or cross-service authorization flaws without human or deep source-guided review (`skills/security-audit/`).
- `evidence-manifest.json` detects local accidental or post-run artifact mutation relative to the manifest, but local disk files remain replaceable as a set unless anchored via `aigent-sec lifecycle-evidence` (detached Ed25519 reviewer attestation) and `aigent-sec lifecycle-anchor` (external WORM storage).
