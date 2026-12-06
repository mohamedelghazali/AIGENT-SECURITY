# Changelog

All notable changes to AIGENT-SECURITY are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html)

## [Unreleased]

## [1.3.0] — 2026-12-06

### Security
- **Claude Code Hook Authorization & Trust Boundaries (`tools/aigent-sec-cli/claude_code_hook.py`)**: Aligned canonical upstream verification to `mohamedelghazali/AIGENT-SECURITY` with redirect-disabled HTTPS fetching (`_NoRedirect`), per-identity 32-byte HMAC-SHA256 session-state authentication, root/system-owned managed configuration precedence, rejection of partial `PostToolUse` policy reads (`offset`/`limit`), ancestor-aware audit-directory containment, and case-insensitive write denial across control-plane paths (`.claude/`, `.git/`, `.github/`, `.mcp.json`, `manifest.yaml`, `system/`, `skills/`, `tools/`).
- **Trusted Read-Only Scanner Execution (`DEF-03`, `P0-GAP-01`, `P0-GAP-02`)**: Restricted read-only `Bash` scanner commands under the strict Claude Code hook profile to executables resolved within trusted installation or active Python binary roots, blocking untrusted `PATH` binaries, missing executables, Windows working-directory `PATHEXT` shadowing, workspace `.venv` interpreters, `%` and `^` shell metacharacters, UNC/device paths, and NTFS Alternate Data Streams (`:`), while supporting cross-platform Windows backslash paths.
- **Secret Scanner & Static Review Hardening (`skills/secret-scanner/scanner.py`, `skills/secure-review/review.py`)**: Enforced `O_NOFOLLOW` regular-file descriptor reads, unconditional symlink/reparse-point and FIFO/special-file rejection (including links targeting pruned cache directories), a 16 MB scan ceiling with fail-closed `oversized_unscanned_file` reporting above 16 MB, BOM and BOM-less UTF-16/UTF-32 decoding, scanning of committed `vendor/`/`dist/`/`build/` directories, JSON/dict and compound-environment secret context matching, URL userinfo/query/fragment/webhook secret detection, and multi-line SQL injection and `shell=True` static review rules.
- **Windows & NTFS Reliability (`P0-GAP-03`, `O_BINARY`)**: Added Python 3.10+ NTFS junction and reparse-point detection via `os.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT` across hook and scanner entry points, and added explicit `getattr(os, "O_BINARY", 0)` binary file flags across all binary `os.open()` calls so embedded `0x1A` (`Ctrl-Z`) and CRLF bytes do not truncate 32-byte HMAC keys or scanned source files on Windows.
- **LSP Reliability & ReDoS Protection (`tools/aigent-sec-lsp/`)**: Fixed non-symlink `rules.json` path resolution from both `out/` and `src/`, guarded `RegExp.exec` against zero-length match infinite loops (CWE-835), bounded `sql_injection` regex matching against polynomial backtracking (CWE-1333) with per-line length and match caps, and enabled `--self-check` runtime verification in CI.

### Added
- Integrated Cloudflare's MIT-licensed `security-audit` Agent Skill package (`skills/security-audit/`) at upstream commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`, including companion domain references, `report-schema.json`, coverage-ledger and findings validators, and 65 validator tests.
- Added the primary `aigent-sec` Agent Skill (`skills/aigent-sec/SKILL.md`), `aigent-sec` / `aigent-sec-claude-hook` / `aigent-sec-lsp` console entry points, decoupled 7-agent persistent host/agent installer (`tools/aigent-sec-installer/universal_installer.py`), unified `llms-full.txt` bundle generator (`scripts/build_agent_bundle.py`), deterministic 3-state adoption and `AC-01`–`AC-04` conformance verifiers (`tools/aigent-sec-conformance/`), and adversarial/cross-platform P0 regression suite (`tests/test_p0_security_remediation.py`).

### Changed
- Standardized active project, documentation, workflow, CLI output, SARIF driver (`AIGENT-SECURITY` `1.3.0`), LSP, web dashboard, governance marker (`<!-- BEGIN AIGENT-SECURITY GOVERNANCE -->`), and upstream URL references from `TSAR` to `AIGENT-SECURITY`, introducing primary `AIGENT_SECURITY_CLAUDE_*` and `AIGENT_SECURITY_DIR` configuration variables while retaining backward-compatible fallbacks.
- Synchronized package and manifest versions to `1.3.0` across `VERSION`, `manifest.yaml`, `pyproject.toml`, `tools/aigent-sec-cli/pyproject.toml`, `tools/aigent-sec-lsp/package.json`, `tools/aigent-sec-web/package.json`, and regenerated `llms-full.txt`.
- Standardized the root repository license to the MIT License (`LICENSE`, `THIRD_PARTY_NOTICES.md`).

### Fixed
- Isolated checksum-verified OPA downloads in `.github/workflows/test.yml` and `.github/workflows/release-gates.yml` to `$RUNNER_TEMP` with `trap` exit cleanup so CI artifacts never contaminate repository self-scans, and scoped `.terraform` pruning strictly to generated `providers/`, `modules/`, and `plugins/` subdirectories inside verified Terraform module directories while keeping `.tf`, `.terraform.lock.hcl`, and cached `.tfstate` files scanned.
- Hardened `tools/aigent-sec-conformance/verify_adoption.py` with anti-loophole, freshness, and honest web-only `OptionalCheck(available=False, executed=False)` reporting, and wired `tests/test_p0_security_remediation.py` into native `windows-latest` CI.

### Compatibility & Known Limitations
- Legacy CLI entry points (`tsar`, `tsar-claude-hook`, `tsar-lsp`), PyPI distribution identifiers (`tsar-cli`, `tsar-governance`), `tsar/...` v1 JSON/SARIF wire namespaces, `TSAR_*` environment variable fallbacks, `.tsar/` local state paths, and active `TSAR-Main-Protection` GitHub ruleset check-run names (`TSAR Self-Test`, `TSAR Validate Rules`, `TSAR Orchestrator`) remain intact for backward compatibility.
- Passing repository tests and CI checks establish deterministic behavior only for the executed checks and tested inputs; they do not guarantee model instruction compliance, certify the absence of vulnerabilities, or constitute live AWS deployment verification of the optional `aws-worm-service` candidate.

## [1.2.0] — Stable Release, 2026-11-18

### Added
- AWS Lambda external audit-anchor service with S3 Object Lock COMPLIANCE retention, DynamoDB transactional sequencing/idempotency, and AWS KMS Ed25519 receipts.
- GitHub Actions OIDC deployment workflow with durable Terraform state and authenticated live qualification.
- Release qualification records separating historical v1.1.1 evidence from the 1.2.0 stable release (2026-11-18).

### Changed
- Updated TSAR component version metadata to 1.2.0 for the next stable release.


## [1.1.1] — 2026-10-31

### Fixed
- Corrected repository-root resolution in the 39 affected top-level pytest modules.
- Updated secret and static-review scanners to support file targets and reject invalid paths; reduced URL entropy false positives without excluding tests or examples.
- Escaped dynamic HTML report values and exposed scanner execution status.
- Extended SARIF output to include secret-scanner findings.
- Updated `tsar init` to vendor `rules/` and `system/`, derive the manifest version, and preserve an existing pre-commit hook through a backup wrapper.
- Corrected OWASP LLM Top 10 2026 rule filenames and content for LLM06, LLM07, LLM09, and LLM10.
- Hardened the composite action ref handling and clarified the ML-KEM algorithm naming.

### Changed
- Bumped the manifest and component versions to 1.1.1.
- Corrected documentation to report 37 rule domains.

## [1.1.0] — 2026-10-31

### Added
- Full OWASP LLM Top 10 rules (LLM01 through LLM10), completing LLM02, LLM05,
  LLM06, LLM07, LLM09, and LLM10.
- `rules/agentic-ai/multi-agent-privilege.md` and `rules/agentic-ai/rag-security.md`.
- `rules/data/retention.md`, `rules/data/database-encryption.md`,
  `rules/data/backup-and-recovery.md`, `rules/data/data-migration.md`,
  `rules/data/secure-deletion.md`.
- `rules/quantum/` (ML-KEM, ML-DSA, SLH-DSA, hybrid design, key rotation).
- `rules/blockchain/` (Solidity, Solana, wallet integration).
- `rules/ml-ops/` (pipeline security, feature store, model registry).
- `rules/cloud/` (AWS, GCP, Azure, multi-cloud).
- `rules/containers/` (Docker, image signing, runtime security).
- `rules/api/` (REST, GraphQL, gRPC, WebSocket).
- `rules/iam/` (design, OAuth/OIDC, SCIM, session management).
- `rules/supply-chain/` (SBOM/SLSA, dependency integrity, artifact signing).
- `rules/messaging/` (Kafka, RabbitMQ, NATS, Pub/Sub, idempotency, poison message).
- `rules/database/` (PostgreSQL, MySQL, MongoDB, Redis, multi-tenant, replication).
- `rules/observability/` (metrics, tracing, logging, alerting).
- `rules/secrets/` (Vault, AWS Secrets Manager, SOPS).
- `rules/networking/` (DNS, mTLS, service mesh, WAF, zero trust, load balancer).
- `rules/compute/` (serverless, confidential computing).
- `rules/testing/` (security testing, fuzzing, chaos, penetration testing).
- `rules/governance/` (policy-as-code, exceptions, vendor risk, change management, risk assessment).
- `rules/privacy/` (data minimization, anonymization, differential privacy, consent, DSR, privacy-by-design).
- `rules/threat-intel/` (STIX/TAXII, IOC integration, detection engineering, threat hunting).
- `rules/forensics/` (acquisition, chain of custody, analysis).
- `rules/identity-federation/` (SAML, OIDC, SCIM, IdP hardening).
- `rules/email/` (authentication, secure gateway, encryption, anti-phishing).
- `rules/endpoint/` (EDR, MDM, disk encryption, patch management, application control).
- `rules/backup/` (strategy, immutability, air-gap, ransomware resilience).
- `rules/disaster-recovery/` (planning, testing, failover, communications).
- `rules/legal-hold/` (preservation, evidence handling, privilege).
- `rules/application-security/` (SPA, CSP, mobile, desktop).
- `rules/infrastructure/` (hypervisor, container orchestration, virtualization).
- `rules/development/` (secure SDLC, code review, pair programming, dependency review).
- `rules/emerging/` (advanced AI agents, quantum migration, IoMT, autonomous systems).
- `.github/actions/aigent-sec-verify/action.yml` — composite GitHub Action.
- `scripts/check-no-empty-files.py` — empty file detection.
- `tests/test_no_empty_files.py` — pytest for empty files.
- `tools/aigent-sec-cli/tsar.py` — `report`, `compliance`, `drift` commands.
- `tools/aigent-sec-orchestrator/` — unified pipeline runner.
- `tools/aigent-sec-report/` — HTML/JSON report generator.
- `tools/aigent-sec-lsp/` — language server for editors.
- `tools/aigent-sec-web/` — read-only dashboard.
- Compliance mappings: SOC 2, ISO 27001:2022, PCI DSS 4.0, HIPAA, GDPR.

### Changed
- `manifest.yaml` bumped to 1.1.0 with 38 active groups covering ~170 rule files.
- `verify-all.sh` restructured to 15 checks plus a "no empty files" step.
- `tests/test_final_review.py` reduced to 14 tests.
- `README.md`, `docs/final-review.md`, `CONTRIBUTING.md` updated to reflect
  current checks and remove obsolete language checks.

### Fixed
- Empty files in `rules/owasp-llm/`, `rules/agentic-ai/`, `rules/data/`, and
  `.github/actions/aigent-sec-verify/` now contain complete content.
- `manifest.yaml` now references every rule file in the repository.

## [1.0.0] — 2026-10-31

### Added

#### Core
- `manifest.yaml` with lifecycle, enforcement, and active file list.
- `system/CORE_DIRECTIVE.md`, `DO_NOT_GENERATE.md`, `ENFORCEMENT_LEVELS.md`, `LIFECYCLE.md`.

#### Cryptography
- `rules/crypto/algorithms.md`, `key-management.md`, `nonce-and-aead.md`, `post-quantum.md`, `constant-time.md`, `anti-patterns.md`.
- `rules/quantum/ml-kem.md`, `ml-dsa.md`, `slh-dsa.md`, `hybrid-design.md`, `key-rotation.md`.

#### AI Security
- `rules/owasp-llm/` — LLM01, LLM03, LLM04, LLM08.
- `rules/agentic-ai/` — tool-scoping, memory-integrity.
- `rules/ai-models/` — training-pipeline, inference-security, model-supply-chain.

#### Web and API
- `rules/owasp-web/` — A01 through A10.
- `rules/api/` — REST, GraphQL, gRPC, WebSocket.
- `rules/application-security/` — SPA, CSP, mobile, desktop.

#### Platform
- `rules/platform/` — web, iOS, Android, desktop, embedded, distributed, serverless-edge, Kubernetes, IoT.
- `rules/containers/` — Docker, image signing, runtime security.
- `rules/infrastructure/` — hypervisor, container orchestration, virtualization.
- `rules/compute/` — serverless, confidential computing.

#### Data and Storage
- `rules/data/` — PII, logging, database encryption, backup, migration, deletion.
- `rules/database/` — PostgreSQL, MySQL, MongoDB, Redis, multi-tenant, replication.
- `rules/backup/` — strategy, immutability, air-gap, ransomware resilience.
- `rules/disaster-recovery/` — planning, testing, failover, communications.
- `rules/legal-hold/` — preservation, evidence handling, privilege.

#### Cloud and Identity
- `rules/cloud/` — AWS, GCP, Azure, multi-cloud.
- `rules/iam/` — design, OAuth/OIDC, SCIM, session management.
- `rules/identity-federation/` — SAML, OIDC federation, SCIM provisioning, IdP hardening.
- `rules/secrets/` — Vault, AWS Secrets Manager, SOPS.

#### Networking
- `rules/networking/` — DNS, mTLS, service mesh, WAF, zero trust, load balancer.
- `rules/email/` — authentication, gateway, encryption, anti-phishing.
- `rules/endpoint/` — EDR, MDM, disk encryption, patch management, application control.

#### Operations
- `rules/messaging/` — Kafka, RabbitMQ, NATS, Pub/Sub, idempotency, poison message.
- `rules/observability/` — metrics, tracing, logging, alerting.
- `rules/testing/` — security testing, fuzzing, chaos, penetration testing.
- `rules/governance/` — policy-as-code, exceptions, vendor risk, change management, risk assessment.
- `rules/development/` — secure SDLC, code review, pair programming, dependency review.

#### Security Domains
- `rules/hardware/` — TPM, HSM, Secure Enclave, secure boot, side channels.
- `rules/supply-chain/` — SBOM/SLSA, dependency integrity, artifact signing.
- `rules/privacy/` — data minimization, anonymization, differential privacy, consent, DSR, privacy-by-design.
- `rules/threat-intel/` — STIX/TAXII, IOC integration, detection engineering, threat hunting.
- `rules/forensics/` — acquisition, chain of custody, analysis.
- `rules/emerging/` — advanced AI agents, quantum-safe migration, IoMT, autonomous systems.

#### Skills
- `skills/secret-scanner` — 20+ patterns, entropy detection.
- `skills/secure-review` — SQL injection, command injection, eval, pickle, XSS, SSRF, path traversal, TLS bypass, weak crypto, weak random.
- `skills/threat-modeler` — STRIDE generator.
- `skills/crypto-inventory` — CBOM generator.

#### Tools
- `tools/aigent-sec-cli` — scan, inventory, lint, version, drift, threat-model, report, compliance, init.
- `tools/aigent-sec-orchestrator` — pipeline runner with JSON/Markdown output.
- `tools/aigent-sec-report` — HTML/JSON report generator.
- `tools/aigent-sec-lsp` — language server for editors.
- `tools/aigent-sec-web` — read-only dashboard.

#### Examples
- Secure examples in Python, Node.js, Go, Rust, Java, Kotlin, Swift, React Native, Flutter.
- Infrastructure examples: Docker, docker-compose, seccomp, Kubernetes, Nomad, Terraform.
- Anti-patterns documented with secure replacements.

#### Integrations
- GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure DevOps.
- Pre-commit hook with installer.

#### Compliance
- SOC 2, ISO 27001:2022, PCI DSS 4.0, HIPAA, GDPR mappings.
- Referenced-rules validation test.

#### Agents
- 15 prompt files: claude, claude-code, gpt, deepseek-coder, qwen-coder, gemini, llama, cursor, github-copilot, manus, windsurf, superninja, replit-agent, devin, kimi.

#### Tests
- Test suite covering every rule domain, all examples, CLI, orchestrator, reports, LSP build, policy compilation, compliance references.

#### Documentation
- Getting started, agent integration, agent behavior, compatibility matrix.
- CI/CD, threat model template, incident response, operations runbook.
- Benchmarks, rule authoring, SARIF, security model, coverage matrix.
- Cloud, ML-Ops, privacy, threat intel, forensics, dashboard, multi-cloud.
- Networking, compute, governance, testing, email, endpoint, identity federation, reporting, backup, DR, legal hold, operations CLI, appsec, infrastructure, development, emerging tech, orchestrator.
- Architecture, final review, roadmap, glossary, FAQ.
