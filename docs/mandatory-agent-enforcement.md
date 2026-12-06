# Mandatory Agent Adoption and Enforcement Contract

## Purpose

This contract defines how a supported agent integration must apply AIGENT-SECURITY before, during, and after engineering work. It closes the gap between making AIGENT-SECURITY instructions available and proving that an integration actually invoked the policy and verification steps.

The contract is an integration boundary, not a claim that AIGENT-SECURITY can change model weights, override provider system instructions, or force arbitrary closed models to comply. Enforcement is only claimed for execution paths controlled by an adapter, runtime, repository hook, or CI gate.

## Enforcement levels

| Level | Integration capability | What AIGENT-SECURITY may claim |
|---|---|---|
| E0 — Reference only | User or agent can read AIGENT-SECURITY documentation | Guidance is available; no execution enforcement |
| E1 — Instruction bootstrap | Agent project/global instructions point to AIGENT-SECURITY | Bootstrap is configured; loading and compliance are not guaranteed |
| E2 — Preflight adapter | A controlled adapter invokes the pinned upstream verifier before task execution and blocks on failure | Preflight is enforced on that adapter path |
| E3 — Tool boundary | The adapter checks tool/action requests against the task policy and authorization scope before dispatch | Covered tool calls are gated; uncovered tools are not |
| E4 — Output/commit gate | Generated changes are scanned and policy checks run before acceptance or merge | Covered repository changes are gated by the configured checks |
| E5 — Attested lifecycle | Required review gates are supported by verifiable evidence and authorized reviewer attestations | The recorded lifecycle gates are evidenced; this does not prove absence of all vulnerabilities |
| E6 — Reference host conformance | One tested host path composes pinned policy injection, guarded tool dispatch, real output checks, and E5 evidence handling | Host-specific conformance only; no universal provider enforcement, and lifecycle completion still requires every E5 reviewer gate |

An integration must report its actual highest level and the specific paths covered. Levels are cumulative only when every preceding requirement is met.

## Required adapter lifecycle

### 1. Bootstrap and identity

Before starting a security-sensitive engineering task, the adapter MUST:

1. Identify the agent/runtime and its integration mode.
2. Resolve the authoritative AIGENT-SECURITY repository and immutable commit SHA.
3. Fetch and validate the manifest and all four core directives from that same commit.
4. Validate repository identity, manifest schema, strict mode, and fail-closed settings.
5. Select applicable domains from the manifest. Heuristic selection may propose domains, but the adapter must permit explicit operator overrides and must not silently omit an explicitly selected domain.
6. Stop the controlled task path if required policy cannot be fetched, validated, or pinned.

A branch name such as `main` is a discovery reference, not immutable provenance. Every policy file used for one task must resolve to the same recorded commit SHA.

### 2. Policy context

The adapter MUST provide the model with the verified policy context before implementation begins. The context MUST identify:

- AIGENT-SECURITY repository and immutable commit SHA.
- Manifest version and manifest SHA-256.
- Four core directive paths and their content hashes.
- Applicable domain names, rule paths, and content hashes.
- The enforcement level actually active.
- Any policy files that could not be loaded and the resulting blocked/degraded state.

Do not report a policy file as loaded merely because its URL or path was supplied to the model.

### 3. Tool/action boundary

Where an integration controls tool dispatch, it SHOULD classify each proposed action before execution. At minimum, the adapter must distinguish read-only inspection, repository modification, external network access, credential/secret access, deployment, and irreversible actions.

The adapter MUST enforce the user's authorization and the platform's permission boundary independently of AIGENT-SECURITY. AIGENT-SECURITY policy cannot grant permissions the user or platform did not grant. High-impact or irreversible actions require the explicit approval required by the host platform and the applicable AIGENT-SECURITY rules.

If the integration cannot intercept tool calls, it MUST report E3 as unsupported rather than imply runtime enforcement.

### 4. Output and change verification

Before accepting generated code or a repository change, the integration MUST run the configured deterministic checks over the actual changed content, not merely the model's explanation. At minimum:

- Secret scanning over changed files.
- Secure code review/scanning over changed files.
- Relevant repository tests and policy checks.
- A clear non-zero result when a blocking check fails.

A scanner pass is not a proof of vulnerability absence. Logic flaws, threat-model gaps, and false negatives still require appropriate human review.

### 5. Evidence

For each controlled task, the adapter SHOULD emit a machine-readable record containing:

- Task/run identifier and timestamp.
- Agent/runtime and adapter version.
- AIGENT-SECURITY commit SHA, manifest version/hash, and loaded policy hashes.
- Selected domains and enforcement level.
- Checks executed, versions, exit codes, and artifact hashes.
- Checks skipped, with explicit reasons.
- Gate decisions and reviewer identity where applicable.

Evidence MUST distinguish observed execution from requested or planned execution. A local JSON record is not a signed attestation or tamper-proof audit log. Use the lifecycle evidence and reviewer-signature facilities when authenticated review evidence is required.

## Fail-closed behavior

For a controlled security-sensitive task path, the adapter MUST block implementation when:

- The upstream commit cannot be pinned.
- The manifest or required core directives fail validation.
- The manifest requests strict/fail-closed behavior and required policy cannot be loaded.
- The selected domain rules are missing or inconsistent.
- A mandatory blocking check fails.

The adapter may provide non-executable explanatory guidance about the failure, but must not silently downgrade to advisory mode or label the task compliant.

## Conformance tests

An adapter claiming E2 or higher MUST provide automated tests demonstrating:

1. A valid immutable AIGENT-SECURITY snapshot is loaded and its SHA is recorded.
2. A changed manifest or policy file changes the recorded hash.
3. An unavailable manifest or missing core directive blocks the task.
4. A stale or mixed-commit policy set is rejected.
5. An explicitly selected unknown domain is rejected.
6. A failed secret/security check blocks acceptance.
7. A skipped check is reported as skipped, never passed.
8. A tool action outside the user's authorization is denied by the host boundary.
9. Evidence records distinguish PASS, FAIL, BLOCKED, and NOT_RUN.
10. The adapter reports unsupported enforcement capabilities honestly.

A conformance test suite must test the adapter's real invocation path. Unit tests of a helper function alone do not establish that the host agent actually calls the adapter.


### Output verification and evidence API

The `tools/aigent-sec-cli/output_verification.py` module provides a fail-closed E4 building block. It hashes actual changed files, binds observed check results to immutable AIGENT-SECURITY and manifest provenance, records skipped/missing/failed checks, and refuses acceptance unless every trusted required check is PASS. Its JSON digest detects record modification but is not a signature or tamper-proof attestation. E4 is not claimed for an agent integration until the host invokes this gate for every covered change, obtains checks from real processes, protects required-check configuration and evidence storage, blocks bypasses, and passes host-level conformance tests.


### E5 output-verification attestation integration

Every lifecycle task plan includes an `output_verification` gate. Before an authorized reviewer can sign this gate, AIGENT-SECURITY validates the referenced E4 evidence schema and digest, requires a PASS decision, and confirms every mandatory check is PASS with exit code 0 and no missing or failed checks. The Ed25519 reviewer attestation then binds the exact evidence file hash, lifecycle context, upstream commit, reviewer identity, gate decision and timestamp. The reviewer private key remains external. See [E5 Output Attestation](e5-output-attestation.md). This integration covers the controlled lifecycle CLI/audit path; it does not automatically intercept every provider or host write path.

## Compatibility reporting

Every supported-agent entry must state:

- Integration mechanism and supported product/runtime versions.
- Whether bootstrap is automatic, project-scoped, global, or manual.
- Whether preflight is automatically invoked.
- Whether tool calls can be intercepted.
- Whether output checks are mandatory.
- What evidence is produced.
- Known limitations and the verified enforcement level.

A prompt file, Agent Skill, MCP tool description, or repository instruction file alone is E0/E1. It is not E2+ unless the host integration demonstrably invokes and enforces the corresponding control.

## Current AIGENT-SECURITY implementation boundary

The repository provides policy files, agent instructions and skills, an immutable upstream preflight verifier, the `aigent-sec agent-gate` launch adapter, a reusable `ToolBoundary` dispatch API, lifecycle planning and initialization, local scanning, repository CI, and signed lifecycle evidence primitives. Automated tests cover the CLI launch gate and the reusable dispatch boundary.

The current E2 claim applies only to commands launched through `aigent-sec agent-gate`. The `ToolBoundary` API is an E3 building block, not proof that any named provider integration intercepts every tool call. A host integration must register tools in trusted code, supply authenticated identity/scopes, verify action-bound approvals, persist audit events, route every covered invocation through the boundary, and pass host-level bypass/conformance tests before E3 can be claimed for that integration. Closed or chat-only model products that expose no supported pre-execution or tool-dispatch integration remain outside AIGENT-SECURITY's direct enforcement boundary.


### E6 reference host integration

The `tools/aigent-sec-cli/reference_host.py` module composes the controlled E2-E5 path: it initializes an evidence-backed lifecycle run, fetches and hash-checks the exact pinned policy content, injects that content into the host agent callback, routes the exposed tools through `ToolBoundary`, and runs trusted host-configured checks over the host-collected changed-file set. It requires secret scanning, secure code review, and repository tests. Passing output evidence is written but the E5 `output_verification` gate remains `PENDING` until an authorized external reviewer signs it. See [E6 Reference Host](e6-reference-host.md).

E6 may be claimed only for a concrete host runtime whose actual invocation and tool surfaces pass end-to-end bypass/conformance tests. The reference adapter is not a sandbox, cannot prove a model cognitively read or obeyed the injected policy, and does not intercept capabilities the host exposes outside its guarded dispatcher. A Python callback is not an isolation boundary. The reference adapter tests establish the library contract, not compatibility with every external provider.

### Provider integration: Claude Code

AIGENT-SECURITY provides a Claude Code native command-hook profile in `integrations/claude-code/settings.json`. `UserPromptSubmit` performs fail-closed upstream verification and injects paths to hash-verified policy files; `PreToolUse` prevents all other tool calls until every required policy file has been successfully read, then routes the supported file tools through `ToolBoundary`. `PostToolUse` records successful policy reads and provider tool outcomes. The strict profile blocks Bash, PowerShell, subagents, web, MCP, and unknown tools. See [Claude Code enforcement](claude-code-enforcement.md).

This is a concrete integration for the supported Claude Code hook path, not universal provider enforcement. Its live conformance must be tested on the target Claude Code version and environment. Claude Code's `@file` mentions bypass Read tool hooks, so the user or administrator must disable file mentions using the documented user/managed setting; project settings alone do not enforce that environment variable.
