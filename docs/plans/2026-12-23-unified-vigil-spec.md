# Unified Vigil · product specification

23 December 2026 · baseline 0.11.0 at `3ad03fd` · [Delivery plan](2026-12-23-unified-vigil-plan.md)

## What users should be able to do

Open an authorized local project, review existing security findings, understand an unfamiliar warning in plain language and verify a correction. Running without a model must remain useful. A user who starts in the CLI should be able to select the same scan in Desktop or MCP. A missing file, unavailable model or interrupted scan must never create a false claim of successful remediation.

## Responsibilities

| Interface | Responsibilities | Boundary |
|---|---|---|
| Go core | Deterministic results, evidence, coverage, history, model adapters, instruction catalogue and verification | Authoritative result for every surface |
| CLI | Scriptable access, versioned JSON, reports and threshold exit codes | Keep human text separate from machine output |
| MCP | Advertise available tools and templates for the active permissions | stdio only, honour read-only and offline modes |
| Desktop | Native project selection, report navigation, accessible explanations, model selection | Rust controls the bundled process. The webview only invokes explicit operations |
| Forge | Independent research, authorized dataset review, evaluation and model qualification | Separate laboratory. No automatic transfer of source code or user history |

The [architecture](../ARCHITECTURE.md) and [security model](../security-model.md) govern existing behavior. Desktop is a sibling repository. Use a known binary version with a digest and a checked report schema. No second rule engine or parallel store of scan results is required.

## Required behavior

1. **Local first.** A scan or review started with `--offline` disables the model and OSV, even when both were configured. The older `--no-llm` and `--no-osv` controls remain independent. Offline and read-only have distinct meanings. Local history can still be written. Avoid treating a provider launched on the workstation as proof that no remote access occurs.
2. **Evidence and coverage.** Show active and suppressed counts, file coverage, truncation and warnings alongside the threshold result. Preserve CLI status 0 for no threshold breach, 1 for an error and 2 for a rendered report that meets the threshold. On a zero-file or incomplete result, avoid reporting an all-clear. Keep cancelled operations distinct from failures.
3. **Repeat verification.** A finding that still matches remains present. A missing match justifies a cleared status only if the relevant path and rule were checked with sufficient coverage. Include an explicit reason where coverage is inconclusive. A change in baseline, inline suppression, file size limit or ruleset does not prove a fix.
4. **Shared history.** Resolve the selected scan by ID under the chosen root. Never interpret stored HTML or model text as trusted UI. Use the existing Go store and return a clear outcome when a scan has been pruned. The default retention is 50. Browsing an existing report must not create another scan.
5. **Explicit model use.** Present the chosen provider and model before a request. Support configured cloud services and compatible local endpoints through the [provider layer](../providers.md). A custom endpoint must not silently inherit another provider’s key. No credentials in project configuration, webview storage, logs or model instructions. Treat a configuration check and a successful provider call as separate states.
6. **Constrained explanation.** The Desktop workflow sends only trusted rule metadata with defensive instructions for a selected known finding. Do not pass project source, raw evidence, file paths or text from a stored report. A missing registry entry must not fall back to untrusted content. Clearly mark the model’s contribution as advisory. Retain the original rule severity and deterministic text on failure.
7. **Built-in guidance.** Go owns a versioned policy and guidance for each of the 14 tools. Bind it to the selected model, expose it for inspection and test parity with the tool registry. An instruction is never an authorization. The host checks availability and permissions before any operation. Keep the existing five [MCP templates](../mcp.md#prompts) compatible.
8. **Release posture.** Use the [VGL-ARE mapping](../anti-re-hardening.md) to interpret existing release-control observations. Identify the expected safeguard, the evidence available, the limit of the observation and a verification step. Never equate a missing control with a confirmed vulnerability. Do not launch third-party reverse-engineering software.

## Subsequent contracts

- **Durable sessions.** Link a project-scoped session ID to scan IDs, instruction revision, selected provider profile, typed events and the user’s decisions. Preserve the existing single-scan ID protocol. Record references rather than duplicate reports. Handle pruned scans explicitly.
- **Comparable results.** Store the effective scope, revisions, policy and rule-set identity, coverage and truncation with the report. Compare fingerprint multiplicity across matching scopes. Treat a renamed path or dissimilar scope as uncertain unless independently reconciled. Distinguish acceptance, expiration, return and remediation.
- **User-controlled corrections.** First present the proposal. Only an explicit user confirmation may apply that exact proposal with the reviewed ID and digest. Require unchanged files and repeat verification. No staging, commits, automated notices or suppression by the model.
- **Notification policy.** Start with deterministic severity and coverage. A future Decision model may recommend user review or an in-app notification. Track repeated warnings by project, rule, fingerprint and scope. No silent dismissal. Deduplicate unchanged notifications and show the reason for all status transitions.

## Forge integration

The sibling Forge specification `docs/research/VIGIL-EVALUATION.md` governs three separately qualified cybersecurity variants. AR and diffusion generate explanations of known reports. Decision recommends notification, human review or abstention. Each requires a baseline, data provenance, independent evaluation and rollback. Treat a future architecture as another backbone with fresh controls. The desktop client may consume approved inference interfaces. Training, collecting private user data and fetching model weights are outside the desktop lifecycle.
