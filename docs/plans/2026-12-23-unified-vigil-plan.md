# Unified Vigil · delivery plan

[Product specification](2026-12-23-unified-vigil-spec.md) · 23 December 2026. A row is complete only with evidence from its acceptance checks. Scope covers authorized defensive work with known findings.

| Order | Package | Acceptance evidence |
|---|---|---|
| 1 | Go verification and offline execution | Zero OSV/model requests with both endpoints configured. Preserve independent flags. Oversize file, mixed paths, disabled rule, suppression and truncation cannot silently clear the target |
| 1 | Desktop local workflow | Windows build with a bundled CLI. Native root selection, cancel, reporting for exits 0/1/2, empty and partial scans, no terminal flashes. Narrow and wide layout checks |
| 2 | Shared model guidance | Machine-readable history, instructions and explanation contracts. One entry per registered tool. Fake provider sees only trusted metadata, never fixture secrets or code |
| 2 | Desktop review | Select a prior scan without rescanning, inspect guidance, choose a supported profile, explain one finding after an explicit action and retain evidence when the provider fails |
| 3 | Integration | Same scan ID and counts across CLI, Desktop and MCP on a synthetic fixture. Reject out-of-project reports and malformed payloads. Validate shutdown and executable identity. Run local tests, static checks and native build |
| Later | Comparison and session continuity | No false closure on changed scope. Resume a session from either surface, identify unavailable history, avoid repeating a scan when paging |
| Later | User-confirmed fixes and notification recommendations | Reject stale or changed proposals, preserve approvals, never auto-dismiss, deduplicate alerts and confirm successful verification before closure |
| Research | Forge qualification | Separate baseline and adapted candidates for AR, diffusion and Decision. Independent holdout, published provenance and approved rollback before client integration |

## Local verification on 23 December 2026

The Go 1.27.5 suite passed 924 top-level tests and skipped three platform-specific tests. `go vet ./...` passed. The two shell hook scenarios also ran in Git Bash. One concurrent build saw a five-second timeout in `TestCommandJSONLOutput`. Five isolated repeats and the full rerun passed with the original timeout. The local checkout already lacked `internal/rules/fuzz_test.go` before this work.

The bundled CLI produced one scan with two synthetic findings. MCP history and the JSON report over stdio returned the same scan ID. Desktop parsers accepted both reports and matched both finding IDs. Cross-project replay failed as expected. The offline run made zero calls to the test server. One explicit explanation sent rule metadata to the loopback stub without credentials, project paths, source text or scan identifiers.

The first Windows ZIP and extracted NSIS payloads started and closed successfully. Browser tests used a simulated Tauri bridge. A separate native Windows test exercised the real folder dialog, scan, instructions, local model selection, explanation and history in portable builds. Gemma 4 E4B IT Q4_K_M misread the guide version as a product version in the initial run. Guide 1.1 removed the misleading header. With guide 1.2 the same fixture produced matching conditional plain-text responses in the CLI and Desktop. The report retained its High severity. Clean-machine installation, native cancellation and broader evaluation remain open. No model qualification or release was performed.

## Release controls

- Validate on a synthetic project with a clean case, a known rule warning, suppressed input, zero files, cancellation and an interrupted provider. No production data or paid API required.
- Track the Go engine version, target triple, binary hash, desktop version, JSON schema and instruction revision together. Re-test a new pairing before release.
- Keep cloud builds, signing, publishing, external notifications and model training subject to separate approvals. A local build is not a release.
