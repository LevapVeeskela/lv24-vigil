# CLI reference

`vigil` is a single binary. Running it with no arguments scans the current
directory.

```bash
vigil
```

## Commands

| Command | What it does |
|---|---|
| `vigil scan [path]` | Scan a repository or directory. Alias: `vigil audit`. |
| `vigil review` | Review changed files against `HEAD`, or a diff you supply. |
| `vigil fix FINDING_ID` | Propose a fix for one finding. Add `--apply` to write it. |
| `vigil mcp` | Run the MCP server over stdio. |
| `vigil init` | Write a starter `.vigil.yaml`. |
| `vigil status` | Show provider, model, rules, store and last scan. Alias: `vigil doctor`. |
| `vigil config validate [path]` | Load the user and project config exactly like a scan and report problems. |
| `vigil config show` | Print the effective configuration with the source of every value. |
| `vigil rules` | List and filter the detection rules. |
| `vigil hardening [path]` | Run only the anti-RE hardening rules (`VGL-ARE`) and report gaps by platform; `--platform` narrows the review. |
| `vigil mcp-audit [path]` | Run only the MCP configuration rules (`VGL-MCP`) over project and optionally user configs. |
| `vigil dependencies [path]` | Read supported lockfiles and query OSV.dev for known public advisories. |
| `vigil sbom [path]` | Build a CycloneDX 1.6 or SPDX 2.3 dependency inventory. |
| `vigil baseline` | List, add, remove, prune or clear the suppression baseline. |
| `vigil report` | Render a stored scan. `--format junit` is available here only. |
| `vigil history` | List stored scans for the current directory. |
| `vigil compare <before> <after>` | Compare two stored scans (or JSON report files without `--offline`) without re-scanning. |
| `vigil instructions` | Show the versioned guidance used by `explain`. |
| `vigil explain` | Ask a configured HTTP model to explain a registered rule from an existing scan. |
| `vigil precheck` | Upload a SARIF report to the LV24 security control plane as a pre-check. |
| `vigil hook install` | Install a local pre-commit or pre-push gate. |
| `vigil hook status` | Show installed Vigil hooks, marker and target command. |
| `vigil hook uninstall` | Remove Vigil hooks and restore a saved backup. |
| `vigil threat-model [path]` | Generate a STRIDE-style threat model. Alias: `vigil threatmodel`. |
| `vigil version` | Print the version. Also `--version` and `-v`. |
| `vigil help` | Print the command summary. Also `--help` and `-h`. |

## Local git hooks

```bash
vigil hook install [--mode pre-commit|pre-push] [--force] [--fail-on LEVEL] [--no-llm]
vigil hook status
vigil hook uninstall
```

`pre-commit` (default) runs
`git diff --cached --unified=0 --no-color | vigil scan --diff - --offline --fail-on high --quiet`; `pre-push`
uses `@{upstream}` and falls back to `HEAD~1` (then `HEAD` on a single-commit
branch). The generated script is `#!/bin/sh`, executable and marked
`# managed by lv24-vigil`. It honours `VIGIL_BIN` (default `vigil`) and fails
with installation instructions when the binary is missing.

A foreign hook is never replaced or removed silently: install refuses without
`--force`, and `--force` saves it as `<hook>.pre-vigil.bak`. Uninstall removes
only marked hooks and restores that backup.

## Scan and review flags

These flags are shared by `vigil scan` and `vigil review`, except where noted.

| Flag | Values | Meaning |
|---|---|---|
| `--path DIR` | directory | Scan root. Default `.`; a positional path also works. |
| `--mode MODE` | `quick`, `standard`, `deep` | Analysis depth. Default from config (`standard`). |
| `--changed` | - | Scan only files changed against `--base`. `scan` only. |
| `--base REF` | git ref | Ref for `--changed` (and for `review` when no `--diff` is given). Default `HEAD`. |
| `--diff FILE` | path or `-` | Scan added lines from a unified diff file. `-` reads stdin. It is not a git ref; use `--base` for that. |
| `--offline` | - | Disable model clients and OSV lookups, including configured endpoints. |
| `--no-llm` | - | Disable model analysis. Configured OSV lookups remain enabled. |
| `--deep` | - | Run the LLM deep review. |
| `--threat-model` | - | Generate a threat model during the scan. |
| `--include GLOB` | glob, repeatable | Only scan matching paths. Comma-separated values also work. |
| `--exclude GLOB` | glob, repeatable | Skip matching paths. Comma-separated values also work. |
| `--rules ID[,ID]` | rule IDs | Run only these rules. |
| `--disable ID[,ID]` | rule IDs | Skip these rules. |
| `--min-severity LEVEL` | `info`, `low`, `medium`, `high`, `critical` | Hide findings below this level. Default from config. |
| `--max-findings N` | integer | Cap the number of findings. `0` uses the config default. The most severe findings are kept; a capped result carries a `findings truncated` warning and `stats.findingsTruncated`. |
| `--no-baseline` | - | Ignore the suppression baseline. |
| `--no-inline-suppressions` | - | Ignore `vigil:ignore` comment directives. |
| `--no-osv` | - | Skip the configured OSV dependency lookup for this scan. |
| `--format FMT` | `md`, `json`, `sarif`, `html` | Report format. Default from config (`md`). JUnit is report-only; use `vigil report --format junit`. |
| `--output FILE` | path or `-` | Write the report to a file. `-` means stdout. |
| `--fail-on LEVEL` | `info`, `low`, `medium`, `high`, `critical` | Exit `2` when a finding at or above this level exists. |
| `--quiet` | - | Skip the human summary. |
| `--color MODE` | `auto`, `always`, `never` | ANSI color in the human summary only. |

`--include` and `--exclude` accept `*`, `?` and `**` globs. A pattern without a
slash matches a base name at any depth.

`--fail-on` changes the exit code, not the report. `--min-severity` changes the
report and therefore also what can trip the gate.

## Scan modes

| Mode | Deterministic rules | LLM triage | LLM deep review |
|---|---|---|---|
| `quick` | yes | yes, if a model is configured | no |
| `standard` | yes | yes, if a model is configured | only with `--deep` |
| `deep` | yes | yes, if a model is configured | yes |

All three modes run the same deterministic rule set. The mode controls the
optional LLM passes. `--no-llm` turns off triage, deep review, fixes and threat
models; the deterministic rules always run.

Deep review is bounded: at most eight high-risk files, ten windows per file and
forty windows per scan. It is not a full-repository LLM read.

## Input selection

By default a scan walks the whole tree. Three alternatives:

```bash
# Only files changed against a ref:
vigil scan --changed --base origin/main

# Only added lines from a saved diff:
git diff --output=change.diff origin/main...HEAD
vigil scan --diff change.diff

# Only added lines from stdin:
git diff | vigil scan --diff -
```

`--diff` takes precedence over `--changed`. `--diff` also works with `review`.

Only added lines are scanned, but `vigil:ignore` directives still work: a
directive on the unchanged context line directly above an added line applies,
and is read from the working tree when the padded diff file lacks that line.
Grammar, expiry and precedence: [rules.md](rules.md#inline-suppressions).

## Review

Review changed files against `HEAD`:

```bash
vigil review
```

Compare with another branch:

```bash
vigil review --base origin/main
```

Review a saved diff:

```bash
vigil review --diff change.diff
```

`review` uses quick mode. Without `--diff`, deterministic rules read entire
changed files, including eligible untracked files. A finding may be on an
unchanged line. With `--diff`, only added lines in the supplied patch are
checked and `--base` is ignored. Passing `--deep` still enables the optional
LLM deep review. Use `fetch-depth: 0` in GitHub Actions so the base ref exists.
See [ci.md](ci.md).

## Fix

```bash
vigil scan
vigil fix VGL-XXXXXXXXXX
```

Without `--apply`, the command prints a proposed unified diff. With `--apply`, it
validates and writes the patch:

```bash
vigil fix VGL-XXXXXXXXXX --apply
```

| Flag | Meaning |
|---|---|
| `--scan ID` | Scan that contains the finding. Default: the most recent scan. |
| `--apply` | Write the validated diff to the working tree. |
| `--root DIR` | Project root. Default `.`. |

The finding ID can be exact, case-insensitive or a unique prefix. Suppressed
findings are searchable too. The diff must stay inside the repository, must not
touch `.git` (in any case), must not be a binary or symlink patch, and must have
matching hunk counts. Before `--apply` writes anything, `git apply --check` must
also pass. Vigil never commits, stages or pushes.

A fix needs a model. If no provider is configured, `vigil fix` returns an error
that tells you which variables to set.

## History and explanations

Run these commands from the original scan directory. All three support
`--json` with `schemaVersion` set to the string `"1"`.

```bash
vigil history --limit 10 --json
vigil report --offline --scan "$SCAN_ID" --format json --output -
vigil instructions --json
vigil explain "$FINDING_ID" --scan "$SCAN_ID" --json
```

- `history` lists the newest scans first, even when several directories
  share the same user cache. `--limit` accepts 1–100 and defaults to 50.
  `scans` is an array of `id`, `startedAt`, `findings`, `critical` and `high`
  summaries. An empty history returns an empty array.
- `instructions` shows the Russian-language policy, its `version` and
  `tools` with `name` and `instruction` for each MCP tool. Both this command
  and `history` work locally without a provider.
- `explain` requires the exact finding ID. The optional `--scan` defaults to
  the newest scan for the current directory. Only the built-in rule metadata
  and the displayed guidance enter the prompt. No source, file paths,
  snippets, evidence or stored report text are sent. The model receives no
  tools. The response includes `scanId`, `findingId`, `provider`, `model`
  and an advisory `explanation`. This mode supports HTTP providers only.
  Missing rules, unavailable models and unknown scans return an error without
  changing the original results. The existing MCP `vigil_explain` can include
  file context when a model is configured.

## Report

Render the last stored scan:

```bash
vigil report
vigil report --format json
vigil report --format sarif --output vigil.sarif
vigil report --format junit --output vigil-junit.xml
vigil report --format html --output vigil.html
vigil report --scan scan_20260101T120000_ab12cd
```

| Flag | Meaning |
|---|---|
| `--format FMT` | `md`, `json`, `sarif`, `junit` or `html`. Default from config. |
| `--output FILE` | Write to a file. `-` means stdout. |
| `--scan ID` | Scan to render. Default: the most recent scan. |
| `--offline` | Restrict the lookup to the current directory and disable model clients. |

`vigil report` reads the local store. It does not run a new scan.

### JUnit

JUnit is rendered from a stored scan and is **report-only**: `scan` or `review`
with `--format junit` fails with `JUnit is report-only: use vigil report
--format junit`. The document is a `testsuites` root with one `vigil` suite;
every active finding becomes a `testcase` with a `failure`, every suppressed
finding becomes a `testcase` with a `skipped` element.

| Element | Mapping |
|---|---|
| `tests` | Active plus suppressed findings |
| `failures` | Active findings; `type` is the severity, the body carries location and bounded evidence |
| `skipped` | Suppressed findings; `message` is the suppression reason, or `suppressed` when none |
| `errors` | Always `0` |
| `classname` / `name` | Rule ID / finding title |
| `time` | Scan duration in seconds; the suite `timestamp` comes from the scan start |

Use it for CI test reporting:

```bash
vigil scan . --no-llm --format json        # record the scan
vigil report --format junit --output junit.xml
```

## Pre-check

Upload a SARIF report to the LV24 security control plane:

```bash
vigil scan . --format sarif --output vigil.sarif --fail-on high
vigil precheck --sarif vigil.sarif \
  --api https://lv24.by/api \
  --token "$STAFF_JWT" \
  --target "$GITHUB_REPOSITORY" \
  --commit "$GITHUB_SHA"
```

| Flag | Meaning |
|---|---|
| `--sarif FILE` | SARIF 2.1.0 report to upload. Required; max 10 MiB. |
| `--target TARGET` | Target identifier, for example the repository slug. Required. |
| `--api URL` | Control-plane base URL. Default `http://localhost:3791`; through the LV24 edge use `https://lv24.by/api`. A trailing slash is ignored. |
| `--token JWT` | Staff JWT with `ops:security-scans`. Falls back to `VIGIL_SECURITY_API_TOKEN`. |
| `--commit SHA` | Commit the report describes. Optional. |
| `--tool-version V` | Tool version recorded with the pre-check. Default: the Vigil version. |
| `--json` | Print the API response as JSON. |

The token is a **staff JWT**, not an API key: `vigil precheck` calls the staff
endpoint `POST {api}/security-scans/prechecks`. The token is never printed, and
passing it through `VIGIL_SECURITY_API_TOKEN` keeps it out of the command line.

A success prints one line:

```
precheck 0f1d2c3b-4a59-4e6f-8a7b-9c0d1e2f3a4b created: 1 error / 2 warning / 3 note
```

A pre-check is **evidence only**. It does not start a scan, does not start the
Strix sandbox and writes nothing to the run/finding tables, so it keeps working
while the execution kill-switch is off.

The report is checked locally before the upload (`version` starts with `2.1.` and
`runs` is a non-empty array) and validated again by the control plane, which also
rejects results without `ruleId`, `message.text` or a file URI. A 4xx/5xx prints
the API error body (capped at 2 KiB) and exits `1`.

## Rules

```bash
vigil rules
vigil rules --category secrets
vigil rules --severity critical
vigil rules --language python
vigil rules --query jwt
vigil rules --json
```

Filters combine with AND. `--language` keeps rules that declare that language.
`--json` emits the rule metadata array.

## Anti-RE hardening

```bash
vigil hardening .
vigil hardening ./mobile --platform android
vigil hardening . --platform ios --format json --fail-on high
vigil hardening . --platform all          # default: every platform
```

Runs only the `VGL-ARE` rules: release obfuscation, debug signing, debuggable
builds, backup and cleartext settings, plist transport exceptions, Flutter
release obfuscation, Electron isolation, Node inspector flags and production
source maps. It forces deterministic output and skips the configured OSV lookup.
These are hardening gaps, not vulnerability or exploitability claims.

`--platform` narrows the run before the scan, so `--max-findings` and the stats
describe the selected surface only. Accepted values: `android`, `ios`,
`electron`, `node`, `flutter`, `web`, `other` and `all` (default). The rule
metadata field `platform` is the source of truth; the numeric `VGL-ARE` ID
ranges are only a fallback for rules without it. Native, .NET and React Native
rules report as `other`.

The summary always shows the selection, the findings and rule count per
platform, and marks the platforms the filter skipped:

```text
  platform  android (10 of 28 anti-RE rules)
  detected  Android (2 findings, 10 rules), iOS (5 rules, filtered), ...
  note      only android rules were scanned; run without --platform to review every platform
```

`--rules` still works, but it can only narrow the selected platform's rules; a
rule outside that set is rejected.

## MCP configuration audit

```bash
vigil mcp-audit .
vigil mcp-audit . --user --format json
vigil mcp-audit ./services/api --format sarif --fail-on high
vigil mcp-audit . --max-findings 50 --output mcp-audit.md
```

Runs only the `VGL-MCP` rules over MCP server configuration files:
`.mcp.json`, `mcp.json`, `mcp-config.json`, `claude_desktop_config.json`,
`opencode.json`, `*.mcp.json` and their YAML variants. `--user` adds known
user-level configs under the home directory (`claude_desktop_config.json` and
`~/.config/mcp/*.json`), which are reported with `~/`-relative paths.

| Flag | Meaning |
|---|---|
| `--path DIR` | Directory to audit. Default `.`; a positional path also works. |
| `--user` | Also read known user-level configs under the home directory. |
| `--format FMT` | `md`, `json` or `sarif`. Default `md`. |
| `--output FILE` | Write the report to a file. `-` means stdout. |
| `--fail-on LEVEL` | Exit `2` when a finding at or above this level exists. |
| `--max-findings N` | Cap the number of findings. `0` means no cap. |

The command is deterministic and offline. It reads configuration text only: no
configured server is started, no endpoint is contacted and no file is written
except a report named by `--output`. Project discovery stays inside the audited
directory, including through symlinks; `--user` is the only way it reads outside,
and then only from the known home paths. Findings are configuration gaps, not
proof that an MCP server is malicious or safe.

## SBOM

```bash
vigil sbom .                                        # CycloneDX 1.6 JSON on stdout
vigil sbom . --format spdx --output sbom.spdx.json  # SPDX 2.3 JSON
vigil sbom . --include-dev                          # keep development dependencies
```

| Flag | Meaning |
|---|---|
| `--path DIR` | Directory to inventory. Default `.`; a positional path also works. |
| `--format FMT` | `cyclonedx` (default) or `spdx`. |
| `--include-dev` | Include development dependencies and mark them. |
| `--output FILE` | Write the document to a file. `-` means stdout. |

Builds the inventory from the manifests and lockfiles the OSV scanner already
understands. It is offline, runs no package manager and does not resolve version
ranges. A `package.json` without a lockfile contributes the declared lower bound
of each range (`^1.2.3` and `>=1.2.3` become `1.2.3`); ranges without an
inclusive lower bound (`<2.0.0`, `>1.0.0`, `*`, tags) and git, file or URL
dependencies are left out, so prefer a lockfile for an exact inventory. The
document is reproducible: the CycloneDX serial number and SPDX namespace derive
from the inventory, and `SOURCE_DATE_EPOCH` pins the timestamp (default: the
Unix epoch).

The inventory is capped at 200 packages (ecosystem/name order). A larger tree
is truncated: the command prints a warning, records it in the document
(`vigil:inventory:warning`) and still exits `0`, so check for the warning
before treating the SBOM as complete.

## Dependency advisories

```bash
vigil dependencies .
vigil dependencies . --include-dev=false --max-packages 500
vigil dependencies . --format json --fail-on high
vigil dependencies . --osv-base-url http://127.0.0.1:8080
```

Reads supported manifests and lockfiles, then queries the public OSV.dev
database for the exact versions found. The tool reports known public advisories
with severity and fixed versions. **No match does not mean safe**, and zero-day,
private or unpublished advisories are not covered. The only network requests go
to the OSV API: `POST /v1/querybatch`, then `GET /v1/vulns/{id}` for each
advisory found (querybatch returns IDs only; the detail record carries severity
and fixed versions). No package manager runs and nothing is written.

Coverage gaps are reported as warnings, never hidden: a manifest that is too
large (over 2 MiB) or cannot be parsed, an inventory truncated by
`--max-packages` (packages are taken in ecosystem/name order), a failed batch
and an advisory whose details could not be fetched (its severity then defaults
to medium and may be understated). Any warning means the result is incomplete.

Supported inventory: `package.json`, `package-lock.json`, `pnpm-lock.yaml`,
`yarn.lock`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock`,
`go.mod`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`, `pubspec.lock`,
`pom.xml`, `gradle.lockfile` and `packages.lock.json`. Manifests that declare
ranges without a lockfile are not resolved: a `package.json` range is queried at
its declared inclusive lower bound, and a range without one is skipped. Only
registry versions are sent: git, file, URL and alias specs in a lockfile are
never queried. Severity comes from the advisory's CVSS vector (the v3 and v2
base-score formulas; a v4 vector is approximated) combined with the database's
own rating, whichever is higher.

## Baseline

The default subcommand is `list`.

```bash
vigil baseline
vigil baseline list
vigil baseline add VGL-XXXXXXXXXX --reason "accepted risk in legacy importer"
vigil baseline add VGL-XXXXXXXXXX --reason "tracked" --ticket SEC-42 \
  --expires 2027-01-31 --disposition accepted_risk --path internal/legacy/import.go
vigil baseline remove VGL-XXXXXXXXXX
vigil baseline prune --dry-run
vigil baseline prune
vigil baseline clear --yes
```

| Subcommand | Meaning |
|---|---|
| `list` | Show every accepted entry with its ticket, expiry, path scope and rule. |
| `add FINDING_ID` | Accept one finding. Flags: `--reason TEXT`, `--ticket TEXT`, `--expires YYYY-MM-DD`, `--disposition false_positive\|accepted_risk\|wont_fix`, `--path PATH`. |
| `remove FINDING_ID` | Remove the matching entry, its fingerprint and the legacy fingerprint mirror. |
| `prune [--dry-run]` | Remove entries whose expiry date is before today (UTC); `--dry-run` only reports them. |
| `clear --yes` | Write an empty baseline. |

`add` resolves the finding in the last scan or recent history and, when found,
records its fingerprint and rule ID too, so the entry survives small line moves.
`--expires` is a UTC date: a malformed value or one before today is rejected.
`--disposition` records why the finding is accepted: `false_positive`,
`accepted_risk` or `wont_fix`; `remediated` is refused because a fixed finding
belongs out of the baseline. `--reason` is collapsed to one line and capped at
2000 characters; `--ticket` at 128.
`--path` must be project-relative and, when the finding is found, must match its
path. `remove` fails when the entry does not exist; `clear` refuses to run
without `--yes`.

The default file is `.vigil-baseline.json` in the scan root. Version 2 adds
optional per-entry metadata:

```json
{
  "version": 2,
  "fingerprints": [],
  "findings": [
    {
      "id": "VGL-XXXXXXXXXX",
      "reason": "accepted risk in legacy importer",
      "fingerprint": "fp_0123456789abcdef",
      "ruleId": "VGL-SEC-003",
      "path": "internal/legacy/import.go",
      "ticket": "SEC-42",
      "expires": "2027-01-31",
      "disposition": "accepted_risk"
    }
  ]
}
```

Every field is optional, but an entry must carry an `id` or a `fingerprint`.
`path` and `ruleId` narrow the match to one file or rule; `ticket` is
documentation and `disposition` records the acceptance reason. A version-1 file
still loads: it is normalized to version 2 in memory, top-level fingerprints
become entries with reason `legacy fingerprint`, and the next write stores the
version-2 shape.

An entry whose `expires` date is before today (UTC) stops suppressing. A
malformed date also counts as expired, so a typo cannot suppress forever. The
finding returns at full severity and the scan prints
`baseline entry for <id> expired on <date> at <path>` as a warning; `prune`
removes the stale entry. Suppressed findings are removed from the active findings
and recorded separately in the scan result. They no longer fail `--fail-on`.
SARIF is active-only, so a suppressed finding has no SARIF result; JSON,
Markdown, HTML and JUnit still show it. Use `--no-baseline` to see everything.

## Init

```bash
vigil init
vigil init --force
```

Writes a commented `.vigil.yaml` in the current directory. Without `--force` it
refuses to overwrite an existing file.

## Status

```bash
vigil status
vigil status --json
```

Shows the version, root, provider, model, base URL, whether the API key is set
(value hidden), LLM status, rule count, store directory, baseline path, config
files, last scan and warnings. `--json` emits a stable object for scripts.
`vigil doctor` is an alias.

When the configuration does not load, the command still prints a report
instead of only an error line: build facts, rule count, the user config path and
a `configError` object (`file`, `key`, `message`, `fix`). The fix says where a
rejected key belongs — for example `scan.osv_base_url` in a project file moves
to the user config or `VIGIL_OSV_BASE_URL` (a GitHub Actions `env:` or GitLab CI
`variables:` entry). The configured value is never printed, and nothing is
edited for you. The exit code stays `1`; `configError` is `null` when the
configuration is fine.

## Threat model

```bash
vigil threat-model
vigil threat-model ./services/api
vigil threat-model --output threat-model.md
```

Builds a bounded repository map (directory tree, README, manifests and the first
part of route/auth/controller files) and asks the model for a STRIDE-style
Markdown document. It needs a model. The output is capped at 16 KiB.

## MCP

```bash
vigil mcp
vigil mcp --root ./services/api
vigil mcp --read-only
vigil mcp --offline
```

Runs the MCP server over stdio. `--root` sets the project root exposed to the
tools. stdout is the protocol stream; diagnostics go to stderr.

| Flag | Environment | Effect |
|---|---|---|
| `--read-only` | `VIGIL_MCP_READ_ONLY=1` | Hide `vigil_fix` and `fix_finding`; refuse source, baseline and report writes |
| `--offline` | `VIGIL_MCP_OFFLINE=1` | Disable the model and OSV; deterministic rules only |
| `--unsafe-unbound-fix` | — (CLI flag only) | 0.10 compatibility: one-call apply without a reviewed proposal (unsafe) |

Read-only mode still writes local scan history, so findings keep stable IDs.
Offline mode makes `vigil_dependencies` return `VGL-OFFLINE`; `vigil_status`
reports the effective modes and the network posture. By default `vigil_fix`
proposes a diff with `mode=propose` and applies that exact reviewed diff with
`mode=apply`, `fixId` and `diffSha256` within 15 minutes. The tool flow and the
baseline actions are documented in [mcp.md](mcp.md).

## Formats

| Format | Use |
|---|---|
| `md` | Human review, pull request comments, terminal output |
| `json` | Automation, custom dashboards, archival |
| `sarif` | GitHub code scanning and other SARIF consumers |
| `junit` | CI test reporting; `vigil report --format junit` only |
| `html` | A standalone report with no external assets |

The JSON report contains the scan ID, timestamps, root, mode, findings, stats,
model information and any errors. SARIF is 2.1.0 and active-only: suppressed
findings are omitted so GitHub code scanning does not open alerts for accepted
risks; JSON, Markdown, HTML and JUnit retain them. JUnit is described under
[Report](#report).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, and no finding met the `--fail-on` threshold |
| `1` | Runtime error, invalid usage, missing model for a model-only command |
| `2` | A finding at or above the `--fail-on` severity exists |

A scan that finds issues but does not use `--fail-on` still exits `0`. This is
intentional: the report is the output, the exit code is the policy gate.

## Configuration inspection

```bash
vigil config validate
vigil config validate ./services/api --json
vigil config show
vigil config show --json
```

`validate` loads the user and project configuration with the same loader and
precedence as a scan (defaults < user config < project config < environment) and
reports a problem with its file, key, message and fix. An optional path selects
the project root, like a scan path. `show` prints every effective value with the
source it came from. Both accept `--json` and exit `1` when the configuration
does not load (`show` prints the error first).

Secrets are always redacted: `api_key`, `command_env` values and credential flags
appear as `***`; credentials inside `base_url` or `scan.osv_base_url` (userinfo,
fragment and secret query keys) appear as `REDACTED`. Neither command opens the
scan store or contacts a model.

The JSON shapes are stable: `validate` emits `{ok, files, error}`, `show` emits
`{files, entries[{key, value, source, secret}], error}`. `error` is `null` when
the configuration is valid. A source is `defaults`, a config file path or
`env:NAME`.

## Configuration

See [providers.md](providers.md) for provider keys and precedence. The common
project settings:

| Key | Default | Meaning |
|---|---|---|
| `provider` | inferred | Provider name |
| `model` | provider default | Model ID |
| `base_url` | provider default | API base URL |
| `max_tokens` | `4096` | Output token cap |
| `temperature` | `0.1` | Sampling temperature |
| `timeout` | `120s` | Request timeout |
| `scan.mode` | `standard` | `quick`, `standard` or `deep` |
| `scan.min_severity` | `low` | Minimum reported severity |
| `scan.max_findings` | `200` | Cap on reported findings |
| `scan.concurrency` | CPU count, capped | Rule worker count |
| `scan.include` | empty | Allowlist of glob patterns |
| `scan.exclude` | built-in list | Extra exclude globs |
| `scan.disable_rules` | empty | Rule IDs to skip |
| `scan.use_llm` | `true` when a provider exists | Enable model analysis |
| `scan.deep_review` | `false` | Run the LLM deep review on every scan |
| `scan.max_file_bytes` | `2 MiB` | Skip larger files; the effective limit is capped at 64 MiB |
| `scan.follow_symlinks` | `false` | Follow symlinks during the walk (user config only) |
| `scan.baseline` | `.vigil-baseline.json` | Suppression file; must stay inside the project root |
| `scan.inline_suppressions` | `true` | Honour `vigil:ignore` comment directives |
| `scan.osv` | `false` | Opt-in OSV dependency advisory lookup (network). Off by default |
| `scan.osv_base_url` | `https://api.osv.dev` | OSV API endpoint override (self-hosted mirror or tests). User config or `VIGIL_OSV_BASE_URL` only; a project file is rejected |
| `output.format` | `md` | Default report format |
| `output.path` | empty | Default report path |
| `output.color` | `auto` | `auto`, `always` or `never` |
| `output.show_fix` | `true` | Include fix diffs in Markdown and HTML |

`api_key` and `base_url` are only accepted in the user config or the environment,
never in a project file. A project file that sets either is rejected, as are
absolute or `..` paths in `scan.baseline` and `output.path`; this keeps a hostile
repository from redirecting model traffic or writing outside the project tree.

Example: [../examples/.vigil.yaml](../examples/.vigil.yaml).

## History

A scan is saved after it finishes:

- `<root>/.vigil/scans` when the root contains a `.vigil/` directory or is a git
  repository;
- the user cache directory (`~/.cache/vigil/scans` on Linux,
  `~/Library/Caches/vigil/scans` on macOS, `%LocalAppData%\vigil\scans` on
  Windows) for a one-off scan outside a project.

The store keeps the last 50 scans. `vigil status` shows the resolved store path.
`vigil report` reads the latest one. The MCP tool `vigil_history` lists recent
entries. History entries include an optional `scopeKind` (`full`, `changed`,
`diff`, or `paths`) when the scan recorded a `scope` object.

## Comparing scans

```bash
vigil compare <before> <after> [--format md|json] [--output FILE] [--offline]
```

`compare` evaluates fingerprint multiplicity, suppression transitions and
coverage between two runs without re-scanning or contacting a network service.
With `--offline`, both arguments must be stored scan IDs belonging to the
current directory; JSON report files (including legacy schema v1 reports
without `scope`) are accepted only without `--offline`.

- Findings absent from a skipped, truncated, erroring, deleted, out-of-scope or
  `diff`-only run are reported as `unverified` with a reason (for example
  `file_skipped:too_large`, `outside_scope`, `rule_not_run`, or
  `unknown_scope`), never as `resolved`.
- Active-to-suppressed transitions are reported as `accepted` (baseline),
  `suppressed_inline` (inline directive) or `suppressed`, and suppressed-to-active
  transitions are reported as `returned`.
- Each saved scan and JSON report now carries an optional `scope` block
  (`kind`, `baseRef`, `headCommit`, `dirty`, `rulesetHash`, `ruleIds`,
  `filterHash`, `minSeverity`, `maxFindings`, `maxFileBytes`, `noBaseline`,
  `noInlineSuppressions`, `osv`, bounded `scannedPaths` and `skippedPaths`).
  Raw diffs, secrets and full configuration files are never recorded.
