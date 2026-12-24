# Detection rules

Vigil ships 263 deterministic rules. They are pure: they read a file, never
write, never execute scanned code and never make a network call. The CLI is the
authoritative catalog:

```bash
vigil rules
```

The tables below describe the families and a representative subset. They are not
a complete list and will lag behind the code.

## Families

| Family | Prefix | Rules | Focus |
|---|---|---:|---|
| Secrets | `VGL-SEC` | 37 | Credentials committed to the repository |
| Injection | `VGL-INJ` | 54 | Sinks that turn untrusted input into code, SQL, shell or markup |
| Crypto | `VGL-CRY` | 16 | Broken algorithms, weak parameters and disabled verification |
| Auth | `VGL-AUTH` | 19 | JWT, cookies, CORS, CSRF and default credentials |
| Web | `VGL-WEB` | 22 | SSRF, traversal, redirects, headers, debug surfaces |
| Config / IaC | `VGL-CFG` | 42 | Docker, Compose, Kubernetes, Terraform, nginx, env files |
| CI | `VGL-CI` | 20 | Workflow permissions, untrusted checkouts and shell injection |
| Dependencies | `VGL-DEP` | 15 | Lockfiles, version ranges, install sources and TLS |
| Anti-RE | `VGL-ARE` | 28 | Missing mobile/desktop hardening: release obfuscation, debug signing, debuggable builds, backup/cleartext, plist exceptions, inspector flags, source maps, plus Rust/.NET/iOS debug symbols, iOS testability, Electron fuses/ASAR, JS minification, WebView debugging, Hermes, user-CA trust, Gradle debuggable releases, ProGuard obfuscation, Electron remote debugging and iOS optimization. Mapping: [anti-re-hardening.md](anti-re-hardening.md) |
| MCP | `VGL-MCP` | 10 | MCP server configuration: unpinned packages, literal secrets in env/headers/args, cleartext endpoints, disabled TLS verification, dangerous mounts, auto-approval and prompt-injection surfaces |

The table counts the 263 deterministic rules in the current catalog; `vigil rules` is always
current. `VGL-AI-001` is synthesized by the LLM deep review and is not part of
the deterministic catalog, so it does not appear in `vigil rules`. OSV findings
use `VGL-OSV-<advisory>` and only appear when `scan.osv` is enabled or when the
dedicated `vigil_dependencies` tool / `vigil dependencies` command is used.

Every `VGL-ARE` rule declares its `platform` in rule metadata (`Android`, `iOS`,
`Flutter`, `Electron`, `Node`, `Web` or `Other`). That field is the source of
truth for `vigil hardening --platform` and for the MCP `platform` argument; the
numeric ID ranges are only a fallback for rules that declare none. Mapping and
limits: [anti-re-hardening.md](anti-re-hardening.md).

## Representative rules

| ID | Severity | Title |
|---|---|---|
| `VGL-SEC-025` | Critical | Telegram bot token hardcoded in source |
| `VGL-INJ-038` | High | SQL query built from dynamic input in Go |
| `VGL-INJ-040` | Critical | JNDI lookup receives dynamic or request-controlled name |
| `VGL-CRY-013` | Critical | TLS verification disabled (Java trust-all TrustManager) |
| `VGL-AUTH-017` | High | OAuth `redirect_uri` taken from request data |
| `VGL-CFG-036` | High | Docker CLI runs a container privileged |
| `VGL-CFG-040` | Critical | IAM policy grants full administrative access |
| `VGL-CI-018` | Critical | Privileged workflow checks out untrusted PR code |
| `VGL-DEP-015` | High | Go module checksum verification disabled |
| `VGL-ARE-001` | Medium | Android release build disables code shrinking |
| `VGL-ARE-003` | High | Android manifest marks the app debuggable |
| `VGL-ARE-010` | High | iOS entitlements allow debugger attachment |
| `VGL-ARE-030` | High | Electron renderer disables web security |
| `VGL-ARE-051` | Medium | .NET Release build keeps debug symbols or disables optimization |
| `VGL-ARE-052` | High | iOS Release build enables testability |
| `VGL-ARE-057` | High | Electron fuse enables Node CLI inspect or RunAsNode |
| `VGL-ARE-059` | Medium | JavaScript production build disables minification |
| `VGL-SEC-002` | Critical | AWS secret access key hardcoded in source |
| `VGL-SEC-003` | Critical | GitHub token hardcoded in source |
| `VGL-SEC-011` | Critical | Private key block committed to the repository |
| `VGL-SEC-014` | High | Generic hardcoded password or secret assignment |
| `VGL-INJ-001` | High | Dynamic code execution in JavaScript or TypeScript |
| `VGL-INJ-004` | High | SQL query built from dynamic input in JavaScript or TypeScript |
| `VGL-INJ-010` | High | Unsafe deserialization in Python |
| `VGL-INJ-019` | Critical | Unsafe Java deserialization |
| `VGL-INJ-022` | Critical | OS command built from PHP superglobals |
| `VGL-CRY-003` | High | AES ECB mode used |
| `VGL-CRY-005` | High | Insecure randomness used for security values |
| `VGL-CRY-011` | Critical | JWT `none` algorithm accepted |
| `VGL-AUTH-002` | Critical | JWT signature verification explicitly disabled |
| `VGL-AUTH-004` | High | CORS wildcard combined with credentials |
| `VGL-WEB-001` | High | Server-side request forgery through a user-controlled URL |
| `VGL-WEB-002` | High | Path traversal through user-controlled file path |
| `VGL-CFG-001` | Medium | Container runs as root |
| `VGL-CFG-009` | High | Docker socket mounted into a container |
| `VGL-CFG-013` | High | Terraform security group opens a sensitive port to the internet |
| `VGL-CI-002` | Critical | `pull_request_target` checks out untrusted PR code |
| `VGL-CI-003` | High | Untrusted event data interpolated into a shell command |
| `VGL-DEP-006` | High | npm TLS verification disabled |
| `VGL-MCP-002` | Critical | Literal secret in an MCP server definition |

Each finding carries a description, evidence, a location, CWE/OWASP references
where applicable, a remediation and a confidence.

## Severity

| Severity | Meaning |
|---|---|
| `critical` | Direct compromise path with high impact, or a live credential |
| `high` | Serious issue that is usually exploitable with modest effort |
| `medium` | Real weakness with preconditions, limited impact or partial mitigation |
| `low` | Hygiene or defense-in-depth issue |
| `info` | Informational observation, not a vulnerability by itself |

Severity is the rule author's assessment for the general case. Context can make a
`medium` urgent or a `high` unreachable. Triage is where the model adds context;
the deterministic severity stays visible.

## Confidence

| Confidence | Meaning |
|---|---|
| `high` | The pattern is specific and the evidence is direct |
| `medium` | The pattern is real but context can change the conclusion |
| `low` | A heuristic lead that needs review |

Confidence is separate from severity. A low-confidence critical finding is a lead,
not a confirmed compromise.

## Secrets

Secret rules look for provider-specific shapes and generic assignments. They:

- check entropy and obvious placeholder values to avoid documentation noise;
- skip values that look like examples, test fixtures or template variables;
- mask the detected value in evidence, snippets and reports;
- never print the raw credential.

Masking is not a license to commit secrets. Rotate anything that was committed;
removing it from the working tree does not remove it from git history.

## Model findings

The LLM deep review can add findings with rule ID `VGL-AI-001`. They are marked
with source `llm` and category `logic`. The model must point at a real path and
line range inside the reviewed file; invalid items are dropped, duplicates are
suppressed and the result is capped.

A model-only critical finding is downgraded to `high` when the model's confidence
is below `0.5`. LLM findings are advisory. They are not proof of exploitability.

## Disabling rules

In `.vigil.yaml`:

```yaml
scan:
  disable_rules:
    - VGL-DEP-001
    - VGL-CFG-003
```

Disable a rule when it does not fit the project, not to make a report green. Add a
reason in the pull request or the baseline entry.

## Inline suppressions

A `vigil:ignore` directive in a comment suppresses matching findings on that
line. A comment that starts the previous line also applies to the next line.
Supported comment forms: `#`, `//`, `--`, `;` and `<!-- ... -->`.

```go
// vigil:ignore VGL-SEC-001 reason="test fixture" until=2027-01-01
password := "example"

value := 1 // vigil:ignore VGL-SEC-001,VGL-WEB-002
```

| Part | Meaning |
|---|---|
| `vigil:ignore` | Required marker, compared case-insensitively. It must begin the comment. |
| rule IDs | Optional comma- or space-separated IDs. No IDs at all covers every rule. |
| `*` | Covers every rule. |
| `reason=TEXT` | Optional note, bare or quoted. Stored as `suppressedReason: "inline: TEXT"`. |
| `until=YYYY-MM-DD` | Optional expiry date, UTC. An expired directive emits a warning and suppresses nothing. |

Rules and options may appear in any order. A directive that cannot be read as
written fails closed: an unrecognized `key=value` token (for example a mistyped
`untill=` or the baseline's `expires=`), an unterminated quote, or an `until`
value that is not a valid `YYYY-MM-DD` date suppresses nothing and emits a
warning. A mistyped expiry therefore never turns into a permanent suppression.

Inline suppressions apply after deduplication and before the baseline. An
inline directive wins over a baseline entry, and the finding stays in the
suppressed list with `suppressed: true`, visible in JSON, Markdown and HTML.
SARIF output is active-only (see below), so a suppressed finding has no SARIF
result. Disable inline
directives for one run with `--no-inline-suppressions`, or in configuration:

```yaml
scan:
  inline_suppressions: false
```

With `scan --diff` or `review --diff`, only added lines are scanned. A directive on
the unchanged line directly above an added line still applies: when the file
the scanner was given does not contain that line (a padded diff file), it is
read from the working tree, for example:

```diff
 package main
 // vigil:ignore VGL-SEC-001
+password := "example"
```

## Baseline and suppression

The baseline records accepted findings so a scan can focus on what is new. The
default file is `.vigil-baseline.json`:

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
      "expires": "2027-01-31"
    }
  ]
}
```

Version 2 entries accept optional `fingerprint`, `ruleId`, `path`, `ticket` and
`expires` (`YYYY-MM-DD`, UTC). A version-1 file still loads and is upgraded in
memory; its top-level fingerprints become entries with reason
`legacy fingerprint`. Matching is intentionally loose:

- an exact finding ID is a match;
- a fingerprint is a match and survives small line moves;
- `path` and `ruleId`, when set, scope the entry to one file or rule;
- the reason is carried into the suppressed finding.

`expires` bounds the acceptance: an entry whose date is before today (UTC) stops
suppressing, the finding returns at full severity and the scan emits a
`baseline entry for <id> expired on <date> at <path>` warning. A malformed date
counts as expired, so a typo cannot suppress forever. `ticket` is documentation
only.

Manage the file with:

```bash
vigil baseline list
vigil baseline add VGL-XXXXXXXXXX --reason "accepted risk in legacy importer"
vigil baseline add VGL-XXXXXXXXXX --reason "tracked" --ticket SEC-42 \
  --expires 2027-01-31 --path internal/legacy/import.go
vigil baseline remove VGL-XXXXXXXXXX
vigil baseline prune --dry-run
vigil baseline prune
vigil baseline clear --yes
```

`add` resolves the finding in the last scan or recent history and, when found,
records the finding fingerprint and rule ID as well, so the entry survives small
line moves. `--expires` must be a valid date that is not in the past, and
`--path` must be project-relative and, when the finding is found, match its path.
`remove` also drops the entry's fingerprint mirror, and for a version-1
ID-only entry the remaining `legacy fingerprint` entry; if several legacy
fingerprints remain it names the ones to remove. `prune` removes expired
entries (`--dry-run` only reports them). `clear` requires `--yes`. You can also
edit the file by hand. See [cli.md](cli.md).

Suppressed findings are not deleted. They are recorded separately in the scan
result, so a reviewer can still see what was accepted. JSON, Markdown and HTML
keep them in the suppressed list with their reason.

SARIF is active-only: suppressed findings produce no SARIF result and no
`suppressions` or `baselineState` entries. GitHub code scanning ignores those
fields, so emitting a suppressed result would open an alert while `--fail-on`
exits 0. Use the JSON, Markdown or HTML report to review acceptances.

## What the rules do not do

- They do not execute the scanned code.
- They do not run a full data-flow or points-to analysis.
- They do not prove exploitability.
- They do not replace dependency advisory data, dynamic testing or a pentest.
- They can miss multi-line semantic bugs; the optional LLM deep review covers
  some of that gap, not all of it.

Rule authoring guide: [../CONTRIBUTING.md](../CONTRIBUTING.md).
