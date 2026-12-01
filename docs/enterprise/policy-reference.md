# Policy JSON reference (schema_version 1)

The editor schema is `policies/schema/clipsanitizer-policy.schema.json`. Add
`"$schema": "../schema/clipsanitizer-policy.schema.json"` (adjust the path) to get completion and
validation in Visual Studio Code. JSON does not allow comments, so explanations live in `description`
fields, in `metadata`, and in this guide.

The agent rejects **unknown fields** and **duplicate keys**, so a typo can never be silently ignored.

## Top level

| Field | Required | Type | Meaning |
|---|---|---|---|
| `$schema` | no | string | Editor schema path; ignored by the agent |
| `schema_version` | yes | `1` | Format version. Other values: "unsupported schema version" (Policy Error on a managed computer) |
| `policy_id` | yes | id | Stable id of the policy lineage, e.g. `contoso-default` (`a-z 0-9 . _ -`, max 64) |
| `name` | yes | string | Shown to users in the status bar |
| `organization` | yes | string | Shown in the status details |
| `revision` | yes | integer >= 0 | Increase on every change (rollback protection) |
| `revision_epoch` | no (0) | integer >= 0 | Increase only for an authorised rollback; see [policy-updates-and-recovery.md](policy-updates-and-recovery.md) |
| `created` | yes | UTC time | `2026-11-30T00:00:00Z` (RFC 3339, `Z` only) |
| `valid_from` | no | UTC time | Refused before this time |
| `valid_until` | no | UTC time | Refused from this time. A running agent on a managed computer stops sanitizing when it passes (Policy Error) |
| `min_agent_version` | no | `X.Y.Z` | Older agents refuse the policy. A policy with a `support` section needs **0.3.1** (warning `W_MIN_AGENT_VERSION` otherwise; the Policy Studio sets it automatically) |
| `sanitization` | yes | object | See below |
| `mandatory_rules` | no | string[] | Built-in rule names and/or include ids added to mandatory protection. Not allowed: `Username`, `Hostname`, `CompanyDomain` (they depend on each computer) and, unless `mode` is `strict`, strict-only rules such as `URLHost` (`E_MANDATORY_UNSUPPORTED`) |
| `include_rules` | no | rule[] | [rules-and-precedence.md](rules-and-precedence.md#include-rules-always-redact) |
| `exclude_rules` | no | rule[] | [rules-and-precedence.md](rules-and-precedence.md#exclude-rules-preserve) |
| `user_preferences` | no | object | Which harmless preferences users may change |
| `security` | no | object | Behaviour switches |
| `support` | no | object | IT contact shown to users; see below |
| `metadata` | no | object | Free-form (owner, contact, change ticket). Never interpreted. Never put secrets here |

## `sanitization`

| Field | Type | Meaning |
|---|---|---|
| `mode` | `standard` / `strict` | Strict also hides every URL host, Unix system paths, Windows paths and the organisation name learned from `DOMAIN=` / `HOSTNAME=` lines |
| `disabled_builtin_rules` | string[] | Built-in rules to switch off (see the schema enum). Mandatory rules are refused |

## `user_preferences`

Each entry is `{ "default": <value>, "user_configurable": <bool> }`. With `user_configurable: false`
the default is enforced, and a hand-edited `preferences.json` in the user profile is ignored.

| Key | Type | Default if omitted |
|---|---|---|
| `hotkey` | string such as `Ctrl+Alt+C` | `Ctrl+Alt+C`, configurable |
| `paste_after` | bool: also press Ctrl+V to replace the selection | `false`, configurable |
| `show_notifications` | bool | `true`, configurable. Error notifications are always shown |

The sanitizing mode, rules, patterns file, updates and start-at-sign-in are **never** user settings in
Enterprise.

## `security`

| Key | Default | Meaning |
|---|---|---|
| `allow_clipboard_fallback` | `true` | With nothing selected, the hotkey sanitizes the text already on the clipboard. `false`: nothing is touched and the user is told to select text |
| `allow_pause` | `true` | Shows *Pause hotkey* in the tray menu |
| `max_input_bytes` | `8388608` | Larger texts are refused and nothing is copied (1024 - 268435456) |

## `support`

Shown to users in the status bar whenever something needs IT, in the details panel, and in the README of
packages built by the Policy Studio. Plain single-line text; all fields optional.

| Field | Max | Example |
|---|---|---|
| `contact` | 200 | `Contoso IT Service Desk` |
| `email` | 200 | `servicedesk@contoso.example` (must contain `@`, no spaces) |
| `phone` | 200 | `+1 555 0100 ext. 4357` |
| `url` | 200 | `https://servicedesk.contoso.example` (`http://` or `https://` only) |
| `message` | 500 | `Open a ticket in the 'Security tools' category to request a rule change.` |

`Deploy-ClipSanitizerEnterprise.ps1` copies the section of every policy it activates to
`HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise\Support` (values `Contact`, `Email`, `Phone`, `Url`,
`Message`), so users still see whom to contact when the policy is later missing or rejected. You can also
set those values directly by Group Policy Preferences; the agent ignores a value that fails the checks above.

## Validation codes

| Code | Meaning |
|---|---|
| `E_SCHEMA_VERSION`, `E_FIELD`, `E_ID`, `E_TIME`, `E_VERSION`, `E_LIMIT` | Field-level errors |
| `E_AGENT_TOO_OLD` | `min_agent_version` is newer than the agent checking it |
| `E_UNKNOWN_RULE` | A name that is not a built-in rule (or include id) |
| `E_MANDATORY_DISABLED` | Tried to disable a mandatory rule |
| `E_DUPLICATE_ID` | Rule ids must be unique and must not reuse a built-in name |
| `E_EXPRESSION` | Invalid / unsafe / empty-matching expression |
| `E_PLACEHOLDER` | Replacement is not `<UPPER_CASE>` |
| `E_EXCLUDE_CONFLICT`, `E_EXCLUDE_TOO_BROAD` | Unsafe exclusion |
| `E_EXAMPLE_MISMATCH` | A rule example does not produce its `expected` text (admin tool only) |
| `W_NO_EXAMPLES`, `W_EXCLUDE_INCLUDE_OVERLAP`, `W_REPLACEMENT_IGNORED` | Warnings |

On endpoints, policy errors are reported with code and path only (for example
`E_EXCLUDE_CONFLICT at exclude_rules[0]`). Rule expressions and values never appear in logs.

## Load-time checks on endpoints

In order: file present and under 2 MiB -> envelope and signature (trusted key) -> schema version and
strict parse -> `RequiredPolicyId` -> validity window -> `min_agent_version` -> rollback (user's
high-water mark and machine floor) -> rule validation and conflicts -> engine build. The first failure
stops the load. See [troubleshooting.md](troubleshooting.md) for each message.
