# Example policies and expected results

All templates are in `policies/examples/`. Every one passes `clipsan-policy validate`, including its rule
examples. Expected outputs below come from those examples, which automated tests check. They contain no
real credentials or personal data. To start, copy a template, change `policy_id`, `name`,
`organization` and `created`, then validate and sign it.

Hashed placeholders are shown without their digits (`<HASHED_PASSWORD>`). Real output looks like
`<HASHED_PASSWORD_3F2A1B9C0D4E>`.

## default-enterprise.json - baseline

- **Why:** a starting point that enforces every built-in rule in Standard mode, with the mandatory
  credential rules locked and harmless preferences left to users.
- **Matches:** everything Personal detects with default settings. The output is byte-identical to
  Personal on the regression fixture.
- **Examples** (checked with `clipsan-policy test`):
  - `connect to 10.0.0.5 with password=S3cretPw!x` -> `connect to <IP> with password=<HASHED_PASSWORD>`
  - `DB_PASSWORD=S3cretPw!x host 10.0.0.5` -> `DB_PASSWORD=<HASHED_ENVSECRET>`. In an env-style
    `UPPER_CASE_KEY=` line, the whole rest of the line is the value.

## strict-enterprise.json - regulated teams

- **Why:** for teams handling regulated data. It uses Strict mode, adds personal-data rules (`Email`,
  `IP`, `IPPort`, `IPv6`, `Phone`, `SSN`, `IBAN`, `CreditCard`) plus `AuthHeader` and `EnvPin` to the
  mandatory set, locks the hotkey and paste behaviour, disables clipboard fallback and pausing, limits
  input to 4 MiB, and expires at the end of 2027 so it must be re-approved.
- **Also hides (Strict):** every URL host, `/etc/...`-style system paths, Windows paths, and the
  organisation name learned from `DOMAIN=` lines.
- **False positives to expect:** prose after the words *Basic* / *Token* / *Bearer* (AuthHeader), and
  version strings that look like IPs. Because those rules are mandatory here, exclusions cannot preserve
  them. Do not make rules mandatory if your users routinely paste such text.

## minimal.json - smallest valid policy

Only the required fields. Defaults apply: Standard mode, all built-ins, configurable preferences,
clipboard fallback and pause allowed, 8 MiB limit, no expiry.

## internal-hosts.json - internal hosts and a code name

| Rule | Matches | Does not match |
|---|---|---|
| `corp-domain` (domain `corp.contoso.example`) | `build01.corp.contoso.example`, `wiki.corp.contoso.example` inside URLs | `www.contoso.example`, `corp.contoso.example.evil.test` |
| `project-codename` (literal_ci `Falcon`) | `FALCON`, `falcon-api` (stops at `-`) | `Falconry` (whole word only) |

| Input | Output |
|---|---|
| `Connecting to build01.corp.contoso.example:443 failed` | `Connecting to <INTERNAL_HOST>:443 failed` |
| `see https://wiki.corp.contoso.example/runbooks/db` | `see https://<INTERNAL_HOST>/runbooks/db` |
| `FALCON rollout blocked by falcon-api errors` | `<PROJECT> rollout blocked by <PROJECT>-api errors` |

**False positives:** the code name as an ordinary word (for example a sports team). Choose
`literal` (case-sensitive) if the code name is always capitalised.

## employee-ids.json - employee identifiers

| Rule | Type | Matches | Output |
|---|---|---|---|
| `employee-id` (mandatory, hashed) | regex `\bEMP-\d{6}\b` | `EMP-004211` | `<HASHED_EMPLOYEE_ID>` (same employee, same placeholder) |
| `employee-number-field` | field `employeeNumber` | `{"employeeNumber": "88123"}`, `<employeeNumber>88123</employeeNumber>` | `<EMPLOYEE_NUMBER>` |
| `badge-id` | key_value `badge_id` | `badge_id=B77120` | `badge_id=<BADGE>` |

Not matched: `EMP-12345` (five digits). Because `employee-id` is listed in `mandatory_rules`, no exclusion
can preserve it.

## custom-api-token.json - an internal token format

`ctso_live_` / `ctso_test_` + 32 letters or digits, mandatory and hashed, priority 120.

| Input | Output |
|---|---|
| `curl -H 'X-Trace: 1' --data 'ctso_live_Q2xp...MDAx' https://api` | `curl -H 'X-Trace: 1' --data '<HASHED_CONTOSO_API_TOKEN>' https://api` |
| `prefix ctso_live_ alone is documentation` | unchanged |

Pattern for your own tokens: a fixed prefix + an exact length + `\b` on both sides keeps false
positives near zero.

## version-exclusions.json - keeping harmless values readable (Strict mode)

| Rule | Preserves | Still redacted |
|---|---|---|
| `agent-version` (regex with `value` group) | `Contoso Agent 10.4.0.12` | the same digits elsewhere: `started on <IP>` |
| `build-sha` (key_value) | `build_sha=4f2a9c1e...` (would be HighEntropy) | anything not after `build_sha` |
| `public-docs` (domain) | `https://learn.microsoft.com/windows` (Strict hides URL hosts) | `https://<HOST>/x` for other hosts |

**Common mistakes:** an exclusion like `\d+(\.\d+)+` would also keep IP addresses. Anchor version
exclusions to the product name, as `agent-version` does.

## complex-regex.json - context-anchored regex with a `value` group

`(?i:\bcustomer(?:[ _-]?(?:id|no|number))?)[ \t]*[:=#][ \t]*(?P<value>[A-Z]{2}-\d{4}-\d{4}-[0-9X])\b`

| Input | Output |
|---|---|
| `Customer ID: CT-2041-8830-7 reported a failure` | `Customer ID: <CUSTOMER_ACCOUNT> reported a failure` |
| `customer_no=US-0001-0002-X; status=open` | `customer_no=<CUSTOMER_ACCOUNT>; status=open` |
| `Part number CT-2041-8830-7 is not a customer account` | unchanged (no label) |

Why it is built this way: the label is case-insensitive, while the account format stays case-sensitive
and exact. Only the `value` group is replaced, so the label stays readable. Requiring the label avoids
redacting look-alike part numbers.

## Invalid examples (`policies/invalid/`)

Each file fails for one documented reason. `cargo test` checks every one.

| File | Fails with | Why |
|---|---|---|
| `disables-mandatory-rule.json` | `E_MANDATORY_DISABLED` | tries to disable `Password` |
| `excludes-a-password.json` | `E_EXCLUDE_CONFLICT` | an exclusion aimed at `db_password` values (its example also shows the password is still redacted) |
| `overly-broad-exclusion.json` | `E_EXCLUDE_TOO_BROAD` (+ conflict) | `[A-Za-z0-9_]+` would keep almost everything |
| `catastrophic-regex.json` | `E_EXPRESSION` | `(a+)+b` (catastrophic backtracking) |
| `bad-placeholder.json` | `E_PLACEHOLDER` | `[hidden]` is not `<UPPER_CASE>` |
| `duplicate-rule-id.json` | `E_DUPLICATE_ID` | two rules with id `dup` |
| `invalid-validity-window.json` | `E_TIME` | `valid_until` before `valid_from` |
| `unknown-builtin-rule.json` | `E_UNKNOWN_RULE` | `PasswordZ` does not exist |
| `wrong-example-output.json` | `E_EXAMPLE_MISMATCH` | expected text does not match the real output |
| `unknown-field.json` | schema error | misspelled top-level field |
| `unsupported-schema-version.json` | unsupported schema | `schema_version: 2` |
