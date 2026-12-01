# Include / Exclude rules and precedence

## Rule classes

| Class | Where it comes from | Can a policy switch it off? | Can an exclusion preserve its matches? |
|---|---|---|---|
| **Mandatory** | the baseline list below, plus any names / ids in `mandatory_rules` | no | **no** |
| **Include** | `include_rules` | yes (`enabled: false`, unless listed in `mandatory_rules`) | no |
| **Exclusion** | `exclude_rules` | yes | - |
| **Standard** | all other built-in rules, including heuristics such as `HighEntropy` | yes (`disabled_builtin_rules`) | yes |

### Mandatory baseline (always on in Enterprise)

These rules target well-defined credential formats, so false positives are rare and a miss is costly.

| Rule | Protects | Why it is safe to force |
|---|---|---|
| `PrivateKey` | PEM / PGP private key blocks | Unambiguous `-----BEGIN ... PRIVATE KEY-----` markers |
| `URLCredentials` | `scheme://user:password@host` | Requires the `user:pass@` structure inside a URL |
| `CloudToken` | AWS, GitHub, GitLab, Slack, Google, Stripe, New Relic, Hugging Face, npm, PyPI, DigitalOcean, Sentry, SendGrid keys | Fixed provider prefixes and lengths |
| `AIProviderKey` | OpenAI / Anthropic `sk-...` keys | Prefix + length + mixed case required |
| `JWTToken` | JSON Web Tokens | `eyJ...` header and payload segments |
| `SessionCookie` | `session=`, `sessionid=`, `PHPSESSID=`, `JSESSIONID=` ... | 8+ character values; booleans and versions ignored |
| `SignedURLParam` | `X-Amz-Signature`, `X-Goog-Signature`, Azure SAS `sig=` | Only inside URL query strings |
| `APIKey`, `SecretKey`, `Password`, `AccessToken`, `RefreshToken` | `key=value` / `"key": "value"` credentials | Need an explicit key name; literal values (true / null / versions) are skipped |
| `EnvSecret` | Whole-line `UPPER_CASE_SECRET=...` env entries (passwords, recovery codes, encryption keys) | Configuration-looking suffixes (`_TIMEOUT`, `_LENGTH`, `_ENABLED` ...) are excluded |
| `DatabaseURL`, `ConnectionString` | Database URLs and connection strings with embedded passwords | Explicit key names |

These rules are deliberately **not** in the baseline because they produce false positives in ordinary
prose. A policy may still add any of them to `mandatory_rules`, as `strict-enterprise.json` does:

| Rule | Why it is optional |
|---|---|
| `AuthHeader` | Also matches prose such as "Basic configuration" or "Token validation" |
| `EnvPin` | Short numeric values; could hit non-secret `*_CODE` keys |
| `HighEntropy` | Generic heuristic: hits build hashes, GUID-like ids, base64 data |
| `Email`, `IP`, `Phone`, `SSN`, `IBAN`, `CreditCard` ... | Personal data, not credentials. Organisations decide how strict to be |

A heuristic like `HighEntropy` is never the only protection for a known credential format. Every
credential in the regression fixture is caught by a specific rule even with `HighEntropy` disabled, and
an automated test checks this.

## Precedence and conflict resolution

All rules run on the **original** text, and the output is assembled in one pass. Placeholders are never
re-scanned.

1. **Ordering.** Rules are applied Mandatory first, then Include, then Standard. Within a class they
   are ordered by `priority` (higher first), then by longer expression, then by name. This order is fully
   deterministic.
2. **Exclusions** are evaluated once per text. A **Standard** match is dropped only when it lies
   **entirely inside** an excluded span. A Standard match that only partly overlaps an exclusion is still
   redacted in full, so no fragment of a sensitive value is ever left visible.
3. **Mandatory and Include matches ignore exclusions completely.**
4. **Overlaps between redactions:**
   - no overlap: both are replaced;
   - a later match that strictly covers earlier ones replaces them all, so it redacts **more**, never less;
   - a later match inside or identical to an earlier one is dropped, and the earlier
     (higher-precedence) placeholder stays. An Include rule and a built-in rule that match the same text
     produce one replacement;
   - a later match that **crosses** an earlier one (partly overlaps it) is dropped, except when it comes
     from a credential rule (a mandatory rule): then the union of both is replaced with the earlier
     (higher-precedence) placeholder, so no fragment of the secret survives
     (`password=Prefix-----BEGIN PRIVATE KEY-----...` becomes `password=<PRIVATE_KEY>`).
5. **Existing placeholders** in the input (`<EMAIL>`, `<HASHED_PASSWORD_3F2A...>`) are never matched
   again, even by an Include literal such as `HOST`. Sanitizing already-sanitized text gives the same
   text back.

Example with `strict-enterprise.json`: in `Contoso Agent 10.4.0.12 started on 10.4.0.12`, an exclusion
for the agent version keeps the first `10.4.0.12` (the `IP` rule is Standard there). In a policy that makes
`IP` mandatory, the exclusion has no effect and both are redacted. Validation reports that conflict.

## Include rules (always redact)

```json
{
  "id": "corp-domain",
  "name": "Internal DNS domain",
  "description": "Every host under corp.contoso.example",
  "enabled": true,
  "type": "domain",
  "expression": "corp.contoso.example",
  "replacement": "<INTERNAL_HOST>",
  "hash": false,
  "priority": 100,
  "examples": [ { "input": "ping db1.corp.contoso.example", "expected": "ping <INTERNAL_HOST>" } ]
}
```

| `type` | `expression` | Matches |
|---|---|---|
| `literal` | text | that exact text; whole word where it starts / ends with a letter or digit. Case-sensitive unless `case_sensitive: false` |
| `literal_ci` | text | same, case-insensitive |
| `regex` | regular expression | the match; if it has a named group `value`, only that group is replaced (labels stay readable) |
| `key_value` | key name | the value after `key=`, `key: `, `"key": "..."` (key case-insensitive) |
| `domain` | DNS name | the name and every sub-domain, case-insensitive (`a.b.corp.contoso.example`), not `corp.contoso.example.evil` |
| `field` | field name | JSON `"field": "value"` / `"field": 123` and XML `<field>value</field>` (exact case) |

- `replacement` must look like `<UPPER_CASE>` (A-Z, 0-9, `_`, `:`), so it can never be re-sanitized. The
  default is `<REDACTED>`.
- `hash: true` produces `<HASHED_<ID>_xxxxxxxxxxxx>`: the same value gets the same placeholder within
  one sanitization (HMAC-SHA-256 with a fresh random key per run), so correlation is possible without
  revealing the value.
- `priority` (default 100) only orders rules of the same class.
- `examples` are checked by `clipsan-policy validate` / `sign`. The output must equal `expected` exactly.
  Write hashed placeholders without their digits: `<HASHED_EMPLOYEE_ID>`.
- Regular expressions use Python-compatible syntax (fancy-regex): look-around, named groups, `(?i)`.
  Nested quantifiers like `(a+)+` and patterns with three or more `.*` / `.+` are refused, and every
  pattern runs with a backtracking limit. If a rule hits the limit on some input, Enterprise refuses
  that sanitization instead of returning a partially checked result.

## Exclude rules (preserve)

Same fields as include rules, except `replacement`, `hash` and `priority`. Exclusions keep non-sensitive
values readable when a **Standard** rule would otherwise hide them, for example:

- product versions that look like IPv4 addresses (`Contoso Agent 10.4.0.12`);
- commit hashes that `HighEntropy` hides (`build_sha=4f2a...`);
- public documentation hosts that Strict mode hides (`learn.microsoft.com`);
- approved product or diagnostic names that collide with a user or host name.

### Safety checks (validation errors)

| Code | Rejected when |
|---|---|
| `E_EXCLUDE_CONFLICT` | On any probe text, the exclusion contains or crosses a span matched by a **mandatory** rule, i.e. it targets a credential. Probes are a built-in synthetic credential corpus plus the rule's own examples, the include rules' examples and, for literals, the literal itself. A span strictly inside a mandatory match, such as a public domain inside a database URL, is harmless and allowed |
| `E_EXCLUDE_TOO_BROAD` | It matches 25% or more of generic sample text (e.g. `\w+`, `\S+`) |
| `E_EXPRESSION` | Invalid or catastrophic regex, or it matches empty text |

These checks give administrators early feedback. Runtime safety does **not** depend on them: mandatory and
include matches are never excluded, even if a policy got past validation.

There is deliberately **no** mechanism to exempt a credential from mandatory protection.

## Converting Personal pattern files

A Log Sanitizer / Personal `patterns.json` entry:

```json
{ "name": "Ticket", "regex": "NS-(?P<value>\\d+)", "replacement": "<N>", "priority": 50 }
```

becomes an include rule:

```json
{ "id": "ticket", "name": "Ticket", "type": "regex", "expression": "NS-(?P<value>\\d+)",
  "replacement": "<TICKET>", "priority": 50,
  "examples": [ { "input": "see NS-4821", "expected": "see NS-<TICKET>" } ] }
```

Differences: `id` is required, `replacement` must be an upper-case placeholder, `\1`-style templates are
not supported (use a `value` group), and Personal entries that only switch built-ins off become
`sanitization.disabled_builtin_rules`. Mandatory rules cannot be switched off. User-controlled exclusions
are never imported automatically.
