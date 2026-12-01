//! Enterprise policy: schema, validation, rollback checks and compilation into an `Engine`.
//!
//! Load order (spec 8.1): verify signature -> parse + schema version -> validity window and agent
//! version -> rollback -> rule expressions -> conflicts -> build engine. Any failure is an error and no
//! part of a rejected policy is ever applied. The agent then enforces [`builtin_baseline`] (the default
//! rule set, credentials mandatory) - never unmanaged, user-editable behaviour.

use crate::engine::{builtin_rule_names, compile, escape, is_risky_regex, key_value_regex, regex_spans, Engine, Exclusion, Pattern, Tier};
use crate::signing::{self, SignError, TrustedKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_REPLACEMENT: &str = "<REDACTED>";
pub const DEFAULT_INCLUDE_PRIORITY: i64 = 100;
pub const DEFAULT_MAX_INPUT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_EXPRESSION_LEN: usize = 2000;
const MAX_RULES: usize = 500;
/// Fixed salt for example checks, so expected outputs are reproducible apart from the hash digits.
const EXAMPLE_SALT: &[u8] = b"clipsanitizer-policy-example";

/// Built-in rules that are always mandatory in Enterprise: high-confidence credential formats whose
/// false-positive rate is low. A policy cannot disable or exclude them. See
/// docs/enterprise/rules-and-precedence.md for the rationale of each entry and of the rules left out
/// (AuthHeader, EnvPin, HighEntropy ...), which a policy may still make mandatory via `mandatory_rules`.
pub const MANDATORY_BUILTINS: &[&str] = &[
    "PrivateKey", "URLCredentials", "CloudToken", "AIProviderKey", "JWTToken", "SessionCookie", "SignedURLParam",
    "APIKey", "SecretKey", "Password", "EnvSecret", "AccessToken", "RefreshToken", "DatabaseURL", "ConnectionString",
];

// ----------------------------------------------------------------------------- schema

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema_uri: Option<String>,
    pub schema_version: u32,
    pub policy_id: String,
    pub name: String,
    pub organization: String,
    pub revision: u64,
    /// Bumped (signed) only for an authorised recovery that must go below the recorded revision.
    #[serde(default)]
    pub revision_epoch: u32,
    /// RFC 3339 UTC, e.g. `2026-11-30T00:00:00Z`.
    pub created: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_agent_version: Option<String>,
    pub sanitization: Sanitization,
    /// Extra built-in rule names and/or Include rule ids to treat as mandatory protection.
    #[serde(default)]
    pub mandatory_rules: Vec<String>,
    #[serde(default)]
    pub include_rules: Vec<IncludeRule>,
    #[serde(default)]
    pub exclude_rules: Vec<ExcludeRule>,
    #[serde(default)]
    pub user_preferences: UserPreferences,
    #[serde(default)]
    pub security: Security,
    /// Who users should contact about the policy (shown in the agent, never interpreted).
    #[serde(default, skip_serializing_if = "Support::is_empty")]
    pub support: Support,
    /// Free-form administrative metadata (owner, ticket, notes). Never interpreted.
    #[serde(default)]
    pub metadata: BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Standard,
    Strict,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Standard => "standard",
            Mode::Strict => "strict",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Sanitization {
    pub mode: Mode,
    /// Built-in rules switched off (never a mandatory one).
    #[serde(default)]
    pub disabled_builtin_rules: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MatchType {
    /// Exact text (case-sensitive unless `case_sensitive: false`), whole-word at word edges.
    Literal,
    /// Exact text, case-insensitive.
    LiteralCi,
    /// Regular expression; a named group `value` limits the replacement to that group.
    Regex,
    /// `key=value`, `key: value`, `"key": "value"` - the value of the named key.
    KeyValue,
    /// A DNS name and all of its sub-domains.
    Domain,
    /// Structured field: JSON `"key": value` or XML `<key>value</key>` (exact key case).
    Field,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Example {
    pub input: String,
    pub expected: String,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IncludeRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(rename = "type")]
    pub match_type: MatchType,
    pub expression: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    /// Replace with `<HASHED_<ID>_xxxxxxxxxxxx>` (HMAC, fresh key per run) instead of `replacement`.
    #[serde(default)]
    pub hash: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    #[serde(default)]
    pub examples: Vec<Example>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExcludeRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(rename = "type")]
    pub match_type: MatchType,
    pub expression: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    #[serde(default)]
    pub examples: Vec<Example>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Pref<T> {
    pub default: T,
    #[serde(default)]
    pub user_configurable: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UserPreferences {
    #[serde(default = "default_hotkey")]
    pub hotkey: Pref<String>,
    #[serde(default = "default_paste_after")]
    pub paste_after: Pref<bool>,
    #[serde(default = "default_notifications")]
    pub show_notifications: Pref<bool>,
}

fn default_hotkey() -> Pref<String> {
    Pref { default: "Ctrl+Alt+C".into(), user_configurable: true }
}
fn default_paste_after() -> Pref<bool> {
    Pref { default: false, user_configurable: true }
}
fn default_notifications() -> Pref<bool> {
    Pref { default: true, user_configurable: true }
}

impl Default for UserPreferences {
    fn default() -> Self {
        UserPreferences { hotkey: default_hotkey(), paste_after: default_paste_after(), show_notifications: default_notifications() }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Security {
    /// Hotkey with nothing selected sanitizes the text already on the clipboard.
    #[serde(default = "yes")]
    pub allow_clipboard_fallback: bool,
    /// Users may pause the hotkey from the tray menu.
    #[serde(default = "yes")]
    pub allow_pause: bool,
    /// Larger inputs are refused (nothing is written to the clipboard).
    #[serde(default = "default_max_input")]
    pub max_input_bytes: u64,
}

fn default_max_input() -> u64 {
    DEFAULT_MAX_INPUT_BYTES
}

impl Default for Security {
    fn default() -> Self {
        Security { allow_clipboard_fallback: true, allow_pause: true, max_input_bytes: DEFAULT_MAX_INPUT_BYTES }
    }
}

/// IT contact details shown to users (status banner, warnings). All fields optional, plain text.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Support {
    /// Team or person, e.g. "IT Service Desk".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub contact: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub phone: String,
    /// Portal / ticket page (http or https).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// Short note for users, e.g. "Open a ticket in the 'Security tools' category".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

pub const SUPPORT_FIELD_MAX: usize = 200;
pub const SUPPORT_MESSAGE_MAX: usize = 500;

impl Support {
    pub fn is_empty(&self) -> bool {
        self.contact.is_empty() && self.email.is_empty() && self.phone.is_empty() && self.url.is_empty() && self.message.is_empty()
    }

    /// Problems with the fields, as (field, message). Used by validation and when reading the registry.
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        for (field, v, max) in [("contact", &self.contact, SUPPORT_FIELD_MAX), ("email", &self.email, SUPPORT_FIELD_MAX),
                                ("phone", &self.phone, SUPPORT_FIELD_MAX), ("url", &self.url, SUPPORT_FIELD_MAX),
                                ("message", &self.message, SUPPORT_MESSAGE_MAX)] {
            if v.chars().count() > max {
                out.push((field, format!("must be at most {max} characters")));
            }
            if v.chars().any(|c| c.is_control()) {
                out.push((field, "must be a single line of text".into()));
            }
        }
        if !self.email.is_empty() && (self.email.contains(char::is_whitespace) || !self.email.contains('@')) {
            out.push(("email", "must be an e-mail address such as helpdesk@example.com".into()));
        }
        let url = self.url.to_ascii_lowercase();
        if !self.url.is_empty() && (!(url.starts_with("https://") || url.starts_with("http://")) || self.url.contains(char::is_whitespace)) {
            out.push(("url", "must start with https:// (or http://)".into()));
        }
        out
    }

    /// Fields from `self`, each missing one taken from `fallback`.
    pub fn or(&self, fallback: &Support) -> Support {
        let pick = |a: &String, b: &String| if a.is_empty() { b.clone() } else { a.clone() };
        Support {
            contact: pick(&self.contact, &fallback.contact),
            email: pick(&self.email, &fallback.email),
            phone: pick(&self.phone, &fallback.phone),
            url: pick(&self.url, &fallback.url),
            message: pick(&self.message, &fallback.message),
        }
    }
}

/// Oldest agent that understands every field `p` uses (agents reject unknown fields).
pub fn required_agent_version(p: &Policy) -> &'static str {
    if p.support.is_empty() { "0.3.0" } else { "0.3.1" }
}

// ----------------------------------------------------------------------------- baseline

pub const BASELINE_POLICY_ID: &str = "builtin-baseline";

/// What the agent enforces when no valid organisation policy is active: every built-in rule in Standard
/// mode (the Personal edition's defaults), the credential rules mandatory, default preferences. It is
/// compiled into the agent, so it cannot be edited or replaced without administrator rights.
pub fn builtin_baseline() -> Policy {
    Policy {
        schema_uri: None,
        schema_version: SCHEMA_VERSION,
        policy_id: BASELINE_POLICY_ID.into(),
        name: "Built-in protection".into(),
        organization: "ClipSanitizer".into(),
        revision: 0,
        revision_epoch: 0,
        created: "2026-01-01T00:00:00Z".into(),
        valid_from: None,
        valid_until: None,
        min_agent_version: None,
        sanitization: Sanitization { mode: Mode::Standard, disabled_builtin_rules: vec![] },
        mandatory_rules: vec![],
        include_rules: vec![],
        exclude_rules: vec![],
        user_preferences: UserPreferences::default(),
        security: Security::default(),
        support: Support::default(),
        metadata: BTreeMap::new(),
    }
}

// ----------------------------------------------------------------------------- issues

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub code: &'static str,
    pub path: String,
    pub message: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Report {
    pub errors: Vec<Issue>,
    pub warnings: Vec<Issue>,
}

impl Report {
    fn err(&mut self, code: &'static str, path: impl Into<String>, message: impl Into<String>) {
        self.errors.push(Issue { code, path: path.into(), message: message.into() });
    }
    fn warn(&mut self, code: &'static str, path: impl Into<String>, message: impl Into<String>) {
        self.warnings.push(Issue { code, path: path.into(), message: message.into() });
    }
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
    /// One line per issue, for CLI output and (for errors without rule values) diagnostics.
    pub fn lines(&self) -> Vec<String> {
        let f = |kind: &str, i: &Issue| format!("{kind} {} at {}: {}", i.code, i.path, i.message);
        self.errors.iter().map(|i| f("ERROR", i)).chain(self.warnings.iter().map(|i| f("WARNING", i))).collect()
    }
}

// ----------------------------------------------------------------------------- parsing

/// Parse policy JSON. The schema version is checked BEFORE strict parsing so a newer policy reports
/// "unsupported schema version" rather than an unknown-field error.
pub fn parse(payload: &[u8]) -> Result<Policy, LoadError> {
    let text = std::str::from_utf8(payload).map_err(|_| LoadError::new(LoadErrorKind::Invalid, "policy is not UTF-8"))?;
    let text = text.trim_start_matches('\u{feff}');
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| LoadError::new(LoadErrorKind::Invalid, format!("policy is not valid JSON: {e}")))?;
    match value.get("schema_version").and_then(serde_json::Value::as_u64) {
        Some(v) if v == SCHEMA_VERSION as u64 => {}
        Some(v) => {
            return Err(LoadError::new(
                LoadErrorKind::UnsupportedSchema,
                format!("policy schema_version {v} is not supported by this agent (supports {SCHEMA_VERSION})"),
            ))
        }
        None => return Err(LoadError::new(LoadErrorKind::Invalid, "policy has no numeric schema_version")),
    }
    // from_str (not from_value) so duplicate keys are rejected as well as unknown ones.
    serde_json::from_str(text).map_err(|e| LoadError::new(LoadErrorKind::Invalid, format!("policy does not match schema: {e}")))
}

// ----------------------------------------------------------------------------- time & versions

/// Parse `YYYY-MM-DDTHH:MM:SSZ` (UTC, optional fractional seconds) to Unix seconds.
pub fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || !s.ends_with('Z') || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r).filter(|t| t.bytes().all(|c| c.is_ascii_digit())).and_then(|t| t.parse::<i64>().ok());
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let frac = &s[19..s.len() - 1];
    if !(frac.is_empty() || (frac.starts_with('.') && frac.len() > 1 && frac[1..].bytes().all(|c| c.is_ascii_digit()))) {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || d < 1 || d > dim[(mo - 1) as usize] || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant).
    let (yy, m) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3_600 + mi * 60 + se)
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// `MAJOR.MINOR.PATCH` (pre-release suffix ignored for ordering).
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let core = s.trim().trim_start_matches(['v', 'V']).split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    let v = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(v)
}

// ----------------------------------------------------------------------------- rule expressions

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn bounded_literal(text: &str) -> String {
    let mut out = String::new();
    if text.chars().next().is_some_and(is_word) {
        out.push_str(r"(?<![\w])");
    }
    out.push_str(&escape(text));
    if text.chars().last().is_some_and(is_word) {
        out.push_str(r"(?![\w])");
    }
    out
}

fn valid_domain(d: &str) -> bool {
    let labels: Vec<&str> = d.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && labels.last().is_some_and(|l| l.chars().any(|c| c.is_ascii_alphabetic()))
}

fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 128 && k.chars().all(|c| c.is_ascii_alphanumeric() || "_-.:@$".contains(c))
}

/// Regex source and case sensitivity for one rule expression.
pub fn rule_regex(t: MatchType, expr: &str, case_sensitive: Option<bool>) -> Result<(String, bool), String> {
    if expr.is_empty() {
        return Err("expression is empty".into());
    }
    if expr.len() > MAX_EXPRESSION_LEN {
        return Err(format!("expression is longer than {MAX_EXPRESSION_LEN} characters"));
    }
    Ok(match t {
        MatchType::Literal => (bounded_literal(expr), case_sensitive.unwrap_or(true)),
        MatchType::LiteralCi => {
            if case_sensitive == Some(true) {
                return Err("literal_ci rules are always case-insensitive; remove case_sensitive".into());
            }
            (bounded_literal(expr), false)
        }
        MatchType::Regex => {
            if is_risky_regex(expr) {
                return Err("regex rejected: nested quantifiers or repeated .* / .+ may cause catastrophic backtracking".into());
            }
            (expr.to_string(), case_sensitive.unwrap_or(true))
        }
        MatchType::KeyValue => {
            if !valid_key(expr) {
                return Err("key_value expression must be a key name (letters, digits, _ - . : @ $)".into());
            }
            (key_value_regex(&escape(expr)), true)
        }
        MatchType::Field => {
            if !valid_key(expr) {
                return Err("field expression must be a field name (letters, digits, _ - . : @ $)".into());
            }
            let k = escape(expr);
            (
                format!(
                    concat!(r#"(?:"{k}"[\t\p{{Zs}}]*:[\t\p{{Zs}}]*"?|<{k}>)"#,
                            r#"(?P<value>(?<=")[^"\r\n]+(?=")|(?<=>)[^<\r\n]+(?=</{k}>)|[^\s,}}\]"<]+)"#),
                    k = k
                ),
                case_sensitive.unwrap_or(true),
            )
        }
        MatchType::Domain => {
            let d = expr.trim_end_matches('.').to_ascii_lowercase();
            if !valid_domain(&d) {
                return Err("domain expression must be a DNS name such as corp.example.com".into());
            }
            (format!(r"(?<![\w.-])(?:[a-z0-9-]+\.)*{}(?![\w-])(?!\.[a-z0-9-])", escape(&d)), false)
        }
    })
}

// ----------------------------------------------------------------------------- validation

/// Machine-independent engine for validation, example checks and the admin tool. It contains every
/// built-in rule, including the machine-specific Username / Hostname / CompanyDomain rules (so a policy
/// may refer to them), bound to reserved values that never occur in real text.
pub fn reference_engine() -> Engine {
    Engine::with_defaults("zz-reference-user", "ZZ-REFERENCE-HOST", "zzreference.invalid")
}

pub struct ValidationOptions<'a> {
    /// Agent version to check `min_agent_version` against (None = skip).
    pub agent_version: Option<&'a str>,
    /// Run each rule's examples through the compiled engine (admin tool; machine-independent engine).
    pub check_examples: bool,
}

fn check_id(id: &str) -> bool {
    let mut chars = id.chars();
    id.len() <= 64
        && chars.next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
}

fn check_placeholder(r: &str) -> bool {
    // Char-based (never byte-slice user input: a multi-byte character would panic).
    let Some(inner) = r.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else { return false };
    r.len() <= 64
        && inner.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && inner.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == ':')
}

/// Synthetic credentials used to detect exclusions that would preserve protected secrets.
/// Provider prefixes are assembled at runtime so repository secret scanners do not flag them.
fn conflict_corpus() -> Vec<String> {
    vec![
        "password=Hunter2xQ9".into(),
        "DB_PASSWORD=S3cretPw!x".into(),
        "\"password\": \"Tr0ub4dor&3\"".into(),
        "api_key=Zx81kQ7pLm2Nb4Vc".into(),
        "client_secret=Q9wE8rT7yU6iO5p".into(),
        "access_token=At0kenValue123".into(),
        "refresh_token=r3fr3shT0k3nX".into(),
        "Cookie: sessionid=Ab12Cd34ef56; theme=dark".into(),
        "https://files.example.net/f?X-Amz-Signature=abc123def456&x=1".into(),
        "DATABASE_URL=postgres://admin:S3cretPw@db.example.com:5432/app".into(),
        "connection_string=Server=sql01;User Id=sa;Password=S3cretPw;".into(),
        "fetch https://deploy:Pa55word@git.example.org/repo.git".into(),
        format!("token {}.{}.c2lnbmF0dXJlX3ZhbHVl", "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0"),
        format!("aws {}IOSFODNN7EXAMPLE used", "AKIA"),
        format!("{}_{}", "ghp", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"),
        format!("{}-proj-{}", "sk", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
        format!("-----BEGIN {} KEY-----\nMIIEvQIBADANBg\n-----END {} KEY-----", "PRIVATE", "PRIVATE"),
        "SIGNING_KEY=Zx81kQ".into(),
    ]
}

/// Validate a parsed policy. Errors make the policy unusable; warnings are advisory.
/// Builds one machine-independent engine for the conflict and example checks.
pub fn validate(p: &Policy, opts: &ValidationOptions) -> Report {
    let mut r = validate_static(p, opts);
    if !r.ok() {
        return r; // expressions must compile before the engine-based checks
    }
    match build_engine(p, reference_engine()) {
        Ok(engine) => validate_with_engine(p, &engine, opts, &mut r),
        Err(e) => r.err("E_BUILD", "", e),
    }
    r
}

/// Engine-based checks (exclusion conflicts, rule examples) against an engine already built from `p`.
/// Mandatory and include rules are machine-independent, so the agent can pass its own engine here
/// instead of compiling a second one.
pub fn validate_with_engine(p: &Policy, engine: &Engine, opts: &ValidationOptions, r: &mut Report) {
    check_conflicts(p, engine, r);
    if opts.check_examples {
        check_examples(p, engine, r);
    }
}

/// Every check that does not need a compiled engine: fields, ids, expressions, mandatory rules.
pub fn validate_static(p: &Policy, opts: &ValidationOptions) -> Report {
    let mut r = Report::default();
    if p.schema_version != SCHEMA_VERSION {
        r.err("E_SCHEMA_VERSION", "schema_version", format!("must be {SCHEMA_VERSION}"));
    }
    if !check_id(&p.policy_id) {
        r.err("E_ID", "policy_id", "must be 1-64 chars of a-z 0-9 . _ - starting with a letter or digit");
    }
    for (field, v) in [("name", &p.name), ("organization", &p.organization)] {
        if v.trim().is_empty() || v.len() > 200 {
            r.err("E_FIELD", field, "must be 1-200 characters");
        }
    }
    let created = parse_utc(&p.created);
    if created.is_none() {
        r.err("E_TIME", "created", "must be RFC 3339 UTC, e.g. 2026-11-30T00:00:00Z");
    }
    let from = p.valid_from.as_deref().map(|s| (s, parse_utc(s)));
    let until = p.valid_until.as_deref().map(|s| (s, parse_utc(s)));
    for (field, v) in [("valid_from", from), ("valid_until", until)] {
        if let Some((_, None)) = v {
            r.err("E_TIME", field, "must be RFC 3339 UTC, e.g. 2026-11-30T00:00:00Z");
        }
    }
    if let (Some((_, Some(f))), Some((_, Some(u)))) = (from, until) {
        if u <= f {
            r.err("E_TIME", "valid_until", "must be later than valid_from");
        }
    }
    if let Some(min) = &p.min_agent_version {
        match parse_version(min) {
            None => r.err("E_VERSION", "min_agent_version", "must be MAJOR.MINOR.PATCH"),
            Some(min_v) => {
                if let Some(a) = opts.agent_version.and_then(parse_version) {
                    if a < min_v {
                        r.err("E_AGENT_TOO_OLD", "min_agent_version",
                              format!("policy requires agent {min} or newer (this agent is {})", opts.agent_version.unwrap_or("?")));
                    }
                }
            }
        }
    }
    if p.security.max_input_bytes < 1024 || p.security.max_input_bytes > 256 * 1024 * 1024 {
        r.err("E_FIELD", "security.max_input_bytes", "must be between 1024 and 268435456");
    }
    if p.user_preferences.hotkey.default.trim().is_empty() || !p.user_preferences.hotkey.default.contains('+') {
        r.err("E_FIELD", "user_preferences.hotkey.default", "must be a combination such as Ctrl+Alt+C");
    }
    for (field, message) in p.support.problems() {
        r.err("E_FIELD", format!("support.{field}"), message);
    }
    let needed = required_agent_version(p);
    if p.min_agent_version.as_deref().and_then(parse_version) < parse_version(needed) {
        r.warn("W_MIN_AGENT_VERSION", "min_agent_version", format!(
            "this policy uses fields that need agent {needed} or newer; set min_agent_version to \"{needed}\" so older agents report it clearly"));
    }
    if p.include_rules.len() + p.exclude_rules.len() > MAX_RULES {
        r.err("E_LIMIT", "include_rules", format!("at most {MAX_RULES} include + exclude rules"));
    }

    // Built-in names come from the engine itself, so the policy cannot reference a rule that does not exist.
    let builtins: HashSet<String> = builtin_rule_names().into_iter().collect();
    for (i, name) in p.sanitization.disabled_builtin_rules.iter().enumerate() {
        let path = format!("sanitization.disabled_builtin_rules[{i}]");
        if !builtins.contains(name) {
            r.err("E_UNKNOWN_RULE", path, format!("'{name}' is not a built-in rule"));
        } else if MANDATORY_BUILTINS.contains(&name.as_str()) || p.mandatory_rules.contains(name) {
            r.err("E_MANDATORY_DISABLED", path, format!("'{name}' is a mandatory protection rule and cannot be disabled"));
        }
    }

    let mut ids = HashSet::new();
    let include_ids: HashSet<&str> = p.include_rules.iter().map(|x| x.id.as_str()).collect();
    for (i, rule) in p.include_rules.iter().enumerate() {
        let path = format!("include_rules[{i}]");
        check_rule_common(&mut r, &path, &rule.id, &rule.name, &mut ids, &builtins);
        if let Err(e) = rule_regex(rule.match_type, &rule.expression, rule.case_sensitive)
            .and_then(|(src, cs)| compile(&src, cs).map(|re| (re, src)))
            .and_then(|(re, _)| if re.is_match("").unwrap_or(false) { Err("expression matches empty text".into()) } else { Ok(()) })
        {
            r.err("E_EXPRESSION", format!("{path}.expression"), e);
        }
        if let Some(rep) = &rule.replacement {
            if !check_placeholder(rep) {
                r.err("E_PLACEHOLDER", format!("{path}.replacement"),
                      "must look like <UPPER_CASE> (A-Z, 0-9, _ and :) so it is never re-sanitized");
            }
            if rule.hash {
                r.warn("W_REPLACEMENT_IGNORED", format!("{path}.replacement"), "ignored because hash is true");
            }
        }
        if !rule.enabled && p.mandatory_rules.contains(&rule.id) {
            r.err("E_MANDATORY_DISABLED", format!("{path}.enabled"), "a rule listed in mandatory_rules cannot be disabled");
        }
        if rule.examples.is_empty() {
            r.warn("W_NO_EXAMPLES", format!("{path}.examples"), "add at least one example so the rule can be tested");
        }
    }
    for (i, rule) in p.exclude_rules.iter().enumerate() {
        let path = format!("exclude_rules[{i}]");
        check_rule_common(&mut r, &path, &rule.id, &rule.name, &mut ids, &builtins);
        if let Err(e) = rule_regex(rule.match_type, &rule.expression, rule.case_sensitive)
            .and_then(|(src, cs)| compile(&src, cs))
            .and_then(|re| if re.is_match("").unwrap_or(false) { Err("expression matches empty text".into()) } else { Ok(()) })
        {
            r.err("E_EXPRESSION", format!("{path}.expression"), e);
        }
        if rule.examples.is_empty() {
            r.warn("W_NO_EXAMPLES", format!("{path}.examples"), "add at least one example so the rule can be tested");
        }
    }
    for (i, name) in p.mandatory_rules.iter().enumerate() {
        if !builtins.contains(name) && !include_ids.contains(name.as_str()) {
            r.err("E_UNKNOWN_RULE", format!("mandatory_rules[{i}]"), format!("'{name}' is neither a built-in rule nor an include rule id"));
        } else if !include_ids.contains(name.as_str()) && crate::engine::MACHINE_DEPENDENT_RULES.contains(&name.as_str()) {
            r.err("E_MANDATORY_UNSUPPORTED", format!("mandatory_rules[{i}]"), format!(
                "'{name}' depends on each computer's user / host / domain and may not exist there, so it cannot be mandatory; \
                 use an include rule (e.g. a domain rule) for values that must always be redacted"));
        } else if !include_ids.contains(name.as_str()) && p.sanitization.mode != Mode::Strict
            && crate::engine::strict_only_rule_names().iter().any(|s| s == name) {
            r.err("E_MANDATORY_UNSUPPORTED", format!("mandatory_rules[{i}]"), format!(
                "'{name}' only runs in strict mode; set sanitization.mode to \"strict\" or remove it from mandatory_rules"));
        }
    }
    r
}

fn check_rule_common(r: &mut Report, path: &str, id: &str, name: &str, ids: &mut HashSet<String>, builtins: &HashSet<String>) {
    if !check_id(id) {
        r.err("E_ID", format!("{path}.id"), "must be 1-64 chars of a-z 0-9 . _ - starting with a letter or digit");
    } else if !ids.insert(id.to_string()) {
        r.err("E_DUPLICATE_ID", format!("{path}.id"), format!("rule id '{id}' is used more than once"));
    } else if builtins.iter().any(|b| b.eq_ignore_ascii_case(id)) {
        r.err("E_DUPLICATE_ID", format!("{path}.id"), format!("rule id '{id}' collides with a built-in rule name"));
    }
    if name.trim().is_empty() || name.len() > 200 {
        r.err("E_FIELD", format!("{path}.name"), "must be 1-200 characters");
    }
}

/// An exclusion conflicts with a protected (mandatory) rule when, on any probe text, one of its spans
/// contains or crosses a protected span: it is aimed at the secret itself. Spans strictly inside a
/// protected match (e.g. a public domain inside a database URL) are harmless and not reported.
/// Runtime safety does not depend on this check: mandatory matches are never excluded.
fn check_conflicts(p: &Policy, engine: &Engine, r: &mut Report) {
    let corpus = conflict_corpus();
    let include_examples: Vec<&str> = p.include_rules.iter().flat_map(|x| x.examples.iter().map(|e| e.input.as_str())).collect();
    for (i, rule) in p.exclude_rules.iter().enumerate().filter(|(_, x)| x.enabled) {
        let Ok((src, cs)) = rule_regex(rule.match_type, &rule.expression, rule.case_sensitive) else { continue };
        let Ok(re) = compile(&src, cs) else { continue };
        let mut probes: Vec<String> = corpus.clone();
        probes.extend(rule.examples.iter().map(|e| e.input.clone()));
        probes.extend(include_examples.iter().map(|s| s.to_string()));
        if matches!(rule.match_type, MatchType::Literal | MatchType::LiteralCi) {
            probes.push(rule.expression.clone());
        }
        let (mut covered, mut total) = (0usize, 0usize);
        let mut reported_mandatory = false;
        let mut reported_include = false;
        for (pi, probe) in probes.iter().enumerate() {
            let ex = regex_spans(&re, probe);
            if pi < corpus.len() {
                total += probe.len();
                covered += ex.iter().map(|(s, e)| e - s).sum::<usize>().min(probe.len());
            }
            for (tier, flag) in [(Tier::Mandatory, &mut reported_mandatory), (Tier::Include, &mut reported_include)] {
                if *flag {
                    continue;
                }
                for (ps, pe, pname) in engine.tier_spans(probe, tier) {
                    let hit = ex.iter().any(|(xs, xe)| *xs < pe && ps < *xe && !(ps <= *xs && *xe <= pe && (ps, pe) != (*xs, *xe)));
                    if hit {
                        let path = format!("exclude_rules[{i}]");
                        if tier == Tier::Mandatory {
                            r.err("E_EXCLUDE_CONFLICT", path,
                                  format!("exclusion '{}' would preserve text matched by mandatory rule '{pname}'; \
                                           credentials cannot be excluded", rule.id));
                        } else {
                            r.warn("W_EXCLUDE_INCLUDE_OVERLAP", path,
                                   format!("exclusion '{}' overlaps include rule '{pname}'; the include rule wins", rule.id));
                        }
                        *flag = true;
                        break;
                    }
                }
            }
        }
        if total > 0 && covered * 100 / total >= 25 {
            r.err("E_EXCLUDE_TOO_BROAD", format!("exclude_rules[{i}].expression"),
                  format!("exclusion '{}' matches {}% of generic sample text; make it more specific", rule.id, covered * 100 / total));
        }
    }
}

/// Hash digits depend on the per-run key; compare `<HASHED_X_...>` placeholders by category only.
pub fn normalize_hashes(text: &str) -> String {
    static RE: std::sync::OnceLock<fancy_regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| fancy_regex::Regex::new(r"<HASHED_([A-Z0-9_]+)_[0-9A-F]{12}>").expect("hash regex"));
    re.replace_all(text, "<HASHED_$1>").into_owned()
}

fn check_examples(p: &Policy, engine: &Engine, r: &mut Report) {
    let rules = p.include_rules.iter().enumerate().map(|(i, x)| (format!("include_rules[{i}]"), &x.examples))
        .chain(p.exclude_rules.iter().enumerate().map(|(i, x)| (format!("exclude_rules[{i}]"), &x.examples)));
    for (path, examples) in rules {
        for (j, ex) in examples.iter().enumerate() {
            let got = normalize_hashes(&engine.sanitize(&ex.input, EXAMPLE_SALT).text);
            if got != normalize_hashes(&ex.expected) {
                r.err("E_EXAMPLE_MISMATCH", format!("{path}.examples[{j}]"),
                      format!("expected {:?} but the policy produces {:?}", ex.expected, got));
            }
        }
    }
}

// ----------------------------------------------------------------------------- compile

/// Apply the policy to a base engine (built-ins for this machine). Expressions must already be valid.
pub fn build_engine(p: &Policy, mut engine: Engine) -> Result<Engine, String> {
    engine.set_strict(p.sanitization.mode == Mode::Strict);
    for name in MANDATORY_BUILTINS.iter().copied().chain(p.mandatory_rules.iter().map(String::as_str)) {
        if engine.has_pattern(name) {
            engine.set_tier(name, Tier::Mandatory);
            engine.set_enabled(name, true);
        } else if !p.include_rules.iter().any(|r| r.id == name) {
            // Never silently drop a mandatory rule (validation rejects machine-dependent ones).
            return Err(format!("mandatory rule '{name}' is not available on this computer"));
        }
    }
    for name in &p.sanitization.disabled_builtin_rules {
        engine.set_enabled(name, false);
    }
    for rule in p.include_rules.iter().filter(|x| x.enabled) {
        let (src, cs) = rule_regex(rule.match_type, &rule.expression, rule.case_sensitive).map_err(|e| format!("{}: {e}", rule.id))?;
        let repl = rule.replacement.as_deref().unwrap_or(DEFAULT_REPLACEMENT);
        let mut pat = Pattern::custom(&rule.id, &src, repl, rule.priority.unwrap_or(DEFAULT_INCLUDE_PRIORITY), cs, rule.hash)
            .map_err(|e| format!("{}: {e}", rule.id))?;
        pat.tier = if p.mandatory_rules.contains(&rule.id) { Tier::Mandatory } else { Tier::Include };
        pat.comment = if rule.description.is_empty() { rule.name.clone() } else { format!("{} - {}", rule.name, rule.description) };
        engine.add_pattern(pat);
    }
    for rule in p.exclude_rules.iter().filter(|x| x.enabled) {
        let (src, cs) = rule_regex(rule.match_type, &rule.expression, rule.case_sensitive).map_err(|e| format!("{}: {e}", rule.id))?;
        engine.add_exclusion(Exclusion { id: rule.id.clone(), regex: compile(&src, cs).map_err(|e| format!("{}: {e}", rule.id))? });
    }
    Ok(engine)
}

// ----------------------------------------------------------------------------- rollback

/// (epoch, revision), ordered lexicographically. A higher signed epoch is the authorised way to go
/// back to a lower revision number.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevisionMark {
    pub epoch: u32,
    pub revision: u64,
}

/// Highest policy accepted so far by this user's agent (persisted by the app).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct RevisionState {
    pub mark: RevisionMark,
    /// SHA-256 of the payload accepted at `mark`; the same revision with different content is refused.
    pub payload_sha256: String,
    pub policy_id: String,
}

pub fn check_rollback(candidate: RevisionMark, payload_sha256: &str, recorded: Option<&RevisionState>, machine_floor: RevisionMark)
    -> Result<(), String> {
    if candidate < machine_floor {
        return Err(format!(
            "policy revision {}.{} is below the minimum revision {}.{} set by the administrator",
            candidate.epoch, candidate.revision, machine_floor.epoch, machine_floor.revision
        ));
    }
    if let Some(rec) = recorded {
        if candidate < rec.mark {
            return Err(format!(
                "policy revision {}.{} is older than the already accepted revision {}.{} (rollback refused)",
                candidate.epoch, candidate.revision, rec.mark.epoch, rec.mark.revision
            ));
        }
        if candidate == rec.mark && !rec.payload_sha256.is_empty() && rec.payload_sha256 != payload_sha256 {
            return Err(format!(
                "policy revision {}.{} was already accepted with different content; issue a new revision",
                candidate.epoch, candidate.revision
            ));
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------------- load pipeline

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoadErrorKind {
    NotFound,
    Unreadable,
    NoTrustedKeys,
    Signature,
    UnsupportedSchema,
    Invalid,
    NotYetValid,
    Expired,
    AgentTooOld,
    Rollback,
    Rules,
    /// Rules validated but the engine could not be built from them.
    Engine,
    /// The policy file or its folder can be modified, replaced or renamed by this (non-admin) user, or is
    /// a reparse point (junction / symbolic link).
    InsecureLocation,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct LoadError {
    pub kind: LoadErrorKind,
    pub message: String,
}

impl LoadError {
    pub fn new(kind: LoadErrorKind, message: impl Into<String>) -> Self {
        LoadError { kind, message: message.into() }
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub struct LoadContext<'a> {
    pub agent_version: &'a str,
    pub now_unix: i64,
    pub recorded: Option<&'a RevisionState>,
    pub machine_floor: RevisionMark,
    /// When the administrator pins a policy id on the machine, any other (validly signed) policy is refused.
    pub required_policy_id: Option<&'a str>,
}

/// A verified, validated, compiled policy ready to activate.
#[derive(Clone)]
pub struct LoadedPolicy {
    pub policy: Policy,
    pub key_id: String,
    pub payload_sha256: String,
    pub mark: RevisionMark,
    pub valid_until: Option<i64>,
    pub engine: Engine,
    pub warnings: Vec<String>,
}

impl LoadedPolicy {
    pub fn expired_at(&self, now: i64) -> bool {
        self.valid_until.is_some_and(|u| now >= u)
    }

    pub fn state(&self) -> RevisionState {
        RevisionState { mark: self.mark, payload_sha256: self.payload_sha256.clone(), policy_id: self.policy.policy_id.clone() }
    }
}

fn time_checks(p: &Policy, now: i64) -> Result<Option<i64>, LoadError> {
    if let Some(from) = p.valid_from.as_deref().and_then(parse_utc) {
        if now < from {
            return Err(LoadError::new(LoadErrorKind::NotYetValid,
                                      format!("policy is not valid before {}", p.valid_from.as_deref().unwrap_or(""))));
        }
    }
    let until = p.valid_until.as_deref().and_then(parse_utc);
    if let Some(u) = until {
        if now >= u {
            return Err(LoadError::new(LoadErrorKind::Expired,
                                      format!("policy expired at {}", p.valid_until.as_deref().unwrap_or(""))));
        }
    }
    Ok(until)
}

/// Verify, validate and compile a signed policy. `base` is the machine's built-in engine.
pub fn load_signed(bytes: &[u8], trusted: &[TrustedKey], ctx: &LoadContext, base: Engine) -> Result<LoadedPolicy, LoadError> {
    // 1. signature (only the exact signed bytes are ever parsed)
    let (payload, key_id) = signing::verify(bytes, trusted).map_err(|e| {
        let kind = if e == SignError::NoTrustedKeys { LoadErrorKind::NoTrustedKeys } else { LoadErrorKind::Signature };
        LoadError::new(kind, e.to_string())
    })?;
    let payload_sha256 = hex::encode(Sha256::digest(&payload));
    // 2. schema
    let policy = parse(&payload)?;
    if let Some(required) = ctx.required_policy_id {
        if policy.policy_id != required {
            return Err(LoadError::new(LoadErrorKind::Invalid, format!(
                "policy id '{}' does not match the policy id '{required}' required on this machine", policy.policy_id)));
        }
    }
    // 3. validity window, agent version
    let valid_until = time_checks(&policy, ctx.now_unix)?;
    if let (Some(min), Some(agent)) = (policy.min_agent_version.as_deref().and_then(parse_version), parse_version(ctx.agent_version)) {
        if agent < min {
            return Err(LoadError::new(LoadErrorKind::AgentTooOld, format!(
                "policy requires ClipSanitizer {} or newer; this is {}", policy.min_agent_version.as_deref().unwrap_or(""), ctx.agent_version)));
        }
    }
    // 4. rollback
    let mark = RevisionMark { epoch: policy.revision_epoch, revision: policy.revision };
    check_rollback(mark, &payload_sha256, ctx.recorded, ctx.machine_floor).map_err(|e| LoadError::new(LoadErrorKind::Rollback, e))?;
    // 5. fields and rule expressions
    let opts = ValidationOptions { agent_version: Some(ctx.agent_version), check_examples: false };
    // Codes and paths only: rule expressions may themselves be sensitive and end up in logs.
    let rules_error = |report: &Report| {
        let summary: Vec<String> = report.errors.iter().take(5).map(|i| format!("{} at {}", i.code, i.path)).collect();
        LoadError::new(LoadErrorKind::Rules, format!("policy rules are invalid: {}", summary.join("; ")))
    };
    let mut report = validate_static(&policy, &opts);
    if !report.ok() {
        return Err(rules_error(&report));
    }
    // 6. build (the only regex compilation of the whole load), 7. conflicts against that engine
    let engine = build_engine(&policy, base).map_err(|e| LoadError::new(LoadErrorKind::Engine, format!("engine initialization failed: {e}")))?;
    validate_with_engine(&policy, &engine, &opts, &mut report);
    if !report.ok() {
        return Err(rules_error(&report));
    }
    Ok(LoadedPolicy {
        warnings: report.warnings.iter().map(|i| format!("{} at {}", i.code, i.path)).collect(),
        policy,
        key_id,
        payload_sha256,
        mark,
        valid_until,
        engine,
    })
}
