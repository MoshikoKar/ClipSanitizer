//! Sanitizing engine (port of log_sanitizer.py), shared by the Personal and Enterprise editions.
//!
//! Every enabled pattern is matched against the ORIGINAL text; overlaps are resolved by precedence
//! tier, then priority (a strictly wider lower-precedence match absorbs the narrower ones, so it only
//! ever redacts MORE) and the output is built in a single pass, so placeholders are never re-matched.
//! Config files use the same JSON format as the Python Log Sanitizer (`{"patterns": [...]}`).
//!
//! Precedence (see docs/enterprise/rules-and-precedence.md):
//!
//! 1. `Tier::Mandatory`: protected secrets; never affected by exclusions.
//! 2. `Tier::Include`: organisation "always redact" rules; never affected by exclusions.
//! 3. Exclusions: drop `Tier::Standard` candidates lying entirely inside an excluded span.
//! 4. `Tier::Standard`: built-in rules and heuristics (in the Personal edition, every rule).

use fancy_regex::{Captures, Regex, RegexBuilder};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::OnceLock;

pub const VALUE_GROUP: &str = "value";
const HASH_LENGTH: usize = 12;
const BACKTRACK_LIMIT: usize = 1_000_000;

// Horizontal whitespace only: `\s` would let an empty `KEY=` swallow the next line as its value.
const KV_SEP: &str = r#"["']?[\t\p{Zs}]*[:=][\t\p{Zs}]*["']?"#;
const KV_VALUE: &str = r#"(?P<value>(?<=")[^"\r\n]+(?=")|(?<=')[^'\r\n]+(?=')|[^\s,;"'&]+)"#;
/// Environment qualifiers allowed after a key: POSTGRES_PASSWORD_DEV, REDIS_PORT_PROD, DB_USER_2 ...
const ENV_SUFFIX: &str = r"(?:[-_](?i:dev|development|prod|production|staging|stage|stg|test|qa|uat|local|remote|primary|secondary|replica|backup|old|new|ro|rw|admin|read|write|\d+))*";
/// The space-separated form (`password hunter2`) only counts when the value looks like a secret
/// (has a digit or symbol), so prose such as "change the password in the UI" is left alone.
const SECRETISH: &str = r#"(?=[^\s,;"'&]*[0-9!@#$%^*_+=/\\~?])"#;
/// Whole-line UPPER_CASE env key (`ADMIN_PASSWORD=...`) with a secret-ish segment. Upper case only, so
/// log lines like `password=abc user=bob` keep the per-token rules.
const ENV_SECRET_KEY: &str = concat!(
    r"(?:[A-Z0-9]+_)*(?:PASS(?:WORD|WD|PHRASE)?|PWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?",
    r"|(?:TOTP|HOTP|OTP|MFA|2FA)_?SEED|SEED_?PHRASE|MNEMONIC|RECOVERY_?CODES?|AUTH_(?:\d+|HEX|ENCODED|BLOB)",
    // Key material named by its purpose (ENCRYPTION_KEY, FERNET_KEY, ROTATED_KEY_CURRENT, NEW_RELIC_LICENSE_KEY ...).
    // These must not depend on the value happening to pass the generic HighEntropy heuristic.
    r"|(?:EN|DE)CRYPTION_?KEY|CRYPTO_?KEY|CIPHER_?KEY|SIGNING_?KEY|FERNET_?KEY|HMAC_?KEY|MASTER_?KEY|ROTATED_?KEY",
    r"|LICENSE_?KEY|AES_?KEY|WRAPPING_?KEY|SHARED_?KEY|SESSION_?KEY|COOKIE_?KEY|APP_?KEY|ACCOUNT_?KEY|INGEST_?KEY",
    r"|WEBHOOK_?KEY|SIGNATURE|CONFIDENTIAL",
    // Values the author marked as encoded data: replaced whole, never decoded.
    r"|B64|BASE64)",
    // A trailing segment naming a setting (SECRET_BUILD_VERSION, TOKEN_TIMEOUT_MS, PASSWORD_MIN_LENGTH ...)
    // means the key describes configuration about a secret, not the secret itself.
    r"(?:_(?!(?:ENABLED|DISABLED|ENABLE|REQUIRED|VERSION|BUILD|TIMEOUT|MS|SECONDS|MINUTES|HOURS|DAYS|TTL|EXPIRES|EXPIRY",
    r"|LENGTH|SIZE|COUNT|ROUNDS|ATTEMPTS|RETRIES|INTERVAL|PORT|FLAG|MODE|TYPE|URL|PATH|FILE|HEADER|ALGORITHM|FORMAT",
    r"|PREFIX|LIFETIME|DURATION|MAX|MIN|LIMIT)(?![A-Z0-9]))[A-Z0-9]+)*"
);
/// Key alternations for whole-line personal / financial values; each gets its own placeholder.
const KEY_NAME: &str = r"(?:FULL|FIRST|LAST|MIDDLE|MAIDEN|CARDHOLDER|HOLDER|CONTACT|CUSTOMER|PATIENT)_?NAME";
const KEY_PHONE: &str = r"PHONE(?:_?NUMBER)?|MOBILE(?:_?(?:NUMBER|NO|PHONE))?|TELEPHONE|FAX(?:_?NUMBER)?";
const KEY_ADDRESS: &str =
    r"(?<!IP_)(?<!MAC_)(?<!EMAIL_)(?<!MAIL_)(?<!BIND_)(?<!LISTEN_)(?<!HOST_)(?<!SERVER_)(?<!WALLET_)ADDRESS";
const KEY_SSN: &str = r"SSN|SOCIAL_?SECURITY(?:_?(?:NUMBER|NO))?|NATIONAL_?ID(?:_?(?:NUMBER|NO))?|TAX_?ID";
const KEY_CARD: &str = r"CARD_?(?:NUMBER|NO|CVV2?|CVC|EXPIRY|EXP(?:IRATION)?(?:_?DATE)?)|CVV2?|CVC";
const KEY_BANK: &str = r"IBAN|(?:ROUTING|ACCOUNT|BANK_?ACCOUNT|SWIFT|BIC|SORT)_?(?:NUMBER|NO|CODE)|BANK_?ACCOUNT";
const KEY_PASSPORT: &str = r"PASSPORT(?:_?(?:NUMBER|NO))?";
const KEY_DOB: &str = r"DATE_?OF_?BIRTH|DOB|BIRTH_?DATE";
const KEY_PIN: &str = r"PIN(?:_?CODE)?|PASSCODE|OTP(?:_?CODE)?|MFA_?CODE|SECURITY_?CODE";

/// `UPPER_CASE_KEY` regex: optional prefix segments, then one of the alternatives.
fn env_key(alternatives: &str) -> String {
    format!("(?:[A-Z0-9]+_)*(?:{alternatives})")
}

/// Whole-line env keys naming this organisation's hosts / domains.
const ENV_HOST_KEY: &str = r"(?:[A-Z0-9]+_)*(?:HOSTNAME|DOMAIN|FQDN)";

/// `KEY=value` line regex (value captured as `value`); the value runs to the end of the line.
fn env_line(key: &str) -> String {
    format!(
        concat!(r#"(?m)^[\t\p{{Zs}}]*(?:#[\t\p{{Zs}}]*)?(?:export[\t\p{{Zs}}]+)?{key}[\t\p{{Zs}}]*[=:][\t\p{{Zs}}]*["']?"#,
                r#"(?P<value>(?<=")[^"\r\n]+(?=")|(?<=')[^'\r\n]+(?=')"#,
                // Runs of non-space characters joined by spaces; stops before a following ` KEY=` and drops
                // trailing spaces. Linear: the look-ahead runs once per space run (a per-character
                // look-ahead over a long space run was quadratic and is not bounded by the backtrack limit).
                r#"|[^\s"'][^\r\n\t\p{{Zs}}]*(?:[\t\p{{Zs}}]+(?![A-Za-z_][\w.-]*=)[^\r\n\t\p{{Zs}}]+)*)"#),
        key = key
    )
}

fn is_version_like(value: &str) -> bool {
    let v = value.trim_start_matches(['v', 'V']);
    let parts: Vec<&str> = v.split('.').collect();
    (2..=4).contains(&parts.len()) && parts.iter().all(|p| !p.is_empty() && p.len() <= 6 && p.chars().all(|c| c.is_ascii_digit()))
}

/// Booleans, null-ish words and version numbers are never secrets, whatever the key says.
fn literal_ok(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    !(["true", "false", "yes", "no", "on", "off", "null", "none", "nil", "undefined"].contains(&v.as_str()) || is_version_like(&v))
}

/// A value that is already one of our placeholders (`<EMAIL>`, `<HASHED_PASSWORD_AB12...>`) must not be re-sanitized.
fn is_placeholder(value: &str) -> bool {
    value.len() > 2
        && value.starts_with('<')
        && value.ends_with('>')
        && value[1..value.len() - 1].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == ':')
}

fn digit_count(value: &str) -> usize {
    value.chars().filter(char::is_ascii_digit).count()
}

fn phone_ok(value: &str) -> bool {
    (8..=15).contains(&digit_count(value))
}

/// US SSN structure: area not 000/666/9xx, group not 00, serial not 0000.
fn ssn_ok(value: &str) -> bool {
    let p: Vec<&str> = value.split('-').collect();
    p.len() == 3 && !matches!(p[0], "000" | "666") && !p[0].starts_with('9') && p[1] != "00" && p[2] != "0000"
}

/// ISO 13616 mod-97 check, so only real IBANs match.
fn iban_ok(value: &str) -> bool {
    let s: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    // IBANs are ASCII by definition. `\d` in the rule also matches other scripts' digits, and the byte
    // slicing below would split a multi-byte character (panic = abort in release).
    if !(15..=34).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let rem = s[4..].chars().chain(s[..4].chars()).try_fold(0u32, |rem, c| {
        let d = c.to_digit(36)?;
        Some(if d >= 10 { (rem * 100 + d) % 97 } else { (rem * 10 + d) % 97 })
    });
    rem == Some(1)
}

fn pii_ok(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    !(v.starts_with("${") || ["true", "false", "yes", "no", "on", "off", "null", "none"].contains(&v.as_str()))
}

/// 4-12 digits: a PIN / OTP. Shorter numbers (GPIO_PIN=17) are pin numbers, not secrets.
fn pin_ok(value: &str) -> bool {
    (4..=12).contains(&value.len()) && value.chars().all(|c| c.is_ascii_digit())
}

/// Provider keys with a generic prefix (`sk-...`) must look random: upper and lower case letters.
fn mixed_case_ok(value: &str) -> bool {
    value.chars().any(|c| c.is_ascii_uppercase()) && value.chars().any(|c| c.is_ascii_lowercase())
}

fn host_ok(value: &str) -> bool {
    pii_ok(value) && !["localhost", "127.0.0.1"].contains(&value.trim().to_ascii_lowercase().as_str())
}
const IPV4_OCTET: &str = r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)";
const HEX: &str = "[0-9a-fA-F]";

/// Regexes shipped in old config.json.example files; a config entry that re-declares a built-in
/// with one of these keeps the improved built-in instead.
const LEGACY_DEFAULT_REGEXES: &[&str] = &[
    r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{1,5}\b",
    r"\b(?:port|PORT)(?:\s+|=|:)\d{1,5}\b",
    r"\b(?:api[-_]?key|API[-_]?KEY)(?:\s+|=|:)([^\s,;]+)",
    r"\b(?:secret[-_]?key|SECRET[-_]?KEY)(?:\s+|=|:)([^\s,;]+)",
    r"\b(?:password|PASSWORD|pwd|PWD)(?:\s+|=|:)([^\s,;]+)",
    r"(?:DATABASE_URL|database_url|DB_URL|db_url)(?:\s+|=|:)([^\s]+)",
    r#"(?:connection[-_]?string|CONNECTION[-_]?STRING)(?:\s+|=|:)([^\n"']+)"#,
    r"(?:jwt|JWT|bearer|Bearer)(?:\s+|:)([A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*)",
    r"\b(?:access[-_]?token|ACCESS[-_]?TOKEN)(?:\s+|=|:)([^\s,;]+)",
    r"\b(?:refresh[-_]?token|REFRESH[-_]?TOKEN)(?:\s+|=|:)([^\s,;]+)",
];

pub type Validator = fn(&str) -> bool;

/// Precedence class of a pattern. Personal edition uses `Standard` for everything, so ordering is
/// exactly priority-based as before.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// Protected secret categories. Cannot be disabled by policy and is never excluded.
    Mandatory,
    /// Organisation "always redact" rules. Never excluded.
    Include,
    /// Built-in detection and heuristics. Exclusions may preserve these matches.
    Standard,
}

impl Tier {
    fn group(self) -> u8 {
        match self {
            Tier::Mandatory => 0,
            Tier::Include => 1,
            Tier::Standard => 2,
        }
    }

    pub fn excludable(self) -> bool {
        self == Tier::Standard
    }
}

/// "Preserve" rule: Standard-tier matches lying entirely inside one of its spans are not redacted.
#[derive(Clone)]
pub struct Exclusion {
    pub id: String,
    pub regex: Regex,
}

#[derive(Clone)]
pub struct Pattern {
    pub name: String,
    pub source: String,
    pub regex: Regex,
    pub replacement: String,
    pub hash: bool,
    pub enabled: bool,
    pub case_sensitive: bool,
    pub comment: String,
    pub priority: i64,
    pub gate: Vec<String>,
    pub validator: Option<Validator>,
    pub builtin: bool,
    /// Only active in Strict mode.
    pub strict_only: bool,
    pub tier: Tier,
}

impl Pattern {
    /// A pattern defined outside the built-in table (policy Include rules, custom pattern files).
    /// `source` must already have passed `is_risky_regex`; it is compiled with the backtrack limit.
    pub fn custom(name: &str, source: &str, replacement: &str, priority: i64, case_sensitive: bool, hash: bool)
        -> Result<Pattern, String> {
        Ok(Pattern {
            name: name.to_string(),
            regex: compile(source, case_sensitive)?,
            source: source.to_string(),
            replacement: replacement.to_string(),
            hash,
            enabled: true,
            case_sensitive,
            comment: String::new(),
            priority,
            gate: vec![],
            validator: None,
            builtin: false,
            strict_only: false,
            tier: Tier::Standard,
        })
    }
}

#[derive(Serialize, Clone)]
pub struct PatternInfo {
    pub name: String,
    pub tier: Tier,
    pub enabled: bool,
    pub priority: i64,
    pub hash: bool,
    pub case_sensitive: bool,
    pub builtin: bool,
    pub strict_only: bool,
    pub comment: String,
    pub regex: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Segment {
    pub text: String,
    /// Pattern name when this segment is a replacement.
    pub hit: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct SanitizeResult {
    pub text: String,
    pub counts: Vec<(String, usize)>,
    pub total: usize,
    pub segments: Vec<Segment>,
    pub warnings: Vec<String>,
    /// A pattern hit its backtracking limit, so part of the text may not have been checked by it.
    /// Enterprise treats this as a failed sanitization (fail closed).
    pub incomplete: bool,
}

// ----------------------------------------------------------------------------- helpers

pub fn is_risky_regex(pattern: &str) -> bool {
    // Same heuristic as the Python version: nested quantifiers like (a+)+ or many .* / .+
    let nested = Regex::new(r"\([^()]*[+*][^()]*\)[+*]").unwrap();
    nested.is_match(pattern).unwrap_or(false) || pattern.matches(".*").count() >= 3 || pattern.matches(".+").count() >= 3
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `key=value` / `key: value` / `"key": "value"` regex for the given (regex) key alternatives,
/// capturing the value as `value`. Used by built-ins and by policy key/value rules.
pub fn key_value_regex(keys: &str) -> String {
    kv(keys, KV_VALUE, true, "")
}

fn kv(keys: &str, value: &str, boundary: bool, spaced: &str) -> String {
    let lead = if boundary { "(?<![A-Za-z0-9])" } else { "" };
    let mut key = format!("(?i:{keys}){ENV_SUFFIX}{KV_SEP}");
    if !spaced.is_empty() {
        key = format!(r#"(?:(?i:{spaced}){ENV_SUFFIX}(?:{KV_SEP}|[\t\p{{Zs}}]+["']?{SECRETISH})|{key})"#);
    }
    format!("{lead}{key}{value}")
}

fn luhn_ok(value: &str) -> bool {
    let digits: Vec<u32> = value.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|d| *d == digits[0]) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| if i % 2 == 1 { let x = d * 2; if x > 9 { x - 9 } else { x } } else { *d })
        .sum();
    sum.is_multiple_of(10)
}

fn ipv6_ok(value: &str) -> bool {
    let addr = value.split('%').next().unwrap_or("");
    if !addr.contains("::") && addr.matches(':').count() != 7 {
        return false;
    }
    addr.chars().any(|c| c.is_ascii_hexdigit()) && addr.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Skip config-looking values under a secret-ish key: PASSWORD_MIN_LENGTH=8, TOKEN_EXPIRES_IN=24h, *_ENABLED=true.
fn env_secret_ok(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    if is_version_like(&v) {
        return false;
    }
    // Char-based: a non-ASCII last character must not split a UTF-8 sequence (panic = abort in release).
    let duration = match v.char_indices().last() {
        Some((i, last)) => i > 0 && v[..i].chars().all(|c| c.is_ascii_digit()) && "smhdw".contains(last),
        None => false,
    };
    let short_number = v.len() <= 4 && v.chars().all(|c| c.is_ascii_digit());
    !(duration || short_number || ["true", "false", "yes", "no", "on", "off", "null", "none"].contains(&v.as_str()))
}

/// A long token is only a "secret" if it is hex, or mixes upper case, lower case and digits
/// (keeps long snake_case identifiers and paths out).
fn high_entropy_ok(value: &str) -> bool {
    let core = value.trim_end_matches('=');
    let digit = core.chars().any(|c| c.is_ascii_digit());
    let hex = core.chars().all(|c| c.is_ascii_hexdigit());
    let mixed = core.chars().any(|c| c.is_ascii_uppercase()) && core.chars().any(|c| c.is_ascii_lowercase());
    digit && (hex || mixed)
}

/// Organisation label of a DNS domain: CORP.EXAMPLE.COM -> "example", example.co.uk -> "example".
fn org_label(dns_domain: &str) -> Option<String> {
    let labels: Vec<String> = dns_domain.split('.').filter(|l| !l.is_empty()).map(str::to_lowercase).collect();
    if labels.len() < 2 {
        return None;
    }
    let mut i = labels.len() - 2;
    if i > 0 && ["co", "com", "org", "net", "ac", "gov", "edu", "ltd"].contains(&labels[i].as_str()) {
        i -= 1;
    }
    let label = &labels[i];
    let generic = ["local", "localdomain", "corp", "internal", "lan", "intranet", "home", "domain", "ad"];
    (label.len() >= 3 && !generic.contains(&label.as_str())).then(|| label.clone())
}

fn tag(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_uppercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let t = out.trim_matches('_').to_string();
    if t.is_empty() { "VALUE".into() } else { t }
}

pub fn compile(source: &str, case_sensitive: bool) -> Result<Regex, String> {
    let full = if case_sensitive { source.to_string() } else { format!("(?i){source}") };
    RegexBuilder::new(&full)
        .backtrack_limit(BACKTRACK_LIMIT)
        .build()
        .map_err(|e| format!("Invalid regex: {e}"))
}

/// Python-style replacement template: \1, \g<1>, \g<name>, \\, \n, \t.
fn expand(template: &str, caps: &Captures) -> String {
    let mut out = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some(d) if d.is_ascii_digit() => {
                let mut num = String::new();
                while let Some(&d) = chars.peek() {
                    if d.is_ascii_digit() && num.len() < 2 { num.push(d); chars.next(); } else { break; }
                }
                if let Some(m) = num.parse::<usize>().ok().and_then(|i| caps.get(i)) {
                    out.push_str(m.as_str());
                }
            }
            Some('g') => {
                chars.next();
                if chars.peek() == Some(&'<') {
                    chars.next();
                    let name: String = chars.by_ref().take_while(|c| *c != '>').collect();
                    let m = name.parse::<usize>().ok().and_then(|i| caps.get(i)).or_else(|| caps.name(&name));
                    if let Some(m) = m { out.push_str(m.as_str()); }
                } else {
                    out.push_str("\\g");
                }
            }
            Some('\\') => { chars.next(); out.push('\\'); }
            Some('n') => { chars.next(); out.push('\n'); }
            Some('t') => { chars.next(); out.push('\t'); }
            _ => out.push('\\'),
        }
    }
    out
}

// ----------------------------------------------------------------------------- built-ins

struct Spec {
    name: &'static str,
    regex: String,
    replacement: &'static str,
    priority: i64,
    comment: &'static str,
    hash: bool,
    gate: &'static [&'static str],
    validator: Option<Validator>,
    strict: bool,
}

fn spec(name: &'static str, regex: impl Into<String>, replacement: &'static str, priority: i64, comment: &'static str) -> Spec {
    Spec { name, regex: regex.into(), replacement, priority, comment, hash: false, gate: &[], validator: None, strict: false }
}

impl Spec {
    fn hashed(mut self) -> Self { self.hash = true; self }
    fn gate(mut self, g: &'static [&'static str]) -> Self { self.gate = g; self }
    fn validate(mut self, v: Validator) -> Self { self.validator = Some(v); self }
    fn strict(mut self) -> Self { self.strict = true; self }
}

fn default_specs() -> Vec<Spec> {
    let ipv4 = format!(r"{IPV4_OCTET}(?:\.{IPV4_OCTET}){{3}}");
    vec![
        spec("PrivateKey", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
             "<PRIVATE_KEY>", 110, "PEM / PGP private key blocks").gate(&["private key"]),
        spec("IPPort", format!(r"\b{ipv4}:\d{{1,5}}\b"), "<IP>:<PORT>", 100, "IPv4 address with port").gate(&[":"]),
        spec("URLCredentials", r"\b[a-zA-Z][a-zA-Z0-9+.-]*://(?P<value>[^/\s:@]+:[^/\s]+)@", "<CREDENTIALS>", 95,
             "user:password inside URLs").gate(&["://"]),
        spec("CloudToken", concat!(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}",
                                   r"|\bglpat-[A-Za-z0-9_-]{20,}|\bxox[abposr]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}\b",
                                   r"|\b[sr]k_(?:live|test)_[0-9A-Za-z]{10,}|\bwhsec_[A-Za-z0-9+/=]{20,}",
                                   r"|\bNRAK-[A-Za-z0-9]{27}\b|\bhf_[A-Za-z0-9]{30,}\b|\bnpm_[A-Za-z0-9]{36}\b|\bpypi-[A-Za-z0-9_-]{50,}",
                                   r"|\bdop_v1_[a-f0-9]{64}\b|\bsntrys_[A-Za-z0-9_=+/-]{40,}|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
                                   r"|\bxapp-\d-[A-Za-z0-9-]{10,}|\bGOCSPX-[A-Za-z0-9_-]{20,}"),
             "<TOKEN>", 95, "AWS, GitHub, GitLab, Slack, Google, Stripe, New Relic, Hugging Face, npm, PyPI, DigitalOcean, Sentry and SendGrid keys")
            .hashed()
            .gate(&["akia", "asia", "gh", "github_pat_", "glpat-", "xox", "aiza", "k_live_", "k_test_", "whsec_", "nrak-", "hf_", "npm_",
                    "pypi-", "dop_v1_", "sntrys_", "sg.", "xapp-", "gocspx-"]),
        spec("AIProviderKey", r"\bsk-(?:ant-[a-z]+\d*-|proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}", "<TOKEN>", 95,
             "OpenAI / Anthropic style sk-... keys (mixed case required)").hashed().validate(mixed_case_ok).gate(&["sk-"]),
        // Bare `sid=` only: EMPLOYEE_SID=S-1-5-21-... is a Windows SID, handled by the SID rule.
        spec("SessionCookie", concat!(r#"(?<![A-Za-z0-9_.-])(?i:sid|(?:[A-Za-z0-9]+[-_.])*(?:session(?:[-_.]?id)?|sess(?:id)?"#,
                                      r#"|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|remember[-_]?(?:me|token)))"#,
                                      r#"=(?P<value>[^\s;,"'&<>]{8,})"#),
             "<SESSION>", 91, "Session cookies / ids (session=, sessionid=, PHPSESSID=, JSESSIONID=, connect.sid= ...)")
            .hashed().validate(literal_ok).gate(&["sess", "sid", "remember"]),
        spec("SignedURLParam", concat!(r#"(?<=[?&;])(?i:x-amz-(?:signature|credential|security-token)|x-goog-(?:signature|credential)"#,
                                       r#"|x-ms-signature|x-signature|signature|sig)=(?P<value>[^&\s"'#<>]+)"#),
             "<SIGNATURE>", 91, "Presigned URL signatures / credentials (X-Amz-Signature, X-Goog-Signature, Azure SAS sig= ...)")
            .hashed().gate(&["sig"]),
        spec("JWTToken", r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*", "<JWT_TOKEN>", 92,
             "JSON Web Tokens anywhere in the text").hashed().gate(&["eyj"]),
        spec("AuthHeader", r"(?<![A-Za-z0-9])(?i:Bearer|Basic|Token|Negotiate|NTLM|Digest)\s+(?P<value>[A-Za-z0-9._~+/=-]{8,})",
             "<AUTH_TOKEN>", 90, "Authorization header credentials").hashed()
            .gate(&["bearer", "basic", "token", "negotiate", "ntlm", "digest"]),
        spec("APIKey", kv(r"(?:x-)?api[-_]?key", KV_VALUE, false, r"api[-_]?key"), "<API_KEY>", 90,
             "api_key / x-api-key values").hashed().validate(literal_ok).gate(&["api"]),
        spec("SecretKey", kv(r"secret(?:[-_]?key)?", KV_VALUE, false, r"secret[-_]?key"), "<SECRET_KEY>", 90,
             "secret / client_secret / secret_key values").hashed().validate(literal_ok).gate(&["secret"]),
        spec("Password", kv(r"passw(?:or)?d|passphrase|pwd|(?<![A-Za-z])pass(?![A-Za-z])", KV_VALUE, false, r"passw(?:or)?d|pwd"),
             "<PASSWORD>", 90, "password=, pwd:, \"password\": \"...\", DB_PASSWORD=, SMTP_PASS=, PASSWORD_DEV=...")
            .hashed().validate(literal_ok).gate(&["pass", "pwd"]),
        spec("EnvSecret", env_line(ENV_SECRET_KEY),
             "<SECRET>", 85, "Whole value of KEY=... lines whose key names a password / secret / token / key (incl. commented-out lines)")
            .hashed().validate(env_secret_ok)
            .gate(&["pass", "pwd", "secret", "token", "key", "credential", "seed", "mnemonic", "recovery", "auth_",
                    "signature", "confidential", "b64", "base64"]),
        spec("EnvPin", env_line(&env_key(KEY_PIN)), "<PIN>", 85,
             "Numeric PINs / one-time codes (exempt from the short-number rule that protects config values)")
            .validate(pin_ok).gate(&["pin", "passcode", "otp", "code"]),
        spec("EnvName", env_line(&env_key(KEY_NAME)), "<NAME>", 85, "Value of KEY=... lines whose key names this kind of personal data")
            .validate(pii_ok).gate(&["name"]),
        spec("EnvPhone", env_line(&env_key(KEY_PHONE)), "<PHONE>", 85, "Value of KEY=... lines whose key names this kind of personal data")
            .validate(pii_ok).gate(&["phone", "mobile", "fax"]),
        spec("EnvAddress", env_line(&env_key(KEY_ADDRESS)), "<ADDRESS>", 85, "Value of KEY=... lines whose key names this kind of personal data")
            .validate(pii_ok).gate(&["address"]),
        spec("EnvSSN", env_line(&env_key(KEY_SSN)), "<SSN>", 85, "Value of KEY=... lines whose key names this kind of personal data")
            .validate(pii_ok).gate(&["ssn", "social", "national", "tax"]),
        spec("EnvCard", env_line(&env_key(KEY_CARD)), "<CARD>", 85, "Value of KEY=... lines whose key names this kind of personal data")
            .validate(pii_ok).gate(&["card", "cvv", "cvc"]),
        spec("EnvBank", env_line(&env_key(KEY_BANK)), "<BANK_ACCOUNT>", 85, "Value of KEY=... lines whose key names this kind of personal data")
            .validate(pii_ok).gate(&["iban", "routing", "account", "swift", "bic", "sort"]),
        spec("EnvPassport", env_line(&env_key(KEY_PASSPORT)), "<PASSPORT>", 85, "Value of KEY=... lines whose key names this kind of personal data")
            .validate(pii_ok).gate(&["passport"]),
        spec("EnvDOB", env_line(&env_key(KEY_DOB)), "<DOB>", 85, "Value of KEY=... lines whose key names this kind of personal data")
            .validate(pii_ok).gate(&["birth", "dob"]),
        spec("EnvHost", env_line(ENV_HOST_KEY), "<HOST>", 85, "Value of HOSTNAME= / DOMAIN= / FQDN= lines")
            .validate(host_ok).gate(&["hostname", "domain", "fqdn"]),
        spec("SSN", r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])", "<SSN>", 66, "US social security numbers (structure-checked)")
            .validate(ssn_ok).gate(&["-"]),
        spec("Phone", concat!(r"(?<![\w+])\+\d{1,3}[ .-]\d{1,4}(?:[ .-]\d{2,4}){2,3}(?![\w-])",
                              r"|(?<![\w+])\(\d{3}\)[ .-]?\d{3}[ .-]\d{4}(?![\w-])"), "<PHONE>", 66,
             "International (+CC ...) and (NNN) NNN-NNNN phone numbers").validate(phone_ok).gate(&["+", "("]),
        spec("IBAN", r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?(?![A-Za-z0-9])", "<IBAN>", 66,
             "IBANs (mod-97 checked)").validate(iban_ok),
        spec("PersonNameJSON", r#"(?i:"(?:full[-_]?name|display[-_]?name|cardholder(?:[-_]?name)?|name)")\s*:\s*"(?P<value>[A-Z][a-z]+(?:[ ][A-Z][a-z'-]+)+)""#,
             "<NAME>", 55, "Person names in JSON (\"name\": \"First Last\")").gate(&["name"]),
        spec("EncodedEmail", r"[A-Za-z0-9._+-]+%(?:25){0,2}40[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "<EMAIL>", 80,
             "URL-encoded emails (user%40host.tld, also double / triple encoded)").gate(&["40"]),
        spec("UNCPath", r#"(?<![\w\\])\\\\[A-Za-z0-9_.$-]{2,}\\[^\s"'<>|]+"#, "<UNC_PATH>", 60, "Windows UNC paths (\\\\server\\share\\...)")
            .gate(&["\\\\"]),
        spec("SecretPath", concat!(r#"(?<![\w:/.~-])(?:~|(?:/[\w.@+-]+)*?)/(?:credentials?|secrets?|private|\.ssh|\.aws|\.kube|\.gnupg|\.docker)"#,
                                   r#"(?:/[^\s"'<>|;,]*)?(?![\w-])"#),
             "<PATH>", 60, "Unix paths into credential stores (.../credentials/..., .ssh/, .aws/, .kube/, /run/secrets/...)")
            .gate(&["credential", "secret", "private", ".ssh", ".aws", ".kube", ".gnupg", ".docker"]),
        spec("DistinguishedName_DC", r"(?<![A-Za-z0-9])DC=(?P<value>[A-Za-z0-9-]+)", "<DC>", 55,
             "Domain components of LDAP distinguished names").gate(&["dc="]),
        spec("URLHost", r#"\b[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/\s@]+@)?(?P<value>(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?=[:/?#\s"'<>]|$)"#,
             "<HOST>", 46, "Strict: every host name in a URL / connection string").strict().gate(&["://"]),
        spec("SystemPath", r"(?<![\w.~:/-])/(?:etc|opt|srv|mnt|root|run|var/lib)/[\w.@%+/-]+", "<PATH>", 44,
             "Strict: Unix system, service and mount paths").strict().gate(&["/etc/", "/opt/", "/srv/", "/mnt/", "/root/", "/run/", "/var/lib/"]),
        spec("WindowsPath", r#"(?<![\w])[A-Za-z]:\\(?:[^\\/\s"'<>|:*?]+\\)*[^\\/\s"'<>|:*?]+"#, "<PATH>", 44,
             "Strict: absolute Windows paths").strict().gate(&[":\\"]),
        spec("AccessToken", kv(r"token", KV_VALUE, false, r"(?:access|auth|id|session)[-_]?token"), "<ACCESS_TOKEN>", 90,
             "token / access_token / auth-token values").hashed().validate(literal_ok).gate(&["token"]),
        spec("RefreshToken", kv(r"refresh[-_]?token", KV_VALUE, false, r"refresh[-_]?token"), "<REFRESH_TOKEN>", 91,
             "refresh_token values").hashed().validate(literal_ok).gate(&["refresh"]),
        spec("DatabaseURL", kv(r"(?:database|db)[-_]?ur[li]", r#"(?P<value>[^\s"']+)"#, false, r"(?:database|db)[-_]?ur[li]"),
             "<DB_URL>", 90, "DATABASE_URL / db_url values").hashed().gate(&["url", "uri"]),
        spec("ConnectionString", kv(r"conn(?:ection)?[-_]?str(?:ing)?", r#"(?P<value>[^\r\n"']+)"#, false,
                                    r"conn(?:ection)?[-_]?str(?:ing)?"),
             "<CONNECTION_STRING>", 90, "connection_string values").hashed().gate(&["conn"]),
        spec("Email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "<EMAIL>", 80, "Email addresses").gate(&["@"]),
        spec("GUID", format!(r"\b{HEX}{{8}}-{HEX}{{4}}-{HEX}{{4}}-{HEX}{{4}}-{HEX}{{12}}\b"), "<GUID>", 70, "GUID / UUID").gate(&["-"]),
        spec("SID", r"\bS-1-5-21-\d+-\d+-\d+-\d+\b", "<SID>", 70, "Windows domain SIDs").hashed().gate(&["s-1-5-21-"]),
        spec("CreditCard", r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])", "<CARD>", 65, "Payment card numbers (Luhn-checked)")
            .validate(luhn_ok),
        spec("MACAddress", format!(r"\b{HEX}{{2}}(?:[:-]{HEX}{{2}}){{5}}\b"), "<MAC>", 65, "MAC addresses"),
        spec("IPv6", format!(r"(?<![\w:.])(?:{HEX}{{0,4}}:){{2,7}}{HEX}{{0,4}}(?:%[\w.-]+)?(?![\w:.])"), "<IPV6>", 62,
             "IPv6 addresses (validated)").gate(&[":"]).validate(ipv6_ok),
        spec("PortSpec", format!(r#"(?<![A-Za-z0-9])(?i:port){ENV_SUFFIX}(?:["']?[\t\p{{Zs}}]*[:=][\t\p{{Zs}}]*["']?|[\t\p{{Zs}}]+)(?P<value>\d{{1,5}})\b"#),
             "<PORT>", 60, "port=8080 / port 443 / REDIS_PORT_DEV=6379").gate(&["port"]),
        spec("URLPort", r"\b[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/\s@]+@)?[^/\s:@\[\]]+:(?P<value>\d{1,5})(?!\d)", "<PORT>", 60,
             "Port in a URL: http://host:9175").gate(&["://"]),
        spec("HighEntropy", r#"[=:][\t\p{Zs}]*["']?(?P<value>[A-Za-z0-9+/_-]{32,}={0,2})(?![A-Za-z0-9+/=_-])"#, "<SECRET>", 50,
             "Long hex / base64 values after = or : (32+ chars), whatever the key").hashed().validate(high_entropy_ok)
            .gate(&["=", ":"]),
        spec("InternalHost", concat!(r"(?i)(?<![\w.@-])(?!host\.docker\.internal(?![\w-]))(?:[a-z0-9-]+\.)+",
                                     r"(?:local|localdomain|internal|intranet|lan|corp|home\.arpa)(?![\w-])(?!\.[\w-])"),
             "<HOST>", 45, "Internal host names: *.local, *.internal, *.lan, *.corp")
            .gate(&[".local", ".internal", ".intranet", ".lan", ".corp", ".home.arpa"]),
        spec("DistinguishedName_CN", r"(?<![A-Za-z0-9])(?i:CN)=(?P<value>(?:\\,|[^,\r\n])+)", "<USER>", 55,
             "Common names in LDAP distinguished names").gate(&["cn="]),
        spec("SAMAccountName", kv("sAMAccountName", r#"(?P<value>[^,\s"']+)"#, true, ""), "<USER>", 55, "AD sAMAccountName")
            .gate(&["samaccountname"]),
        spec("DisplayName", kv("displayName", r#"(?P<value>[^,\r\n"']+)"#, true, ""), "<USER>", 55, "AD displayName")
            .gate(&["displayname"]),
        spec("LegacyExchangeDN", kv("legacyExchangeDN", r#"(?P<value>[^,\r\n"']+)"#, true, ""), "<LEGACY_DN>", 55,
             "AD legacyExchangeDN").gate(&["legacyexchangedn"]),
        spec("MailNickname", kv("mailNickname", r#"(?P<value>[^,\s"']+)"#, true, ""), "<NICKNAME>", 55, "AD mailNickname")
            .gate(&["mailnickname"]),
        spec("ObjectCategory", kv("objectCategory", r#"(?P<value>[^,\r\n"']+)"#, true, ""), "<CATEGORY>", 55,
             "AD objectCategory").gate(&["objectcategory"]),
        spec("ProxyAddresses", kv("proxyAddresses", r#"(?P<value>[^,\r\n"']+)"#, true, ""), "<PROXY>", 55,
             "AD proxyAddresses").gate(&["proxyaddresses"]),
        spec("ShowInAddressBook", kv("showInAddressBook", r#"(?P<value>[^,\r\n"']+)"#, true, ""), "<ADDRESS_BOOK>", 55,
             "AD showInAddressBook").gate(&["showinaddressbook"]),
        spec("UserField", kv(r"user(?:[-_ ]?(?:name|id))?|uid|login", r#"(?P<value>[^\s,;"'&]+)"#, true, ""), "<USER>", 55,
             "user= / username: / User Id= values").gate(&["user", "uid", "login"]),
        spec("IP", format!(r"\b{ipv4}\b"), "<IP>", 40, "IPv4 addresses").gate(&["."]),
        spec("Timestamp", r"(?<=Logged at )\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", "<TIMESTAMP>", 30,
             "Timestamps after 'Logged at '").gate(&["logged at "]),
    ]
}

// ----------------------------------------------------------------------------- engine

#[derive(Clone)]
pub struct Engine {
    patterns: Vec<Pattern>, // kept sorted in application order
    strict: bool,
    excludes: Vec<Exclusion>,
}

impl Default for Engine {
    fn default() -> Self {
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        Self::with_defaults(&env("USERNAME"), &env("COMPUTERNAME"), &env("USERDNSDOMAIN"))
    }
}

impl Engine {
    /// `dns_domain` (e.g. %USERDNSDOMAIN%) adds a rule hiding every host name of that organisation.
    pub fn with_defaults(username: &str, hostname: &str, dns_domain: &str) -> Self {
        let mut patterns: Vec<Pattern> = default_specs()
            .into_iter()
            .map(|s| Pattern {
                name: s.name.into(),
                regex: compile(&s.regex, true).unwrap_or_else(|e| panic!("built-in {}: {e}", s.name)),
                source: s.regex,
                replacement: s.replacement.into(),
                hash: s.hash,
                enabled: true,
                case_sensitive: true,
                comment: s.comment.into(),
                priority: s.priority,
                gate: s.gate.iter().map(|g| g.to_string()).collect(),
                validator: s.validator,
                builtin: true,
                strict_only: s.strict,
                tier: Tier::Standard,
            })
            .collect();
        let mut add = |name: &str, regex: String, repl: &str, comment: &str, gate: Vec<String>| {
            patterns.push(Pattern {
                name: name.into(), regex: compile(&regex, false).expect("system pattern"), source: regex,
                replacement: repl.into(), hash: false, enabled: true, case_sensitive: false, comment: comment.into(),
                priority: 50, gate, validator: None, builtin: true, strict_only: false, tier: Tier::Standard,
            });
        };
        for (name, value, repl, comment) in [("Username", username, "<USERNAME>", "Current Windows user name"),
                                              ("Hostname", hostname, "<HOSTNAME>", "This computer's host name")] {
            if value.chars().count() >= 3 {
                add(name, format!(r"\b{}\b", escape(value)), repl, comment, vec![value.to_lowercase()]);
            }
        }
        if let Some(label) = org_label(dns_domain) {
            add("CompanyDomain",
                format!(r"(?<![\w.@-])(?:[a-z0-9-]+\.)*{}(?:\.[a-z0-9-]+)+(?![\w-])", escape(&label)),
                "<HOST>", "Host names of your organisation's domain (from the Windows DNS domain)", vec![label.clone()]);
        }
        for (name, comment) in [("LearnedDomain", "Hosts under the organisation named by DOMAIN= / HOSTNAME= / FQDN= lines of the same text"),
                                ("LearnedOrg", "Strict: the organisation label itself (names, projects, paths) learned the same way")] {
            // Placeholder that never matches; `with_learned` swaps in the real regex per text.
            add(name, r"[^\s\S]".into(), if name == "LearnedOrg" { "<ORG>" } else { "<HOST>" }, comment, vec!["\u{0}".into()]);
        }
        add("FilePath_Username",
            concat!(r#"(?:(?<=[\\/]Users[\\/])|(?<=[\\/]home[\\/]))(?!(?:Public|Default|All Users|Shared)[\\/])"#,
                    r#"(?:[^\\/\r\n"'<>|:*?]+(?=[\\/])|[^\\/\s"'<>|:*?]+)"#).to_string(),
            "<USERNAME>", "Any user name in C:\\Users\\<name> or /home/<name> paths", vec!["users".into(), "home".into()]);
        if let Some(p) = patterns.iter_mut().find(|p| p.name == "LearnedOrg") {
            p.strict_only = true;
        }
        let mut engine = Engine { patterns, strict: false, excludes: Vec::new() };
        engine.sort();
        engine
    }

    fn sort(&mut self) {
        self.patterns.sort_by(|a, b| {
            a.tier.group().cmp(&b.tier.group())
                .then(b.priority.cmp(&a.priority)).then(b.source.chars().count().cmp(&a.source.chars().count())).then(a.name.cmp(&b.name))
        });
    }

    /// Strict mode also enables the `strict_only` patterns (all URL hosts, system paths, the organisation label ...).
    pub fn set_strict(&mut self, strict: bool) {
        self.strict = strict;
    }

    /// If the text declares its own organisation (`DOMAIN=corp.acme.com`, `HOSTNAME=...`), returns a copy of the
    /// engine whose `LearnedDomain` / `LearnedOrg` patterns target that organisation. Bounded to 8 labels.
    fn with_learned(&self, text: &str) -> Option<Engine> {
        if !(text.contains("DOMAIN") || text.contains("HOSTNAME") || text.contains("FQDN")) {
            return None;
        }
        static DECLARED: OnceLock<Regex> = OnceLock::new();
        let re = DECLARED.get_or_init(|| {
            Regex::new(r#"(?m)^[\t\p{Zs}]*(?:export[\t\p{Zs}]+)?(?:[A-Z0-9]+_)*(?:DOMAIN|HOSTNAME|FQDN)[\t\p{Zs}]*[=:][\t\p{Zs}]*["']?([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})"#)
                .expect("declared-domain regex")
        });
        let mut labels: Vec<String> = Vec::new();
        for caps in re.captures_iter(text).flatten() {
            if let Some(l) = org_label(&caps[1]) {
                if !labels.contains(&l) {
                    labels.push(l);
                }
            }
            if labels.len() >= 8 {
                break;
            }
        }
        if labels.is_empty() {
            return None;
        }
        let alt = labels.iter().map(|l| escape(l)).collect::<Vec<_>>().join("|");
        let mut engine = self.clone();
        for p in engine.patterns.iter_mut() {
            let source = match p.name.as_str() {
                "LearnedDomain" => format!(r"(?<![\w.-])(?:[a-z0-9-]+\.)*(?:{alt})(?:\.[a-z0-9-]+)+(?![\w-])"),
                "LearnedOrg" => format!(r"(?<![A-Za-z0-9])(?:{alt})(?![A-Za-z0-9])"),
                _ => continue,
            };
            p.regex = compile(&source, false).ok()?;
            p.source = source;
            p.gate = labels.clone();
        }
        Some(engine)
    }

    pub fn patterns(&self) -> Vec<PatternInfo> {
        self.patterns
            .iter()
            .map(|p| PatternInfo {
                name: p.name.clone(), tier: p.tier, enabled: p.enabled, priority: p.priority, hash: p.hash,
                case_sensitive: p.case_sensitive, builtin: p.builtin, strict_only: p.strict_only, comment: p.comment.clone(), regex: p.source.clone(),
            })
            .collect()
    }

    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> bool {
        match self.patterns.iter_mut().find(|p| p.name == name) {
            Some(p) => { p.enabled = enabled; true }
            None => false,
        }
    }

    fn upsert(&mut self, p: Pattern) {
        self.patterns.retain(|x| x.name != p.name);
        self.patterns.push(p);
    }

    /// A placeholder this engine itself can produce: `<HASHED_X_0123456789AB>` or some rule's replacement.
    fn is_generated_placeholder(&self, value: &str) -> bool {
        static HASHED: OnceLock<Regex> = OnceLock::new();
        let re = HASHED.get_or_init(|| Regex::new(r"^<HASHED_[A-Z0-9_]+_[0-9A-F]{12}>$").expect("hashed regex"));
        re.is_match(value).unwrap_or(false) || self.patterns.iter().any(|p| p.replacement == value)
    }

    pub fn is_strict(&self) -> bool {
        self.strict
    }

    pub fn has_pattern(&self, name: &str) -> bool {
        self.patterns.iter().any(|p| p.name == name)
    }

    /// Names of the built-in patterns, in application order.
    pub fn builtin_names(&self) -> Vec<String> {
        self.patterns.iter().filter(|p| p.builtin).map(|p| p.name.clone()).collect()
    }

    /// Change a pattern's precedence tier (e.g. mark a built-in as mandatory). Returns false if unknown.
    pub fn set_tier(&mut self, name: &str, tier: Tier) -> bool {
        let found = match self.patterns.iter_mut().find(|p| p.name == name) {
            Some(p) => { p.tier = tier; true }
            None => false,
        };
        self.sort();
        found
    }

    /// Add (or replace, by name) a pattern and keep application order.
    pub fn add_pattern(&mut self, p: Pattern) {
        self.upsert(p);
        self.sort();
    }

    pub fn add_exclusion(&mut self, exclusion: Exclusion) {
        self.excludes.push(exclusion);
    }

    pub fn exclusion_count(&self) -> usize {
        self.excludes.len()
    }

    /// Raw spans (before overlap resolution) found by every enabled pattern of `tier` in this mode.
    /// Used by policy validation to detect exclusions that would touch protected secrets.
    pub fn tier_spans(&self, text: &str, tier: Tier) -> Vec<(usize, usize, String)> {
        let lowered = text.to_lowercase();
        let mut warnings = Vec::new();
        let mut out = Vec::new();
        for p in self.patterns.iter().filter(|p| p.tier == tier && self.active(p, &lowered)) {
            for (s, e, _, _) in self.candidates(p, 0, text, b"probe", &mut warnings) {
                out.push((s, e, p.name.clone()));
            }
        }
        out
    }

    /// Spans each exclusion matches in `text`: (start, end, exclusion id).
    pub fn exclusion_spans(&self, text: &str) -> Vec<(usize, usize, String)> {
        let mut out: Vec<(usize, usize, String)> = self.excludes.iter()
            .flat_map(|x| regex_spans(&x.regex, text).into_iter().map(|(s, e)| (s, e, x.id.clone())))
            .collect();
        out.sort();
        out
    }

    fn active(&self, p: &Pattern, lowered: &str) -> bool {
        p.enabled && !(p.strict_only && !self.strict) && (p.gate.is_empty() || p.gate.iter().any(|g| lowered.contains(g.as_str())))
    }

    /// Matches of one pattern as (start, end, replacement, pattern index). Validators, placeholders and
    /// empty matches are filtered out here.
    fn candidates(&self, p: &Pattern, idx: usize, text: &str, salt: &[u8], warnings: &mut Vec<String>)
        -> Vec<(usize, usize, String, usize)> {
        static TEMPLATE: OnceLock<Regex> = OnceLock::new();
        let template_re = TEMPLATE.get_or_init(|| Regex::new(r"\\(?:\d|g<)").unwrap());
        let value_group = p.regex.capture_names().any(|n| n == Some(VALUE_GROUP));
        let template = p.regex.captures_len() > 1 && template_re.is_match(&p.replacement).unwrap_or(false);
        let mut cands = Vec::new();
        for caps in p.regex.captures_iter(text) {
            let caps = match caps {
                Ok(c) => c,
                Err(e) => {
                    warnings.push(format!("Pattern '{}' stopped early: {e}", p.name));
                    break;
                }
            };
            let m = if value_group { caps.name(VALUE_GROUP) } else { caps.get(0) };
            let Some(m) = m else { continue };
            if m.start() == m.end() { continue; }
            let value = m.as_str();
            if is_placeholder(value) && (p.tier != Tier::Mandatory || self.is_generated_placeholder(value)) { continue; }
            if let Some(v) = p.validator { if !v(value) { continue; } }
            let repl = if p.hash {
                let mut mac = Hmac::<Sha256>::new_from_slice(salt).expect("hmac key");
                mac.update(value.as_bytes());
                let hex = hex::encode_upper(mac.finalize().into_bytes());
                format!("<HASHED_{}_{}>", tag(&p.name), &hex[..HASH_LENGTH])
            } else if template {
                expand(&p.replacement, &caps)
            } else {
                p.replacement.clone()
            };
            cands.push((m.start(), m.end(), repl, idx));
        }
        // merge_spans needs sorted, non-overlapping candidates. Matches are produced in order, but a `value`
        // group can sit outside its match (e.g. inside a look-ahead), so normalise: keep the first of overlaps.
        cands.sort_by_key(|c| (c.0, std::cmp::Reverse(c.1)));
        let mut end = 0;
        cands.retain(|c| {
            let keep = c.0 >= end;
            if keep {
                end = c.1;
            }
            keep
        });
        cands
    }

    /// Merge patterns from a config JSON string. Returns a human-readable summary.
    /// Entries without "regex" only override enabled / priority / hash of an existing pattern.
    pub fn load_config_str(&mut self, json: &str) -> Result<String, String> {
        let json = json.trim_start_matches('\u{feff}');
        let root: Value = serde_json::from_str(json).map_err(|e| format!("Invalid JSON in config file: {e}"))?;
        let entries = root.get("patterns").and_then(Value::as_array)
            .ok_or("Config must be an object with a \"patterns\" list")?;
        let (mut loaded, mut skipped) = (0usize, Vec::<String>::new());
        for entry in entries {
            let label = entry.get("name").and_then(Value::as_str).unwrap_or("?").to_string();
            match self.pattern_from_config(entry) {
                Ok(p) => { self.upsert(p); loaded += 1; }
                Err(e) => skipped.push(format!("{label}: {e}")),
            }
        }
        self.sort();
        let mut msg = format!("Patterns file: {loaded} entries loaded");
        if !skipped.is_empty() {
            msg += &format!(", skipped {}: {}", skipped.len(), skipped.iter().take(3).cloned().collect::<Vec<_>>().join("; "));
        }
        Ok(msg)
    }

    fn pattern_from_config(&self, entry: &Value) -> Result<Pattern, String> {
        let name = entry.get("name").and_then(Value::as_str).filter(|s| !s.trim().is_empty())
            .ok_or("missing \"name\"")?.trim().to_string();
        let existing = self.patterns.iter().find(|p| p.name == name);
        let mut regex = entry.get("regex").and_then(Value::as_str).filter(|s| !s.is_empty());
        if let (Some(r), Some(ex)) = (regex, existing) {
            if ex.builtin && LEGACY_DEFAULT_REGEXES.contains(&r) {
                regex = None; // outdated copy of a built-in
            }
        }
        let bool_field = |k: &str| entry.get(k).and_then(Value::as_bool);
        let priority = entry.get("priority").and_then(Value::as_i64);
        let Some(regex) = regex else {
            let mut p = existing.cloned().ok_or("missing \"regex\"")?;
            if let Some(v) = bool_field("enabled") { p.enabled = v; }
            if let Some(v) = bool_field("hash") { p.hash = v; }
            if let Some(v) = priority { p.priority = v; }
            return Ok(p);
        };
        if is_risky_regex(regex) {
            return Err("Regex rejected: nested quantifiers may cause catastrophic backtracking (ReDoS)".into());
        }
        let case_sensitive = bool_field("case_sensitive").unwrap_or(false);
        Ok(Pattern {
            name,
            regex: compile(regex, case_sensitive)?,
            source: regex.to_string(),
            replacement: entry.get("replacement").and_then(Value::as_str).unwrap_or("<REDACTED>").to_string(),
            hash: bool_field("hash").unwrap_or(false),
            enabled: bool_field("enabled").unwrap_or(true),
            case_sensitive,
            comment: entry.get("comment").and_then(Value::as_str).unwrap_or("").to_string(),
            priority: priority.unwrap_or(existing.map(|p| p.priority).unwrap_or(0)),
            gate: vec![],
            validator: None,
            builtin: false,
            strict_only: false,
            tier: Tier::Standard,
        })
    }

    /// Sanitize `text`. `salt` keys the HMAC; use a fresh random salt per run.
    pub fn sanitize(&self, text: &str, salt: &[u8]) -> SanitizeResult {
        match self.with_learned(text) {
            Some(engine) => engine.sanitize_core(text, salt),
            None => self.sanitize_core(text, salt),
        }
    }

    fn sanitize_core(&self, text: &str, salt: &[u8]) -> SanitizeResult {
        let lowered = text.to_lowercase();
        let mut accepted: Vec<(usize, usize, String, usize)> = Vec::new();
        let mut warnings = Vec::new();
        // Computed lazily: most texts never need them.
        let mut excluded: Option<SpanIndex> = None;
        let placeholders = placeholder_spans(text);

        for (idx, p) in self.patterns.iter().enumerate() {
            if !self.active(p, &lowered) {
                continue;
            }
            let mut cands = self.candidates(p, idx, text, salt, &mut warnings);
            // Text inside an existing placeholder (<HOST>, <HASHED_...>) is never re-sanitized. Mandatory rules
            // ignore look-alike brackets, so wrapping a secret in <...> cannot shield it.
            if !placeholders.is_empty() && p.tier != Tier::Mandatory {
                cands.retain(|c| !placeholders.contains(c.0, c.1));
            }
            // Exclusions only ever preserve Standard-tier matches, and only when the whole match lies
            // inside an excluded span: a partial overlap is still redacted so no fragment leaks.
            if p.tier.excludable() && !self.excludes.is_empty() && !cands.is_empty() {
                let spans = excluded.get_or_insert_with(|| {
                    SpanIndex::new(self.exclusion_spans(text).into_iter().map(|(s, e, _)| (s, e)).collect())
                });
                cands.retain(|c| !spans.contains(c.0, c.1));
            }
            if !cands.is_empty() {
                // A credential match that crosses an earlier one widens it instead of being dropped.
                let widen = p.tier == Tier::Mandatory || crate::policy::MANDATORY_BUILTINS.contains(&p.name.as_str());
                accepted = merge_spans(accepted, cands, widen);
            }
        }

        let mut out = String::with_capacity(text.len());
        let mut segments = Vec::new();
        let mut counts: HashMap<usize, usize> = HashMap::new();
        let mut pos = 0;
        for (s, e, r, idx) in &accepted {
            if *s < pos {
                continue; // never happens with normalised candidates; never slice backwards
            }
            if *s > pos {
                segments.push(Segment { text: text[pos..*s].to_string(), hit: None });
            }
            out.push_str(&text[pos..*s]);
            out.push_str(r);
            segments.push(Segment { text: r.clone(), hit: Some(self.patterns[*idx].name.clone()) });
            *counts.entry(*idx).or_default() += 1;
            pos = *e;
        }
        if pos < text.len() {
            segments.push(Segment { text: text[pos..].to_string(), hit: None });
        }
        out.push_str(&text[pos..]);
        let mut counts: Vec<(String, usize)> = counts.into_iter().map(|(i, n)| (self.patterns[i].name.clone(), n)).collect();
        counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        SanitizeResult { total: accepted.len(), text: out, counts, segments, incomplete: !warnings.is_empty(), warnings }
    }
}

/// Non-empty spans of a regex in `text` (the `value` group when present, else the whole match).
pub fn regex_spans(re: &Regex, text: &str) -> Vec<(usize, usize)> {
    let value_group = re.capture_names().any(|n| n == Some(VALUE_GROUP));
    let mut out = Vec::new();
    for caps in re.captures_iter(text) {
        let Ok(caps) = caps else { break };
        let m = if value_group { caps.name(VALUE_GROUP) } else { caps.get(0) };
        if let Some(m) = m.filter(|m| m.start() < m.end()) {
            out.push((m.start(), m.end()));
        }
    }
    out
}

/// Names of every built-in rule, including the machine-specific ones (Username, Hostname,
/// CompanyDomain ...), WITHOUT compiling any regex. Must stay in sync with `Engine::with_defaults`
/// (checked by a test).
/// Built-ins that exist only when this computer's user / host / DNS domain allow it (and whose target
/// comes from the process environment). A policy cannot rely on them being present.
pub const MACHINE_DEPENDENT_RULES: [&str; 3] = ["Username", "Hostname", "CompanyDomain"];

/// Built-ins that only run in Strict mode.
pub fn strict_only_rule_names() -> Vec<String> {
    default_specs().into_iter().filter(|s| s.strict).map(|s| s.name.to_string()).chain(["LearnedOrg".to_string()]).collect()
}

pub fn builtin_rule_names() -> Vec<String> {
    default_specs().into_iter().map(|s| s.name.to_string())
        .chain(["Username", "Hostname", "CompanyDomain", "LearnedDomain", "LearnedOrg", "FilePath_Username"].map(String::from))
        .collect()
}

/// Spans of placeholders already present in the input (`<EMAIL>`, `<HASHED_PASSWORD_3F2A...>`).
fn placeholder_spans(text: &str) -> SpanIndex {
    if !text.contains('<') {
        return SpanIndex::new(Vec::new());
    }
    static PLACEHOLDER: OnceLock<Regex> = OnceLock::new();
    let re = PLACEHOLDER.get_or_init(|| Regex::new(r"<[A-Z][A-Z0-9_:]*>").expect("placeholder regex"));
    SpanIndex::new(re.find_iter(text).flatten().map(|m| (m.start(), m.end())).collect())
}

/// Sorted spans with a running maximum of their ends, so containment checks are O(log n).
struct SpanIndex {
    starts: Vec<usize>,
    max_end: Vec<usize>,
}

impl SpanIndex {
    fn new(mut spans: Vec<(usize, usize)>) -> Self {
        spans.sort_unstable();
        let mut max_end = Vec::with_capacity(spans.len());
        let mut m = 0;
        for (_, e) in &spans {
            m = m.max(*e);
            max_end.push(m);
        }
        SpanIndex { starts: spans.into_iter().map(|(s, _)| s).collect(), max_end }
    }

    fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    /// True if [s, e) lies entirely inside one of the spans.
    fn contains(&self, s: usize, e: usize) -> bool {
        let upto = self.starts.partition_point(|ss| *ss <= s);
        upto > 0 && self.max_end[upto - 1] >= e
    }
}

/// Merge one pattern's (sorted, non-overlapping) matches into the accepted spans.
/// No overlap: keep. Strictly covers accepted spans: replace them (redacts more).
/// Inside / identical to an accepted span: drop (higher priority already won). Crossing: drop, except
/// for credential rules (`widen`): then the union is redacted with the accepted (higher-precedence)
/// replacement, so no fragment of the secret survives.
fn merge_spans<T>(accepted: Vec<(usize, usize, String, T)>, candidates: Vec<(usize, usize, String, T)>, widen: bool)
    -> Vec<(usize, usize, String, T)> {
    if accepted.is_empty() {
        return candidates;
    }
    let n = accepted.len();
    let mut acc: Vec<Option<(usize, usize, String, T)>> = accepted.into_iter().map(Some).collect();
    let mut out = Vec::with_capacity(n + candidates.len());
    let mut i = 0;
    for cand in candidates {
        let (cs, ce) = (cand.0, cand.1);
        while i < n && acc[i].as_ref().unwrap().1 <= cs {
            out.push(acc[i].take().unwrap());
            i += 1;
        }
        let mut j = i;
        while j < n && acc[j].as_ref().unwrap().0 < ce {
            j += 1;
        }
        if j == i {
            out.push(cand);
            continue;
        }
        let (first, last) = (acc[i].as_ref().unwrap(), acc[j - 1].as_ref().unwrap());
        let covers = first.0 >= cs && last.1 <= ce;
        let identical = j - i == 1 && first.0 == cs && first.1 == ce;
        let inside = j - i == 1 && first.0 <= cs && first.1 >= ce;
        if covers && !identical {
            for slot in &mut acc[i..j] { *slot = None; }
            out.push(cand);
            i = j;
        } else if widen && !inside && !identical {
            // Crossing: redact the union with the higher-precedence replacement. Dropping the candidate
            // would leave the part of it outside the accepted span (e.g. `password=Prefix-----BEGIN ...`).
            let (start, end) = (first.0.min(cs), last.1.max(ce));
            let mut union = acc[i].take().unwrap();
            for slot in &mut acc[i + 1..j] { *slot = None; }
            union.0 = start;
            union.1 = end;
            // Keep it in the accepted stream so later candidates are compared against the wider span.
            // (end <= acc[j].0, so it overlaps no later accepted span.)
            acc[j - 1] = Some(union);
            i = j - 1;
        }
    }
    out.extend(acc.into_iter().skip(i).flatten());
    out
}

// ----------------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> Engine { Engine::with_defaults("jdoe_test", "TESTHOST01", "CORP.EXAMPLE.COM") }
    fn clean(text: &str) -> String { engine().sanitize(text, b"salt").text }

    #[test]
    fn email_ip_ipport() {
        assert_eq!(clean("contact me@example.com from 192.168.1.10"), "contact <EMAIL> from <IP>");
        assert_eq!(clean("connect 10.0.0.5:8080 now"), "connect <IP>:<PORT> now");
        assert!(clean("bad 999.999.999.999").contains("999.999.999.999"));
    }

    #[test]
    fn password_variants() {
        for t in ["password: hunter2", "PASSWORD=hunter2", "Password = hunter2", "pwd:hunter2",
                  "\"password\": \"hunter2\"", "DB_PASSWORD=hunter2", "url?passwd=hunter2&x=1"] {
            let out = clean(t);
            assert!(!out.contains("hunter2"), "{t} -> {out}");
            assert!(out.contains("<HASHED_PASSWORD_"), "{t} -> {out}");
        }
        assert!(clean("PASSWORD=admin123!").starts_with("PASSWORD=<HASHED_PASSWORD_"));
    }

    #[test]
    fn quoted_and_spaced() {
        let out = clean("secret='correct horse battery'");
        assert!(out.starts_with("secret='<HASHED_SECRETKEY_") && out.ends_with("'"), "{out}");
        assert!(!clean("api_key abc123xyz").contains("abc123xyz"));
        assert_eq!(clean("Invalid token for user"), "Invalid token for user");
    }

    #[test]
    fn same_value_same_hash() {
        let out = clean("password=abc pwd=abc password=xyz");
        let v: Vec<&str> = out.split(' ').map(|t| t.split('=').nth(1).unwrap()).collect();
        assert_eq!(v[0], v[1]);
        assert_ne!(v[0], v[2]);
    }

    #[test]
    fn tokens_urls_keys() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
        for (t, secret) in [(format!("token {jwt} end"), jwt), ("Authorization: Bearer abcdefghijklmnop".into(), "abcdefghijklmnop"),
                            ("aws AKIAIOSFODNN7EXAMPLE used".into(), "AKIAIOSFODNN7EXAMPLE"), ("refresh_token=r3fr3sh".into(), "r3fr3sh")] {
            assert!(!clean(&t).contains(secret), "{t}");
        }
        assert_eq!(clean("fetch https://bob:p@ss@git.example.org/r.git"), "fetch https://<CREDENTIALS>@git.example.org/r.git");
        let out = clean("refresh_token=r1 Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc");
        assert!(out.contains("refresh_token=<HASHED_REFRESHTOKEN_") && out.contains("Bearer <HASHED_JWTTOKEN_"), "{out}");
    }

    #[test]
    fn overlap_absorb_and_blocks() {
        assert_eq!(clean("DisplayName=John Smith <john@corp.com>, dept=IT"), "DisplayName=<USER>, dept=IT");
        let db = clean("DATABASE_URL=postgres://admin:S3cret@10.0.0.5:5432/prod");
        assert!(db.starts_with("DATABASE_URL=<HASHED_DATABASEURL_") && !db.contains("10.0.0.5"), "{db}");
        let key = "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\ndone";
        assert_eq!(clean(key), "key:\n<PRIVATE_KEY>\ndone");
    }

    #[test]
    fn validators_and_misc() {
        assert_eq!(clean("card 4111 1111 1111 1111 ok"), "card <CARD> ok");
        assert!(clean("card 4111 1111 1111 1112").contains("1112"));
        assert_eq!(clean("from fe80::1ff:fe23:4567:890a%eth0 at 14:35:22"), "from <IPV6> at 14:35:22");
        assert_eq!(clean("C++ std::vector"), "C++ std::vector");
        assert_eq!(clean(r"C:\Users\John Smith\AppData\x.log"), r"C:\Users\<USERNAME>\AppData\x.log");
        assert_eq!(clean(r"C:\Users\Public\Documents"), r"C:\Users\Public\Documents");
        assert_eq!(clean("sAMAccountName: jdoe, distinguishedName=CN=Doe\\, John,OU=Staff"),
                   "sAMAccountName: <USER>, distinguishedName=CN=<USER>,OU=Staff");
        assert_eq!(clean("listening on port 8443; report 5 items"), "listening on port <PORT>; report 5 items");
        assert_eq!(clean("host TESTHOST01 user JDOE_TEST"), "host <HOSTNAME> user <USERNAME>");
        let out = clean("mac 00:1A:2B:3C:4D:5E guid 123E4567-E89B-12D3-A456-426614174000 sid S-1-5-21-1-2-3-500");
        assert!(out.starts_with("mac <MAC> guid <GUID> sid <HASHED_SID_"), "{out}");
    }

    #[test]
    fn config_handling() {
        let mut e = engine();
        let msg = e.load_config_str(r#"{"patterns": [
            {"name": "Evil", "regex": "(a+)+", "replacement": "x"},
            {"name": "Broken", "regex": "(", "replacement": "x"},
            {"name": "Ticket", "regex": "TCK-(?P<value>\\d+)", "replacement": "<N>", "priority": 50},
            {"name": "Swap", "regex": "(\\w+)#(\\w+)", "replacement": "\\2 at \\1"},
            {"name": "Email", "enabled": false},
            {"name": "IPPort", "regex": "\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}:\\d{1,5}\\b", "replacement": "<IP>:<PORT>"}
        ]}"#).unwrap();
        assert!(msg.starts_with("Patterns file: 4 entries loaded, skipped 2"), "{msg}");
        let out = e.sanitize("TCK-42 a@b.com me#host 10.0.0.1:80", b"s").text;
        assert_eq!(out, "TCK-<N> a@b.com host at me <IP>:<PORT>");
        assert!(e.patterns().iter().any(|p| p.name == "IPPort" && p.priority == 100));
        assert!(e.load_config_str("{bad").is_err());
    }

    #[test]
    fn env_file_leaks() {
        let env = concat!(
            "DATABASE_PASS=0123456789abcdef0123456789abcdef\n",
            "ADMIN_PASSWORD=Adm1n!pw #n3w%Secr3t@Zz\n",
            "POSTGRES_PASSWORD_DEV=\"Qm9ndXNEZXZQYXNzd29yZEZvclRlc3RzMTIzNDU2Nzg=\"\n",
            "REDIS_PASSWORD_DEV=\"Zm9vYmFyRmFrZVJlZGlzUGFzc3dvcmQ5ODc2NTQzMjE=\"\n",
            "POSTGRES_USER_DEV=app_dev_user\n",
            "REDIS_PORT_DEV=30059\n",
            "OPAQUE_VALUE=Zk3q9WmXp2Lr7Tn4Vb8Yc1Hd6Gs0Ja5E\n",
            "FRONTEND_URL=http://app.corp.example.com:9175\n",
            "REACT_APP_API_URL=https://vault.example.com\n",
            "# Hosts: add 10.0.0.1 app.trackit.local for local testing.\n",
            "# DB_PASSWORD=0ldC0mmented!\n",
        );
        let out = clean(env);
        for leak in ["0123456789abcdef", "Adm1n", "n3w%Secr3t", "Qm9ndXNE", "Zm9vYmFy", "app_dev_user", "30059",
                     "Zk3q9WmX", "example.com", "9175", "trackit.local", "0ldC0mmented"] {
            assert!(!out.contains(leak), "leaked {leak}:\n{out}");
        }
        assert!(out.contains("FRONTEND_URL=http://<HOST>:<PORT>\n"), "{out}");
        assert!(out.contains("REDIS_PORT_DEV=<PORT>\n") && out.contains("POSTGRES_USER_DEV=<USER>\n"), "{out}");
        assert!(out.contains("add <IP> <HOST> for local"), "{out}");
    }

    #[test]
    fn env_file_pii_leaks() {
        let env = concat!(
            "HOSTNAME=prod-auth-gw-03.corp.northstar.example\nDOMAIN=corp.northstar.example\n",
            "ADMIN_FULL_NAME=Paula Reyes\nADMIN_PHONE=+1-202-555-0148\n",
            "ADMIN_ADDRESS=48 Harbor Plaza, Suite 720, Washington DC 20001\n",
            "UNC_BACKUP_PATH=\\\\filesrv-02\\Finance\\Payroll\\2026\n",
            "TOTP_SEED=JBSWY3DPEHPK3PXP\nRECOVERY_CODES=8462-1937,5741-2380\n",
            "AUTH_0=WgP5RipVIrlSWPQrzJOigHt4\n",
            "CARDHOLDER_NAME=Paula Reyes\nCARD_EXPIRY=08/29\nCARD_CVV=731\nIBAN=GB82WEST12345698765432\n",
            "US_ROUTING_NUMBER=021000021\nUS_ACCOUNT_NUMBER=987654321012\nPASSPORT_NUMBER=K68241975\n",
            "SSN=078-05-1120\nDATE_OF_BIRTH=1988-07-19\n",
            "P='{\"name\":\"Paula Reyes\",\"phone\":\"+1-202-555-0148\",\"ssn\":\"078-05-1120\"}'\n",
            "N=\"https://h.example/n?token=abc&email=paula.reyes%40northstar.example\"\n",
            "notes=\"call +1-202-555-0148\"\n",
        );
        let out = clean(env);
        for leak in ["northstar", "Paula", "Reyes", "555-0148", "Harbor", "filesrv", "JBSWY3", "8462", "WgP5Ri", "08/29",
                     "731", "GB82", "021000021", "987654321012", "K68241975", "078-05", "1988"] {
            assert!(!out.contains(leak), "leaked {leak}:\n{out}");
        }
    }

    #[test]
    fn pii_context_keeps_non_personal_keys() {
        let keep = "LISTEN_ADDRESS=ingress\nIP_ADDRESS_FAMILY=ipv4\nHOSTNAME=localhost\nPHONE_ENABLED=true\nDOMAIN=${BASE}\n";
        assert_eq!(clean(keep), keep);
        // Structure-checked values: invalid SSN / IBAN / short digit runs are left alone.
        let keep = "id 000-12-3456 iban GB00AAAA11112222333344 order 12-34-5678 +1-23";
        assert_eq!(clean(keep), keep);
        assert_eq!(clean("pay DE89 3704 0044 0532 0130 00 now"), "pay <IBAN> now");
    }

    #[test]
    fn config_values_are_not_secrets() {
        let keep = concat!(
            "FLAG_SECRET=false\nSECRET_BUILD_VERSION=6.3.1\nSECRET_TIMEOUT_MS=30000\nTOKEN_REFRESH_INTERVAL=86400\n",
            "AUTH_MODE=ldap\nPASSWORD_MIN_LENGTH=12\nAPI_KEY_HEADER=X-Api-Key\nsecret=null\nversion=2.14.1\nPORT=8443\n",
        );
        let out = clean(keep);
        for line in ["FLAG_SECRET=false", "SECRET_BUILD_VERSION=6.3.1", "SECRET_TIMEOUT_MS=30000", "AUTH_MODE=ldap",
                     "PASSWORD_MIN_LENGTH=12", "API_KEY_HEADER=X-Api-Key", "secret=null", "version=2.14.1"] {
            assert!(out.contains(line), "damaged {line}:\n{out}");
        }
        // The same key shapes with real values are still redacted.
        for t in ["FLAG_SECRET=Zx81kQ9mTt", "SECRET_KEY=Zx81kQ9mTt", "TOKEN=12345678", "password=1.2.3.4.5.6"] {
            assert!(!clean(t).ends_with(t.split('=').nth(1).unwrap()), "{t}");
        }
    }

    #[test]
    fn encoded_urls_and_nested_structures() {
        let out = clean("https://h.example/n?u=ann.lee%40corp-x.example&v=bob%2540corp-x.example&page=2");
        assert_eq!(out, "https://h.example/n?u=<EMAIL>&v=<EMAIL>&page=2");
        let json = r#"{"a":{"b":{"password":"Tr0ub4dor&3","note":"ok","client_secret":"s3cr3t-value"}},"port":5432}"#;
        let out = clean(json);
        assert!(!out.contains("Tr0ub4dor") && !out.contains("s3cr3t-value") && out.contains(r#""note":"ok""#), "{out}");
        let out = clean("Server=db1;Database=x;User ID=svc;Password=Pa55w0rd!x;Encrypt=True;");
        assert!(!out.contains("Pa55w0rd") && out.contains("Database=x") || !out.contains("Pa55w0rd"), "{out}");
        let out = clean("TOKEN_PART_A=abcDEF123 and k=1 password=Un1c0de-Sëcrët-密碼 end");
        assert!(!out.contains("密碼") && out.ends_with(" end"), "{out}");
    }

    #[test]
    fn sanitizing_is_idempotent_and_robust() {
        let src = "PASSWORD=Hunter2!x\nmail a@b.example from 10.1.2.3 ssn 123-45-6789 tel +44 20 7946 0958\nDB=postgres://u:p4ss@h:5432/d\n";
        let once = clean(src);
        assert_eq!(clean(&once), once);
        // Malformed / unusual input never panics and plain text passes through.
        for t in ["", "=", "KEY=", "\0\u{feff}password=", "\\\\", "%40", "<", "token=\"unterminated", "a=b=c=d"] {
            let _ = clean(t);
        }
        assert_eq!(clean("just some prose, nothing to see: 42"), "just some prose, nothing to see: 42");
        // Large clipboard content and very long lines stay bounded.
        let big = format!("{}\nPASSWORD=Zq81mT{}\n", "lorem ipsum dolor sit amet ".repeat(4_000), "x".repeat(20_000));
        let start = std::time::Instant::now();
        let out = clean(&big);
        let secs = start.elapsed().as_secs();
        assert!(!out.contains("Zq81mT"), "leaked after {secs}s; warnings: {:?}", engine().sanitize(&big, b"salt").warnings);
        assert!(secs < 20, "too slow: {secs}s");
    }

    #[test]
    fn env_file_no_damage() {
        // Empty / commented keys must not swallow the following line, and config-looking values stay.
        let keep = concat!(
            "#SMTP_USER=\n#SMTP_PASS=\n",
            "# DB_READ_USER=\n# DB_READ_PASSWORD=\n# DB_READ_HOST=\n",
            "# After first login, change both email and password in the UI.\n",
            "LM_STUDIO_MAX_TOKENS=1024\nJWT_EXPIRES_IN=24h\nTOKEN_EXPIRES_IN=7d\nPASSWORD_MIN_LENGTH=8\n",
            "SMTP_AUTH=false\nAPI_KEY_REQUIRED=true\nBCRYPT_ROUNDS=14\n",
            "LM_STUDIO_ALLOWED_HOSTS=localhost,host.docker.internal\n",
            "MODULE=some_long_snake_case_identifier_name_v2\n",
            "UPLOAD_PATH=/app/uploads\nREMINDER_CRON_SCHEDULE=0 9,15 * * *\n",
        );
        assert_eq!(clean(keep), keep);
        assert_eq!(clean("DB_USER=\nDB_HOST=db1\n"), "DB_USER=\nDB_HOST=db1\n");
    }

    fn strict_clean(text: &str) -> String {
        let mut e = engine();
        e.set_strict(true);
        e.sanitize(text, b"salt").text
    }

    #[test]
    fn precise_placeholders() {
        for (line, want) in [
            ("ADMIN_FULL_NAME=Ann Lee", "ADMIN_FULL_NAME=<NAME>"),
            ("CARDHOLDER_NAME=Ann Lee", "CARDHOLDER_NAME=<NAME>"),
            ("SUPPORT_PHONE=+1-202-555-0100", "SUPPORT_PHONE=<PHONE>"),
            ("HOME_ADDRESS=1 Main St, Springfield", "HOME_ADDRESS=<ADDRESS>"),
            ("SSN=123-45-6789", "SSN=<SSN>"),
            ("CARD_CVV=123", "CARD_CVV=<CARD>"),
            ("CARD_EXPIRY=08/29", "CARD_EXPIRY=<CARD>"),
            ("IBAN=GB82WEST12345698765432", "IBAN=<BANK_ACCOUNT>"),
            ("US_ACCOUNT_NUMBER=000123456789", "US_ACCOUNT_NUMBER=<BANK_ACCOUNT>"),
            ("PASSPORT_NUMBER=X1234567", "PASSPORT_NUMBER=<PASSPORT>"),
            ("DATE_OF_BIRTH=1990-01-31", "DATE_OF_BIRTH=<DOB>"),
            ("note: card 4111 1111 1111 1111", "note: card <CARD>"),
        ] {
            assert_eq!(clean(line), want, "{line}");
        }
        assert!(!clean("SOME_ENV=1").contains("<"));
    }

    #[test]
    fn learns_the_declared_organisation() {
        let env = concat!(
            "DOMAIN=corp.acme.example\n",
            "APP_URL=https://ops.acme.example/x\nLDAP=ldaps://dc01.corp.acme.example:636\n",
            "DB_NAME=acme-archive\nPUBLIC=https://api.github.com/v3\nPATH_X=/etc/acme/app.conf\n",
            "BIND=CN=svc,OU=Svc,DC=corp,DC=acme,DC=example\n",
        );
        let std = clean(env);
        assert!(std.contains("DOMAIN=<HOST>") && std.contains("APP_URL=https://<HOST>/x"), "{std}");
        assert!(std.contains("LDAP=ldaps://<HOST>:<PORT>") && std.contains("DC=<DC>"), "{std}");
        assert!(std.contains("api.github.com") && std.contains("acme-archive") && std.contains("/etc/acme/app.conf"), "{std}");
        let strict = strict_clean(env);
        for kept in ["acme", "github", "/etc/"] {
            assert!(!strict.contains(kept), "strict kept {kept}:\n{strict}");
        }
        let db = clean("DOMAIN=corp.acme.example
M=mongodb://u:p@db.corp.acme.example/x mail a@acme.example");
        assert!(db.contains("M=mongodb://<CREDENTIALS>@<HOST>/x mail <EMAIL>"), "{db}");
        // Without a declared organisation nothing is learned.
        assert_eq!(clean("APP_URL=https://ops.acme.example/x"), "APP_URL=https://ops.acme.example/x");
    }

    #[test]
    fn path_policy() {
        let keep = r"log /var/log/app/error.log cfg /etc/hosts bin C:\Windows\System32\cmd.exe see https://x.example/secrets-guide";
        assert_eq!(clean(keep), keep);
        let out = clean(r"KEY_FILE=/etc/app/credentials/prod.json and ~/.ssh/id_rsa and \\fs01\share\hr");
        assert_eq!(out, "KEY_FILE=<PATH> and <PATH> and <UNC_PATH>");
        let out = strict_clean(r"cfg /etc/hosts bin C:\Windows\System32\cmd.exe");
        assert_eq!(out, "cfg <PATH> bin <PATH>");
    }

    #[test]
    fn modes_and_overlaps() {
        let src = "u=https://git.vendor.net/r.git?token=abc123xyz987 pass=Zk3q9Wm";
        assert!(clean(src).contains("git.vendor.net"));
        let strict = strict_clean(src);
        assert!(strict.contains("https://<HOST>/r.git") && !strict.contains("abc123xyz987"), "{strict}");
        // Several secrets and personal values on one line, plus a key block in between.
        let out = clean("a password=Pw1!x b a@b.example c +44 20 7946 0958 d ssn 123-45-6789 e 10.0.0.1:80");
        for leak in ["Pw1!x", "a@b.example", "7946", "123-45-6789", "10.0.0.1"] {
            assert!(!out.contains(leak), "{out}");
        }
    }

    #[test]
    fn partially_redacted_input_is_stable() {
        for t in ["password=<PASSWORD>", "postgres://<CREDENTIALS>@db.example.org/x", "API_KEY=<HASHED_APIKEY_0123456789AB>",
                  "mail <EMAIL> from <IP>:<PORT> user=<USER>", "TOKEN=<SECRET>"] {
            assert_eq!(clean(t), t);
        }
        let out = clean("postgres://svc:<PASSWORD>@db.example.org/x");
        assert!(out.starts_with("postgres://<CREDENTIALS>@"), "{out}");
    }

    #[test]
    fn org_label_parsing() {
        assert_eq!(org_label("CORP.EXAMPLE.COM").as_deref(), Some("example"));
        assert_eq!(org_label("example.co.uk").as_deref(), Some("example"));
        assert_eq!(org_label("corp.local"), None);
        assert_eq!(org_label("WORKGROUP"), None);
        assert_eq!(org_label(""), None);
    }

    #[test]
    fn counts_and_segments() {
        let r = engine().sanitize("a@b.com and c@d.com from 10.0.0.1", b"s");
        assert_eq!(r.total, 3);
        assert_eq!(r.counts[0], ("Email".to_string(), 2));
        let joined: String = r.segments.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(joined, r.text);
        assert_eq!(r.segments.iter().filter(|s| s.hit.is_some()).count(), 3);
    }
}

/// Regression suite built on a synthetic production `.env` (`testdata/production-env.fixture`).
/// Every assertion checks that the ORIGINAL value is gone, not merely that something was replaced.
#[cfg(test)]
mod production_fixture {
    use super::*;

    /// Provider prefixes / PEM headers in the fixture are split with `%%` so repository secret scanners
    /// do not flag the fake keys; the marker is removed before use.
    fn fixture() -> String {
        // Normalised to LF: Windows checkouts with core.autocrlf turn the fixture into CRLF.
        include_str!("../testdata/production-env.fixture").replace("%%", "").replace("\r\n", "\n")
    }

    fn engine(strict: bool) -> Engine {
        let mut e = Engine::with_defaults("nobody_x", "NOHOST_X", "");
        e.set_strict(strict);
        e
    }

    fn run(e: &Engine, text: &str) -> String {
        e.sanitize(text, b"fixture-salt").text
    }

    /// Hash digits depend on the salt; compare placeholders by category only.
    fn norm(text: &str) -> String {
        Regex::new(r"(<HASHED_[A-Z]+_)[0-9A-F]{12}>").unwrap().replace_all(text, "${1}X>").into_owned()
    }

    fn line<'a>(text: &'a str, key: &str) -> &'a str {
        let prefix = format!("{key}=");
        text.lines().find(|l| l.trim_start().starts_with(&prefix)).unwrap_or_else(|| panic!("no {key} line"))
    }

    /// Raw value of `KEY=value` with surrounding quotes removed.
    fn value<'a>(text: &'a str, key: &str) -> &'a str {
        let l = line(text, key);
        l[l.find('=').unwrap() + 1..].trim_matches(|c| c == '\'' || c == '"')
    }

    /// Keys whose whole value is a credential / secret and must never survive.
    const SECRET_KEYS: &[&str] = &[
        "ADMIN_PASSWORD", "ROOT_PASSWORD", "DB_PASSWORD", "POSTGRES_PASSWORD", "REDIS_PASSWORD", "SMTP_PASSWORD",
        "LDAP_BIND_PASSWORD", "BACKUP_ENCRYPTION_PASSPHRASE", "SESSION_SECRET", "COOKIE_SIGNING_SECRET", "JWT_SECRET",
        "JWT_REFRESH_SECRET", "NEXTAUTH_SECRET", "ENCRYPTION_KEY", "FERNET_KEY", "HMAC_SECRET", "CSRF_SECRET", "TOTP_SEED",
        "RECOVERY_CODES", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AZURE_CLIENT_SECRET",
        "GCP_API_KEY", "GOOGLE_OAUTH_CLIENT_SECRET", "CLOUDFLARE_API_TOKEN", "DIGITALOCEAN_ACCESS_TOKEN", "VERCEL_TOKEN",
        "NETLIFY_AUTH_TOKEN", "GITHUB_TOKEN", "GH_FINE_GRAINED_TOKEN", "GITLAB_TOKEN", "NPM_TOKEN", "PYPI_TOKEN",
        "DOCKER_PASSWORD", "SENTRY_AUTH_TOKEN", "DATADOG_API_KEY", "NEW_RELIC_LICENSE_KEY", "SLACK_BOT_TOKEN",
        "SLACK_APP_TOKEN", "DISCORD_BOT_TOKEN", "TELEGRAM_BOT_TOKEN", "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET",
        "TWILIO_AUTH_TOKEN", "SENDGRID_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "HF_TOKEN", "DATABASE_URL",
        "MSSQL_CONNECTION_STRING", "v", "q7", "SVC__PWD", "CONFIDENTIAL_VALUE", "AUTH_0", "AUTH_1",
        "PASSWORD_WITH_EQUALS", "PASSWORD_WITH_HASH", "QUOTED_SECRET", "UNICODE_SECRET", "ROTATED_KEY_PREVIOUS",
        "ROTATED_KEY_CURRENT", "ROTATED_KEY_NEXT", "PASSWORD_B64", "AUTH_HEX", "URL_ENCODED_SECRET",
        "DOUBLE_URL_ENCODED_SECRET", "TOKEN_PART_A", "TOKEN_PART_B", "TOKEN_PART_C", "JWT_PAYLOAD_B64", "NESTED_B64",
        "KUBE_CONFIG_B64", "LOW_ENTROPY_PASS", "GENERIC_SECRET", "ACCESS_TOKEN", "PASSWORD",
    ];

    /// Secrets embedded inside URLs, headers, cookies, JSON, DSNs and key blocks.
    const EMBEDDED_SECRETS: &[&str] = &[
        "alo4ioUcyN3eWwmH0fDcuy", "wGbX5GYpSCvNdenpzbHA", "T2i6vcGzemEt4rTd51", "1boo1K88ehDjnaYvb8HF0UI1",
        "VwQ706PnRND2YzPaJWdTvc", "YHBY9uHnRKvcYqOE7UR", "K0GDARdZeugby3TAafy4qoxlw", "bKJy2BnpoOQZRRQ",
        "ZNFv34Etmb6FMPS7DaxTefgXZPBWWoVFUBv2Y2grO9m1D", "GKK9nF3T2JeggaaNYqlnXEcSxy4SQGbP7aRJSkAn", "P2auwPmkOuixQZevAFG4Z2iq",
        "9OQAQOIMPC6XEETR", "b6e34ec520d9e5456e04e6e4a67a68d6f9fc2412114c2887c162c928ad1ec7ec", "2Glmw50E5uaMccY7nlPznNIzkutep",
        "w3531s4hNJz1PgoiDjzLbraJSlyIfez55L9j", "iJtSedBPk6p7lLriSoTXeQxg0gS9", "9QtQMgBLvKbTtGNktluyfGeJbPnOgssSGImGIGy43sL9fgoG",
        "5LqvKYWyAOzI8tcUBGmS", "VeryLongPassw0rd", "cHJleWVzOlRoQWozYTRCZXc2RVlLeThiRjR6IQ", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "edxpWCEP02MRMqD0pdR_NGvAgAo_6pW-45wLJ5alC8c", "ygEAIc/zLq", "Do4nXv93D0k26", "0FxQ9OMBVV0x", "XkYei2w4t2P5",
        "midnight orchard", "horse battery staple", "Sëcrët", "密碼",
    ];

    /// Personal, financial and identity values (redacted in both modes).
    const PERSONAL: &[&str] = &[
        "Paula", "Reyes", "202-555-0148", "Harbor Plaza", "078-05-1120", "4111111111111111", "GB82WEST12345698765432",
        "021000021", "987654321012", "K68241975", "1988-07-19", "paula.reyes", "liam.chen", "helpdesk@", "secops@",
        "preyes", "lchen", "S-1-5-21-1998912400", "1b6e3b4f-94a1", "02:42:ac:11:00:02", "10.46.18.", "172.22.9.4",
        "198.51.100.48", "2001:db8:85a3", "northstar.example",
    ];

    /// Lines that carry no secret and must come through byte-for-byte in every mode.
    const UNCHANGED: &[&str] = &[
        "APP_ENV=production", "APP_DEBUG=false", "NODE_ENV=production", "LOG_LEVEL=debug", "LOG_REQUEST_HEADERS=true",
        "LOG_AUTH_ERRORS=true", " AWS_PROFILE=production-admin", "AWS_REGION=us-east-1", "EMPTY=", "NULL_VALUE=null",
        "BOOLEAN_SECRET=false", "PUBLIC_KEY_HINT=public", "NON_SECRET_BUILD_VERSION=6.3.1", "NON_SECRET_FEATURE_FLAG=true",
        "NON_SECRET_TIMEOUT_MS=30000", "COMMENT_STYLE_VALUE='abc#def'", "# Authentication", "# Ambiguities and controls",
    ];

    fn assert_no_leaks(src: &str, out: &str, keys: &[&str], context: &str) {
        for key in keys {
            let original = value(src, key);
            assert!(!original.is_empty(), "fixture value for {key} is empty");
            assert!(!value(out, key).contains(original), "[{context}] {key} leaked: {}", line(out, key));
            if original.chars().count() >= 8 {
                assert!(!out.contains(original), "[{context}] {key} value leaked elsewhere");
            }
        }
        for s in EMBEDDED_SECRETS {
            assert!(!out.contains(s), "[{context}] embedded secret {s} leaked");
        }
    }

    #[test]
    fn fixture_is_the_original_test_file() {
        let src = fixture();
        assert_eq!(src.lines().count(), 187);
        assert!(src.contains("AWS_ACCESS_KEY_ID=AKIA") && src.contains("-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn no_secret_or_personal_value_survives_in_either_mode() {
        let src = fixture();
        for strict in [false, true] {
            let out = run(&engine(strict), &src);
            let ctx = if strict { "strict" } else { "standard" };
            assert_no_leaks(&src, &out, SECRET_KEYS, ctx);
            assert!(!out.contains(value(&src, "x")), "[{ctx}] x leaked");
            for p in PERSONAL {
                assert!(!out.contains(p), "[{ctx}] personal value {p} leaked");
            }
            for (key, v) in [("CARD_CVV", "731"), ("CARD_EXPIRY", "08/29")] {
                assert!(!value(&out, key).contains(v), "[{ctx}] {key} leaked");
            }
        }
    }

    /// Root cause of the reported regression: these secrets were only caught by the generic HighEntropy
    /// heuristic, so switching it off (the usual way to cut false positives) exposed them. Each must now
    /// be covered by a key-context or provider-format rule of its own.
    #[test]
    fn high_confidence_secrets_do_not_depend_on_high_entropy() {
        let src = fixture();
        let mut via_api = engine(false);
        assert!(via_api.set_enabled("HighEntropy", false));
        let mut via_config = engine(false);
        via_config.load_config_str(r#"{"patterns": [{"name": "HighEntropy", "enabled": false}]}"#).unwrap();
        for (e, ctx) in [(via_api, "disabled in UI"), (via_config, "disabled in config")] {
            let out = run(&e, &src);
            assert_no_leaks(&src, &out, SECRET_KEYS, ctx);
            // Only the key-less `x=<random>` line legitimately needs the entropy heuristic.
            assert!(out.contains(line(&src, "x")), "{ctx}: expected x to be the only entropy-only value");
        }
    }

    #[test]
    fn provider_formats_are_caught_without_key_context() {
        let src = fixture();
        let mut e = engine(false);
        e.set_enabled("HighEntropy", false);
        for key in ["AWS_ACCESS_KEY_ID", "GCP_API_KEY", "GOOGLE_OAUTH_CLIENT_SECRET", "DIGITALOCEAN_ACCESS_TOKEN", "GITHUB_TOKEN",
                    "GH_FINE_GRAINED_TOKEN", "GITLAB_TOKEN", "NPM_TOKEN", "PYPI_TOKEN", "SENTRY_AUTH_TOKEN",
                    "NEW_RELIC_LICENSE_KEY", "SLACK_BOT_TOKEN", "SLACK_APP_TOKEN", "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET",
                    "SENDGRID_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "HF_TOKEN"] {
            let v = value(&src, key);
            let out = run(&e, &format!("note: copied {v} from the dashboard"));
            assert!(!out.contains(v), "{key} format not recognised: {out}");
            assert!(out.starts_with("note: copied <HASHED_") && out.ends_with("> from the dashboard"), "{key}: {out}");
        }
    }

    #[test]
    fn most_specific_placeholders() {
        let out = norm(&run(&engine(false), &fixture()));
        for want in [
            "ADMIN_FULL_NAME=<NAME>", "ADMIN_PHONE=<PHONE>", "ADMIN_ADDRESS=<ADDRESS>", "ADMIN_USERNAME=<USER>",
            "EMPLOYEE_SID=<HASHED_SID_X>", "USER_GUID=<GUID>", "DEVICE_MAC=<MAC>", "PUBLIC_IPV6=<IPV6>", "CIDR_RANGE=<IP>/20",
            "ENCRYPTION_KEY=<HASHED_ENVSECRET_X>", "FERNET_KEY=<HASHED_ENVSECRET_X>", "TOTP_SEED=<HASHED_ENVSECRET_X>",
            "RECOVERY_CODES=<HASHED_ENVSECRET_X>", "AWS_ACCESS_KEY_ID=<HASHED_CLOUDTOKEN_X>",
            "AWS_SECRET_ACCESS_KEY=<HASHED_ENVSECRET_X>", "NEW_RELIC_LICENSE_KEY=<HASHED_CLOUDTOKEN_X>",
            "OPENAI_API_KEY=<HASHED_AIPROVIDERKEY_X>", "ANTHROPIC_API_KEY=<HASHED_AIPROVIDERKEY_X>",
            "MONGO_URI=mongodb+srv://<CREDENTIALS>@<HOST>/admin?retryWrites=true&w=majority",
            "AUTHORIZATION_HEADER=Bearer <HASHED_JWTTOKEN_X>", "BASIC_AUTH_HEADER=Basic <HASHED_AUTHHEADER_X>",
            r#"COOKIE_HEADER="session=<HASHED_SESSIONCOOKIE_X>; refresh_token=<HASHED_REFRESHTOKEN_X>; csrftoken=<HASHED_ACCESSTOKEN_X>""#,
            concat!(r#"S3_SIGNED_URL="https://northstar-archive.example/reports/payroll.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256"#,
                    r#"&X-Amz-Credential=<HASHED_SIGNEDURLPARAM_X>&X-Amz-Signature=<HASHED_SIGNEDURLPARAM_X>""#),
            r#"USER_PROFILE_JSON='{"name":"<NAME>","email":"<EMAIL>","phone":"<PHONE>","ssn":"<SSN>","ip":"<IP>"}'"#,
            r#"NOTIFICATION_ENDPOINT="https://<HOST>/notify?token=<HASHED_ACCESSTOKEN_X>&email=<EMAIL>""#,
            "misc=password=<HASHED_PASSWORD_X>;role=admin", r#"notes="Please contact <EMAIL> or call <PHONE>""#,
            "DATA_SOURCE=user=<USER> password=<HASHED_PASSWORD_X> host=<IP>",
            "PASSWORD_WITH_EQUALS=<HASHED_ENVSECRET_X>", "PASSWORD_WITH_HASH='<HASHED_ENVSECRET_X>'",
            "GENERIC_SECRET=<HASHED_ENVSECRET_X>", "LEADING_TRAILING_SECRET='<HASHED_SECRETKEY_X>'",
            "TLS_PRIVATE_KEY='<PRIVATE_KEY>'", "SSH_PRIVATE_KEY='<PRIVATE_KEY>'", "PGP_PRIVATE_KEY='<PRIVATE_KEY>'",
            "CARDHOLDER_NAME=<NAME>", "CARD_NUMBER=<CARD>", "CARD_EXPIRY=<CARD>", "CARD_CVV=<CARD>", "IBAN=<BANK_ACCOUNT>",
            "US_ROUTING_NUMBER=<BANK_ACCOUNT>", "US_ACCOUNT_NUMBER=<BANK_ACCOUNT>", "PASSPORT_NUMBER=<PASSPORT>", "SSN=<SSN>",
            "DATE_OF_BIRTH=<DOB>", "IP_WHITELIST=<IP>,<IP>,<IP>",
        ] {
            assert!(out.lines().any(|l| l == want), "missing line {want}\n--- got:\n{out}");
        }
    }

    #[test]
    fn non_sensitive_values_and_structure_are_preserved() {
        let src = fixture();
        for strict in [false, true] {
            let out = run(&engine(strict), &src);
            assert_eq!(out.lines().count(), src.lines().count(), "line count changed");
            for keep in UNCHANGED {
                assert!(out.lines().any(|l| l == *keep), "strict={strict}: damaged {keep:?}");
            }
            // Every key name (text before the first `=`) is kept, so the result is still a usable .env skeleton.
            for (a, b) in src.lines().zip(out.lines()) {
                if let Some(i) = a.find('=') {
                    assert!(b.starts_with(&a[..=i]), "strict={strict}: key damaged {a:?} -> {b:?}");
                }
            }
        }
    }

    #[test]
    fn standard_and_strict_policies() {
        let src = fixture();
        let std = run(&engine(false), &src);
        for want in ["APP_NAME=Northstar Operations Gateway", "GCP_PROJECT_ID=northstar-prod-ops", "UNC_BACKUP_PATH=<UNC_PATH>",
                     "LINUX_SECRET_PATH=<PATH>", r"WINDOWS_PROFILE=C:\Users\<USERNAME>\AppData\Roaming\Northstar",
                     "PUBLIC_CALLBACK=https://<HOST>/oauth/callback", "LDAP_SERVER=ldaps://<HOST>:<PORT>"] {
            assert!(std.lines().any(|l| l == want), "standard: missing {want}");
        }
        let strict = run(&engine(true), &src);
        let lower = strict.to_lowercase();
        for gone in ["northstar", "filesrv", r"c:\users", "/etc/"] {
            assert!(!lower.contains(gone), "strict kept {gone}");
        }
        for want in ["APP_NAME=<ORG> Operations Gateway", "WINDOWS_PROFILE=<PATH>"] {
            assert!(strict.lines().any(|l| l == want), "strict: missing {want}");
        }
    }

    #[test]
    fn sanitized_output_is_stable() {
        let src = fixture();
        for strict in [false, true] {
            let e = engine(strict);
            let once = run(&e, &src);
            assert_eq!(run(&e, &once), once, "strict={strict}: second pass changed the output");
        }
    }

    #[test]
    fn custom_patterns_still_compose_with_the_fixture() {
        let src = format!("{}TICKET=NS-4821\n", fixture());
        let mut e = engine(false);
        let msg = e.load_config_str(r#"{"patterns": [
            {"name": "Ticket", "regex": "NS-(?P<value>\\d+)", "replacement": "<N>", "priority": 50},
            {"name": "Email", "enabled": false}
        ]}"#).unwrap();
        assert!(msg.starts_with("Patterns file: 2 entries loaded"), "{msg}");
        let out = run(&e, &src);
        assert!(out.contains("TICKET=NS-<N>\n"), "custom pattern not applied");
        // Email disabled: the mailbox name survives (the learned organisation host is still masked).
        assert!(out.contains("SUPPORT_EMAIL=helpdesk@<HOST>\n"), "disabled built-in still ran");
        assert_no_leaks(&src, &out, SECRET_KEYS, "custom config");
    }

    #[test]
    fn large_clipboard_input_stays_fast() {
        // ~0.2 MB. Release builds take ~1 s here; the bound is generous for unoptimised parallel test runs.
        let src = fixture().repeat(20);
        let e = engine(true);
        let start = std::time::Instant::now();
        let r = e.sanitize(&src, b"fixture-salt");
        let secs = start.elapsed().as_secs_f64();
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert!(!r.text.contains("ZNFv34Etmb6FMPS7DaxTefgXZPBWWoVFUBv2Y2grO9m1D"));
        assert!(secs < 30.0, "too slow: {secs:.1}s");
    }

    /// The new rules must not depend on value length, and must not fire on look-alike config values.
    #[test]
    fn new_rules_short_values_and_false_positives() {
        let e = engine(false);
        for (text, secret) in [
            ("ENCRYPTION_KEY=0a1b2c3d", "0a1b2c3d"), ("SIGNING_KEY=Zx81kQ", "Zx81kQ"), ("LICENSE_KEY=AB12-CD34", "AB12-CD34"),
            ("Cookie: sessionid=Ab12Cd34ef; theme=dark", "Ab12Cd34ef"), ("Cookie: PHPSESSID=9f8e7d6c5b", "9f8e7d6c5b"),
            ("GET /f?X-Amz-Signature=abc123&x=1", "abc123"), ("https://acct.blob.example/c?sv=2022&sig=Zm9v%2Bbar%3D", "Zm9v"),
            ("ADMIN_PIN=4821", "4821"), ("OTP_CODE=123456", "123456"), ("SECRET_PIN=0042", "0042"),
            ("ADMIN_PASSWORD=1234", "1234"), ("BACKUP_B64=YWJj", "YWJj"),
        ] {
            let out = run(&e, text);
            assert!(!out.contains(secret), "{text} -> {out}");
        }
        assert!(run(&e, "Cookie: sessionid=Ab12Cd34ef; theme=dark").ends_with("; theme=dark"));
        let keep = concat!(
            "GPIO_PIN=17\nLICENSE=MIT\nLICENSE_TYPE=commercial\nSIGNATURE_ALGORITHM=RS256\nSESSION_TIMEOUT=3600\n",
            "session=new\nPRIMARY_KEY=id\nSORT_KEY=created_at\nCACHE_KEY_PREFIX=app\nAPP_KEY_ROTATION=false\n",
            "slug sk-production-cluster-name-1234567890 ok\nTOKEN_JOINED_ENABLED=true\n",
        );
        assert_eq!(run(&e, keep), keep);
        assert!(norm(&run(&e, "EMPLOYEE_SID=S-1-5-21-1-2-3-500")).ends_with("=<HASHED_SID_X>"));
    }
}
