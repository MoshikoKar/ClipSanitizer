//! Unicode robustness. Release builds use `panic = "abort"`, so a panic while sanitizing kills the agent
//! with the unsanitized selection still on the clipboard. Every rule and validator must therefore be
//! panic-free on arbitrary Unicode, and credentials must stay redacted whatever script they are written in.

use clipsan_core::engine::Engine;
use clipsan_core::policy::{self, build_engine, parse};
use std::path::PathBuf;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture() -> String {
    include_str!("../testdata/production-env.fixture").replace("%%", "").replace("\r\n", "\n")
}

/// Small deterministic PRNG (xorshift64*), so failures are reproducible without a dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() % items.len() as u64) as usize]
    }
}

// Decimal digits that `\d` matches in Unicode mode: 2-byte (Arabic-Indic), 3-byte (Devanagari, Bengali,
// fullwidth, Thai) and 4-byte (mathematical bold) UTF-8 sequences.
const DIGITS: &[char] = &['٣', '۴', '४', '৫', '５', '๗', '𝟖', '߁'];
const LETTERS: &[char] = &['é', 'ß', 'Ж', 'я', 'א', 'ש', 'Ω', 'ı', 'İ', 'ﬁ', 'Ａ', '中', '密', 'ğ'];
const MARKS: &[&str] = &["\u{0301}", "\u{200D}", "\u{200B}", "\u{202E}", "\u{FEFF}", "\u{00A0}", "\u{2028}", "😀", "👩‍💻", "\u{FE0F}"];

fn mutate(line: &str, rng: &mut Rng) -> String {
    let mut out = String::with_capacity(line.len() * 2);
    for c in line.chars() {
        match rng.next() % 10 {
            0 if c.is_ascii_digit() => out.push(*rng.pick(DIGITS)),
            1 if c.is_ascii_alphabetic() => out.push(*rng.pick(LETTERS)),
            2 => {
                out.push(c);
                out.push_str(rng.pick(MARKS));
            }
            _ => out.push(c),
        }
    }
    out
}

/// Digit-heavy mode: validators (IBAN, card, SSN, IP, durations) are reached through `\d`, which matches
/// every script's digits. Swap half of all ASCII digits.
fn mutate_digits(line: &str, rng: &mut Rng) -> String {
    line.chars().map(|c| if c.is_ascii_digit() && rng.next().is_multiple_of(2) { *rng.pick(DIGITS) } else { c }).collect()
}

/// Swap exactly one ASCII digit per line. Rules with ASCII-only parts (`[A-Z0-9]{4}`) still match, so the
/// non-ASCII digit actually reaches the validator behind the rule.
fn mutate_one_digit(line: &str, rng: &mut Rng) -> String {
    let positions: Vec<usize> = line.char_indices().filter(|(_, c)| c.is_ascii_digit()).map(|(i, _)| i).collect();
    if positions.is_empty() {
        return line.to_string();
    }
    let at = *rng.pick(&positions);
    format!("{}{}{}", &line[..at], rng.pick(DIGITS), &line[at + 1..])
}

fn engines() -> Vec<(&'static str, Engine)> {
    let machine = || Engine::with_defaults("józef.ü", "PC-ŻÓŁW-٣", "corp.bücher.example");
    let mut strict = machine();
    strict.set_strict(true);
    let p = parse(&std::fs::read(repo().join("policies/examples/complex-regex.json")).unwrap()).unwrap();
    let with_policy = build_engine(&p, machine()).unwrap();
    let p = parse(&std::fs::read(repo().join("policies/examples/version-exclusions.json")).unwrap()).unwrap();
    let with_exclusions = build_engine(&p, policy::reference_engine()).unwrap();
    vec![("standard", machine()), ("strict", strict), ("complex-regex", with_policy), ("exclusions", with_exclusions)]
}

#[test]
fn no_rule_panics_on_unicode_mutations_of_the_fixture() {
    let engines = engines();
    let src = fixture();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..60 {
        let mutated: String = match round % 3 {
            0 => src.lines().map(|l| mutate(l, &mut rng) + "\n").collect(),
            1 => src.lines().map(|l| mutate_digits(l, &mut rng) + "\n").collect(),
            _ => src.lines().map(|l| mutate_one_digit(l, &mut rng) + "\n").collect(),
        };
        for (name, e) in &engines {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.sanitize(&mutated, b"salt")));
            assert!(r.is_ok(), "engine {name} panicked in round {round}");
        }
    }
}

#[test]
fn digit_validators_accept_only_ascii_byte_boundaries() {
    // Each of these once sliced a string at a fixed byte offset or reached a validator with non-ASCII
    // digits. They must neither panic nor be mistaken for valid structured data.
    let e = policy::reference_engine();
    for text in [
        "GB४४WEST12345698765432",          // IBAN check digits in Devanagari (3-byte chars at offset 2)
        "pay GB٣٣WEST12345698765432 now", // Arabic-Indic
        "GB𝟖𝟖WEST12345698765432",          // 4-byte digits
        "DE８９ 3704 0044 0532 0130 00",
        "TIMEOUT=٣٠s",
        "TTL=४h",
        "SESSION_TTL=5ж",
        "card 4111 1111 1111 111१",
        "ssn ०७८-05-1120",
        "phone +٩٧٢ ٥٤ ١٢٣ ٤٥٦٧",
        "ip ١٠.٠.٠.١",
    ] {
        let r = std::panic::catch_unwind(|| e.sanitize(text, b"s"));
        assert!(r.is_ok(), "panicked on {text:?}");
    }
}

#[test]
fn unicode_spaces_separate_keys_and_values() {
    // Text copied from Outlook, Teams, Word or web pages often uses NO-BREAK SPACE (U+00A0) or other
    // Unicode spaces where an ASCII space would be; 0.3.0 pre-release left `Password:\u{A0}value` intact.
    let e = policy::reference_engine();
    let secret = "Hunter2Secret!x";
    for sp in ['\u{00A0}', '\u{2002}', '\u{2003}', '\u{2009}', '\u{202F}', '\u{3000}'] {
        for line in [
            format!("Password:{sp}{secret}"),
            format!("password{sp}={sp}{secret}"),
            format!("{sp}DB_PASSWORD={secret}"),
            format!("export{sp}DB_PASSWORD={secret}"),
            format!("{{\"password\":{sp}\"{secret}\"}}"),
            format!("Authorization:{sp}Bearer{sp}{}", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl"),
        ] {
            let out = e.sanitize(&line, b"s").text;
            assert!(!out.contains(secret) && !out.contains("c2lnbmF0dXJlLXZhbHVl"), "leaked through U+{:04X}: {line:?} -> {out:?}", sp as u32);
        }
    }
}

#[test]
fn credentials_in_any_script_are_redacted() {
    let e = policy::reference_engine();
    for value in ["пароль-Секрет-2026", "סיסמה_סודית_99", "密碼很長的秘密值", "Sëcrët٣٤५६", "abc\u{200D}def\u{0301}ghi", "p@ss👩‍💻w0rd"] {
        for line in [format!("DB_PASSWORD={value}"), format!("password: {value}"), format!("{{\"api_key\": \"{value}\"}}")] {
            let out = e.sanitize(&line, b"s").text;
            assert!(!out.contains(value), "{value:?} leaked from {line:?} -> {out:?}");
        }
    }
}
