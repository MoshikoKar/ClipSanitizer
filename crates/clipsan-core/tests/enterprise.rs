//! Enterprise policy lifecycle, signature, rollback and precedence tests (spec section 17).
//! Every leak assertion checks that the ORIGINAL value is absent, not merely that something changed.

use clipsan_core::engine::{compile, Engine, Exclusion, Tier};
use clipsan_core::policy::{
    self, build_engine, check_rollback, load_signed, normalize_hashes, parse, parse_utc, validate, LoadContext, LoadErrorKind,
    Policy, RevisionMark, RevisionState, ValidationOptions, MANDATORY_BUILTINS,
};
use clipsan_core::signing::{self, TrustedKey};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;

const AGENT: &str = "0.3.1";
const NOW: i64 = 1_796_083_200; // 2026-12-01T00:00:00Z

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn trusted(k: &SigningKey) -> TrustedKey {
    TrustedKey::from_bytes(k.verifying_key().as_bytes()).unwrap()
}

fn neutral() -> Engine {
    policy::reference_engine()
}

fn policy_json(extra: &str) -> String {
    format!(
        r#"{{"schema_version": 1, "policy_id": "test-policy", "name": "Test", "organization": "Test Org",
            "revision": 5, "created": "2026-11-30T00:00:00Z", "sanitization": {{"mode": "standard"}}{extra}}}"#
    )
}

fn ctx<'a>(recorded: Option<&'a RevisionState>) -> LoadContext<'a> {
    LoadContext { agent_version: AGENT, now_unix: NOW, recorded, machine_floor: RevisionMark::default(), required_policy_id: None }
}

fn load(json: &str, signer: &SigningKey, keys: &[TrustedKey], c: &LoadContext) -> Result<policy::LoadedPolicy, policy::LoadError> {
    let env = signing::sign(json.as_bytes(), signer);
    load_signed(env.as_bytes(), keys, c, neutral())
}

fn kind(r: Result<policy::LoadedPolicy, policy::LoadError>) -> LoadErrorKind {
    match r {
        Ok(_) => panic!("expected the policy to be rejected"),
        Err(e) => e.kind,
    }
}

fn run(e: &Engine, text: &str) -> String {
    e.sanitize(text, b"test-salt").text
}

// ----------------------------------------------------------------------------- shipped templates

#[test]
fn every_example_policy_is_valid_including_its_examples() {
    let dir = repo().join("policies/examples");
    let mut n = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        let p = parse(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let r = validate(&p, &ValidationOptions { agent_version: Some(AGENT), check_examples: true });
        assert!(r.ok(), "{}: {:?}", path.display(), r.lines());
        n += 1;
    }
    assert!(n >= 8, "expected the 8 documented templates, found {n}");
}

#[test]
fn every_invalid_example_fails_with_the_documented_code() {
    let expected = [
        ("bad-placeholder.json", "E_PLACEHOLDER"),
        ("catastrophic-regex.json", "E_EXPRESSION"),
        ("disables-mandatory-rule.json", "E_MANDATORY_DISABLED"),
        ("duplicate-rule-id.json", "E_DUPLICATE_ID"),
        ("excludes-a-password.json", "E_EXCLUDE_CONFLICT"),
        ("invalid-validity-window.json", "E_TIME"),
        ("overly-broad-exclusion.json", "E_EXCLUDE_TOO_BROAD"),
        ("unknown-builtin-rule.json", "E_UNKNOWN_RULE"),
        ("wrong-example-output.json", "E_EXAMPLE_MISMATCH"),
    ];
    let dir = repo().join("policies/invalid");
    for (file, code) in expected {
        let p = parse(&std::fs::read(dir.join(file)).unwrap()).unwrap();
        let r = validate(&p, &ValidationOptions { agent_version: Some(AGENT), check_examples: true });
        assert!(r.errors.iter().any(|i| i.code == code), "{file}: expected {code}, got {:?}", r.lines());
    }
    let parse_err = |f: &str| parse(&std::fs::read(dir.join(f)).unwrap()).unwrap_err().kind;
    assert_eq!(parse_err("unknown-field.json"), LoadErrorKind::Invalid);
    assert_eq!(parse_err("unsupported-schema-version.json"), LoadErrorKind::UnsupportedSchema);
    // Every file in the folder is covered by this test.
    assert_eq!(std::fs::read_dir(&dir).unwrap().filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "json")).count(),
               expected.len() + 2);
}

// ----------------------------------------------------------------------------- signatures (17.2)

#[test]
fn valid_signed_policy_loads() {
    let k = key(1);
    let l = load(&policy_json(""), &k, &[trusted(&k)], &ctx(None)).unwrap();
    assert_eq!(l.policy.policy_id, "test-policy");
    assert_eq!(l.key_id, trusted(&k).key_id);
    assert_eq!(l.mark, RevisionMark { epoch: 0, revision: 5 });
}

#[test]
fn bad_signatures_are_rejected() {
    let (k1, k2) = (key(1), key(2));
    // Wrong key.
    assert_eq!(kind(load(&policy_json(""), &k2, &[trusted(&k1)], &ctx(None))), LoadErrorKind::Signature);
    // No trust anchors.
    assert_eq!(kind(load(&policy_json(""), &k1, &[], &ctx(None))), LoadErrorKind::NoTrustedKeys);
    // Modified after signing: flip the mode inside the payload.
    let env = signing::sign(policy_json("").as_bytes(), &k1);
    let mut v: serde_json::Value = serde_json::from_str(&env).unwrap();
    let payload = policy_json("").replace("standard", "strict");
    use base64::Engine as _;
    v["payload"] = serde_json::json!(base64::engine::general_purpose::STANDARD.encode(payload));
    let r = load_signed(v.to_string().as_bytes(), &[trusted(&k1)], &ctx(None), neutral());
    assert_eq!(kind(r), LoadErrorKind::Signature);
    // Unsigned plain policy JSON is not an envelope.
    let r = load_signed(policy_json("").as_bytes(), &[trusted(&k1)], &ctx(None), neutral());
    assert_eq!(kind(r), LoadErrorKind::Signature);
}

#[test]
fn validity_window_and_agent_version_are_enforced() {
    let k = key(1);
    let keys = [trusted(&k)];
    let expired = policy_json(r#", "valid_until": "2026-11-30T12:00:00Z""#);
    assert_eq!(kind(load(&expired, &k, &keys, &ctx(None))), LoadErrorKind::Expired);
    let future = policy_json(r#", "valid_from": "2027-06-01T00:00:00Z""#);
    assert_eq!(kind(load(&future, &k, &keys, &ctx(None))), LoadErrorKind::NotYetValid);
    let newer = policy_json(r#", "min_agent_version": "9.0.0""#);
    assert_eq!(kind(load(&newer, &k, &keys, &ctx(None))), LoadErrorKind::AgentTooOld);
    let ok = policy_json(r#", "valid_until": "2027-01-01T00:00:00Z", "min_agent_version": "0.3.0""#);
    let l = load(&ok, &k, &keys, &ctx(None)).unwrap();
    assert!(!l.expired_at(NOW));
    assert!(l.expired_at(parse_utc("2027-01-01T00:00:00Z").unwrap()), "runtime expiry check");
}

#[test]
fn unsupported_schema_and_invalid_rules_are_rejected_after_signature() {
    let k = key(1);
    let v2 = policy_json("").replace(r#""schema_version": 1"#, r#""schema_version": 2"#);
    assert_eq!(kind(load(&v2, &k, &[trusted(&k)], &ctx(None))), LoadErrorKind::UnsupportedSchema);
    // A correctly signed policy that tries to disable a mandatory rule is still refused by the agent.
    let bad = policy_json("").replace(r#""mode": "standard""#, r#""mode": "standard", "disabled_builtin_rules": ["Password"]"#);
    let e = load(&bad, &k, &[trusted(&k)], &ctx(None)).err().unwrap();
    assert_eq!(e.kind, LoadErrorKind::Rules);
    assert!(e.message.contains("E_MANDATORY_DISABLED"), "{}", e.message);
}

#[test]
fn rollback_is_refused_and_epoch_recovery_works() {
    let k = key(1);
    let keys = [trusted(&k)];
    let rev5 = load(&policy_json(""), &k, &keys, &ctx(None)).unwrap();
    let recorded = rev5.state();
    // Same policy again: fine.
    load(&policy_json(""), &k, &keys, &ctx(Some(&recorded))).unwrap();
    // Older revision: refused.
    let rev4 = policy_json("").replace(r#""revision": 5"#, r#""revision": 4"#);
    assert_eq!(kind(load(&rev4, &k, &keys, &ctx(Some(&recorded)))), LoadErrorKind::Rollback);
    // Same revision number with different content: refused.
    let rev5b = policy_json("").replace(r#""name": "Test""#, r#""name": "Test (edited)""#);
    assert_eq!(kind(load(&rev5b, &k, &keys, &ctx(Some(&recorded)))), LoadErrorKind::Rollback);
    // Newer revision: accepted.
    let rev6 = policy_json("").replace(r#""revision": 5"#, r#""revision": 6"#);
    load(&rev6, &k, &keys, &ctx(Some(&recorded))).unwrap();
    // Authorised recovery: signed epoch bump allows a lower revision number.
    let recovery = policy_json(r#", "revision_epoch": 1"#).replace(r#""revision": 5"#, r#""revision": 1"#);
    let l = load(&recovery, &k, &keys, &ctx(Some(&recorded))).unwrap();
    assert_eq!(l.mark, RevisionMark { epoch: 1, revision: 1 });
    // ... after which the old epoch is refused even at a higher revision.
    let after = l.state();
    let old_epoch = policy_json("").replace(r#""revision": 5"#, r#""revision": 99"#);
    assert_eq!(kind(load(&old_epoch, &k, &keys, &ctx(Some(&after)))), LoadErrorKind::Rollback);
}

#[test]
fn machine_floor_and_required_policy_id_apply() {
    let k = key(1);
    let keys = [trusted(&k)];
    let mut c = ctx(None);
    c.machine_floor = RevisionMark { epoch: 0, revision: 6 };
    assert_eq!(kind(load(&policy_json(""), &k, &keys, &c)), LoadErrorKind::Rollback);
    let mut c = ctx(None);
    c.required_policy_id = Some("finance-policy");
    assert_eq!(kind(load(&policy_json(""), &k, &keys, &c)), LoadErrorKind::Invalid);
    c.required_policy_id = Some("test-policy");
    load(&policy_json(""), &k, &keys, &c).unwrap();
    assert!(check_rollback(RevisionMark { epoch: 1, revision: 0 }, "x", None, RevisionMark { epoch: 0, revision: 50 }).is_ok());
}

#[test]
fn key_rotation_overlap_then_retirement() {
    let (old, new) = (key(1), key(2));
    let both = [trusted(&old), trusted(&new)];
    // Phase 1: both keys trusted; policies signed by either load.
    load(&policy_json(""), &old, &both, &ctx(None)).unwrap();
    let rev6 = policy_json("").replace(r#""revision": 5"#, r#""revision": 6"#);
    load(&rev6, &new, &both, &ctx(None)).unwrap();
    // Phase 2: old key retired; a policy signed with it (e.g. a stale copy) is refused.
    assert_eq!(kind(load(&policy_json(""), &old, &[trusted(&new)], &ctx(None))), LoadErrorKind::Signature);
    load(&rev6, &new, &[trusted(&new)], &ctx(None)).unwrap();
}

// ----------------------------------------------------------------------------- precedence (17.1)

fn with_policy(extra: &str) -> Engine {
    let p: Policy = parse(policy_json(extra).as_bytes()).unwrap();
    let r = validate(&p, &ValidationOptions { agent_version: Some(AGENT), check_examples: true });
    assert!(r.ok(), "{:?}", r.lines());
    build_engine(&p, neutral()).unwrap()
}

#[test]
fn include_rules_redact_and_do_not_disable_builtins() {
    let e = with_policy(r#", "include_rules": [
        {"id": "codename", "name": "Code name", "type": "literal", "expression": "Falcon", "replacement": "<PROJECT>"},
        {"id": "corp", "name": "Corp domain", "type": "domain", "expression": "corp.contoso.example", "replacement": "<INTERNAL_HOST>"}]"#);
    let out = run(&e, "Falcon on db1.corp.contoso.example with password=hunter2x and mail a@b.example");
    assert_eq!(normalize_hashes(&out), "<PROJECT> on <INTERNAL_HOST> with password=<HASHED_PASSWORD> and mail <EMAIL>");
}

#[test]
fn exclusions_preserve_standard_matches_only() {
    let e = with_policy(r#", "exclude_rules": [
        {"id": "agent-version", "name": "Agent version", "type": "regex", "expression": "\\bAgent (?P<value>\\d+(?:\\.\\d+){3})\\b"}]"#);
    assert_eq!(run(&e, "Agent 10.4.0.12 on 10.4.0.12"), "Agent 10.4.0.12 on <IP>");
}

#[test]
fn mandatory_secrets_survive_any_exclusion_even_if_validation_is_bypassed() {
    // Build an engine directly with exclusions that cover the secrets: precedence alone must protect them.
    let mut e = build_engine(&parse(policy_json("").as_bytes()).unwrap(), neutral()).unwrap();
    for (id, re) in [("everything", r"[\s\S]+"), ("value", r"hunter2x"), ("token", r"ghp_\w+")] {
        e.add_exclusion(Exclusion { id: id.into(), regex: compile(re, true).unwrap() });
    }
    let gh = format!("{}_{}", "ghp", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5");
    let text = format!("password=hunter2x token {gh} host 10.1.2.3");
    let out = run(&e, &text);
    assert!(!out.contains("hunter2x") && !out.contains(&gh), "{out}");
    // The IP is a Standard rule and IS preserved by the (pathological) exclusion.
    assert!(out.contains("10.1.2.3"), "{out}");
}

#[test]
fn include_rules_beat_exclusions() {
    let p = policy_json(r#", "include_rules": [
        {"id": "codename", "name": "Code name", "type": "literal", "expression": "Falcon", "replacement": "<PROJECT>"}],
        "exclude_rules": [{"id": "release-notes", "name": "Release note heading", "type": "regex", "expression": "Release notes: [A-Za-z ]+"}]"#);
    let p: Policy = parse(p.as_bytes()).unwrap();
    let r = validate(&p, &ValidationOptions { agent_version: Some(AGENT), check_examples: false });
    assert!(r.ok(), "{:?}", r.lines());
    let e = build_engine(&p, neutral()).unwrap();
    assert_eq!(run(&e, "Release notes: Falcon launch"), "Release notes: <PROJECT> launch");
}

#[test]
fn partial_overlap_with_an_exclusion_is_still_redacted() {
    // The exclusion covers only part of the email, so the email (Standard tier) is still fully redacted.
    let e = with_policy(r#", "exclude_rules": [
        {"id": "support-local-part", "name": "Support prefix", "type": "literal", "expression": "support"}]"#);
    assert_eq!(run(&e, "mail support@contoso.example now"), "mail <EMAIL> now");
}

#[test]
fn same_content_matched_by_include_and_builtin_is_replaced_once() {
    let e = with_policy(r#", "include_rules": [
        {"id": "admin-mail", "name": "Admin mailbox", "type": "literal", "expression": "admin@contoso.example", "replacement": "<ADMIN_MAILBOX>"}]"#);
    let r = e.sanitize("to admin@contoso.example", b"s");
    assert_eq!(r.text, "to <ADMIN_MAILBOX>");
    assert_eq!(r.total, 1);
}

#[test]
fn mandatory_tier_is_applied_and_cannot_be_disabled() {
    let e = with_policy(r#", "mandatory_rules": ["Email"]"#);
    let infos = e.patterns();
    for name in MANDATORY_BUILTINS.iter().copied().chain(["Email"]) {
        let p = infos.iter().find(|p| p.name == name).unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(p.tier, Tier::Mandatory, "{name}");
        assert!(p.enabled, "{name}");
    }
    // Application order: every mandatory rule before every include / standard rule.
    let first_non_mandatory = infos.iter().position(|p| p.tier != Tier::Mandatory).unwrap();
    assert!(infos[first_non_mandatory..].iter().all(|p| p.tier != Tier::Mandatory));
}

#[test]
fn placeholders_are_stable_and_never_resanitized() {
    let e = with_policy(r#", "include_rules": [
        {"id": "host-word", "name": "HOST literal", "type": "literal", "expression": "HOST", "replacement": "<SERVER>"}]"#);
    // The literal HOST inside an existing <HOST> placeholder is left alone; a bare HOST word is replaced.
    assert_eq!(run(&e, "<HOST> and HOST"), "<HOST> and <SERVER>");
    let once = run(&e, "password=hunter2x on 10.0.0.1 HOST");
    assert_eq!(run(&e, &once), once);
}

#[test]
fn empty_unicode_and_malformed_input_are_safe() {
    let e = with_policy(r#", "include_rules": [
        {"id": "codename", "name": "Code name", "type": "literal_ci", "expression": "Fälcon", "replacement": "<PROJECT>"}]"#);
    assert_eq!(run(&e, ""), "");
    assert_eq!(run(&e, "\u{0}\u{feff}"), "\u{0}\u{feff}");
    let out = run(&e, "FÄLCON 密碼=Sëcrët password=Sëcrët✓ ok");
    assert!(out.starts_with("<PROJECT> "), "{out}");
    assert!(!out.contains("Sëcrët✓"), "{out}");
    assert!(out.ends_with(" ok"));
}

// ----------------------------------------------------------------------------- fixture regression (17.6)

fn fixture() -> String {
    include_str!("../testdata/production-env.fixture").replace("%%", "").replace("\r\n", "\n")
}

#[test]
fn enterprise_default_policy_matches_personal_output_on_the_fixture() {
    // Same core, same rules: with no policy rules, Enterprise must produce exactly Personal's output.
    let src = fixture();
    let personal = neutral();
    let p = parse(&std::fs::read(repo().join("policies/examples/default-enterprise.json")).unwrap()).unwrap();
    let enterprise = build_engine(&p, neutral()).unwrap();
    assert_eq!(run(&enterprise, &src), run(&personal, &src));
}

#[test]
fn strict_enterprise_policy_leaks_nothing_and_keeps_structure() {
    let src = fixture();
    let p = parse(&std::fs::read(repo().join("policies/examples/strict-enterprise.json")).unwrap()).unwrap();
    let e = build_engine(&p, neutral()).unwrap();
    let out = run(&e, &src);
    for secret in ["ZNFv34Etmb6FMPS7DaxTefgXZPBWWoVFUBv2Y2grO9m1D", "VeryLongPassw0rd", "horse battery staple", "078-05-1120",
                   "4111111111111111", "paula.reyes", "10.46.18.22", "198.51.100.48", "Sëcrët", "密碼"] {
        assert!(!out.contains(secret), "{secret} leaked");
    }
    for keep in ["APP_ENV=production", "LOG_LEVEL=debug", "NON_SECRET_BUILD_VERSION=6.3.1", "NON_SECRET_TIMEOUT_MS=30000"] {
        assert!(out.lines().any(|l| l == keep), "{keep} changed");
    }
    assert_eq!(src.lines().count(), out.lines().count(), "line structure changed");
    assert_eq!(run(&e, &out), out, "second pass changed the output");
}

#[test]
fn large_input_with_policy_stays_bounded() {
    let src = fixture().repeat(20);
    let p = parse(&std::fs::read(repo().join("policies/examples/version-exclusions.json")).unwrap()).unwrap();
    let e = build_engine(&p, neutral()).unwrap();
    let start = std::time::Instant::now();
    let r = e.sanitize(&src, b"s");
    let with_policy = start.elapsed().as_secs_f64();
    assert!(!r.incomplete, "{:?}", r.warnings);
    // Relative to the built-in rules on the same input and machine (an absolute limit is flaky on
    // shared CI runners running debug builds in parallel).
    let base = neutral();
    let start = std::time::Instant::now();
    base.sanitize(&src, b"s");
    let baseline = start.elapsed().as_secs_f64();
    assert!(with_policy < baseline * 3.0 + 2.0, "policy {with_policy:.2}s vs built-ins {baseline:.2}s");
}

#[test]
fn schema_lists_exactly_the_disableable_builtins() {
    let schema: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo().join("policies/schema/clipsanitizer-policy.schema.json")).unwrap()).unwrap();
    let mut listed: Vec<String> = schema["$defs"]["builtinRule"]["enum"].as_array().unwrap()
        .iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let mut engine: Vec<String> = neutral().builtin_names().into_iter()
        .filter(|n| !MANDATORY_BUILTINS.contains(&n.as_str())).collect();
    listed.sort();
    engine.sort();
    assert_eq!(listed, engine, "update $defs.builtinRule in the schema");
}

#[test]
fn machine_specific_builtins_can_be_disabled() {
    let p = parse(policy_json("").replace(r#""mode": "standard""#,
        r#""mode": "standard", "disabled_builtin_rules": ["Username", "Hostname", "CompanyDomain", "HighEntropy"]"#).as_bytes()).unwrap();
    let r = validate(&p, &ValidationOptions { agent_version: Some(AGENT), check_examples: true });
    assert!(r.ok(), "{:?}", r.lines());
    // On a real machine the rules exist (bound to its own names) and are switched off by the policy.
    let e = build_engine(&p, Engine::with_defaults("jdoe", "PC-0042", "corp.contoso.com")).unwrap();
    assert_eq!(run(&e, "jdoe on PC-0042 via build.contoso.com"), "jdoe on PC-0042 via build.contoso.com");
    let personal = Engine::with_defaults("jdoe", "PC-0042", "corp.contoso.com");
    assert_eq!(run(&personal, "jdoe on PC-0042 via build.contoso.com"), "<USERNAME> on <HOSTNAME> via <HOST>");
}

#[test]
fn utc_parser() {
    assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_utc("2026-12-01T00:00:00Z"), Some(NOW));
    assert_eq!(parse_utc("2000-03-01T00:00:00Z").unwrap() - parse_utc("2000-02-28T00:00:00Z").unwrap(), 2 * 86_400);
    assert_eq!(parse_utc("2024-12-31T23:59:59.5Z"), Some(1_735_689_599));
    for bad in ["2026-11-30", "2026-11-30T00:00:00+02:00", "2026-02-30T00:00:00Z", "2026-11-30 00:00:00Z", "x"] {
        assert!(parse_utc(bad).is_none(), "{bad}");
    }
}

#[test]
fn builtin_name_list_matches_the_engine() {
    let mut listed = clipsan_core::engine::builtin_rule_names();
    let mut real = neutral().builtin_names();
    listed.sort();
    real.sort();
    assert_eq!(listed, real);
}

#[test]
fn hostile_policy_values_never_panic() {
    // Non-ASCII / odd values in every free-text position must produce validation errors, not panics.
    for (field, value) in [("replacement", "<É>"), ("replacement", "<>"), ("replacement", "<"), ("replacement", "É"),
                           ("expression", "É"), ("id", "é-rule"), ("name", "名前")] {
        let mut rule = serde_json::json!({"id": "r", "name": "R", "type": "literal", "expression": "x", "replacement": "<X>"});
        rule[field] = serde_json::json!(value);
        let json = policy_json(&format!(r#", "include_rules": [{rule}]"#));
        let p = parse(json.as_bytes()).unwrap();
        let _ = validate(&p, &ValidationOptions { agent_version: Some(AGENT), check_examples: true });
    }
    for t in ["2026-11-30T00:00:0é", "é026-11-30T00:00:00Z", "2026-11-30T00:00:00.éZ"] {
        assert!(parse_utc(t).is_none());
    }
}

#[test]
fn non_ascii_secret_values_do_not_panic() {
    let e = neutral();
    for t in ["DB_PASSWORD=пароль", "API_TOKEN=Sëcrët", "MASTER_KEY=密碼", "JWT_SECRET=é"] {
        let out = run(&e, t);
        let v = t.split('=').nth(1).unwrap();
        assert!(!out.contains(v), "{t} -> {out}");
    }
}

#[test]
fn angle_brackets_cannot_shield_a_mandatory_secret() {
    let e = with_policy("");
    let aws = format!("{}IOSFODNN7EXAMPLE", "AKIA");
    for t in ["password=<HUNTER2>".to_string(), format!("key <{aws}> here")] {
        let out = run(&e, &t);
        assert!(!out.contains("HUNTER2") && !out.contains(&aws), "{t} -> {out}");
    }
    // Real generated placeholders stay stable.
    let once = run(&e, "password=hunter2x token AKIAIOSFODNN7EXAMPLE");
    assert_eq!(run(&e, &once), once);
}

#[test]
fn value_group_outside_the_match_cannot_break_assembly() {
    // A look-ahead capture yields overlapping value spans on successive empty matches.
    let p = parse(policy_json(r#", "include_rules": [
        {"id": "lookahead", "name": "Look-ahead", "type": "regex", "expression": "(?=(?P<value>zz[a-z]+))", "replacement": "<Z>"}]"#).as_bytes()).unwrap();
    let e = build_engine(&p, neutral()).unwrap();
    let out = run(&e, "aa zzabc zzdef");
    assert!(!out.contains("zzabc") && !out.contains("zzdef"), "{out}");
}

// ----------------------------------------------------------------------------- production-readiness review

#[test]
fn long_space_runs_in_env_values_stay_linear() {
    // A per-character look-ahead over a space run was quadratic (80k spaces: 6 s; 8 MB: hours) and not
    // bounded by the backtrack limit, so the agent hung with the raw selection on the clipboard.
    let e = neutral();
    for tail in ["y", "NEXT_KEY=1"] {
        // Growth, not absolute time (CI runners vary): 4x the input must cost about 4x, not 16x.
        let time = |spaces: usize| {
            let text = format!("PASSWORD=x{}{tail}", " ".repeat(spaces));
            let start = std::time::Instant::now();
            let r = e.sanitize(&text, b"s");
            assert!(!r.text.starts_with("PASSWORD=x"), "value not redacted");
            start.elapsed().as_secs_f64()
        };
        let (small, large) = (time(50_000), time(200_000));
        assert!(large < small * 8.0 + 0.5, "50k spaces {small:.3}s, 200k spaces {large:.3}s: not linear");
    }
    // Same semantics as before: the value stops before a following KEY= and drops trailing spaces.
    assert_eq!(run(&e, "LOG_LEVEL=debug  APP_ENV=prod"), "LOG_LEVEL=debug  APP_ENV=prod");
    let out = run(&e, "DB_PASSWORD=two words here  NEXT=1   ");
    assert!(!out.contains("two") && !out.contains("here") && out.contains("  NEXT=1"), "{out}");
}

#[test]
fn a_crossing_match_cannot_leave_a_credential_fragment() {
    let e = neutral();
    for (text, fragment) in [
        ("password=MySecretPrefix-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIHh4\n-----END PRIVATE KEY-----", "MySecretPrefix"),
        ("api_key=LeakedPart-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD9\n-----END RSA PRIVATE KEY-----", "LeakedPart"),
    ] {
        let out = run(&e, text);
        assert!(!out.contains(fragment) && !out.contains("MC4CAQ") && !out.contains("MIIBOg"), "{out}");
    }
}

#[test]
fn mandatory_rules_must_be_enforceable_on_every_computer() {
    let check = |rules: &str, mode: &str| {
        let p = parse(policy_json(&format!(r#", "mandatory_rules": [{rules}]"#)).replace("\"standard\"", mode).as_bytes()).unwrap();
        validate(&p, &ValidationOptions { agent_version: Some(AGENT), check_examples: true })
    };
    // Machine-dependent rules: absent for short user names, no DNS domain, or a changed environment.
    for name in ["Username", "Hostname", "CompanyDomain"] {
        let r = check(&format!("\"{name}\""), "\"strict\"");
        assert!(r.lines().iter().any(|l| l.contains("E_MANDATORY_UNSUPPORTED")), "{name}: {:?}", r.lines());
    }
    // Strict-only rules never run in standard mode, so they cannot be mandatory there.
    let r = check("\"URLHost\"", "\"standard\"");
    assert!(r.lines().iter().any(|l| l.contains("E_MANDATORY_UNSUPPORTED")), "{:?}", r.lines());
    assert!(check("\"URLHost\"", "\"strict\"").ok());
    assert!(check("\"AuthHeader\", \"Email\"", "\"standard\"").ok());
    // Even unvalidated, a missing mandatory rule fails the load instead of being skipped.
    let p = parse(policy_json(r#", "mandatory_rules": ["Username"]"#).as_bytes()).unwrap();
    assert!(build_engine(&p, Engine::with_defaults("jd", "PC", "")).is_err());
}

// ----------------------------------------------------------------------------- built-in baseline & support

#[test]
fn builtin_baseline_is_valid_and_matches_the_personal_defaults() {
    let base = policy::builtin_baseline();
    let report = validate(&base, &ValidationOptions { agent_version: Some(AGENT), check_examples: true });
    assert!(report.ok(), "{:?}", report.lines());
    let engine = build_engine(&base, Engine::default()).unwrap();
    let personal = Engine::default();
    // Same rules, same enabled state as a fresh Personal install; credentials are additionally mandatory.
    let names = |e: &Engine| e.patterns().iter().map(|p| (p.name.clone(), p.enabled)).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(names(&engine), names(&personal));
    for p in engine.patterns().iter().filter(|p| MANDATORY_BUILTINS.contains(&p.name.as_str())) {
        assert_eq!(p.tier, Tier::Mandatory, "{} must be mandatory in the baseline", p.name);
    }
    let out = run(&engine, "DB_PASSWORD=S3cretPw!x and mail alice@example.com");
    assert!(!out.contains("S3cretPw!x") && !out.contains("alice@example.com"), "{out}");
}

#[test]
fn support_section_round_trips_and_is_validated() {
    let ok = parse(policy_json(r#", "support": {"contact": "IT Service Desk", "email": "help@example.com",
        "phone": "+1 555 0100", "url": "https://help.example.com/x", "message": "Open a ticket"}"#).as_bytes()).unwrap();
    assert!(validate(&ok, &ValidationOptions { agent_version: None, check_examples: false }).ok());
    assert_eq!(ok.support.contact, "IT Service Desk");
    // Serialising keeps the section; an empty section is omitted (old tooling sees the same JSON).
    assert!(serde_json::to_string(&ok).unwrap().contains("\"support\""));
    assert!(!serde_json::to_string(&parse(policy_json("").as_bytes()).unwrap()).unwrap().contains("support"));

    for bad in [r#""email": "no-at-sign""#, r#""url": "javascript:alert(1)""#, r#""url": "file://c:/x""#,
                r#""message": "two\nlines""#] {
        let p = parse(policy_json(&format!(r#", "support": {{{bad}}}"#)).as_bytes()).unwrap();
        let r = validate(&p, &ValidationOptions { agent_version: None, check_examples: false });
        assert!(r.errors.iter().any(|i| i.path.starts_with("support.")), "{bad} should be rejected: {:?}", r.lines());
    }
    assert_eq!(kind_of_parse(r#", "support": {"pager": "x"}"#), LoadErrorKind::Invalid);
}

fn kind_of_parse(extra: &str) -> LoadErrorKind {
    parse(policy_json(extra).as_bytes()).err().map(|e| e.kind).expect("unknown support field must be rejected")
}
