//! `clipsan-policy` - ClipSanitizer Enterprise policy administration tool.
//!
//! Runs on an administrator workstation (signing) or an endpoint (verification). It never needs the
//! Enterprise agent to be running. Exit codes:
//!   0 success, 1 policy invalid, 2 usage / file error, 3 signature or trust failure,
//!   4 not usable now (expired, not yet valid, agent too old, rollback, wrong policy id).

use clipsan_core::policy::{self, LoadContext, LoadErrorKind, RevisionMark, ValidationOptions};
use clipsan_core::signing::{self, TrustedKey};
use clipsan_core::trust;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
clipsan-policy - ClipSanitizer Enterprise policy tool

USAGE:
  clipsan-policy keygen --out-dir <DIR> [--comment <TEXT>]
  clipsan-policy validate <POLICY.json> [--agent-version <X.Y.Z>] [--no-examples] [--json]
  clipsan-policy sign <POLICY.json> --key <PRIVATE.json> --out <SIGNED.json> [--agent-version <X.Y.Z>]
  clipsan-policy verify <SIGNED.json> (--public-key <PUBLIC.json>... | --machine) [--agent-version <X.Y.Z>]
                        [--min-revision <EPOCH.REV>] [--json]
  clipsan-policy inspect <SIGNED.json> [--json]
  clipsan-policy test <POLICY.json|SIGNED.json> --input <TEXT_FILE> [--output <FILE>]
  clipsan-policy fingerprint <PUBLIC.json>
  clipsan-policy machine-status [--json]
  clipsan-policy build-msi --msi <ClipSanitizer-Enterprise-x64.msi> --policy <SIGNED.json> --public-key <PUBLIC.json>
                           --out <ORGANIZATION.msi>
  clipsan-policy provision --msi <PACKAGE.msi> --sha256 <HEX>      (run by the organisation MSI as SYSTEM)
  clipsan-policy version

EXIT CODES:
  0 ok  1 policy invalid  2 usage/file error  3 signature/trust failure  4 not usable now";

enum Fail {
    Usage(String),
    Invalid(String),
    Trust(String),
    NotUsable(String),
}

impl Fail {
    fn code(&self) -> u8 {
        match self {
            Fail::Invalid(_) => 1,
            Fail::Usage(_) => 2,
            Fail::Trust(_) => 3,
            Fail::NotUsable(_) => 4,
        }
    }
    fn message(&self) -> &str {
        match self {
            Fail::Usage(m) | Fail::Invalid(m) | Fail::Trust(m) | Fail::NotUsable(m) => m,
        }
    }
}

type Res = Result<(), Fail>;

struct Args {
    positional: Vec<String>,
    options: Vec<(String, String)>,
    flags: Vec<String>,
}

impl Args {
    fn parse(raw: &[String], flags_known: &[&str]) -> Result<Args, Fail> {
        let mut a = Args { positional: vec![], options: vec![], flags: vec![] };
        let mut it = raw.iter();
        while let Some(x) = it.next() {
            if let Some(name) = x.strip_prefix("--") {
                if flags_known.contains(&name) {
                    a.flags.push(name.to_string());
                } else {
                    let v = it.next().ok_or_else(|| Fail::Usage(format!("--{name} needs a value")))?;
                    a.options.push((name.to_string(), v.clone()));
                }
            } else {
                a.positional.push(x.clone());
            }
        }
        Ok(a)
    }
    fn opt(&self, name: &str) -> Option<&str> {
        self.options.iter().rev().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    fn opts(&self, name: &str) -> Vec<&str> {
        self.options.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
    }
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
    fn file(&self) -> Result<&str, Fail> {
        self.positional.first().map(String::as_str).ok_or_else(|| Fail::Usage("missing file argument".into()))
    }
}

fn read(path: &str) -> Result<Vec<u8>, Fail> {
    std::fs::read(path).map_err(|e| Fail::Usage(format!("cannot read {path}: {e}")))
}

fn read_text(path: &str) -> Result<String, Fail> {
    String::from_utf8(read(path)?).map_err(|_| Fail::Usage(format!("{path} is not UTF-8")))
}

fn strip_bom(b: &[u8]) -> &[u8] {
    b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b)
}

/// Write via a temporary file in the same directory, then rename (no partial files).
fn write_atomic(path: &Path, content: &[u8]) -> Result<(), Fail> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("out")));
    std::fs::write(&tmp, content).map_err(|e| Fail::Usage(format!("cannot write {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Fail::Usage(format!("cannot write {}: {e}", path.display()))
    })
}

fn rev(p: &policy::Policy) -> String {
    if p.revision_epoch == 0 { format!("revision {}", p.revision) } else { format!("revision {} (epoch {})", p.revision, p.revision_epoch) }
}

fn print_report(r: &policy::Report, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(r).unwrap_or_default());
    } else {
        for l in r.lines() {
            println!("{l}");
        }
    }
}

fn parse_policy_file(path: &str) -> Result<(Vec<u8>, policy::Policy), Fail> {
    let bytes = read(path)?;
    let payload = strip_bom(&bytes).to_vec();
    if signing::parse_envelope(&payload).is_ok() {
        return Err(Fail::Usage(format!("{path} is already a signed policy; pass the unsigned source policy")));
    }
    let p = policy::parse(&payload).map_err(|e| match e.kind {
        LoadErrorKind::UnsupportedSchema => Fail::NotUsable(e.message),
        _ => Fail::Invalid(e.message),
    })?;
    Ok((payload, p))
}

// ----------------------------------------------------------------------------- commands

fn cmd_keygen(a: &Args) -> Res {
    let dir = PathBuf::from(a.opt("out-dir").ok_or_else(|| Fail::Usage("--out-dir is required".into()))?);
    std::fs::create_dir_all(&dir).map_err(|e| Fail::Usage(format!("cannot create {}: {e}", dir.display())))?;
    let comment = a.opt("comment").unwrap_or("");
    let key = signing::generate_signing_key().map_err(Fail::Usage)?;
    let t = TrustedKey::from_bytes(key.verifying_key().as_bytes()).map_err(Fail::Usage)?;
    let priv_path = dir.join(format!("{}.private.json", t.key_id));
    let pub_path = dir.join(format!("{}.public.json", t.key_id));
    if priv_path.exists() || pub_path.exists() {
        return Err(Fail::Usage("key files already exist; refusing to overwrite".into()));
    }
    // create_new: never clobber an existing private key.
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&priv_path)
        .map_err(|e| Fail::Usage(format!("cannot create {}: {e}", priv_path.display())))?;
    f.write_all(signing::private_key_file(&key, comment).as_bytes()).map_err(|e| Fail::Usage(e.to_string()))?;
    std::fs::write(&pub_path, signing::public_key_file(&key.verifying_key(), comment)).map_err(|e| Fail::Usage(e.to_string()))?;
    println!("Key id:      {}", t.key_id);
    println!("Fingerprint: {}", t.fingerprint());
    println!("Public key:  {}", t.public_base64());
    println!("Private key file: {}", priv_path.display());
    println!("Public key file:  {}", pub_path.display());
    println!();
    println!("KEEP THE PRIVATE KEY FILE OFFLINE / IN A VAULT. Never copy it to endpoints or source control.");
    println!("Deploy the PUBLIC key with: Deploy-ClipSanitizerEnterprise.ps1 -Action SetTrust -PublicKeyFile <public.json> -ExpectedFingerprint {}", t.fingerprint());
    Ok(())
}

fn cmd_validate(a: &Args) -> Res {
    let (_, p) = parse_policy_file(a.file()?)?;
    let r = policy::validate(&p, &ValidationOptions { agent_version: a.opt("agent-version"), check_examples: !a.flag("no-examples") });
    print_report(&r, a.flag("json"));
    if !r.ok() {
        return Err(Fail::Invalid(format!("policy is INVALID ({} error(s))", r.errors.len())));
    }
    if !a.flag("json") {
        println!("OK: policy '{}' {} is valid ({} warning(s))", p.policy_id, rev(&p), r.warnings.len());
    }
    Ok(())
}

fn cmd_sign(a: &Args) -> Res {
    let path = a.file()?;
    let key_path = a.opt("key").ok_or_else(|| Fail::Usage("--key is required".into()))?;
    let out = a.opt("out").ok_or_else(|| Fail::Usage("--out is required".into()))?;
    let (payload, p) = parse_policy_file(path)?;
    let r = policy::validate(&p, &ValidationOptions { agent_version: a.opt("agent-version"), check_examples: true });
    print_report(&r, false);
    if !r.ok() {
        return Err(Fail::Invalid("refusing to sign an invalid policy".into()));
    }
    let key = signing::read_private_key(&read_text(key_path)?).map_err(Fail::Usage)?;
    let signed = signing::sign(&payload, &key);
    // Self-check: the file we write must verify with the matching public key.
    let t = TrustedKey::from_bytes(key.verifying_key().as_bytes()).map_err(Fail::Usage)?;
    signing::verify(signed.as_bytes(), std::slice::from_ref(&t)).map_err(|e| Fail::Trust(e.to_string()))?;
    write_atomic(Path::new(out), signed.as_bytes())?;
    println!("Signed '{}' {} with key {} -> {out}", p.policy_id, rev(&p), t.key_id);
    Ok(())
}

fn summary_json(l: &policy::LoadedPolicy) -> serde_json::Value {
    let p = &l.policy;
    serde_json::json!({
        "valid": true,
        "policy_id": p.policy_id, "name": p.name, "organization": p.organization,
        "revision": p.revision, "revision_epoch": p.revision_epoch, "created": p.created,
        "valid_from": p.valid_from, "valid_until": p.valid_until, "min_agent_version": p.min_agent_version,
        "mode": p.sanitization.mode.as_str(), "key_id": l.key_id, "payload_sha256": l.payload_sha256,
        "include_rules": p.include_rules.len(), "exclude_rules": p.exclude_rules.len(), "warnings": l.warnings,
        "support": p.support,
    })
}

fn load_error_fail(e: policy::LoadError) -> Fail {
    match e.kind {
        LoadErrorKind::Signature | LoadErrorKind::NoTrustedKeys => Fail::Trust(e.message),
        LoadErrorKind::Invalid | LoadErrorKind::Rules => Fail::Invalid(e.message),
        LoadErrorKind::NotFound | LoadErrorKind::Unreadable => Fail::Usage(e.message),
        _ => Fail::NotUsable(e.message),
    }
}

fn parse_mark(s: &str) -> Result<RevisionMark, Fail> {
    let bad = || Fail::Usage("--min-revision must be EPOCH.REVISION or REVISION".into());
    match s.split_once('.') {
        Some((e, r)) => Ok(RevisionMark { epoch: e.parse().map_err(|_| bad())?, revision: r.parse().map_err(|_| bad())? }),
        None => Ok(RevisionMark { epoch: 0, revision: s.parse().map_err(|_| bad())? }),
    }
}

fn cmd_verify(a: &Args) -> Res {
    let bytes = read(a.file()?)?;
    let machine = a.flag("machine");
    let cfg = if machine { trust::read_machine_config() } else { trust::MachineConfig::default() };
    let mut keys = cfg.trusted_keys.clone();
    for k in a.opts("public-key") {
        keys.push(signing::read_public_key(&read_text(k)?).map_err(Fail::Usage)?);
    }
    if !machine && keys.is_empty() {
        return Err(Fail::Usage("pass --public-key <file> (repeatable) or --machine".into()));
    }
    let floor = match a.opt("min-revision") {
        Some(s) => parse_mark(s)?,
        None => cfg.floor,
    };
    let ctx = LoadContext {
        agent_version: a.opt("agent-version").unwrap_or(VERSION),
        now_unix: policy::now_unix(),
        recorded: None,
        machine_floor: floor,
        required_policy_id: cfg.required_policy_id.as_deref(),
    };
    let loaded = policy::load_signed(&bytes, &keys, &ctx, policy::reference_engine()).map_err(load_error_fail)?;
    if a.flag("json") {
        println!("{}", serde_json::to_string_pretty(&summary_json(&loaded)).unwrap_or_default());
    } else {
        let p = &loaded.policy;
        println!("VALID: '{}' ({}) {} mode {} signed by key {}", p.name, p.policy_id, rev(p), p.sanitization.mode.as_str(), loaded.key_id);
        for w in &loaded.warnings {
            println!("WARNING {w}");
        }
    }
    Ok(())
}

fn cmd_inspect(a: &Args) -> Res {
    let bytes = read(a.file()?)?;
    let env = signing::parse_envelope(&bytes).map_err(|e| Fail::Trust(e.to_string()))?;
    let payload = signing::unverified_payload(&env).map_err(|e| Fail::Trust(e.to_string()))?;
    let p = policy::parse(&payload).map_err(|e| Fail::Invalid(e.message))?;
    let info = serde_json::json!({
        "signature_verified": false,
        "algorithm": env.algorithm, "key_id": env.key_id,
        "policy_id": p.policy_id, "name": p.name, "organization": p.organization,
        "revision": p.revision, "revision_epoch": p.revision_epoch, "created": p.created,
        "valid_from": p.valid_from, "valid_until": p.valid_until, "min_agent_version": p.min_agent_version,
        "mode": p.sanitization.mode.as_str(), "disabled_builtin_rules": p.sanitization.disabled_builtin_rules,
        "mandatory_rules": p.mandatory_rules,
        "include_rules": p.include_rules.iter().map(|r| &r.id).collect::<Vec<_>>(),
        "exclude_rules": p.exclude_rules.iter().map(|r| &r.id).collect::<Vec<_>>(),
        "support": p.support,
        "metadata": p.metadata,
    });
    if a.flag("json") {
        println!("{}", serde_json::to_string_pretty(&info).unwrap_or_default());
    } else {
        println!("NOTE: inspect does NOT verify the signature; use 'verify' for that.");
        println!("{}", serde_json::to_string_pretty(&info).unwrap_or_default());
    }
    Ok(())
}

fn cmd_test(a: &Args) -> Res {
    let bytes = read(a.file()?)?;
    let input = read_text(a.opt("input").ok_or_else(|| Fail::Usage("--input is required".into()))?)?;
    let payload = match signing::parse_envelope(&bytes) {
        Ok(env) => {
            eprintln!("NOTE: testing the payload of a signed file WITHOUT verifying the signature.");
            signing::unverified_payload(&env).map_err(|e| Fail::Trust(e.to_string()))?
        }
        Err(_) => strip_bom(&bytes).to_vec(),
    };
    let p = policy::parse(&payload).map_err(|e| Fail::Invalid(e.message))?;
    let r = policy::validate(&p, &ValidationOptions { agent_version: None, check_examples: false });
    if !r.ok() {
        print_report(&r, false);
        return Err(Fail::Invalid("policy is invalid".into()));
    }
    let engine = policy::build_engine(&p, policy::reference_engine()).map_err(Fail::Invalid)?;
    let result = engine.sanitize(&input, b"clipsan-policy-test");
    match a.opt("output") {
        Some(out) => write_atomic(Path::new(out), result.text.as_bytes())?,
        None => print!("{}", result.text),
    }
    eprintln!("{} replacement(s): {}", result.total,
              result.counts.iter().map(|(n, c)| format!("{n} {c}")).collect::<Vec<_>>().join(", "));
    Ok(())
}

fn cmd_fingerprint(a: &Args) -> Res {
    let k = signing::read_public_key(&read_text(a.file()?)?).map_err(Fail::Usage)?;
    println!("Key id:      {}", k.key_id);
    println!("Fingerprint: {}", k.fingerprint());
    println!("Public key:  {}", k.public_base64());
    Ok(())
}

fn cmd_machine_status(a: &Args) -> Res {
    let cfg = trust::read_machine_config();
    let keys: Vec<serde_json::Value> = cfg.trusted_keys.iter()
        .map(|k| serde_json::json!({"key_id": k.key_id, "fingerprint": k.fingerprint()})).collect();
    let info = serde_json::json!({
        "policy_path": cfg.policy_path, "policy_present": cfg.policy_path.is_file(),
        "trusted_keys": keys, "rejected_key_entries": cfg.rejected_keys, "pinned_build": cfg.pinned,
        "minimum_revision": {"epoch": cfg.floor.epoch, "revision": cfg.floor.revision},
        "required_policy_id": cfg.required_policy_id, "enterprise_installed": trust::enterprise_installed(),
        "installed_version": trust::installed_enterprise_version(),
        "enrolled": cfg.enrolled, "policy_studio_enabled": cfg.policy_studio,
    });
    // Always JSON; --json is accepted for symmetry with the other commands.
    let _ = a.flag("json");
    println!("{}", serde_json::to_string_pretty(&info).unwrap_or_default());
    Ok(())
}

/// Organisation MSI: the standard MSI plus an embedded signed policy and trusted key. Installing it is the
/// whole deployment (no scripts). The policy is verified with the key before anything is written.
fn cmd_build_msi(a: &Args) -> Res {
    let need = |n: &str| a.opt(n).ok_or_else(|| Fail::Usage(format!("--{n} is required")));
    let (msi, policy_file, key_file, out) = (need("msi")?, need("policy")?, need("public-key")?, need("out")?);
    let key = signing::read_public_key(&read_text(key_file)?).map_err(Fail::Usage)?;
    let bundle = clipsan_core::provision::Bundle {
        format: 1,
        policy: String::from_utf8(read(policy_file)?).map_err(|_| Fail::Usage("policy file is not UTF-8".into()))?,
        public_key: key.public_base64(),
    };
    let (loaded, _) = clipsan_core::provision::verify_bundle(&bundle, &trust::MachineConfig::default(), VERSION, policy::now_unix())
        .map_err(Fail::Invalid)?;
    #[cfg(windows)]
    {
        clipsan_core::provision::build_msi(Path::new(msi), Path::new(out), &bundle).map_err(Fail::Usage)?;
        println!("Wrote {out}: policy '{}' revision {} signed by key {} (install it like any MSI; no scripts needed)",
                 loaded.policy.policy_id, loaded.policy.revision, loaded.key_id);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (msi, out, loaded);
        Err(Fail::Usage("build-msi needs Windows (msi.dll)".into()))
    }
}

/// Custom action of the organisation MSI (deferred, SYSTEM). Never prints policy contents.
fn cmd_provision(a: &Args) -> Res {
    let msi = a.opt("msi").ok_or_else(|| Fail::Usage("--msi is required".into()))?;
    let sha = a.opt("sha256").ok_or_else(|| Fail::Usage("--sha256 is required".into()))?;
    #[cfg(windows)]
    {
        let summary = clipsan_core::provision::provision_from_msi(Path::new(msi), sha, VERSION).map_err(Fail::NotUsable)?;
        println!("ClipSanitizer provisioning: {summary}");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (msi, sha);
        Err(Fail::Usage("provision needs Windows".into()))
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = raw.first().cloned() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let flags = ["json", "no-examples", "machine"];
    let result = Args::parse(&raw[1..], &flags).and_then(|a| match cmd.as_str() {
        "keygen" => cmd_keygen(&a),
        "validate" => cmd_validate(&a),
        "sign" => cmd_sign(&a),
        "verify" => cmd_verify(&a),
        "inspect" => cmd_inspect(&a),
        "test" => cmd_test(&a),
        "fingerprint" => cmd_fingerprint(&a),
        "machine-status" => cmd_machine_status(&a),
        "build-msi" => cmd_build_msi(&a),
        "provision" => cmd_provision(&a),
        "version" | "--version" => {
            println!("clipsan-policy {VERSION}");
            Ok(())
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(Fail::Usage(format!("unknown command '{other}'\n\n{USAGE}"))),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            eprintln!("{}", f.message());
            ExitCode::from(f.code())
        }
    }
}
