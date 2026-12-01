//! Sanitizer and policy benchmarks: Personal engine vs the same engine under Enterprise policies.
//!
//!     cargo run --release -p clipsan-core --example bench
//!
//! Reports the median of several runs. Inputs are the synthetic production fixture (no real secrets).

use clipsan_core::engine::Engine;
use clipsan_core::policy::{self, LoadContext, RevisionMark};
use clipsan_core::signing::{self, TrustedKey};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn time<F: FnMut()>(runs: usize, mut f: F) -> Duration {
    f(); // warm-up (lazy regex statics, page faults)
    median((0..runs).map(|_| { let t = Instant::now(); f(); t.elapsed() }).collect())
}

fn ms(d: Duration) -> String {
    format!("{:>9.3} ms", d.as_secs_f64() * 1000.0)
}

fn main() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture = include_str!("../testdata/production-env.fixture").replace("%%", "").replace("\r\n", "\n");
    let small = "Error connecting user jdoe@contoso.example from 10.4.2.17:8443 with password=Hunter2xQ9 (ticket EMP-004211)";
    let inputs: Vec<(&str, String)> = vec![
        ("small  (0.1 KB)", small.to_string()),
        ("medium (fixture)", fixture.clone()),
        ("large  (x20)", fixture.repeat(20)),
        ("xlarge (x100)", fixture.repeat(100)),
    ];

    let load = |name: &str| policy::parse(&std::fs::read(repo.join("policies/examples").join(name)).unwrap()).unwrap();
    let engines: Vec<(&str, Engine)> = vec![
        ("Personal (defaults)", Engine::with_defaults("bench_user", "BENCHHOST", "corp.contoso.example")),
        ("Enterprise default policy", policy::build_engine(&load("default-enterprise.json"),
            Engine::with_defaults("bench_user", "BENCHHOST", "corp.contoso.example")).unwrap()),
        ("Enterprise strict policy", policy::build_engine(&load("strict-enterprise.json"),
            Engine::with_defaults("bench_user", "BENCHHOST", "corp.contoso.example")).unwrap()),
        ("Enterprise include+exclude", {
            // Include rules of two templates plus the exclusions of a third, in one policy.
            let mut combined = load("employee-ids.json");
            combined.include_rules.extend(load("internal-hosts.json").include_rules);
            combined.exclude_rules = load("version-exclusions.json").exclude_rules;
            policy::build_engine(&combined, Engine::with_defaults("bench_user", "BENCHHOST", "corp.contoso.example")).unwrap()
        }),
    ];

    println!("Sanitize latency (median):");
    print!("{:<28}", "");
    for (label, text) in &inputs {
        print!("{:>22}", format!("{label} {}B", text.len()));
    }
    println!();
    for (name, engine) in &engines {
        print!("{name:<28}");
        for (_, text) in &inputs {
            let runs = if text.len() > 500_000 { 3 } else if text.len() > 50_000 { 5 } else { 30 };
            let d = time(runs, || { std::hint::black_box(engine.sanitize(text, b"bench-salt")); });
            print!("{:>22}", ms(d));
        }
        println!();
    }

    println!("\nPolicy load (signature verify + parse + validate + conflict check + engine build), median of 20:");
    let key = SigningKey::from_bytes(&[42; 32]);
    let trusted = [TrustedKey::from_bytes(key.verifying_key().as_bytes()).unwrap()];
    for name in ["minimal.json", "default-enterprise.json", "strict-enterprise.json", "employee-ids.json", "version-exclusions.json"] {
        let bytes = std::fs::read(repo.join("policies/examples").join(name)).unwrap();
        let signed = signing::sign(&bytes, &key);
        let ctx = LoadContext { agent_version: "0.3.0", now_unix: policy::now_unix(), recorded: None,
                                machine_floor: RevisionMark::default(), required_policy_id: None };
        let verify_only = time(20, || { std::hint::black_box(signing::verify(signed.as_bytes(), &trusted).unwrap()); });
        let full = time(20, || {
            std::hint::black_box(policy::load_signed(signed.as_bytes(), &trusted, &ctx,
                Engine::with_defaults("bench_user", "BENCHHOST", "corp.contoso.example")).unwrap());
        });
        println!("  {name:<28} signature only {}   full load {}", ms(verify_only), ms(full));
    }
    let base = time(20, || { std::hint::black_box(Engine::with_defaults("bench_user", "BENCHHOST", "corp.contoso.example")); });
    println!("  {:<28} (built-in engine construction alone) {}", "", ms(base));
}
