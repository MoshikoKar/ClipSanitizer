fn main() {
    // Short commit id shown in the diagnostics (CLIPSAN_BUILD_ID overrides, e.g. in CI); "local" if unknown.
    let id = std::env::var("CLIPSAN_BUILD_ID").ok().filter(|s| !s.trim().is_empty()).or_else(|| {
        std::process::Command::new("git").args(["rev-parse", "--short=10", "HEAD"]).output().ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    }).unwrap_or_else(|| "local".into());
    println!("cargo:rustc-env=CLIPSAN_BUILD_ID={id}");
    println!("cargo:rerun-if-env-changed=CLIPSAN_BUILD_ID");
    println!("cargo:rerun-if-changed=../.git/HEAD");

    // The Enterprise identity (identifier, product name, binary name) must follow the `enterprise` feature,
    // not only `tauri build --config tauri.enterprise.conf.json`: a plain `cargo build --features enterprise`
    // would otherwise share Personal's identifier, settings folder and single-instance channel.
    // TAURI_CONFIG is read both by tauri-build (below) and by `generate_context!` (via rustc-env).
    println!("cargo:rerun-if-changed=tauri.enterprise.conf.json");
    println!("cargo:rerun-if-env-changed=TAURI_CONFIG");
    if std::env::var_os("CARGO_FEATURE_ENTERPRISE").is_some() && std::env::var_os("TAURI_CONFIG").is_none() {
        let overlay: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string("tauri.enterprise.conf.json").expect("read tauri.enterprise.conf.json"),
        )
        .expect("tauri.enterprise.conf.json is JSON");
        let identity = serde_json::json!({
            "productName": overlay["productName"],
            "mainBinaryName": overlay["mainBinaryName"],
            "identifier": overlay["identifier"],
        });
        let json = identity.to_string();
        std::env::set_var("TAURI_CONFIG", &json);
        println!("cargo:rustc-env=TAURI_CONFIG={json}");
    }
    tauri_build::build()
}
