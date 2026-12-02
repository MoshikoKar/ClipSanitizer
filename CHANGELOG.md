# Changelog

All notable changes to Clip Sanitizer are documented in this file.

## [Unreleased]

## [0.3.2] - 2026-12-02

### Enterprise

- Vicarius without code signing: every Policy Studio package now has `Vicarius-Install.cmd`, a CMD vScript
  (no PowerShell, so a GPO enforcing AllSigned does not apply) that installs **and** updates: it installs
  whichever `.msi` is attached, so the same vScript serves every future package, and reports the installed
  version and policy revision before and after. It also installs the Microsoft Edge WebView2 Runtime where
  it is missing (Windows Server 2016/2019) when its standalone installer is attached, and fails with exit 2
  instead of reporting success when the agent cannot start without it
- Package README: WebView2 requirement, Vicarius steps (select CMD, not PowerShell)
- Policy Studio: code signing is labelled optional - only the PowerShell scripts in `Advanced` need it
- CI and release: the Tauri CLI comes prebuilt from npm instead of compiling for ~10 minutes; release builds
  are cached

## [0.3.1] - 2026-12-01

### Enterprise

- Protection states: a computer that was never provisioned enforces **Built-in Protection** (the default rule
  set, credentials mandatory). An enrolled (managed) computer **fails closed** (Policy Error, audit event 128)
  when its policy is missing, expired, tampered with, untrusted or rolled back; it never falls back to weaker
  rules. Enrollment lives in HKLM (`Enrolled` marker, trusted keys, revision floor, required policy id), and
  0.3.0 deployments are recognised as managed. See docs/enterprise/protection-states.md
- Policy Studio (`--studio`, Details > Policy Studio): edit the policy in forms, test it, keep the signing key
  DPAPI-encrypted in a private folder of the administrator's profile, and build a deployment folder (MSI, signed
  policy, public key, Install / Update-Policy / Uninstall scripts, README). Off by default: enabled per computer
  with `Deploy-ClipSanitizerEnterprise.ps1 -Action EnableStudio`, limited to local Administrators, and every
  Studio command is authorised in Rust (window, machine switch, group membership). Packages are only built with
  an MSI at least as new as the Studio
- `support` policy section (IT contact shown to users, requires agent 0.3.1); the deploy script mirrors it to
  HKLM so it is shown even in Policy Error
- `clipsan-policy machine-status` reports `installed_version`, `enrolled` and `policy_studio_enabled`
- CI: real upgrade test from the 0.3.0 release MSI (built from its own commit) to 0.3.1
- Organisation MSI: the Policy Studio (and `clipsan-policy build-msi`) builds one `.msi` that installs the agent
  and provisions the signed policy, trusted key, enrollment and IT contact in the same installation - no scripts,
  so it deploys by GPO / Intune / Configuration Manager even where a GPO enforces AllSigned. Newer packages
  upgrade in place, older ones are refused; the embedded data is hidden from installation logs
- Optional Authenticode signing of the package's PowerShell scripts (Policy Studio > Code signing)
- CI: parallel jobs with build caching, cancelled superseded runs, no CI for documentation-only changes, the
  previous release MSI built once and cached

## [0.3.0] - 2026-11-30

### Added

- **ClipSanitizer Enterprise** edition (`ClipSanitizer-Enterprise-x64.msi`), built from the same code with the `enterprise` Cargo feature:
  - Ed25519-signed organisation policy (`C:\ProgramData\ClipSanitizer\Enterprise\policy.json`), verified offline against keys in `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys` (or compiled into an organisation-pinned build)
  - Mandatory credential rules that cannot be disabled or excluded; organisation Include / Exclude rules (literal, case-insensitive literal, regex, key/value, domain, JSON/XML field) with deterministic precedence and conflict validation
  - Live policy updates through a file-change notification with atomic activation; rejected updates keep the previous policy; rollback protection (per-user high-water mark, optional machine floor, signed revision epochs for authorised recovery)
  - Locked settings enforced in the Rust backend; harmless preferences (hotkey, paste-over-selection, notifications) user-configurable only where the policy allows
  - Status bar with policy name, revision, validation state, operational state and hotkey availability; local audit log and Windows event log events
  - Per-machine MSI with silent install / upgrade / uninstall, all-users start at sign-in, protected policy folder, event log source; no GitHub updater compiled in
- `clipsan-policy` admin tool: `keygen`, `validate`, `sign`, `verify` (including `--machine`), `inspect`, `test`, `fingerprint`, `machine-status`
- Policy JSON Schema, 8 example policies and 11 invalid examples; deployment script for GPO / Intune / SCCM / Vicarius / RMM (`deploy/Deploy-ClipSanitizerEnterprise.ps1`), detection script and installer lifecycle test
- Administrator documentation in `docs/enterprise/`
- `--shutdown` command-line switch (graceful exit of a running instance, used by upgrade scripts)
- Enterprise refuses a policy whose file or folder the signed-in user could modify, replace or rename, or that is a junction / symbolic link (e.g. a folder a standard user created before the install); the deployment script moves such a folder aside and recreates it, and logs to admin-only `C:\Windows\Logs\ClipSanitizer`
- If sanitizing fails after the hotkey copied the selection, the copied text (plain, HTML or RTF) is removed and the notification says so; files or images copied by the hotkey and the user's own clipboard content are left alone. Enterprise waits up to 2 s for slow sources (RDP, Citrix) before treating the hotkey as "nothing selected"
- Policies cannot make machine-dependent rules (`Username`, `Hostname`, `CompanyDomain`) or, in standard mode, strict-only rules mandatory (`E_MANDATORY_UNSUPPORTED`); a mandatory rule missing at load time fails the load

### Fixed

- A secret value ending in a non-ASCII character (e.g. `DB_PASSWORD=пароль`) crashed the app (also in 0.2.x)
- An IBAN-like value with non-Latin digits (e.g. Devanagari `GB४४WEST...`) crashed the app (also in 0.2.x)
- `Password:` followed by a no-break space (U+00A0, common in text copied from Outlook, Teams, Word or web pages) or another Unicode space was not detected; key/value separators now accept every Unicode space (also in 0.2.x)
- A long run of spaces in a `KEY=value` line made sanitizing take quadratic time (80 000 spaces: 6 s; a few MB: hours) with the selection left on the clipboard; the value pattern is now linear (also in 0.2.x)
- A credential match that partly overlapped an earlier match (e.g. `password=Prefix-----BEGIN PRIVATE KEY-----`) was dropped, leaving the prefix unredacted (also in 0.2.x)
- Custom regex rules whose `value` group lies outside the match could produce overlapping replacements
- Credential rules can no longer be bypassed by wrapping a secret in angle brackets (`password=<HUNTER2>`)

### Changed

- The repository is a Cargo workspace: the sanitizing engine moved to `crates/clipsan-core` and is shared by both editions; build output is now in `target/` at the repository root
- Text inside existing placeholders (`<HOST>`, `<HASHED_...>`) is never re-matched, even by custom rules
- Personal exits with a notice when the Enterprise edition is installed on the same computer (prevents duplicate hotkeys)
- Release assets add `ClipSanitizer-Personal-Setup.exe` (same file as `ClipSanitizer-Setup.exe`, which stays for existing updaters), the Enterprise MSI and the admin kit

## [0.2.3] - 2026-11-30

### Fixed

- High-confidence secrets no longer depend on the generic `HighEntropy` rule: disabling it (or a value shorter than 32 characters) previously exposed `ENCRYPTION_KEY`, `FERNET_KEY`, `ROTATED_KEY_*`, `LICENSE_KEY`, `CONFIDENTIAL_*`, `AUTH_HEX`, `*_B64` values, session cookies and presigned-URL signatures
- Standalone `github_pat_` tokens were skipped unless the text also contained `gh`

### Added

- Provider key formats: New Relic `NRAK-`, Hugging Face, npm, PyPI, DigitalOcean, Sentry, SendGrid, Slack `xapp-`, Stripe `whsec_`, Google `GOCSPX-`, OpenAI / Anthropic `sk-...`
- `SessionCookie` (`session=`, `sessionid=`, `PHPSESSID=`, `JSESSIONID=` ...), `SignedURLParam` (`X-Amz-Signature`, `X-Amz-Credential`, `X-Goog-Signature`, `sig=`) and `EnvPin` (`*_PIN`, `OTP_CODE` ...) rules
- Regression suite over a synthetic 187-line production `.env` (`src-tauri/testdata/production-env.fixture`)
- The running version is shown next to the app name
- Patterns panel summarises built-in vs custom rules, how many are active and how many are disabled

### Changed

- `Cargo.toml` is the single version source (`tauri.conf.json` no longer repeats it; the exe and installer both take it from Cargo)
- The patterns file message now reads `Patterns file: N entries loaded from ...` so zero custom entries is not mistaken for zero active rules

## [0.2.2] - 2026-11-15

### Added

- Standard vs Strict sanitizing mode (Strict also redacts all URL hosts, system/Windows paths, and the organisation label)
- Typed env PII placeholders (`<NAME>`, `<PHONE>`, `<ADDRESS>`, `<SSN>`, `<CARD>`, `<BANK_ACCOUNT>`, `<PASSPORT>`, `<DOB>`)
- Learn organisation hosts from `DOMAIN=` / `HOSTNAME=` / `FQDN=` lines in the same text
- Secret-store path redaction (`.ssh`, `.aws`, credentials dirs, and similar)
- Update download progress toasts and automatic relaunch after Setup or portable swap

### Changed

- README documents Standard vs Strict mode

## [0.2.1] - 2026-11-15

### Added

- Broader env/PII sanitizing: host/domain lines, names, phone, address, SSN, IBAN, card fields, UNC paths, URL-encoded emails

### Fixed

- Updater GitHub HTTP handling so private/unreachable Releases are explained clearly instead of a misleading "release not found"

### Changed

- README notes that the repository must be public for unauthenticated update checks

## [0.2.0] - 2026-11-15

### Added

- Verified GitHub Releases updater (check, SHA-256 verify, Setup/portable install)
- Tray **Check for updates**, Settings toggles for auto-check and stable/beta channel
- `build.ps1` packaging for `ClipSanitizer-Setup.exe`, `ClipSanitizer-portable.zip`, and `SHA256SUMS.txt`
- CI workflow (`cargo test` + clippy) and release workflow asset upload on `v*` tags

### Changed

- README documents update flow, SmartScreen note, and release asset names

## [0.1.1] - 2026-11-15

### Added

- MIT `LICENSE` for the public repository
- Tag-triggered GitHub Actions workflow that publishes a GitHub Release from this changelog

### Changed

- Standardized root `README.md` (description, install, usage, features, tech stack, license)
- Hardened `.gitignore` for env/secrets, OS junk, and editor files

## [0.1.0] - 2026-11-15

### Added

- Initial Windows tray app (Tauri 2 / Rust) with global hotkey sanitize
- Clipboard and selection sanitizing using Log Sanitizer-compatible patterns
- Tray menu, in-app sanitize window, settings, and portable release build path
