# Changelog

All notable changes to Clip Sanitizer are documented in this file.

## [Unreleased]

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
