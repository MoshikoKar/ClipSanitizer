# Clip Sanitizer

![License](https://img.shields.io/badge/license-MIT-blue.svg)

Windows tray app: select text anywhere, press `Ctrl+Alt+C`, and a sanitized copy
is on the clipboard, ready to paste into a ticket, chat, or email.

Emails, IPs, passwords, tokens, keys, user names, and similar values are replaced
with placeholders such as `<EMAIL>` or `<HASHED_PASSWORD_3F2A…>`.

Uses the same patterns and `config.json` format as
[Log Sanitizer](https://github.com/MoshikoKar/LogSanitizer), ported to Rust (Tauri 2).

Repository: [https://github.com/MoshikoKar/ClipSanitizer](https://github.com/MoshikoKar/ClipSanitizer)

## Description

Clip Sanitizer runs in the system tray and exposes a global hotkey that copies the
current selection (or falls back to clipboard text), runs it through a local
sanitizing engine, and puts the cleaned text back on the clipboard. A small
notification reports what was replaced. Nothing is logged or sent anywhere.

## Editions

| | Personal | Enterprise |
|---|---|---|
| For | individuals | organisations (IT-managed) |
| Download | `ClipSanitizer-Setup.exe` / `ClipSanitizer-portable.zip` | `ClipSanitizer-Enterprise-x64.msi` + `ClipSanitizer-Enterprise-AdminKit.zip` |
| Rules | built-ins + your own patterns file | built-ins + a digitally signed organisation policy |
| Settings | yours | locked by policy (harmless preferences optional) |
| Updates | in-app from GitHub Releases | deployed by IT (GPO, Intune, SCCM, RMM) |

Both editions use the same sanitizing engine. Everything below describes the Personal edition.
Administrators should read the [Enterprise guide](docs/enterprise/README.md).

## Installation

### Requirements

- Rust (MSVC toolchain)
- Visual Studio C++ Build Tools
- WebView2 (included with Windows 10/11)

There is no Node.js step: the UI in `ui/` is plain HTML, CSS, and JS embedded into
the executable.

### Build from source

```powershell
git clone https://github.com/MoshikoKar/ClipSanitizer.git
cd ClipSanitizer
cargo test --workspace                                   # engine, policy tool, Personal app
cargo test -p clip-sanitizer --features enterprise       # Enterprise app
cargo build --release -p clip-sanitizer
```

The release binary is `target\release\clip-sanitizer.exe` (single portable exe).

Installers: install Tauri CLI (`cargo install tauri-cli --version "^2"`), then run
`.\build.ps1` (both editions) or `.\build.ps1 -Edition Personal`.

## Usage

| Action | What happens |
|---|---|
| Select text, press **Ctrl+Alt+C** | Selection is copied, sanitized, and put on the clipboard. A notification shows what was replaced. |
| Press **Ctrl+Alt+C** with nothing selected | Text already on the clipboard is sanitized instead. |
| Tray → **Sanitize clipboard now** | Same as the hotkey, without pressing it. |
| Tray → **Pause hotkey** | Temporarily disables the global hotkey. |
| Tray → **Check for updates (vX.Y.Z)** | Checks GitHub Releases; asks before download; verifies `SHA256SUMS.txt`. |
| Click the tray icon (or **Open Clip Sanitizer**) | Opens the window: paste or type text, press **Sanitize** (Ctrl+Enter), review the highlighted result, **Copy**. |

The window also lets you switch individual patterns on or off. **Settings** covers:

- change the hotkey (click the field and press the new combination)
- *Also paste over the selection*, which replaces the selected text in place
- notifications on or off
- start with Windows
- sanitizing mode: **Standard** (secrets, personal data, credentials) or **Strict**
  (also every URL host, system/Windows paths, and the organisation name learned
  from `DOMAIN=` / `HOSTNAME=` / `FQDN=` lines in the same text)
- which patterns file to use
- check for updates on/off and update channel (`stable` or `beta`)

Closing the window keeps the app running in the tray. Use **Quit** from the tray
menu to exit.

### Debug run

```powershell
cd src-tauri
cargo run
```

### Patterns

- Built-in patterns match Log Sanitizer: secrets, tokens and keys, emails, IPs,
  IPv6, MAC addresses, GUIDs, SIDs, card numbers, AD/LDAP attributes, and user
  and host names.
- Custom patterns live in a JSON file in
  [Log Sanitizer format](https://github.com/MoshikoKar/LogSanitizer). Default path:
  `%APPDATA%\app.clipsanitizer\patterns.json`. Use **Edit patterns file** in the
  tray menu or Settings, then **Reload patterns**.
- To share one config with Log Sanitizer, set *Patterns file* in Settings to its
  `config.json`.
- Regex syntax is Python-compatible via
  [fancy-regex](https://docs.rs/fancy-regex) (lookbehind/lookahead, named groups,
  `(?i)`, `\1` replacements). A runaway regex stops at a backtracking limit.

### Security notes

- Sanitized text is marked to exclude from clipboard history and cloud clipboard
  (does not show in Win+V).
- The original copy from a selection is a normal copy. If Windows clipboard
  history or cloud sync is on, the unsanitized original may be retained. Turn
  these off in *Settings → System → Clipboard* when sanitizing real secrets.
- Hashes use HMAC-SHA256 with a new random key per hotkey press.
- Settings live in `%APPDATA%\app.clipsanitizer\settings.json`.
- Updates download only from this repo's GitHub Releases. The repository must be
  **public** (unauthenticated API); the app never embeds a GitHub token. Before
  install or portable swap, the app checks `SHA256SUMS.txt` against the
  downloaded file. Until binaries are Authenticode-signed, Windows SmartScreen
  may warn on first run; compare the published SHA-256 before trusting a
  download.
- Troubleshooting: set `CLIP_SANITIZER_DEBUG=1` before start to log hotkey timing
  to `%APPDATA%\app.clipsanitizer\debug.log` (clipboard contents are never logged).
- Admin windows: a normal app cannot send Ctrl+C to elevated programs. Copy first,
  then use the hotkey, or run Clip Sanitizer as administrator.

## Features

- Global hotkey sanitize (selection or clipboard fallback)
- Standard and Strict sanitizing modes
- System tray with pause, sanitize-now, and settings entry points
- In-app sanitize window with pattern toggles and highlighted output
- Shared Log Sanitizer pattern / config format
- Verified GitHub Releases updates (`ClipSanitizer-Setup.exe`,
  `ClipSanitizer-portable.zip`, `SHA256SUMS.txt`)
- Portable release exe; optional NSIS installer via Tauri

## Tech Stack

- Rust 2021 (Cargo workspace)
- Tauri 2 (tray, global shortcut, autostart, single-instance)
- fancy-regex, arboard, windows-sys, ed25519-dalek (Enterprise policy signatures)
- Plain HTML / CSS / JS UI (`ui/`)

## Project layout

```text
crates/clipsan-core/     shared library used by both editions
  src/engine.rs          sanitizing engine + regression tests (port of log_sanitizer.py)
  src/policy.rs          Enterprise policy schema, validation, precedence, rollback checks
  src/signing.rs         Ed25519 signed-policy envelope and key files
  src/trust.rs           machine trust store (HKLM) and policy location
  tests/enterprise.rs    policy lifecycle / signature / precedence tests
  testdata/              synthetic production .env fixture
crates/clipsan-policy/   admin CLI: keygen, validate, sign, verify, inspect, test
src-tauri/               the app (Personal by default, `--features enterprise` for Enterprise)
  src/main.rs            tray, hotkey flow, settings, UI commands (edition-aware)
  src/managed.rs         Enterprise: policy lifecycle, managed settings, change watcher
  src/audit.rs           Enterprise: local audit log + Windows event log
  src/update.rs          Personal: GitHub Releases check / verify / install
  src/win.rs             Win32 helpers (keys, clipboard, notification)
  tauri.conf.json        Personal bundle settings
  tauri.enterprise.conf.json, wix/enterprise.wxs   Enterprise MSI settings
ui/                      window + notification (HTML/CSS/JS, no build step, shared by both editions)
policies/                Enterprise JSON Schema, example and invalid policies
deploy/                  Enterprise deployment / detection scripts and installer test
docs/enterprise/         administrator documentation
build.ps1                builds all release assets into dist/
```

## License

MIT - see the `LICENSE` file for details.

## Credits

Pattern format and behavior inspired by
[Log Sanitizer](https://github.com/MoshikoKar/LogSanitizer).
