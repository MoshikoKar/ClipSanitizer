# ClipSanitizer Enterprise - Administrator Guide

ClipSanitizer Enterprise is the organisation-managed edition of ClipSanitizer. Users select text, press a
hotkey, and get a sanitized copy on the clipboard. What gets redacted is decided by a **digitally signed
policy** that IT deploys. Users cannot change it.

| Guide | Covers |
|---|---|
| [policy-studio.md](policy-studio.md) | **Start here.** Build the policy in forms, test it, and create a ready-to-deploy package |
| [code-signing.md](code-signing.md) | Signing the package scripts for networks whose GPO enforces the AllSigned execution policy |
| [protection-states.md](protection-states.md) | Built-in Protection, Managed Protection and Policy Error: when each applies and why managed computers fail closed |
| [installation.md](installation.md) | Requirements, silent install / upgrade / uninstall, MSI properties, exit codes, multi-user behaviour, moving from Personal |
| [deployment-gpo.md](deployment-gpo.md) | Active Directory Group Policy |
| [deployment-vicarius.md](deployment-vicarius.md) | Vicarius vRx / vScript |
| [deployment-intune-sccm-rmm.md](deployment-intune-sccm-rmm.md) | Microsoft Intune, Configuration Manager, generic PowerShell RMM |
| [signing-and-keys.md](signing-and-keys.md) | Signing keys, signing and verifying policies, trust provisioning, key rotation |
| [policy-reference.md](policy-reference.md) | Every field of the policy JSON |
| [rules-and-precedence.md](rules-and-precedence.md) | Include / Exclude rules, mandatory protection, conflict resolution |
| [examples.md](examples.md) | The example policies and their expected results |
| [policy-updates-and-recovery.md](policy-updates-and-recovery.md) | Updating policies, rollback protection, recovery |
| [troubleshooting.md](troubleshooting.md) | Status screen, audit log, event log, common errors |
| [security-model.md](security-model.md) | Threat model, guarantees and limitations |
| [versioning-and-releases.md](versioning-and-releases.md) | Versions, artifacts, release process, building organisation-pinned builds |
| [performance.md](performance.md) | Measured resource use and latency compared with Personal |

## Architecture

```text
                       +------------------------------+
                       |  crates/clipsan-core         |  one sanitizing engine for both editions
                       |  engine.rs   detection rules |
                       |  policy.rs   policy schema,  |
                       |              validation,     |
                       |              precedence      |
                       |  signing.rs  Ed25519         |
                       |  trust.rs    HKLM trust store|
                       +---------------+--------------+
                                       |
           +---------------------------+---------------------------+
           |                           |                           |
+----------v-----------+   +-----------v------------+   +----------v-----------+
| src-tauri (default)  |   | src-tauri --features   |   | crates/clipsan-policy|
| Personal edition     |   |   enterprise           |   | admin CLI            |
| user settings,       |   | Enterprise edition     |   | keygen, validate,    |
| patterns file,       |   | signed policy, locked  |   | sign, verify, test   |
| GitHub updater       |   | settings, no updater   |   | (admin workstation   |
+----------------------+   +------------------------+   |  and endpoints)      |
                                                        +----------------------+
```

- **One engine.** Both editions compile the same `clipsan-core` crate. The Enterprise policy only
  configures it: it sets the mode, switches rules on or off, marks rules mandatory, and adds include
  and exclude rules. There is no second set of patterns. An automated test checks that with the
  default policy, Enterprise produces exactly the Personal output on a 187-line production fixture.
- **Compile-time edition.** Enterprise is built with the Cargo feature `enterprise`. No configuration
  file, registry value or command-line switch can turn an Enterprise build into Personal or the other
  way round. The GitHub updater module is not compiled into Enterprise at all.
- **No services.** Each signed-in user runs the same lightweight tray process as Personal. There is no
  Windows service, local database, web server, telemetry or network access. Policy changes are
  detected with a file-system change notification: the watcher thread sleeps in the kernel until the
  policy folder changes, so it uses no CPU while idle.

## Personal vs Enterprise

| | Personal | Enterprise |
|---|---|---|
| Installer | `ClipSanitizer-Setup.exe` (per-user NSIS), portable zip | `ClipSanitizer-Enterprise-x64.msi` (per-machine) |
| Install location | `%LOCALAPPDATA%\Clip Sanitizer` | `C:\Program Files\ClipSanitizer Enterprise` |
| Executable | `clip-sanitizer.exe` | `ClipSanitizerEnterprise.exe` (+ `clipsan-policy.exe`) |
| App identity / settings folder | `app.clipsanitizer` | `app.clipsanitizer.enterprise` |
| Detection rules | built-ins + user's patterns file | built-ins + signed organisation policy |
| Mode, rule toggles, patterns file | user | policy only |
| Mandatory credential rules | can be switched off | always on, cannot be excluded |
| Hotkey, paste-over-selection, notifications | user | policy default; user only if the policy allows |
| Start at sign-in | per-user choice | all users, set by the MSI (`AUTOSTART=0` to disable) |
| Updates | GitHub Releases (in app) | IT deploys MSI upgrades; no update code in the binary |
| Without a valid policy | n/a | never provisioned: **Built-in Protection** (default rules, credentials mandatory). Managed computer: **Policy Error**, sanitizing disabled (fail closed). See [protection-states.md](protection-states.md) |
| Audit | none | local audit log + Windows Application event log |

Both editions can be installed on the same computer, but only one runs. When Enterprise is installed,
Personal shows a notice and exits at start-up. See [installation.md](installation.md#moving-from-personal).

## Five-minute quick start

Out of the box, the MSI already protects users. A computer that was never provisioned enforces the
built-in rules: the same defaults as Personal, with passwords, keys and tokens always on. The policy adds
your organisation's rules, user options and the IT contact users see. Once a computer is managed, it never
drops back to the built-in rules ([protection-states.md](protection-states.md)).

1. Install `ClipSanitizer-Enterprise-x64.msi` on **your own** (IT) computer.
2. Enable the Policy Studio there, once, in an elevated PowerShell. It is off on every computer by
   default and, even when on, limited to local Administrators:
   `.\Deploy-ClipSanitizerEnterprise.ps1 -Action EnableStudio` (the script is in the AdminKit).
3. Open the Studio: tray icon > open the window > **Details** > **Policy Studio**, or in PowerShell
   `& "C:\Program Files\ClipSanitizer Enterprise\ClipSanitizerEnterprise.exe" --studio`.
4. Fill in the organisation name and IT contact, adjust the rules, try them in **Test**.
5. **Publish**: create the signing key (once, then **Back up**), choose the MSI, **Build deployment
   package**. You get a folder with the MSI, the signed `policy.json` and `Install.cmd`.
6. **Install on this computer** to try it. Then deploy the package's single `.msi` like any MSI: GPO
   Software installation, Intune, Configuration Manager, or double-click. It installs the agent **and**
   the policy, with no scripts and no certificates, even where a GPO enforces `AllSigned`. The folder's
   `README.txt` is a step-by-step guide for the help desk.

Policy updates: change the draft in the Studio, build again (the revision goes up by itself), run the new
folder's `Install.cmd` or `Update-Policy.cmd`. Running agents switch within seconds. See
[policy-studio.md](policy-studio.md).

### Command-line alternative (automation, CI)

All commands run in an elevated Windows PowerShell 5.1 prompt, in the folder that contains the extracted
`ClipSanitizer-Enterprise-AdminKit.zip` and `ClipSanitizer-Enterprise-x64.msi`.

```powershell
# 1. Create a signing key (on an admin workstation; keep the private key offline afterwards)
.\clipsan-policy.exe keygen --out-dir C:\ClipSanitizerKeys --comment "Contoso policy signing 2026"

# 2. Copy and edit a template, then validate and sign it
Copy-Item .\policies\examples\default-enterprise.json .\contoso-policy.json
.\clipsan-policy.exe validate .\contoso-policy.json
.\clipsan-policy.exe sign .\contoso-policy.json --key C:\ClipSanitizerKeys\<keyid>.private.json --out .\contoso-policy.signed.json

# 3. Install, trust the public key and deploy the policy in one step
.\deploy\Deploy-ClipSanitizerEnterprise.ps1 -Action Install -MsiPath .\ClipSanitizer-Enterprise-x64.msi `
    -PublicKeyFile C:\ClipSanitizerKeys\<keyid>.public.json -ExpectedFingerprint <fingerprint printed by keygen> `
    -PolicyFile .\contoso-policy.signed.json -SetRevisionFloor

# 4. Check
.\deploy\Deploy-ClipSanitizerEnterprise.ps1 -Action Status
```

Sign out and back in (or run `-Action Restart`). The tray app starts automatically, and its window shows
**Organization policy active** with the policy name and revision.
