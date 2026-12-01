# Installation, upgrade and removal

## Requirements

- Windows 10 1809+ or Windows 11, x64.
- Microsoft Edge **WebView2 Runtime** (part of Windows 11; usually present on Windows 10). The MSI does
  **not** download it, because installs must work offline. Deploy the WebView2 Evergreen Standalone
  Installer first if needed. `Deploy-ClipSanitizerEnterprise.ps1` warns when it is missing.
- Installation requires administrator or SYSTEM rights. The app itself runs as the signed-in user.

## What the MSI does

| Item | Value |
|---|---|
| Product name | `ClipSanitizer Enterprise` |
| Install scope | per-machine (`ALLUSERS=1`) |
| Install folder | `C:\Program Files\ClipSanitizer Enterprise\` (`ClipSanitizerEnterprise.exe`, `clipsan-policy.exe`) |
| UpgradeCode | `{3E0FDAC5-EE62-4B4B-871D-D2A03A2E1E4A}` (fixed for all Enterprise versions) |
| Upgrades | Major upgrade. The previous version is removed in the same transaction. Same-version reinstall is allowed; **downgrades are blocked** |
| Machine registration | `HKLM\SOFTWARE\ClipSanitizer\Enterprise` -> `InstallDir`, `Version`, `ExePath`, `DataDir` |
| Start at sign-in | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\ClipSanitizer Enterprise` = `"...\ClipSanitizerEnterprise.exe" --background` (omitted with `AUTOSTART=0`) |
| Policy folder | `C:\ProgramData\ClipSanitizer\Enterprise\`, ACL reset to SYSTEM + Administrators: Full, Users: Read and execute, no inheritance |
| Event log source | `ClipSanitizer Enterprise` in the Application log |

The MSI never creates, replaces or deletes the **policy file** or the **trusted keys**. That is why
upgrades and repairs always keep them. They are provisioned separately (see below), and removed only when
you ask for it.

### MSI public properties

| Property | Default | Meaning |
|---|---|---|
| `AUTOSTART` | `1` | `0` = do not register the all-users sign-in entry |
| `MSIRESTARTMANAGERCONTROL` | (Windows default) | Set `Disable` for silent upgrades so Restart Manager never closes user sessions' apps; files in use are then replaced at restart (exit 3010) |

## Silent commands

### Plain msiexec

```powershell
# Install or upgrade (no UI, no reboot, verbose log)
msiexec.exe /i "ClipSanitizer-Enterprise-x64.msi" /qn /norestart MSIRESTARTMANAGERCONTROL=Disable /l*v "$env:windir\Logs\ClipSanitizer-install.log"

# Install without the all-users sign-in entry
msiexec.exe /i "ClipSanitizer-Enterprise-x64.msi" /qn /norestart AUTOSTART=0

# Uninstall by upgrade code (version-independent)
$wi = New-Object -ComObject WindowsInstaller.Installer
$code = @($wi.GetType().InvokeMember("RelatedProducts", "GetProperty", $null, $wi, @("{3E0FDAC5-EE62-4B4B-871D-D2A03A2E1E4A}")))[0]
msiexec.exe /x $code /qn /norestart
```

### Deployment script (recommended)

`deploy\Deploy-ClipSanitizerEnterprise.ps1` (in the admin kit) wraps msiexec and also provisions trust
and policy. It is idempotent, Windows PowerShell 5.1 compatible, and safe to run as SYSTEM.

```powershell
$S = ".\deploy\Deploy-ClipSanitizerEnterprise.ps1"

# Install / upgrade + trust + policy
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Action Install `
    -MsiPath .\ClipSanitizer-Enterprise-x64.msi -ExpectedMsiSha256 <sha256 from SHA256SUMS.txt> `
    -PublicKeyFile .\3f9a0c1d2e3b4a59.public.json -ExpectedFingerprint <64-hex fingerprint> `
    -PolicyFile .\contoso-policy.signed.json -SetRevisionFloor -RestartRunning

# Policy only (no reinstall)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Action SetPolicy -PolicyFile .\contoso-policy.signed.json -SetRevisionFloor

# Uninstall, keeping policy and trust (e.g. before a reinstall)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Action Uninstall

# Uninstall and remove everything (policy folder, trusted keys, revision floor)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Action Uninstall -RemovePolicy -RemoveTrust

# Report state as JSON; exit 0 only if installed and the policy verifies
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Action Status
```

| Parameter | Used with | Meaning |
|---|---|---|
| `-MsiPath` | Install | Path of `ClipSanitizer-Enterprise-x64.msi` |
| `-ExpectedMsiSha256` | Install | Refuse to install a file with another hash (exit 10) |
| `-NoAutostart` | Install | Passes `AUTOSTART=0` |
| `-RestartRunning` | Install | Before an upgrade, ask running instances to exit (`--shutdown` in each session). Afterwards, start the new version in every signed-in session |
| `-PublicKeyFile`, `-ExpectedFingerprint` | Install, SetTrust | Trust a signing key. The fingerprint must match (exit 20 otherwise) |
| `-RemoveKeyId`, `-RemoveOtherKeys` | SetTrust | Retire keys during rotation |
| `-RequiredPolicyId` | Install, SetTrust | Pin the machine to one `policy_id` |
| `-PolicyFile` | Install, SetPolicy | Signed policy to verify and activate |
| `-SetRevisionFloor` | Install, SetPolicy | Also write `MinimumPolicyRevision` / `MinimumPolicyEpoch` to HKLM |
| `-RemovePolicy`, `-RemoveTrust` | Uninstall | Also delete the policy folder / `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise` |
| `-LogDir` | all | Default `C:\Windows\Logs\ClipSanitizer` (script log + msiexec logs; admin-only, unlike `C:\Windows\Temp`, where users can pre-create folders). Not elevated: console output only |

### Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Success, or nothing to do | - |
| 3010 | Success; files in use are replaced at the next restart | Treat as success; reboot when convenient |
| 1618 | Another installation is running | Retry later (most RMMs do this automatically) |
| 1 | Unexpected error | See the script log |
| 2 | Invalid arguments / file not found | Fix the command |
| 5 | Not elevated | Run as Administrator / SYSTEM |
| 10 | MSI hash mismatch | Re-download; check `SHA256SUMS.txt` |
| 11 | msiexec failed | See the `msiexec-*.log` in `-LogDir` |
| 12 | A newer version is installed | Downgrades are refused by design |
| 20 | Wrong key fingerprint / invalid key file | Verify the key out of band |
| 30 | Policy rejected (signature, schema, revision, expiry) | See the message, or run `clipsan-policy verify` |
| 31 | Policy could not be written | Check disk and permissions |
| 40 | Not installed | Install first |

## Provisioning trust and policy

Two pieces of machine configuration sit outside the MSI:

1. **Trusted public key(s):** `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys`. Each
   value name is the key id, and its data is the base64 public key. See
   [signing-and-keys.md](signing-and-keys.md).
2. **Signed policy:** `C:\ProgramData\ClipSanitizer\Enterprise\policy.json`.

Optional HKLM values under `SOFTWARE\Policies\ClipSanitizer\Enterprise`:

| Value | Type | Meaning |
|---|---|---|
| `PolicyPath` | REG_SZ | Alternative policy location (for example a read-only share). Only admins can set it |
| `MinimumPolicyRevision` / `MinimumPolicyEpoch` | REG_QWORD / REG_DWORD | Machine-wide rollback floor |
| `RequiredPolicyId` | REG_SZ | Refuse any policy whose `policy_id` differs, even when validly signed |

Any user can read these values, but only administrators can change them.

## Multi-user behaviour

- The MSI is per-machine. The HKLM `Run` entry starts **one instance per signed-in user session**: on a
  shared PC, in each RDP session, and after fast user switching. Each instance only touches its own
  session's clipboard and hotkey.
- A second start in the **same session** is forwarded to the running instance (single-instance), so a
  user never gets two tray icons.
- Installing before anyone has signed in is fine. The app starts at each user's next sign-in.
- Nothing runs in Session 0 and there is no service. A user who quits the tray app can start it again
  from the Start menu. It starts again automatically at the next sign-in.
- Per-user state, such as the rollback high-water mark, the audit log and harmless preferences, lives in
  `%LOCALAPPDATA%\app.clipsanitizer.enterprise\` and `%APPDATA%\app.clipsanitizer.enterprise\`.

## Upgrades: when the new version becomes active

Enterprise never updates itself. The app contains no update code. IT deploys a newer MSI:

1. **No user signed in** (GPO computer assignment at boot, maintenance window): files are replaced
   immediately, and the new version starts at the next sign-in.
2. **Users signed in, with `-RestartRunning`:** the script asks each running instance to exit (`--shutdown`,
   a clean exit with nothing to save), upgrades, and then starts the new version in every signed-in
   session. The new version is active within seconds.
3. **Users signed in, without `-RestartRunning` (or plain msiexec with `MSIRESTARTMANAGERCONTROL=Disable`):**
   running instances keep running the old version. Windows replaces the locked files at the next
   restart and msiexec returns **3010**. The new version is active after the restart. No user process is
   killed.

The window shows the running version (`v0.x.y`, plus the build commit in **Details**). When a newer version
has been installed but this instance still runs the old one, the status bar says so (*"Version x.y.z has
been installed ... becomes active when you sign out"*), so neither users nor helpdesk are left guessing. The audit log records `VersionChanged` when a user's instance first starts with a new version.

## Upgrading from 0.3.0 to 0.3.1

0.3.1 is a normal major upgrade with the same UpgradeCode: run the new MSI, or the new
`Install.cmd` / `-Action Install`, **over** 0.3.0. Do not uninstall first. CI installs the real 0.3.0
MSI (built from its release commit), provisions trust and a policy, upgrades in place, and checks:

- exactly one product is registered, and the registry, executable and `-Action Status` report 0.3.1;
- `policy.json`, the trusted keys, the revision floor and the required policy ID are unchanged, and the
  existing 0.3.0 policy stays valid;
- the upgraded agent recognises the 0.3.0 deployment as **managed** (through its trusted keys), so it
  fails closed rather than falling back to the built-in rules;
- a 0.3.1 policy with a `support` section then activates, and a downgrade back to 0.3.0 is refused.

Policies that use the new `support` section need agent 0.3.1: upgrade the agents first (or together, as
a Policy Studio `Install.cmd` does), then deploy such a policy. A 0.3.0 agent refuses it, and if that
computer is managed it shows Policy Error.

## Moving from Personal

- Enterprise and Personal have different product identities, folders and settings, so installing
  Enterprise never touches a Personal installation. The script does not silently uninstall it.
  `-Action Install` logs a warning for each per-user Personal install it finds, and `-Action Status`
  lists them under `personal_installs` (user, path, version), so you can plan clean-up.
- After Enterprise is installed, Personal shows *"ClipSanitizer Enterprise is installed..."* at its next
  start and exits. Duplicate hotkeys and tray icons are therefore not possible after a sign-out or
  restart. If Personal is still running when Enterprise starts, Enterprise warns the user and records an
  audit event.
- Personal settings, disabled rules and custom pattern files are **not** imported. Organisation rules
  come only from the signed policy. To keep useful custom patterns, convert them into `include_rules`
  (see [rules-and-precedence.md](rules-and-precedence.md#converting-personal-pattern-files)).
- Optional user-context clean-up of a per-user Personal install:
  `& "$env:LOCALAPPDATA\Clip Sanitizer\uninstall.exe" /S`
