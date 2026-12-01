# Troubleshooting

## What the user sees

The window's status bar (Enterprise only) separates the states that matter:

| Shown | Meaning |
|---|---|
| **Organization policy active** (green) + policy name, revision, mode | Policy verified and enforced |
| **Policy valid · update rejected** (amber) | A new policy file was rejected; the previous valid one is still enforced |
| **Built-in protection** (neutral) "No organization policy installed" | Never-provisioned computer (bare MSI install): the default rules apply. Deploy a policy package to manage it |
| **Built-in protection** (amber) + reason | Never-provisioned computer with a policy file it cannot use (for example, the file was copied without `Install.cmd`, so no key is trusted): the default rules apply |
| **Sanitizing disabled** (red) + reason + IT contact | **Policy Error**: a managed computer without a valid policy (missing, expired, tampered, untrusted key, rollback). Nothing is sanitized until a valid policy is deployed. See [protection-states.md](protection-states.md) |
| *Policy Studio is not enabled on this computer* | Expected on endpoints. On the IT workstation: `Deploy-ClipSanitizerEnterprise.ps1 -Action EnableStudio` (elevated) |
| *available only to members of the local Administrators group* | The Studio is for administrators; sign in with an administrator account |
| Studio: *installer ... older than this Policy Studio* | Choose the MSI of the same (or a newer) version as the agent running the Studio |
| Header: *Hotkey not registered* | Another app owns the key combination; the window still works |
| Warning: *ClipSanitizer Personal is also running* | Quit Personal from its tray icon |
| Notice: *Version x.y.z has been installed ... becomes active when you sign out* | An MSI upgrade replaced the files while this instance kept running (msiexec exit 3010). Sign out / restart, or run `-Action Restart` |

**Details** lists: edition, application version and build (source commit), policy validation status, sanitizing on/off, hotkey,
policy name / id / revision / epoch, mode, expiry, last successful load, last check, signing key id,
trusted key ids, policy file path and audit log path. None of these are secret.

A running tray icon alone does not mean sanitizing works. Check the status bar or the tray menu line
*Policy: ...*.

## Admin checks

```powershell
$T = "C:\Program Files\ClipSanitizer Enterprise\clipsan-policy.exe"
& $T machine-status                                                          # keys, path, floor, required id
& $T verify C:\ProgramData\ClipSanitizer\Enterprise\policy.json --machine    # exactly the agent's checks
& $T inspect C:\ProgramData\ClipSanitizer\Enterprise\policy.json             # metadata (unverified)
.\Deploy-ClipSanitizerEnterprise.ps1 -Action Status                           # everything, as JSON
Get-WinEvent -FilterHashtable @{ LogName = "Application"; ProviderName = "ClipSanitizer Enterprise" } -MaxEvents 20
Get-Content "$env:LOCALAPPDATA\app.clipsanitizer.enterprise\logs\audit.log" -Tail 30    # in the user's session
```

## Messages and fixes

| Message (status bar / verify / audit) | Cause | Fix |
|---|---|---|
| `No organization policy at C:\ProgramData\...\policy.json` (event 120) | Not deployed | `-Action SetPolicy` |
| `no trusted policy signing keys are provisioned on this machine` (121) | HKLM `TrustedKeys` empty | `-Action SetTrust` |
| `policy is signed by key X, which is not a trusted key on this machine` (121) | Signed with a key not provisioned here (rotation not finished, wrong key) | Provision the key or re-sign |
| `signature verification failed (policy modified or wrong key)` (121) | File edited after signing, or corrupted | Re-deploy the signed file; never edit it |
| `signed policy envelope is malformed` (121) | Unsigned JSON or a damaged file was deployed | Deploy the `.signed.json` output |
| `policy schema_version N is not supported` (124) | Policy written for a newer agent | Upgrade the agent, or use schema 1 |
| `policy does not match schema: unknown field ...` (122) | Typo or unsupported field | `clipsan-policy validate` |
| `policy rules are invalid: E_... at ...` (122) | Validation error | `clipsan-policy validate` on the source |
| `policy expired at ...` (125/126) | `valid_until` passed | Re-sign with a new `valid_until` and a higher revision |
| `policy is not valid before ...` (125) | `valid_from` in the future, or the PC clock is wrong | Check the time sync |
| `policy requires ClipSanitizer X or newer` (125) | `min_agent_version` too high | Upgrade the MSI first |
| `... is older than the already accepted revision ...` (123) | Older policy deployed | Deploy a higher revision ([recovery](policy-updates-and-recovery.md)) |
| `... below the minimum revision ... set by the administrator` (123) | Machine floor | Higher revision, or lower the floor |
| `policy id 'a' does not match the policy id 'b' required on this machine` | `RequiredPolicyId` set | Deploy the right policy |
| `the policy folder ... can be modified by this user` / `... is a junction or symbolic link` (125) | The policy folder (or `C:\ProgramData\ClipSanitizer`) was created by a standard user before the install, or its permissions were changed; the user could swap the policy, so it is not trusted | `Deploy-ClipSanitizerEnterprise.ps1 -Action SetPolicy -PolicyFile ...` (moves the untrusted folder aside, recreates it owned by Administrators with the protected ACL) |
| `A detection rule could not finish on this text` | Pathological input hit a regex limit | Split the text; review custom regexes |
| `Text is larger than the N KB limit` | `security.max_input_bytes` | Raise the limit in the policy |
| `Settings ...: Managed by your organization` (150) | User tried to change a managed setting | Expected |
| Event 140 `TrustedKeys value 'x' holds key y` | Registry value name is not the key id | Fix the value name |
| Event 140 `Cannot watch ... for policy updates` | Policy folder missing at start-up | Reinstall / repair; Reload policy works meanwhile |

## Installer problems

- Script log: `C:\Windows\Logs\ClipSanitizer\Deploy-ClipSanitizerEnterprise.log`. MSI logs:
  `msiexec-*.log` in the same folder (search for `Return value 3`).
- Exit 3010 after an upgrade: a user session had the app open, so files are replaced at the next restart.
  Use `-RestartRunning` to avoid this.
- Exit 12: a newer version is installed. Downgrades are blocked. Uninstall first if you really need to.
- The window is blank: the WebView2 Runtime is missing.

## Debug trace

Set the environment variable `CLIP_SANITIZER_DEBUG=1` for the user and restart the app. It writes hotkey
timing (no clipboard contents) to `%APPDATA%\app.clipsanitizer.enterprise\debug.log`.
