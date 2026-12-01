# Multi-user, RDP and Fast User Switching test (manual)

Not automatable on a CI runner: it needs two interactive sessions at once. Run it on a disposable
Windows 10/11 Pro or Server VM with Remote Desktop enabled, before a production release.

## Setup (elevated PowerShell on the VM)

```powershell
# Two standard (non-admin) users
$pw = Read-Host -AsSecureString "Password for the test users"
New-LocalUser csuser1 -Password $pw; New-LocalUser csuser2 -Password $pw
Add-LocalGroupMember -Group "Users" -Member csuser1, csuser2
Add-LocalGroupMember -Group "Remote Desktop Users" -Member csuser1, csuser2
# Enterprise with a test key and policy (see installation.md)
.\Deploy-ClipSanitizerEnterprise.ps1 -Action Install -MsiPath .\ClipSanitizer-Enterprise-x64.msi `
    -PublicKeyFile .\<id>.public.json -ExpectedFingerprint <fp> -PolicyFile .\policy.signed.json
```

Use a policy with a distinctive hotkey and an include rule (for example `policies/examples/employee-ids.json`).
In each session, test with a Notepad line such as `password=Hunter2xQ9 badge EMP-004211`.

## Cases

| # | Steps | Expected |
|---|---|---|
| 1 | Sign in csuser1 at the console | One `ClipSanitizerEnterprise.exe` in session 1 (HKLM Run); status *Sanitizer operational*; hotkey sanitizes |
| 2 | Fast User Switching: Start > switch user > csuser2 | A second instance in csuser2's session; csuser1's keeps running. Hotkey in csuser2 sanitizes; it does **not** trigger csuser1's instance |
| 3 | Switch back to csuser1 | csuser1's hotkey still works (re-registered or never lost); clipboards are separate per session |
| 4 | RDP as csuser2 while csuser1 is at the console | Instance in the RDP session; hotkey works over RDP (`mstsc` with "Apply Windows key combinations: On this computer" off and on) |
| 5 | Copy from a slow RDP source (large Excel range in the remote session) | Sanitized within the 2 s wait; no unsanitized text left on the clipboard |
| 6 | Admin runs `-Action SetPolicy` with a new revision while both users are signed in | Both instances show the new revision within ~1 s (*Organization policy updated*) |
| 7 | Admin runs `-Action Install -MsiPath <next version> -RestartRunning` | Both instances shut down gracefully and are restarted in each session (scheduled task with the Users group); after 2 minutes both are still running at normal priority (`Get-Process ClipSanitizerEnterprise | Select Id, SessionId, PriorityClass`) |
| 8 | csuser2 signs out | Only csuser2's instance exits; csuser1 unaffected |
| 9 | csuser1: `Remove-Item $env:LOCALAPPDATA\app.clipsanitizer.enterprise -Recurse` then sign out / in | Starts normally; rollback high-water mark recreated; machine floor still enforced |
| 10 | csuser1 tries to write `C:\ProgramData\ClipSanitizer\Enterprise\policy.json` | Access denied |
| 11 | Every session: `Get-Content $env:LOCALAPPDATA\app.clipsanitizer.enterprise\logs\audit.log` | No clipboard contents, per-user events only |

Record per case: PASS / FAIL, Windows build, session ids (`query user`), and the audit log lines.
