# Security model, threat assumptions and limitations

## What ClipSanitizer Enterprise guarantees

| Property | How |
|---|---|
| Only organisation-approved rules are enforced | Ed25519-signed policy. The agent verifies the exact signed bytes against keys in HKLM (or keys compiled into an organisation-pinned build) |
| Users cannot weaken the policy through the app | Every Tauri command is authorised in Rust: rule toggles, patterns file, mode, updates, start-at-sign-in and locked preferences are refused (and audited) whatever the UI sends. A hand-edited `preferences.json` cannot override a locked preference |
| Credentials stay protected | Mandatory rules cannot be disabled or excluded, by validation and independently by precedence at runtime |
| Fail closed (managed), safe default (unmanaged) | A computer an administrator provisioned (HKLM enrollment, see [protection-states.md](protection-states.md)) has no engine without a valid, unexpired, compatible policy: hotkey, tray and window all refuse (**Policy Error**). It never falls back to weaker rules after policy deletion, expiry, a signature failure or a rollback. Only a computer that was never provisioned enforces the **built-in baseline** compiled into the binary (default rules, credentials mandatory). No part of a rejected policy is ever applied. If sanitizing fails after the hotkey copied the selection (input over the size limit, a rule that could not finish, the clipboard could not be written, the policy expired in between), the copied **text** is removed rather than left on the clipboard unsanitized, and the notification says so (or warns if removal failed). A copy that produced no text (files, an image) is left alone, and content the user put on the clipboard themselves is never cleared: when nothing was selected, or for the tray and window actions. Nothing is ever shown or copied as "sanitized" unless the backend produced it |
| Users cannot swap the policy file | The agent refuses a policy whose file, folder or parent folder this user could write, replace, rename or re-permission (checked with Windows `AccessCheck` against the user's own token, so ownership of a folder the user pre-created counts), or that is a junction / symbolic link. The deployment script never adopts such a folder: it moves it aside and recreates it owned by Administrators. Its own logs go to admin-only `C:\Windows\Logs\ClipSanitizer` |
| Mandatory rules are always present | A policy cannot make a machine-dependent rule (`Username`, `Hostname`, `CompanyDomain`) or, in standard mode, a strict-only rule mandatory; a mandatory rule missing at load time fails the load instead of being skipped |
| No silent downgrade of rules | Rollback protection (per-user high-water mark + optional machine floor); same-revision-different-content refused |
| No partial results | A rule that hits its backtracking limit fails the whole sanitization in Enterprise |
| No data leaves the machine | No network code in Enterprise: no updater, no telemetry. Clipboard text, sanitized text and policy rule expressions are never logged |
| Sanitized output stays out of clipboard history | The result is written with the Windows "exclude from history / cloud clipboard" formats |

## Trust assumptions

- **Local administrators are trusted.** They can replace binaries, edit HKLM trust keys, change the
  policy folder ACL, kill processes or uninstall. No user-mode application can prevent this, and
  ClipSanitizer does not try to: no drivers, no stealth, no hooks, no anti-debugging.
- **Standard users are not trusted** to change the policy:
  - the policy folder `C:\ProgramData\ClipSanitizer\Enterprise` is readable but not writable by Users
    (ACL set with SIDs by the MSI and the deployment script);
  - trust keys, the policy path override, the revision floor and `RequiredPolicyId` are in
    `HKLM\SOFTWARE\Policies\...` (admin-only);
  - the policy location is resolved with the Windows known-folder API, not `%ProgramData%`, so a user
    cannot redirect it with environment variables;
  - even if a user could write a file somewhere, it must carry a valid signature from a trusted key.
- **The signing private key is secret.** Anyone holding it can author policies that endpoints accept.

## Limitations (be explicit with stakeholders)

- A standard user can still **quit** the tray app or not use it. ClipSanitizer is a tool that helps
  people avoid leaking data. It is not a data-loss-prevention control that forces sanitization of every
  copy. Pair it with DLP if you need enforcement.
- The **original copy** made by the hotkey (Ctrl+C in the source app) is an ordinary clipboard write. If
  Windows **clipboard history** (Win+V) or **cloud clipboard** is enabled, Windows may retain that
  original. Disable them via Group Policy: *Computer Configuration > Administrative Templates > System >
  OS Policies > Allow Clipboard History = Disabled* and *Allow Clipboard synchronization across devices =
  Disabled*.
- Applications running **elevated** cannot receive simulated Ctrl+C from a non-elevated app (Windows UIPI).
  Users copy first and then use the hotkey.
- Detection is pattern-based. Novel secret formats that no rule covers are not detected. Add include
  rules for your organisation's token formats.
- Rollback protection cannot stop a local administrator who controls both the floor and the files.
- The tool sanitizes text it is given. It does not scan files, screenshots or other clipboard formats.
- **The policy is not confidential on endpoints.** Users can read the policy file. It is signed, not
  encrypted. Its rules, including literal include values such as a project code name, can be read by
  anyone on the machine. Prefer patterns over listing confidential values verbatim, and never put
  credentials in a policy. The app itself does not show rule expressions in its UI or write them to
  logs.

## Recommended organisational controls

| Goal | Control |
|---|---|
| Prevent tampering with the binary | Windows Defender Application Control / AppLocker allowing only the signed MSI's files |
| Prevent users from uninstalling | Standard (non-admin) user accounts; LAPS for local admin passwords |
| Detect policy problems fleet-wide | Collect Application log source `ClipSanitizer Enterprise` (events 120-160) in your SIEM; run `-Action Status` as a compliance check |
| Avoid retention of originals | Disable clipboard history and cloud clipboard by GPO / Intune |
| Protect the signing key | Offline workstation or HSM-backed vault; two-person review of policy changes |

## Audit events

Written to `%LOCALAPPDATA%\app.clipsanitizer.enterprise\logs\audit.log` (rotates at 256 KiB, keeping one
previous file) and to the Application event log (source `ClipSanitizer Enterprise`):

| Id | Level | Event |
|---|---|---|
| 100 | Info | Application started (version) |
| 101 | Info | Application version changed |
| 110 / 111 | Info | Policy loaded / policy updated (id, name, revision, key id) |
| 112 | Warning | Policy update rejected, previous policy still active |
| 120 | Warning | Policy file missing (normal before the first policy is deployed) |
| 121 | Error | Invalid signature / untrusted key / no trusted keys |
| 122 | Error | Policy validation failed (codes and paths only) |
| 123 | Error | Policy revision rejected (rollback) |
| 124 | Error | Unsupported schema version |
| 125 | Error | Policy not yet valid / expired / requires a newer agent |
| 126 | Error | Active policy expired while running |
| 127 | Warning | Never-provisioned computer without a policy: built-in protection enforced |
| 128 | Error | Managed computer without a valid policy: sanitizing disabled (fail closed) |
| 130 | Error | Sanitization engine initialisation failed |
| 140 | Warning | Configuration conflict (bad trust key entry, watcher unavailable, Personal running, policy warnings) |
| 150 | Warning | Blocked attempt to change a managed setting |
| 160 | Warning | Sanitize refused: text larger than the size limit, or Policy Error (logged once per state change) |

Events contain versions, policy names, revisions, key ids and error categories. They **never** contain
clipboard text, sanitized text, credentials or policy rule expressions.
