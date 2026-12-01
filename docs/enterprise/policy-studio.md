# Policy Studio

The Policy Studio is the easy way to create and update the organisation policy. It ships with the
Enterprise agent but is an **administrative tool**: it is off on every computer until an administrator
enables it on the IT workstation, and even then only local Administrators can use it. The computer where
you prepare the policy is also your first test machine.

## The workflow

1. **Install the agent on your own computer.** Run `ClipSanitizer-Enterprise-x64.msi`. Without a
   policy, a computer that was never provisioned is already protected by the built-in rules
   ([protection-states.md](protection-states.md)).
2. **Enable the Studio on this computer only**, in an elevated PowerShell in the AdminKit folder:
   `.\deploy\Deploy-ClipSanitizerEnterprise.ps1 -Action EnableStudio`. This sets
   `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise\PolicyStudio = 1`. Never deploy this setting to
   endpoints. `-Action DisableStudio` turns it off again.
3. **Open the Studio**, as a local administrator, in either of two ways:
   - Tray icon > open the window > **Details** > **Policy Studio**. The button appears only for
     authorised users.
   - From the command line:

   ```powershell
   # PowerShell
   & "C:\Program Files\ClipSanitizer Enterprise\ClipSanitizerEnterprise.exe" --studio
   ```

   ```bat
   rem cmd.exe, or Win+R
   "C:\Program Files\ClipSanitizer Enterprise\ClipSanitizerEnterprise.exe" --studio
   ```

   If the agent is already running, the command opens the Studio in it. Otherwise it starts the agent
   and opens the Studio. On a computer where the Studio is not enabled, or for a user who is not a local
   administrator, you only get a notification explaining why.
4. **Fill in the seven sections.** Every change is saved as a draft on this computer and checked
   immediately. Problems appear in the **Check** panel.

   | Section | What you decide |
   |---|---|
   | 1 Organization | Organization name and the policy name users see. The policy ID is derived from the organization name at the first build and then stays fixed |
   | 2 IT support contact | Team, e-mail, phone, portal, a short message. Users see it in the agent and in every warning |
   | 3 Built-in protection | Standard or Strict mode; untick built-in rules you do not want. Credential rules are always on |
   | 4 Always hide | Your own values: words or phrases (project names), domains, setting values (`employee_id=...`), JSON / XML fields, or a regular expression. Optional label and replacement text, or a pseudonym (the same value always becomes the same token) |
   | 5 Never hide | Exceptions, such as public product names or build numbers. Exceptions can never preserve passwords, keys or other credentials |
   | 6 User options | A table with one row per option (hotkey, paste over the selection, notification). **Default for everyone** sets the value; tick **Users may change it** to let each user override that one option in their own Settings. Below it, the settings that are fixed for everyone: tray pause, clipboard fallback and maximum text size |
   | 7 Validity | Optional expiry date and minimum agent version |

5. **Test.** Paste real-looking sample text, such as a config file, a log or an e-mail, into **Test** and
   see exactly what users would get. Nothing is saved or sent anywhere.
6. **Publish.**
   - **Signing key: Create key** (once). The private key is stored only in your Windows profile, encrypted
     with Windows Data Protection (DPAPI). Then click **Back up...** right away, and keep the file in a
     password manager or on offline media. Computers trust only this key, so without it you cannot
     publish updates. Anyone with the backup file can sign policies.
   - **Installer: Choose MSI...** The Studio checks that it is the ClipSanitizer Enterprise installer
     **and that its version is at least the Studio's own version** (and at least the policy's
     `min_agent_version`). A stale MSI would install agents that refuse the policy, so building is
     blocked until a compatible MSI is chosen. The Studio also looks for a compatible MSI on its own in
     Downloads, Desktop or Documents. A policy with an IT contact gets `min_agent_version` 0.3.1
     automatically.
   - **Code signing** (networks whose GPO enforces `AllSigned`): **Choose certificate...** picks your
     code-signing certificate, and the package's PowerShell scripts are then signed
     ([code-signing.md](code-signing.md)).
   - **Build deployment package.** The revision goes up automatically. The signed policy is loaded once
     exactly as an agent would load it before anything is written. The folder appears under
     *Documents\ClipSanitizer Deployment* (or the folder you chose), for example
     `ClipSanitizer-contoso-ltd-policy-rev1`.
7. **Install on this computer...** runs the package's `Install.cmd` elevated (Windows asks for
   consent). Your agent switches to the new policy within seconds. From now on your computer is
   *managed*: if its policy ever becomes invalid, it stops sanitizing rather than falling back.
8. **Deploy the folder.** Use Intune, Configuration Manager, GPO, an RMM tool or a manual run. The
   install command is always `Install.cmd`, and `README.txt` in the folder gives the exact settings for
   each tool.

## The deployment package

```text
ClipSanitizer-mind-policy-rev2\
    ClipSanitizer-mind-policy-rev2.msi   <- the only file most deployments need
    README.txt                           <- step-by-step guide for the help desk
    Advanced\                            <- optional scripts and raw files
```

| File | Purpose |
|---|---|
| `<package>.msi` | **The organisation MSI.** It installs or upgrades the agent and, as part of the same installation, trusts your key, activates the signed policy, records the IT contact and marks the computer as managed. Deploy it like any MSI (GPO Software installation, Intune line-of-business app, Configuration Manager, double-click, `msiexec /i ... /qn`). It needs no PowerShell, so a GPO that enforces `AllSigned` does not matter. Newer packages upgrade older ones in place, and older ones are refused |
| `README.txt` | Organization, policy, revision, and the install / update / check steps for each tool |
| `Advanced\Install.cmd`, `Update-Policy.cmd`, `Uninstall.cmd` | Scripted install, policy-only update, complete removal (policy and trust too) |
| `Advanced\Deploy-ClipSanitizerEnterprise.ps1` | The script behind the `.cmd` files (`-Action Status` for a health check) |
| `Advanced\Detect-ClipSanitizerEnterprise.ps1` | Detection script for Intune / Configuration Manager |
| `Advanced\Vicarius-Install.ps1` | vScript for a zipped copy of the folder (where Vicarius cannot deploy an MSI directly) |
| `Advanced\policy.json`, `signing-key.public.json` | The signed policy and the public key, the same ones embedded in the `.msi` |

How the organisation MSI applies the policy: the Studio embeds the signed policy and the public key in
the MSI. During installation, a SYSTEM step runs the installed `clipsan-policy.exe provision`. It checks
that the embedded data is exactly what the installation started with, verifies the signature, the
revision (no rollback) and the policy ID, and only then writes the trust key, the enrollment marker, the
revision floor, the IT contact and the policy file. If anything is wrong, the installation fails and
rolls back. The embedded data is hidden from installation logs.

The private key is never written to the package.

## Updating the policy

Open the Studio on the computer that holds the key, change the draft, and build again. Then deploy the
new folder's `Install.cmd` or `Update-Policy.cmd` the same way as before. Running agents pick up the new
policy within seconds, with no restart or reinstall. Agents refuse a lower revision than one they already
accepted. The Studio always builds above both the last revision it built and the revision floor of the
computer it runs on.

To continue from a policy that was built elsewhere (for example with the command-line tool), use
**Open existing policy...** and pick the deployed `policy.json` or an unsigned draft. The next build
re-signs it with your key. If that key is not the one the computers trust, deploy the new package's
`Install.cmd` (it provisions the new key) rather than `Update-Policy.cmd`.

## Moving the Studio to another computer

On the new computer: install the agent, open the Studio, and click **Import backup...** to load your key
backup. The draft lives in `%LOCALAPPDATA%\app.clipsanitizer.enterprise\studio\draft.json`. Copy it
over, or use **Open existing policy...** on the last deployed `policy.json`.

## Security notes

**Access control (enforced in the agent, not just hidden in the UI).** Every Studio operation, whether it
comes through the window, an IPC call or `--studio`, is checked in Rust before it runs:

1. It must come from the Policy Studio window. The end-user window and the notification window cannot
   call it.
2. The computer must have `PolicyStudio = 1` under `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise`.
   Only administrators can write it.
3. The user must be a member of the local Administrators group (elevated or not).

The checks are re-evaluated on every call, so `-Action DisableStudio` takes effect immediately. On an
ordinary endpoint, `--studio` only shows "The Policy Studio is not enabled on this computer". Even an
authorised user gains nothing on other computers: they trust only the keys an administrator provisioned,
and activating a policy needs administrator rights there.

**Signing key storage.**

- The key is created on the IT workstation and stored as `signing-key.dpapi` in
  `%LOCALAPPDATA%\app.clipsanitizer.enterprise\studio\`. It is encrypted with Windows DPAPI
  (CurrentUser scope, with application-specific entropy). The folder gets a protected ACL that admits
  only your account and SYSTEM, and the Studio refuses to use the folder if it is a link.
- **What DPAPI protects:** the stored key against other Windows users, other computers, offline copies
  of the disk or profile, and backups of the file.
- **What DPAPI does not protect:** any program running **as your Windows account** can ask DPAPI to
  decrypt the key, or simply drive the Studio, and sign policies. Malware in your session, a malicious
  browser extension with native access, or a script you run is therefore as powerful as you. Use a
  dedicated, well-maintained administrator workstation and account for the Studio. Do not browse or read
  e-mail with that account, and keep the key backup offline. For the highest assurance, sign on an
  offline machine with `clipsan-policy sign` ([signing-and-keys.md](signing-and-keys.md)).
- The key is never embedded in the agent, the MSI or a deployment package. Packages contain only the
  public key, and a unit test checks every built package for private key material. **Back up...** is
  the only export, and that file is plain text: keep it in a password manager or on offline media.
- If you suspect the key was used by someone else, rotate it: create a new key, deploy the new package's
  `Install.cmd` everywhere, then remove the old key with `-Action SetTrust -RemoveKeyId <old id>`.

**Other.** The Studio has no network access and sends nothing anywhere.
- For automation and CI, the command-line tool (`clipsan-policy.exe`) and the deploy script remain
  available. See [signing-and-keys.md](signing-and-keys.md).
