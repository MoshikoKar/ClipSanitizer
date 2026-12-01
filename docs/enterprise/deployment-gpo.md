# Deploying with Active Directory Group Policy

## Simplest: assign the organisation MSI (recommended)

The Policy Studio builds one `.msi` per policy revision (for example
`ClipSanitizer-mind-policy-rev2.msi`). It installs the agent **and** applies the signed policy, the
trusted key and the IT contact. No scripts, no Registry preferences, no certificates. It works where a
GPO enforces the `AllSigned` PowerShell execution policy, because no PowerShell runs at all.

1. Copy the `.msi` to a share that **Domain Computers** can read, for example
   `\\fileserver\software\ClipSanitizer\`.
2. Group Policy Management > right-click the OU with the servers and workstations > **Create a GPO in
   this domain, and Link it here** > name it `ClipSanitizer`.
3. Edit > *Computer Configuration > Policies > Software Settings > Software installation* > right-click
   > **New > Package** > enter the **UNC path** (not a mapped drive) > **Assigned**.
4. Computers install it at their next restart. The agent then shows *Organization policy active*.

**Updates** (new rules or a new agent version): build a new package in the Studio, copy its `.msi` to the
share, add it to the same GPO, and on the new package's **Upgrades** tab add the previous package with
"Package can upgrade over the existing package". Computers upgrade in place at their next restart.

The rest of this page describes the older, script-based method. You only need it if you cannot use the
organisation MSI.

Group Policy needs three separate mechanisms, because GPO software installation cannot run scripts or
pass files:

| Piece | GPO mechanism |
|---|---|
| MSI install / upgrade / removal | Computer Configuration > Policies > Software Settings > **Software installation** |
| Trusted public key (+ optional floor / required id) | Computer Configuration > Preferences > Windows Settings > **Registry** |
| Signed policy file | Computer Configuration > Policies > Windows Settings > **Scripts (Startup)** running the deployment script (recommended), or Preferences > **Files** |

## 1. Prepare a distribution share

```text
\\contoso.example\NETLOGON\ClipSanitizer\           (or any share readable by "Domain Computers")
    ClipSanitizer-Enterprise-x64.msi
    Deploy-ClipSanitizerEnterprise.ps1
    contoso-policy.signed.json
```

Computer accounts must have **Read** access, because software installation and startup scripts run as
SYSTEM. Never put the private signing key on the share.

## 2. Assign the MSI

1. Create a GPO linked to the computers' OU, e.g. *ClipSanitizer Enterprise*.
2. *Computer Configuration > Policies > Software Settings > Software installation > New > Package*.
   Choose the **UNC path** of the MSI, then **Assigned**.
3. Optional: use a transform only if you need `AUTOSTART=0`. Create the transform with Orca, setting the
   `AUTOSTART` property to `0`.
4. **Upgrades:** add the new MSI as a new package. On its *Upgrades* tab, add the previous package and
   choose *Uninstall the existing package, then install the upgrade package* (the MSI's own major upgrade
   also handles this). Computers upgrade at the next boot, before anyone signs in, so no instances are
   running and no restart prompt follows.
5. **Removal:** right-click the package, *All Tasks > Remove > Immediately uninstall*. The policy file
   and trust keys stay. Remove them with the Registry and script steps below if needed.

## 3. Provision the trusted key (Registry preference)

*Computer Configuration > Preferences > Windows Settings > Registry > New > Registry Item*:

| Field | Value |
|---|---|
| Action | Update |
| Hive | HKEY_LOCAL_MACHINE |
| Key path | `SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys` |
| Value name | the key id, e.g. `3f9a0c1d2e3b4a59` |
| Value type | REG_SZ |
| Value data | the base64 public key (`public_key` in `<keyid>.public.json`) |

Check the key id and fingerprint with `clipsan-policy fingerprint <keyid>.public.json` before entering
them. Optional items in `SOFTWARE\Policies\ClipSanitizer\Enterprise`: `MinimumPolicyRevision`
(REG_QWORD), `RequiredPolicyId` (REG_SZ).

**Rotation:** add a second Registry item for the new key. When everything is re-signed, change the old
item's action to **Delete**.

## 4. Deploy the policy (startup script, recommended)

*Computer Configuration > Policies > Windows Settings > Scripts > Startup > PowerShell Scripts*:

- Script: `\\contoso.example\NETLOGON\ClipSanitizer\Deploy-ClipSanitizerEnterprise.ps1`
- Parameters: `-Action SetPolicy -PolicyFile \\contoso.example\NETLOGON\ClipSanitizer\contoso-policy.signed.json -SetRevisionFloor`

The script verifies the policy against the machine's trust store before activating it. It is a no-op
when the policy is unchanged. A new policy is picked up at the next boot. Running agents also notice
the file change immediately.

Alternative: *Preferences > Windows Settings > Files* copying the signed file to
`C:\ProgramData\ClipSanitizer\Enterprise\policy.json`. This works because agents verify the file and
keep the previous policy on any failure, but the copy is not atomic and does not set the revision floor.

## 5. Recommended companion settings

- *System > OS Policies*: **Allow Clipboard History = Disabled**, **Allow Clipboard synchronization across
  devices = Disabled** (see [security-model.md](security-model.md)).
- Collect the Application log source `ClipSanitizer Enterprise` with Windows Event Forwarding.

## Verifying

On a client: `gpresult /h report.html`, then
`powershell -ExecutionPolicy Bypass -File \\...\Deploy-ClipSanitizerEnterprise.ps1 -Action Status`
(exit 0 = installed and policy valid).
