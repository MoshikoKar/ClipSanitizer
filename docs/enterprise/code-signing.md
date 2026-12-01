# Code signing for networks that enforce AllSigned

> **Not needed for the organisation MSI.** The `.msi` the Policy Studio builds installs everything
> without running PowerShell, so `AllSigned` does not affect it. Deploy that MSI by GPO, Intune,
> Configuration Manager or by hand, and skip this page. Code signing is only for the optional scripts in a
> package's `Advanced` folder, or for a Vicarius vScript.

If a Group Policy sets the PowerShell execution policy to **AllSigned**, every PowerShell script file must
be signed by a certificate the computer trusts. `Get-ExecutionPolicy -List` then shows
`MachinePolicy AllSigned`. That includes the deploy script, the detection script and your Vicarius vScript.
Unsigned files fail with:

```text
File C:\...\script.ps1 cannot be loaded. The file ... is not digitally signed.
```

ClipSanitizer does not work around this policy. Sign its scripts with your organisation's code-signing
certificate instead: the Policy Studio does it for every package.

## 1. Get a code-signing certificate (once)

**Recommended: your enterprise CA (AD CS).** Request a certificate from the *Code Signing* template
(Certificates > Personal > Request New Certificate) on the IT computer that runs the Policy Studio.
Domain computers already trust your CA's root, so only step 2b below is needed.

**Without an enterprise CA: a self-signed certificate.** Run these commands in a PowerShell window on
the IT computer. Typed or pasted commands are not script files, so AllSigned allows them.

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=MIND ClipSanitizer Code Signing" `
    -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072 `
    -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(3)
Export-Certificate -Cert $cert -FilePath "$env:USERPROFILE\Desktop\ClipSanitizer-CodeSigning.cer"
$cert.Thumbprint
```

`NonExportable` keeps the private key on this computer, so it cannot be copied. If the computer is
lost, create a new certificate and replace it in the GPO.

## 2. Trust it on every computer (GPO)

In the Group Policy that applies to the target computers (or a new one), go to:
*Computer Configuration > Policies > Windows Settings > Security Settings > Public Key Policies*.

- **a. Trusted Root Certification Authorities:** import the `.cer` file. Only needed for a
  self-signed certificate; an AD CS root is already trusted.
- **b. Trusted Publishers:** import the `.cer` file (for AD CS, the code-signing certificate itself).
  AllSigned runs signed scripts without prompting only for publishers in this store. This matters
  because SYSTEM (Vicarius, Intune) cannot answer a prompt.

Check on an endpoint after `gpupdate /force`:

```powershell
Get-ChildItem Cert:\LocalMachine\TrustedPublisher, Cert:\LocalMachine\Root | Where-Object Subject -like "*ClipSanitizer*"
```

## 3. Select it in the Policy Studio

**Publish > Code signing > Choose certificate...** lists the valid code-signing certificates with a
private key in your store (Current User > Personal). Optionally add a **timestamp server**, for
example your CA's or `http://timestamp.digicert.com`. With a timestamp, signatures stay valid after the
certificate expires. Only a hash of each script is sent to the timestamp server.

From then on, every package the Studio builds has these files signed:
`Deploy-ClipSanitizerEnterprise.ps1`, `Detect-ClipSanitizerEnterprise.ps1` and `Vicarius-Install.ps1`.
The package `README.txt` names the signer. If the certificate is not yet trusted on the IT computer
itself, the build still succeeds and shows a warning. If signing fails, no package is created and no
revision is used up.

`Install.cmd`, `Update-Policy.cmd` and `Uninstall.cmd` are batch files, which the PowerShell execution
policy does not apply to. They start the signed deploy script.

## 4. Vicarius

1. Zip the package folder **under its own name**, e.g. `ClipSanitizer-mind-policy-rev2.zip`. The
   included `Vicarius-Install.ps1` is preset to that name.
2. In the vScript, use **`Vicarius-Install.ps1` exactly as it is**: upload the file, or paste its full
   content including the `# SIG # Begin signature block ... # SIG # End signature block` lines. Do not
   edit it. Any change, even one character or the ZIP name, invalidates the signature. To change
   something, rebuild the package in the Studio.
3. Attach the ZIP to the vScript and run it as SYSTEM.

The vScript checks the deploy script's signature with `Get-AuthenticodeSignature` before running it, and
reports a clear error if the signature is missing or not trusted.

If Vicarius still reports "not digitally signed" for the vScript, Vicarius changed its text when storing
it (for example, line endings). Check one endpoint: find the stored copy under `C:\Windows\SystemTemp`
while a job runs, or ask Vicarius support where vScripts are written, and run
`Get-AuthenticodeSignature <file>`. `HashMismatch` means the content was altered: upload the file rather
than pasting it, or ask Vicarius support how to keep signed vScripts byte-identical.

## Signing other scripts (AdminKit, your own)

From a PowerShell window, so no script file is involved:

```powershell
$cert = Get-Item Cert:\CurrentUser\My\<THUMBPRINT>
Get-ChildItem <folder> -Filter *.ps1 -Recurse |
    Set-AuthenticodeSignature -Certificate $cert -HashAlgorithm SHA256 -TimestampServer http://timestamp.digicert.com
Get-ChildItem <folder> -Filter *.ps1 -Recurse | Get-AuthenticodeSignature | Format-Table Status, Path
```

## Security notes

- Anyone who can use this certificate's private key can run code on every computer that trusts it.
  Treat it like a domain-admin credential: keep it non-exportable (or on a smart card or HSM), and only
  on the IT workstation.
- It is a different key from the **policy signing key** in the Policy Studio. That key decides what the
  agents sanitize; this certificate decides which scripts Windows lets run.
- Do not add the certificate to Trusted Publishers on more computers than you manage with it.
