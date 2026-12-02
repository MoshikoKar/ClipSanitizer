# Deploying with Vicarius (vRx / vScript)

Vicarius runs PowerShell scripts on endpoints as **SYSTEM** through its agent. Use
`Deploy-ClipSanitizerEnterprise.ps1`: it is a single self-contained file, idempotent, and returns explicit
exit codes that vScript reports as success or failure.

## Simplest: CMD vScript + the organisation MSI (no signing needed)

Every package has `Vicarius-Install.cmd` next to its `.msi`. Neither runs PowerShell, so an `AllSigned`
GPO does not affect them and no code-signing certificate is needed.

1. Automation > Run Script > Write Script > **Windows** > click **CMD**. The CMD button must be the
   highlighted one. In **PowerShell** mode Vicarius saves whatever you paste as a `.ps1` file, and an
   `AllSigned` GPO then blocks it with "... .ps1 is not digitally signed", even if the content is CMD.
2. Paste the content of `Vicarius-Install.cmd`. It contains no file names or versions, so the same
   vScript serves every future package: for a new agent version or policy revision only replace the
   attached `.msi`.
3. Attach the package's `.msi` (any name, exactly one), not a ZIP. On Windows Server 2016/2019, which
   lack the Microsoft Edge WebView2 Runtime, also attach `MicrosoftEdgeWebView2RuntimeInstallerX64.exe`
   (Evergreen Standalone Installer, x64); it is installed only where missing.
4. Run as SYSTEM. The output shows the installed version and policy revision before and after.

The same script installs and updates:

| On the computer | Result |
|---|---|
| nothing installed | agent + policy installed |
| an older package | upgraded in place (never uninstall first) |
| this same package | nothing changes, exit 0 |
| a newer package | the older one is refused (rollback protection), exit 1603 |

Exit codes: 0 success (3010/1641 "restart pending" are reported as 0), 2 installed but WebView2 is
missing, 1619 no `.msi` attached, 87 more than one `.msi` attached, other = msiexec error (the relevant
log lines are printed; the full log is in SYSTEM's `%TEMP%`).

If your Vicarius setup can deploy an application package (MSI), you can instead deploy the `.msi` with
the install command `msiexec /i "ClipSanitizer-mind-policy-rev3.msi" /qn /norestart` (success: 0 or 3010).

## Deploy with a PowerShell vScript (ZIP)

Use this only where PowerShell scripts may run, or where you sign them (see below). Every package the Policy Studio builds contains `Vicarius-Install.ps1`, a vScript preset to that package
(source: [deploy/vicarius/Install-ClipSanitizerPackage.ps1](../../deploy/vicarius/Install-ClipSanitizerPackage.ps1)).

1. Zip the package folder under its own name, for example `ClipSanitizer-mind-policy-rev2.zip`.
2. Create the vScript from `Vicarius-Install.ps1` **unchanged**, attach the ZIP, and run it as SYSTEM.
3. The script:
   - creates `C:\temp` if it is missing (SYSTEM and Administrators only), or checks that an existing one
     is safe: not a link, owned by SYSTEM or Administrators, and no DeleteChild or permission rights for
     standard users;
   - moves the ZIP into a new private `C:\temp\ClipSanitizer-Deploy-<guid>`, extracts it there, and
     deletes that folder at the end;
   - checks the deploy script's Authenticode signature, then runs it with the MSI hash, key fingerprint
     and policy ID pinned in the package's `Install.cmd`;
   - writes logs to `C:\temp\ClipSanitizer-Logs` (nothing under `C:\Windows`).
4. Exit 0 means success (3010 "restart needed" is reported as success).

### Networks with `MachinePolicy AllSigned`

"File ... .ps1 cannot be loaded ... is not digitally signed" means a GPO requires signed PowerShell
scripts, and the vScript (which the Vicarius agent stores as a `.ps1` file) is not signed. Use the CMD
vScript above, which needs no signing. Or sign the scripts: select your code-signing certificate in the Policy Studio, deploy that
certificate to Trusted Root and Trusted Publishers by GPO, and use the signed `Vicarius-Install.ps1` from
the package byte-for-byte. Step by step: [code-signing.md](code-signing.md).

## Files

Host the MSI, the signed policy and the public key file where endpoints can download them over HTTPS
(an internal web server or file share), or attach them to the script if your Vicarius setup supports
files. Publish the MSI SHA-256 from `SHA256SUMS.txt` together with the files.

## vScript: install / upgrade

Create a new script (PowerShell, run as SYSTEM) with the content of `Deploy-ClipSanitizerEnterprise.ps1`,
preceded by a small download section, or keep the deployment script on a share and call it:

```powershell
$ErrorActionPreference = "Stop"
$src  = "https://software.contoso.example/clipsanitizer"     # internal source
# Download into a NEW folder that only SYSTEM / Administrators can write, created with that ACL in one
# step. Never use a fixed name in C:\Windows\Temp or C:\ProgramData: a standard user can pre-create it
# and swap the script that then runs as SYSTEM.
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
$work = Join-Path $env:ProgramData ("ClipSanitizer-dl-" + [guid]::NewGuid().ToString("N"))
[IO.Directory]::CreateDirectory($work, $acl) | Out-Null
foreach ($f in "ClipSanitizer-Enterprise-x64.msi", "Deploy-ClipSanitizerEnterprise.ps1",
               "contoso-policy.signed.json", "3f9a0c1d2e3b4a59.public.json") {
    Invoke-WebRequest -UseBasicParsing -Uri "$src/$f" -OutFile (Join-Path $work $f)
}
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $work "Deploy-ClipSanitizerEnterprise.ps1") `
    -Action Install -MsiPath (Join-Path $work "ClipSanitizer-Enterprise-x64.msi") `
    -ExpectedMsiSha256 "<sha256 from SHA256SUMS.txt>" `
    -PublicKeyFile (Join-Path $work "3f9a0c1d2e3b4a59.public.json") -ExpectedFingerprint "<64-hex fingerprint>" `
    -PolicyFile (Join-Path $work "contoso-policy.signed.json") -SetRevisionFloor -RestartRunning
$code = $LASTEXITCODE
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
if ($code -eq 3010) { exit 0 }    # success, restart pending - report as success
exit $code
```

Notes:

- Running the same vScript again is safe. It reports "already installed" / "nothing to do" and exits 0.
- `-RestartRunning` makes the new version active immediately in signed-in sessions. Without it, a
  locked executable is replaced at the next restart.
- Exit `1618` (another installation running): schedule a retry.
- Map other non-zero exit codes to failure; see [installation.md](installation.md#exit-codes).

## vScript: policy update only

```powershell
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<path>\Deploy-ClipSanitizerEnterprise.ps1" `
    -Action SetPolicy -PolicyFile "<path>\contoso-policy.signed.json" -SetRevisionFloor
exit $LASTEXITCODE
```

## vScript: compliance check

```powershell
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<path>\Deploy-ClipSanitizerEnterprise.ps1" -Action Status
exit $LASTEXITCODE    # 0 = installed and policy valid, 40 = not installed, 30 = policy problem
```

## vScript: uninstall

```powershell
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<path>\Deploy-ClipSanitizerEnterprise.ps1" `
    -Action Uninstall -RemovePolicy -RemoveTrust
$code = $LASTEXITCODE; if ($code -eq 3010) { exit 0 }; exit $code
```

Logs on the endpoint: `C:\Windows\Logs\ClipSanitizer\Deploy-ClipSanitizerEnterprise.log` and
`msiexec-*.log` in the same folder.
