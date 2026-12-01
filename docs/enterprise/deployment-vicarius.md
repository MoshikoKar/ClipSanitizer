# Deploying with Vicarius (vRx / vScript)

Vicarius runs PowerShell scripts on endpoints as **SYSTEM** through its agent. Use
`Deploy-ClipSanitizerEnterprise.ps1`: it is a single self-contained file, idempotent, and returns explicit
exit codes that vScript reports as success or failure.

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
