# Deploying with Vicarius (vRx / vScript)

Vicarius runs PowerShell scripts on endpoints as **SYSTEM** through its agent. Use
`Deploy-ClipSanitizerEnterprise.ps1`: it is a single self-contained file, idempotent, and returns explicit
exit codes that vScript reports as success or failure.

## Recommended: deploy a Policy Studio package

1. Zip the package folder the Policy Studio built (for example `ClipSanitizer-mind-policy-rev2.zip`) and
   attach it to the vScript.
2. Use [deploy/vicarius/Install-ClipSanitizerPackage.ps1](../../deploy/vicarius/Install-ClipSanitizerPackage.ps1)
   as the vScript, with `$ZipName` set to the ZIP's name. It:
   - creates `C:	emp` if it is missing (SYSTEM and Administrators only), or checks that an existing one
     is safe: not a link, owned by SYSTEM or Administrators, and no DeleteChild or permission rights for
     standard users;
   - moves the ZIP out of the Vicarius folder into a new private `C:	emp\ClipSanitizer-Deploy-<guid>`,
     extracts it there, and deletes that folder at the end;
   - reads the pinned MSI hash, key fingerprint and policy ID from the package's `Install.cmd` and runs
     the deploy script with them, writing logs to `C:	emp\ClipSanitizer-Logs` (nothing under `C:\Windows`);
   - loads the deploy script as text rather than running it as a `.ps1` file, so it is not blocked by
     an execution policy that rejects unsigned script files.
3. Exit 0 means success (3010 "restart needed" is reported as success).

### "File ... .ps1 cannot be loaded ... is not digitally signed"

This error comes from PowerShell before your script runs. The Vicarius agent stores the vScript as a
`.ps1` file (in `C:\Windows\SystemTemp`, which Vicarius chooses, not the script), and the endpoint's
execution policy only allows signed script files. Check on the endpoint:

```powershell
Get-ExecutionPolicy -List
```

- `MachinePolicy` or `UserPolicy` = `AllSigned` means a GPO enforces signed scripts. Sign the vScript
  with your organisation's code-signing certificate, or ask your GPO owner and Vicarius support how
  vScripts are approved in your environment.
- `LocalMachine` = `AllSigned` (no GPO): an administrator set it locally. Decide with your security team
  whether vScripts should be signed or the local policy relaxed (for example, `RemoteSigned`).

Once the vScript itself is allowed to start, everything it runs works under any execution policy.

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
