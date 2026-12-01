# Deploying with Intune, Configuration Manager and generic RMM tools

All three use the same building blocks: the MSI, `Deploy-ClipSanitizerEnterprise.ps1` (install, trust,
policy) and `Detect-ClipSanitizerEnterprise.ps1` (detection).

## Microsoft Intune (Win32 app)

1. Put these in one folder: `ClipSanitizer-Enterprise-x64.msi`, `Deploy-ClipSanitizerEnterprise.ps1`,
   `contoso-policy.signed.json`, `<keyid>.public.json`. Package it with the Microsoft Win32 Content Prep
   Tool:
   `IntuneWinAppUtil.exe -c .\ClipSanitizer -s Deploy-ClipSanitizerEnterprise.ps1 -o .\out`
2. **Install command:**

   ```text
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-ClipSanitizerEnterprise.ps1 -Action Install -MsiPath .\ClipSanitizer-Enterprise-x64.msi -PublicKeyFile .\3f9a0c1d2e3b4a59.public.json -ExpectedFingerprint <fingerprint> -PolicyFile .\contoso-policy.signed.json -SetRevisionFloor -RestartRunning
   ```

3. **Uninstall command:**
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-ClipSanitizerEnterprise.ps1 -Action Uninstall -RemovePolicy -RemoveTrust`
4. **Install behaviour:** System. **Device restart behaviour:** *Determine behaviour based on return codes*.
5. **Return codes:** `0` Success, `3010` Soft reboot, `1618` Retry, others Failed (Intune defaults
   already cover 0/1707/3010/1641/1618).
6. **Detection rule:** *Use a custom detection script* -> `Detect-ClipSanitizerEnterprise.ps1`. Set
   `$MinimumVersion` in the script to the version you deploy. Alternatively use an *MSI* rule with the
   product code, but the product code changes with every version, while the script checks by upgrade code.
7. **Requirements:** Windows 10 1809+, x64. Add a dependency on your WebView2 Runtime app if you deploy
   it separately.

### Policy-only updates with Intune

Use a separate Win32 app or a **Remediation** pair:

- Detection: `Deploy-ClipSanitizerEnterprise.ps1 -Action Status`. Exit 0 = compliant. To check for a
  specific revision, compare `policy_verify` in the JSON output yourself.
- Remediation: `Deploy-ClipSanitizerEnterprise.ps1 -Action SetPolicy -PolicyFile <path> -SetRevisionFloor`.
  The script must be able to reach the policy file: embed it, or download it from an internal HTTPS
  location.

Trusted keys can also be delivered as a **Settings catalog / OMA-URI** registry setting, or by the
same remediation (`-Action SetTrust`).

## Microsoft Configuration Manager (MECM / SCCM)

**Application** with a *Script Installer* deployment type:

| Setting | Value |
|---|---|
| Content | the folder above |
| Installation program | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-ClipSanitizerEnterprise.ps1 -Action Install -MsiPath .\ClipSanitizer-Enterprise-x64.msi -PublicKeyFile .\3f9a0c1d2e3b4a59.public.json -ExpectedFingerprint <fingerprint> -PolicyFile .\contoso-policy.signed.json -SetRevisionFloor -RestartRunning` |
| Uninstall program | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-ClipSanitizerEnterprise.ps1 -Action Uninstall` |
| Detection method | *Use a custom script* (PowerShell): `Detect-ClipSanitizerEnterprise.ps1` |
| Installation behaviour | Install for system |
| Logon requirement | Whether or not a user is logged on |
| Return codes | 0 success, 3010 soft reboot, 1618 fast retry (defaults) |

**Supersedence** for upgrades: the new application supersedes the old one **without** "Uninstall". The
MSI performs the major upgrade itself and keeps policy and trust.

Alternatively, use an MSI deployment type (`msiexec /i ClipSanitizer-Enterprise-x64.msi /qn /norestart
MSIRESTARTMANAGERCONTROL=Disable`) plus a separate script / configuration item for trust and policy.

## Generic PowerShell RMM (NinjaOne, Datto RMM, N-able, ConnectWise ...)

Most RMMs run scripts as SYSTEM and treat a non-zero exit code as failure:

```powershell
# Download (adjust to your RMM's file mechanism), then:
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:windir\Temp\cs\Deploy-ClipSanitizerEnterprise.ps1" `
    -Action Install -MsiPath "$env:windir\Temp\cs\ClipSanitizer-Enterprise-x64.msi" -ExpectedMsiSha256 "<sha256>" `
    -PublicKeyFile "$env:windir\Temp\cs\3f9a0c1d2e3b4a59.public.json" -ExpectedFingerprint "<fingerprint>" `
    -PolicyFile "$env:windir\Temp\cs\contoso-policy.signed.json" -SetRevisionFloor -RestartRunning
exit $LASTEXITCODE
```

- Use `-Action Status` as a monitoring / compliance script (exit 0 healthy, 30 policy problem, 40 not
  installed). Its JSON output is suitable for custom fields.
- Re-running any action is safe (idempotent).

## Differences between the mechanisms

| | GPO software installation | Script-based tools (Intune, SCCM script, RMM, Vicarius) |
|---|---|---|
| Runs | at boot, before sign-in | any time, also while users are signed in |
| Can pass properties | only through transforms (`.mst`) | any MSI property / script parameter |
| Can provision trust + policy | no (use GPP Registry + startup script) | yes, in the same run |
| Running instances during upgrade | none (boot time) | use `-RestartRunning`, or accept 3010 + restart |
| Exit codes reported centrally | no (event log only) | yes |
