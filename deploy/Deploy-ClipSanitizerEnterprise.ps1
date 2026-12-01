<#
.SYNOPSIS
    Install, upgrade, configure and remove ClipSanitizer Enterprise (Windows PowerShell 5.1, runs as SYSTEM).

.DESCRIPTION
    One self-contained script for RMM tools (Vicarius vScript, NinjaOne, Datto, ...), Intune Win32 apps,
    Configuration Manager and manual administration. Every action is idempotent: running it again with the
    same inputs changes nothing and exits 0.

    Actions
      Install    Install or upgrade the MSI (skipped when that version is already installed), then optionally
                 provision the trusted key (-PublicKeyFile) and the signed policy (-PolicyFile).
      Uninstall  Remove the MSI. -RemovePolicy / -RemoveTrust also delete the policy folder / trust keys.
      SetTrust   Add a trusted policy-signing public key (fingerprint-checked) or remove one (-RemoveKeyId).
      SetPolicy  Verify a signed policy against this machine's trust store, then atomically activate it. The
                 policy's IT support contact is copied to HKLM so users see it even if the policy breaks later.
      Restart    Gracefully restart the app in every signed-in user session (e.g. after an upgrade).
      EnableStudio / DisableStudio
                 Allow / forbid the Policy Studio on this computer (the IT administrator's workstation only;
                 even when enabled it is limited to members of the local Administrators group).
      Status     Print installation / trust / policy state as JSON. Exit 0 only if installed AND policy valid.

    Enrollment
      SetTrust and SetPolicy mark the computer as managed (HKLM ...\Enterprise\Enrolled = 1). A managed agent
      never falls back to the built-in rules: if its policy is later missing, expired, tampered with or rolled
      back, it stops sanitizing (fail closed) until a valid policy is back. Only Uninstall -RemoveTrust
      un-enrolls a computer.

    Exit codes
      0     success (or nothing to do)
      3010  success, restart required to finish replacing files that were in use
      1618  another installation is in progress - retry later (passed through from Windows Installer)
      1     unexpected error            2   invalid arguments / missing file      5   not running elevated
      10    MSI hash mismatch           11  msiexec failed (see the MSI log)      12  newer version already installed
      20    trust key fingerprint mismatch / invalid key file
      30    policy rejected (signature, schema, revision, expiry ...)             31  policy file could not be written
      40    not installed (Uninstall / SetPolicy / Restart / Status)

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-ClipSanitizerEnterprise.ps1 -Action Install `
        -MsiPath .\ClipSanitizer-Enterprise-x64.msi -ExpectedMsiSha256 <sha256> `
        -PublicKeyFile .\3f9a0c1d2e3b4a59.public.json -ExpectedFingerprint <64 hex> `
        -PolicyFile .\contoso-default.signed.json -SetRevisionFloor -RestartRunning
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Install", "Uninstall", "SetTrust", "SetPolicy", "Restart", "Status", "EnableStudio", "DisableStudio")]
    [string]$Action,

    [string]$MsiPath,
    [string]$ExpectedMsiSha256,
    [switch]$NoAutostart,
    [switch]$RestartRunning,

    [string]$PublicKeyFile,
    [string]$ExpectedFingerprint,
    [string]$RemoveKeyId,
    [switch]$RemoveOtherKeys,

    [string]$PolicyFile,
    [switch]$SetRevisionFloor,
    [string]$RequiredPolicyId,

    [switch]$RemovePolicy,
    [switch]$RemoveTrust,

    # Default: an admin-only folder. C:\Windows\Temp is not used: standard users can create folders there
    # (a pre-created junction would redirect SYSTEM's log writes).
    [string]$LogDir = (Join-Path $env:SystemRoot "Logs\ClipSanitizer")
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$UpgradeCode   = "{3E0FDAC5-EE62-4B4B-871D-D2A03A2E1E4A}"
$ProductName   = "ClipSanitizer Enterprise"
$ExeName       = "ClipSanitizerEnterprise.exe"
$ProcessName   = "ClipSanitizerEnterprise"
$InstallKey    = "HKLM:\SOFTWARE\ClipSanitizer\Enterprise"
$PolicyKey     = "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise"
$TrustKey      = "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys"
$SupportKey    = "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise\Support"
$DataDir       = Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "ClipSanitizer\Enterprise"
$PolicyName    = "policy.json"

# ------------------------------------------------------------------------------------------------ helpers

$LogFile = $null
try {
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
    # Never write through a junction / symbolic link.
    if (-not ((Get-Item -LiteralPath $LogDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        $LogFile = Join-Path $LogDir "Deploy-ClipSanitizerEnterprise.log"
    }
} catch { }  # not elevated (read-only actions): console output only

function Write-Log([string]$Message, [string]$Level = "INFO") {
    $line = "{0} [{1}] {2}" -f (Get-Date -Format "yyyy-MM-ddTHH:mm:ss"), $Level, $Message
    if ($LogFile) { Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 }
    # Information stream, not output: functions below return values through the output stream.
    Write-Host $line
}

function Exit-With([int]$Code, [string]$Message) {
    if ($Code -eq 0 -or $Code -eq 3010) { Write-Log $Message } else { Write-Log $Message "ERROR" }
    exit $Code
}

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-ComMember($Object, [string]$Name, [string]$Kind, [object[]]$Arguments) {
    return $Object.GetType().InvokeMember($Name, [Reflection.BindingFlags]::$Kind, $null, $Object, $Arguments)
}

# Installed product (via Windows Installer, by upgrade code): @{ ProductCode; Version } or $null.
function Get-InstalledProduct {
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $codes = Invoke-ComMember $wi "RelatedProducts" "GetProperty" @($UpgradeCode)
    foreach ($code in $codes) {
        $ver = Invoke-ComMember $wi "ProductInfo" "GetProperty" @($code, "VersionString")
        return [pscustomobject]@{ ProductCode = $code; Version = [version]$ver }
    }
    return $null
}

function Get-MsiProperty([string]$Path, [string]$Property) {
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $db = Invoke-ComMember $wi "OpenDatabase" "InvokeMethod" @($Path, 0)
    $view = Invoke-ComMember $db "OpenView" "InvokeMethod" @("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$Property'")
    Invoke-ComMember $view "Execute" "InvokeMethod" $null | Out-Null
    $record = Invoke-ComMember $view "Fetch" "InvokeMethod" $null
    $value = $null
    if ($record) { $value = Invoke-ComMember $record "StringData" "GetProperty" @(1) }
    Invoke-ComMember $view "Close" "InvokeMethod" $null | Out-Null
    [Runtime.InteropServices.Marshal]::ReleaseComObject($view) | Out-Null
    [Runtime.InteropServices.Marshal]::ReleaseComObject($db) | Out-Null
    return $value
}

function Get-InstallDir {
    $p = Get-ItemProperty -LiteralPath $InstallKey -ErrorAction SilentlyContinue
    if ($p -and $p.PSObject.Properties["InstallDir"]) { return $p.InstallDir }
    return $null
}

function Get-PolicyTool {
    $dir = Get-InstallDir
    if (-not $dir) { return $null }
    $tool = Join-Path $dir "clipsan-policy.exe"
    if (Test-Path -LiteralPath $tool) { return $tool }
    return $null
}

function Test-WebView2 {
    $paths = @("HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
               "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}")
    foreach ($p in $paths) {
        $v = Get-ItemProperty -LiteralPath $p -ErrorAction SilentlyContinue
        if ($v -and $v.PSObject.Properties["pv"] -and $v.pv -and $v.pv -ne "0.0.0.0") { return $true }
    }
    return $false
}

# Protect the policy folder: SYSTEM + Administrators full control, Users read-only, no inheritance.
# Well-known SIDs, so this works on every Windows display language. Same ACL as the MSI sets.
# Native tools: Windows PowerShell 5.1 turns redirected stderr into terminating errors under
# ErrorActionPreference=Stop, so they run with Continue and are judged by their exit code only.
function Invoke-Native([scriptblock]$Command) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $Command 2>&1 | ForEach-Object { "$_" }
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = ($out | Out-String).Trim() }
    } finally { $ErrorActionPreference = $saved }
}

# SYSTEM, Administrators, TrustedInstaller.
$TrustedOwners = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")

function Test-ReparsePoint([string]$Path) {
    [bool]((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
}

# Standard users can create folders under ProgramData and keep control of them as owner. A folder that
# already exists and is a junction / symbolic link or is owned by anyone else is never adopted: a link is
# removed (the link only, never its target) and a foreign-owned folder is moved aside, then recreated.
function Initialize-TrustedFolder([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        if (Test-ReparsePoint $Path) {
            Write-Log "$Path is a junction / symbolic link that this installer did not create; removing the link" "WARN"
            [IO.Directory]::Delete($Path, $false)
        } else {
            $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($TrustedOwners -notcontains $owner) {
                $aside = "$Path.untrusted-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
                Write-Log "$Path is owned by $owner, not by SYSTEM / Administrators; moving it to $aside and recreating it (redeploy the policy if it was there)" "WARN"
                [IO.Directory]::Move($Path, $aside)
            }
        }
    }
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
}

# C:\ProgramData\ClipSanitizer and ...\Enterprise: owned by Administrators, SYSTEM + Administrators full
# control, Users read-only, no inheritance from ProgramData (which lets Users create files), links not followed.
function Set-DataDirAcl {
    $root = Split-Path -Parent $DataDir
    Initialize-TrustedFolder $root
    Initialize-TrustedFolder $DataDir
    $r = Invoke-Native { icacls.exe $root /setowner "*S-1-5-32-544" /T /C /L /Q }
    if ($r.ExitCode -ne 0) { throw "icacls /setowner failed on ${root}: $($r.Output)" }
    # No /T: the (OI)(CI) grants are invalid on files, so /T would strip each existing file's inherited ACEs
    # and leave it with an EMPTY DACL (unreadable even for SYSTEM). Windows propagates the inheritable ACEs
    # to the folder's children itself. Both levels are protected, matching what the MSI sets on the policy folder.
    foreach ($dir in $root, $DataDir) {
        $r = Invoke-Native { icacls.exe $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /C /L /Q }
        if ($r.ExitCode -ne 0) { throw "icacls failed on ${dir}: $($r.Output)" }
    }
}

# Run the app in every signed-in user session through a one-shot scheduled task whose principal is the
# Users group: Task Scheduler starts it inside each interactive session (a SYSTEM process cannot).
function Invoke-InUserSessions([string]$Arguments, [string]$Purpose) {
    $dir = Get-InstallDir
    if (-not $dir) { return }
    $exe = Join-Path $dir $ExeName
    if (-not (Test-Path -LiteralPath $exe)) { return }
    $name = "ClipSanitizer Enterprise $Purpose $([guid]::NewGuid().ToString('N').Substring(0, 8))"
    try {
        $action = New-ScheduledTaskAction -Execute $exe -Argument $Arguments
        $principal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited
        # The started process is the long-running tray agent: no execution time limit (Task Scheduler would
        # terminate it), and normal priority (the task default, 7, is below normal and would be inherited).
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -Priority 4 -MultipleInstances Parallel
        Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName $name
        Start-Sleep -Seconds 5
    } catch {
        Write-Log "Could not run '$Arguments' in user sessions: $($_.Exception.Message)" "WARN"
    } finally {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Stop-RunningInstances {
    if (-not (Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)) { return }
    Write-Log "Asking running instances to exit (graceful --shutdown in each user session)"
    Invoke-InUserSessions "--shutdown" "shutdown"
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Process -Name $ProcessName -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
    $left = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue).Count
    if ($left -gt 0) {
        Write-Log "$left instance(s) still running; files in use will be replaced at the next restart (exit 3010)" "WARN"
    }
}

function Start-InUserSessions {
    Write-Log "Starting the app in signed-in user sessions"
    Invoke-InUserSessions "--background" "start"
}

function Read-PublicKey([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { Exit-With 2 "Public key file not found: $Path" }
    $text = (Get-Content -LiteralPath $Path -Raw).Trim()
    $declaredId = $null
    if ($text.StartsWith("{")) {
        $json = $text | ConvertFrom-Json
        if ($json.type -ne "ed25519-public") { Exit-With 20 "Not a ClipSanitizer public key file (type '$($json.type)')" }
        $b64 = $json.public_key
        $declaredId = $json.key_id
    } else {
        $b64 = $text
    }
    try { $bytes = [Convert]::FromBase64String($b64) } catch { Exit-With 20 "Public key is not valid base64" }
    if ($bytes.Length -ne 32) { Exit-With 20 "Public key must be 32 bytes (Ed25519)" }
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") }) -join ""
    $keyId = $hash.Substring(0, 16)
    if ($declaredId -and $declaredId -ne $keyId) { Exit-With 20 "Key file key_id '$declaredId' does not match the key ($keyId)" }
    return [pscustomobject]@{ KeyId = $keyId; Fingerprint = $hash; Base64 = $b64 }
}

function Invoke-PolicyVerify([string]$Tool, [string]$Path) {
    return Invoke-Native { & $Tool verify $Path --machine --json }
}

# Create a registry key only if it is missing. `New-Item -Force` on an EXISTING key deletes and recreates it,
# dropping its values and subkeys (the trusted keys, revision floor, policy path).
function Initialize-RegistryKey([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
}

# The verified policy's `support` section (IT contact) is mirrored to HKLM: the agent shows it to users even
# when no valid policy is active. A policy without a support section leaves existing values (e.g. GPO) alone.
function Set-SupportContact([string]$VerifyJson) {
    try { $info = $VerifyJson | ConvertFrom-Json } catch { return }
    $prop = $info.PSObject.Properties["support"]
    if (-not $prop -or -not $prop.Value) { return }
    $support = $prop.Value
    $names = [ordered]@{ contact = "Contact"; email = "Email"; phone = "Phone"; url = "Url"; message = "Message" }
    $present = @($names.Keys | Where-Object { $support.PSObject.Properties[$_] -and $support.PSObject.Properties[$_].Value })
    if ($present.Count -eq 0) { return }
    Initialize-RegistryKey $SupportKey
    foreach ($field in $names.Keys) {
        $p = $support.PSObject.Properties[$field]
        if ($p -and $p.Value) {
            New-ItemProperty -LiteralPath $SupportKey -Name $names[$field] -Value ([string]$p.Value) -PropertyType String -Force | Out-Null
        } elseif (Get-ItemProperty -LiteralPath $SupportKey -Name $names[$field] -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -LiteralPath $SupportKey -Name $names[$field]
        }
    }
    Write-Log "IT support contact recorded for users ($($present -join ', '))"
}

# Managed-enrollment marker (see "Enrollment" above). HKLM\SOFTWARE\Policies is writable only by administrators.
function Set-Enrolled {
    Initialize-RegistryKey $PolicyKey
    $cur = Get-ItemProperty -LiteralPath $PolicyKey -Name "Enrolled" -ErrorAction SilentlyContinue
    if (-not $cur -or $cur.Enrolled -ne 1) {
        New-ItemProperty -LiteralPath $PolicyKey -Name "Enrolled" -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Log "Computer enrolled for organization management (agents fail closed without a valid policy)"
    }
}

function Set-PolicyStudio([bool]$Enable) {
    Initialize-RegistryKey $PolicyKey
    if ($Enable) {
        New-ItemProperty -LiteralPath $PolicyKey -Name "PolicyStudio" -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Log "Policy Studio enabled on this computer (local Administrators only)"
    } elseif (Get-ItemProperty -LiteralPath $PolicyKey -Name "PolicyStudio" -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -LiteralPath $PolicyKey -Name "PolicyStudio"
        Write-Log "Policy Studio disabled on this computer"
    }
}

# ------------------------------------------------------------------------------------------------ actions

function Invoke-SetTrust {
    Initialize-RegistryKey $TrustKey
    if ($RemoveKeyId) {
        if (Get-ItemProperty -LiteralPath $TrustKey -Name $RemoveKeyId -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -LiteralPath $TrustKey -Name $RemoveKeyId
            Write-Log "Removed trusted key $RemoveKeyId"
        } else {
            Write-Log "Trusted key $RemoveKeyId is not present (nothing to do)"
        }
    }
    if ($PublicKeyFile) {
        if (-not $ExpectedFingerprint) { Exit-With 2 "-ExpectedFingerprint is required with -PublicKeyFile (verify the key out of band)" }
        $k = Read-PublicKey $PublicKeyFile
        if ($k.Fingerprint -ne $ExpectedFingerprint.Trim().ToLowerInvariant()) {
            Exit-With 20 "Fingerprint mismatch for key $($k.KeyId): expected $ExpectedFingerprint, file has $($k.Fingerprint)"
        }
        $current = (Get-ItemProperty -LiteralPath $TrustKey -Name $k.KeyId -ErrorAction SilentlyContinue)
        if ($current -and $current.($k.KeyId) -eq $k.Base64) {
            Write-Log "Trusted key $($k.KeyId) already provisioned"
        } else {
            New-ItemProperty -LiteralPath $TrustKey -Name $k.KeyId -Value $k.Base64 -PropertyType String -Force | Out-Null
            Write-Log "Provisioned trusted key $($k.KeyId) (fingerprint $($k.Fingerprint))"
        }
        Set-Enrolled
        if ($RemoveOtherKeys) {
            foreach ($name in (Get-Item -LiteralPath $TrustKey).GetValueNames()) {
                if ($name -and $name -ne $k.KeyId) {
                    Remove-ItemProperty -LiteralPath $TrustKey -Name $name
                    Write-Log "Removed previously trusted key $name (rotation complete)"
                }
            }
        }
    }
    if ($RequiredPolicyId) {
        Initialize-RegistryKey $PolicyKey
        New-ItemProperty -LiteralPath $PolicyKey -Name "RequiredPolicyId" -Value $RequiredPolicyId -PropertyType String -Force | Out-Null
        Write-Log "Required policy id set to '$RequiredPolicyId'"
    }
}

function Invoke-SetPolicy {
    $tool = Get-PolicyTool
    if (-not $tool) { Exit-With 40 "$ProductName is not installed (clipsan-policy.exe not found); install it first" }
    if (-not (Test-Path -LiteralPath $PolicyFile)) { Exit-With 2 "Policy file not found: $PolicyFile" }
    Set-DataDirAcl
    $target = Join-Path $DataDir $PolicyName
    $newHash = (Get-FileHash -LiteralPath $PolicyFile -Algorithm SHA256).Hash
    if ((Test-Path -LiteralPath $target) -and (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -eq $newHash) {
        $check = Invoke-PolicyVerify $tool $target
        if ($check.ExitCode -eq 0) {
            Write-Log "Policy already active and valid (nothing to do)"
            Set-Enrolled
            Set-SupportContact $check.Output
            return $check.Output
        }
    }
    # Stage inside the protected folder (same volume -> atomic replace), verify THE STAGED BYTES, then swap.
    $staged = Join-Path $DataDir ".policy.json.staged"
    Copy-Item -LiteralPath $PolicyFile -Destination $staged -Force
    $check = Invoke-PolicyVerify $tool $staged
    if ($check.ExitCode -ne 0) {
        Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
        Exit-With 30 "Policy rejected by this machine's trust store (clipsan-policy exit $($check.ExitCode)): $($check.Output)"
    }
    try {
        if (Test-Path -LiteralPath $target) {
            [IO.File]::Replace($staged, $target, (Join-Path $DataDir "policy.previous.json"))
        } else {
            [IO.File]::Move($staged, $target)
        }
    } catch {
        Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
        Exit-With 31 "Could not activate the policy: $($_.Exception.Message)"
    }
    Write-Log "Policy activated: $($check.Output -replace '\s+', ' ')"
    Set-Enrolled
    Set-SupportContact $check.Output
    if ($SetRevisionFloor) {
        $info = $check.Output | ConvertFrom-Json
        Initialize-RegistryKey $PolicyKey
        New-ItemProperty -LiteralPath $PolicyKey -Name "MinimumPolicyEpoch" -Value ([int]$info.revision_epoch) -PropertyType DWord -Force | Out-Null
        New-ItemProperty -LiteralPath $PolicyKey -Name "MinimumPolicyRevision" -Value ([long]$info.revision) -PropertyType QWord -Force | Out-Null
        Write-Log "Machine revision floor set to epoch $($info.revision_epoch) revision $($info.revision)"
    }
    return $check.Output
}

function Invoke-Install {
    if (-not $MsiPath) { Exit-With 2 "-MsiPath is required for Install" }
    if (-not (Test-Path -LiteralPath $MsiPath)) { Exit-With 2 "MSI not found: $MsiPath" }
    $MsiPath = (Resolve-Path -LiteralPath $MsiPath).Path
    if ($ExpectedMsiSha256) {
        $actual = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash
        if ($actual -ne $ExpectedMsiSha256.Trim().ToUpperInvariant()) { Exit-With 10 "MSI SHA-256 mismatch: expected $ExpectedMsiSha256, got $actual" }
        Write-Log "MSI SHA-256 verified"
    }
    if (-not (Test-WebView2)) {
        Write-Log "Microsoft Edge WebView2 Runtime not detected: the app window needs it (deploy WebView2 first)" "WARN"
    }
    $msiVersion = [version](Get-MsiProperty $MsiPath "ProductVersion")
    $installed = Get-InstalledProduct
    $result = 0
    if ($installed -and $installed.Version -eq $msiVersion) {
        Write-Log "$ProductName $msiVersion is already installed (nothing to do)"
    } elseif ($installed -and $installed.Version -gt $msiVersion) {
        Exit-With 12 "A newer version ($($installed.Version)) is installed; refusing to downgrade to $msiVersion"
    } else {
        if ($installed) { Write-Log "Upgrading $ProductName $($installed.Version) -> $msiVersion" } else { Write-Log "Installing $ProductName $msiVersion" }
        if ($installed -and $RestartRunning) { Stop-RunningInstances }
        foreach ($p in Get-PersonalInstalls) {
            Write-Log "ClipSanitizer Personal $($p.version) is installed for user '$($p.user)'; it will step aside when Enterprise is installed (not removed)" "WARN"
        }
        $autostart = "1"
        if ($NoAutostart) { $autostart = "0" }
        $msiLog = Join-Path $LogDir ("msiexec-install-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
        $msiArgs = @("/i", "`"$MsiPath`"", "/qn", "/norestart", "AUTOSTART=$autostart", "MSIRESTARTMANAGERCONTROL=Disable", "/l*v", "`"$msiLog`"")
        $p = Start-Process -FilePath "msiexec.exe" -ArgumentList $msiArgs -Wait -PassThru -WindowStyle Hidden
        switch ($p.ExitCode) {
            0 { Write-Log "msiexec succeeded" }
            { $_ -in 1641, 3010 } { Write-Log "msiexec succeeded; restart required to complete" "WARN"; $result = 3010 }
            1618 { Exit-With 1618 "Another installation is in progress; retry later" }
            default { Exit-With 11 "msiexec failed with exit code $($p.ExitCode); log: $msiLog" }
        }
        $now = Get-InstalledProduct
        if (-not $now -or $now.Version -ne $msiVersion) { Exit-With 11 "Installation finished but version $msiVersion is not registered" }
        Write-Log "Installed version verified: $($now.Version)"
    }
    Set-DataDirAcl
    if ($PublicKeyFile -or $RemoveKeyId -or $RequiredPolicyId) { Invoke-SetTrust }
    if ($PolicyFile) { Invoke-SetPolicy | Out-Null }
    if ($RestartRunning -and $result -eq 0) { Start-InUserSessions }
    return $result
}

function Invoke-Uninstall {
    $installed = Get-InstalledProduct
    if ($installed) {
        Stop-RunningInstances
        $msiLog = Join-Path $LogDir ("msiexec-uninstall-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
        $p = Start-Process -FilePath "msiexec.exe" -ArgumentList @("/x", $installed.ProductCode, "/qn", "/norestart",
            "MSIRESTARTMANAGERCONTROL=Disable", "/l*v", "`"$msiLog`"") -Wait -PassThru -WindowStyle Hidden
        switch ($p.ExitCode) {
            0 { Write-Log "Uninstalled $ProductName $($installed.Version)" }
            { $_ -in 1641, 3010 } { Write-Log "Uninstalled; restart required to complete" "WARN"; $script:UninstallResult = 3010 }
            1605 { Write-Log "Product was already removed" }
            1618 { Exit-With 1618 "Another installation is in progress; retry later" }
            default { Exit-With 11 "msiexec /x failed with exit code $($p.ExitCode); log: $msiLog" }
        }
    } else {
        Write-Log "$ProductName is not installed (nothing to uninstall)"
    }
    if ($RemovePolicy -and (Test-Path -LiteralPath $DataDir)) {
        if (Test-ReparsePoint $DataDir) {
            [IO.Directory]::Delete($DataDir, $false)  # the link only, never its target
        } else {
            # rmdir /s removes nested junctions without following them (Remove-Item -Recurse in 5.1 may).
            $r = Invoke-Native { cmd.exe /d /c rmdir /s /q "$DataDir" }
            if (Test-Path -LiteralPath $DataDir) { Exit-With 11 "Could not remove ${DataDir}: $($r.Output)" }
        }
        Write-Log "Removed $DataDir"
    }
    if ($RemoveTrust -and (Test-Path -LiteralPath $PolicyKey)) {
        Remove-Item -LiteralPath $PolicyKey -Recurse -Force
        Write-Log "Removed $PolicyKey (trusted keys, revision floor, policy path)"
    }
}

# Per-user Personal edition installs (NSIS default folder) across local profiles. Read-only: Enterprise never
# removes a user-managed installation; see docs/enterprise/installation.md "Moving from Personal".
function Get-PersonalInstalls {
    $found = @()
    $profiles = Get-ChildItem -LiteralPath (Split-Path $env:PUBLIC) -Directory -ErrorAction SilentlyContinue
    foreach ($prof in $profiles) {
        $exe = Join-Path $prof.FullName "AppData\Local\Clip Sanitizer\clip-sanitizer.exe"
        if (Test-Path -LiteralPath $exe) {
            $found += [pscustomobject]@{ user = $prof.Name; path = $exe; version = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion }
        }
    }
    return $found
}

function Get-Status {
    $installed = Get-InstalledProduct
    $tool = Get-PolicyTool
    $verify = $null
    $policyValid = $false
    $target = Join-Path $DataDir $PolicyName
    if ($tool -and (Test-Path -LiteralPath $target)) {
        $check = Invoke-PolicyVerify $tool $target
        $policyValid = ($check.ExitCode -eq 0)
        $verify = $check.Output
    }
    $support = $null
    if (Test-Path -LiteralPath $SupportKey) {
        $support = Get-ItemProperty -LiteralPath $SupportKey | Select-Object -Property Contact, Email, Phone, Url, Message -ErrorAction SilentlyContinue
    }
    $enrolled = $false; $studio = $false
    $pk = Get-ItemProperty -LiteralPath $PolicyKey -ErrorAction SilentlyContinue
    if ($pk) {
        $enrolled = [bool]($pk.PSObject.Properties["Enrolled"] -and $pk.Enrolled -eq 1)
        $studio = [bool]($pk.PSObject.Properties["PolicyStudio"] -and $pk.PolicyStudio -eq 1)
    }
    $keys = @()
    if (Test-Path -LiteralPath $TrustKey) { $keys = @((Get-Item -LiteralPath $TrustKey).GetValueNames() | Where-Object { $_ }) }
    $run = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name $ProductName -ErrorAction SilentlyContinue
    $version = $null
    if ($installed) { $version = $installed.Version.ToString() }
    return [pscustomobject]@{
        installed           = [bool]$installed
        version             = $version
        install_dir         = Get-InstallDir
        autostart_all_users = [bool]$run
        running_instances   = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue).Count
        webview2            = Test-WebView2
        policy_path         = $target
        policy_present      = Test-Path -LiteralPath $target
        policy_valid        = $policyValid
        policy_verify       = $verify
        trusted_key_ids     = $keys
        enrolled            = ($enrolled -or $keys.Count -gt 0)
        policy_studio       = $studio
        support_contact     = $support
        personal_installs   = @(Get-PersonalInstalls)
    }
}

# ------------------------------------------------------------------------------------------------ main

try {
    Write-Log "=== $Action (PowerShell $($PSVersionTable.PSVersion), user $([Security.Principal.WindowsIdentity]::GetCurrent().Name))"
    if ($Action -ne "Status" -and -not (Test-Elevated)) { Exit-With 5 "Run elevated (Administrator or SYSTEM)" }
    $script:UninstallResult = 0
    switch ($Action) {
        "Install" {
            $r = Invoke-Install
            Exit-With $r "Install completed"
        }
        "Uninstall" {
            Invoke-Uninstall
            Exit-With $script:UninstallResult "Uninstall completed"
        }
        "SetTrust" {
            if (-not ($PublicKeyFile -or $RemoveKeyId -or $RequiredPolicyId)) { Exit-With 2 "SetTrust needs -PublicKeyFile, -RemoveKeyId or -RequiredPolicyId" }
            Invoke-SetTrust
            Exit-With 0 "SetTrust completed"
        }
        "SetPolicy" {
            if (-not $PolicyFile) { Exit-With 2 "-PolicyFile is required for SetPolicy" }
            Invoke-SetPolicy | Out-Null
            Exit-With 0 "SetPolicy completed (running instances pick up the change automatically)"
        }
        "EnableStudio" {
            Set-PolicyStudio $true
            Exit-With 0 "Policy Studio enabled"
        }
        "DisableStudio" {
            Set-PolicyStudio $false
            Exit-With 0 "Policy Studio disabled"
        }
        "Restart" {
            if (-not (Get-InstalledProduct)) { Exit-With 40 "$ProductName is not installed" }
            Stop-RunningInstances
            Start-InUserSessions
            Exit-With 0 "Restart completed"
        }
        "Status" {
            $s = Get-Status
            $s | ConvertTo-Json -Depth 4 | Write-Output
            if (-not $s.installed) { exit 40 }
            if (-not $s.policy_valid) { exit 30 }
            exit 0
        }
    }
} catch {
    Exit-With 1 "Unexpected error: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
}
