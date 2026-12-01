<#
.SYNOPSIS
    Vicarius vScript: deploy a Policy Studio package (ZIP) with everything under C:\temp.

.DESCRIPTION
    1. Finds the uploaded ZIP (next to this script, in the current folder or in C:\temp).
    2. Makes sure C:\temp exists (creates it admin-only if missing) and is not writable by standard users.
    3. MOVES the ZIP into a new private folder C:\temp\ClipSanitizer-Deploy-<guid> and extracts it there.
    4. Reads the pinned values (MSI SHA-256, key fingerprint, policy id) from the package's Install.cmd and
       runs Deploy-ClipSanitizerEnterprise.ps1 with them. The deploy script is loaded as text, not run as a
       .ps1 file, so it also works where an execution policy blocks unsigned script FILES.
    5. Writes the deploy and msiexec logs to C:\temp\ClipSanitizer-Logs and removes the work folder.

    Run as SYSTEM. Exit 0 = success (3010 "restart needed" is reported as success).
#>
$ErrorActionPreference = "Stop"

$ZipName  = "ClipSanitizer-mind-policy-rev2.zip"    # the package to deploy
$TempRoot = "C:\temp"
$LogDir   = Join-Path $TempRoot "ClipSanitizer-Logs"
$WorkDir  = $null
$ExitCode = 1
# SYSTEM, Administrators, and Windows' own TrustedInstaller may own C:\temp; nobody else.
$TrustedOwners = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
$UserSids      = @("S-1-1-0", "S-1-5-11", "S-1-5-32-545")   # Everyone, Authenticated Users, Users
$AdminOnlySddl = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

function Log([string]$Message) { Write-Output "[ClipSanitizer] $Message" }

function New-PrivateDirectory([string]$Path) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($AdminOnlySddl)
    [IO.Directory]::CreateDirectory($Path, $acl) | Out-Null
}

# Rights that let a standard user replace what SYSTEM is about to run.
# Parent (C:\temp): DeleteChild, WriteDAC, WriteOwner, GENERIC_ALL - with those, a user could rename or delete
#   our private sub-folder. Plain "Modify" (inherited from C:\ on most servers) cannot touch it, so it is fine.
# Our own folders: also any write / delete right at all.
$ParentMask  = 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000
$PrivateMask = $ParentMask -bor 0x2 -bor 0x4 -bor 0x10 -bor 0x100 -bor 0x10000 -bor 0x40000000

# Not a link, owned by SYSTEM / Administrators, and no dangerous rights for standard users.
function Assert-SafeFolder([string]$Path, [int64]$Mask) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer) { throw "$Path is not a folder" }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Path is a junction or symbolic link" }
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $TrustedOwners) { throw "$Path is owned by $owner, not by SYSTEM or Administrators" }
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq "Allow" -and $ace.IdentityReference.Value -in $UserSids -and
            ([int64][int]$ace.FileSystemRights -band $Mask) -ne 0) {
            throw "$Path gives standard users too much control ($($ace.IdentityReference.Value): $($ace.FileSystemRights)). Restrict it to SYSTEM and Administrators first."
        }
    }
}

function Get-Pinned([string]$Text, [string]$Name, [string]$Pattern) {
    $m = [regex]::Match($Text, "-$Name\s+($Pattern)(\s|\^|$)")
    if (-not $m.Success) { throw "Install.cmd does not contain -$Name" }
    return $m.Groups[1].Value
}

try {
    Log "Starting ClipSanitizer Enterprise deployment"
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Administrator or SYSTEM privileges required"
    }
    Log "Running as $($identity.Name)"

    # ---- C:\temp: create if missing (admin-only), otherwise verify it is safe
    if (Test-Path -LiteralPath $TempRoot) {
        Assert-SafeFolder $TempRoot $ParentMask
        Log "$TempRoot exists and is safe to use"
    } else {
        New-PrivateDirectory $TempRoot
        Log "Created $TempRoot (SYSTEM and Administrators only)"
    }
    if (-not (Test-Path -LiteralPath $LogDir)) { New-PrivateDirectory $LogDir }
    Assert-SafeFolder $LogDir $PrivateMask

    # ---- find the uploaded ZIP (Vicarius places attachments next to the script)
    $searchPaths = @($PSScriptRoot, (Get-Location).Path, $TempRoot) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    $zip = $null
    foreach ($folder in $searchPaths) {
        $zip = Get-ChildItem -LiteralPath $folder -Filter $ZipName -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($zip) { break }
    }
    if (-not $zip) { throw "Package not found: $ZipName (looked in: $($searchPaths -join ', '))" }
    Log "Package found: $($zip.FullName)"

    # ---- move it into a NEW private folder under C:\temp and extract there
    $WorkDir = Join-Path $TempRoot ("ClipSanitizer-Deploy-" + [guid]::NewGuid().ToString("N"))
    New-PrivateDirectory $WorkDir
    Assert-SafeFolder $WorkDir $PrivateMask
    $localZip = Join-Path $WorkDir $ZipName
    Move-Item -LiteralPath $zip.FullName -Destination $localZip
    Log "Package moved to $localZip"
    $extractDir = Join-Path $WorkDir "package"
    New-PrivateDirectory $extractDir
    Expand-Archive -LiteralPath $localZip -DestinationPath $extractDir -Force
    Log "Extracted to $extractDir"

    $install = Get-ChildItem -LiteralPath $extractDir -Filter "Install.cmd" -File -Recurse | Select-Object -First 1
    if (-not $install) { throw "Install.cmd not found in the package" }
    $pkg = $install.DirectoryName
    $files = @{
        Msi    = Join-Path $pkg "ClipSanitizer-Enterprise-x64.msi"
        Deploy = Join-Path $pkg "Deploy-ClipSanitizerEnterprise.ps1"
        Policy = Join-Path $pkg "policy.json"
        Key    = Join-Path $pkg "signing-key.public.json"
    }
    foreach ($f in $files.Values) { if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "Required file missing: $(Split-Path -Leaf $f)" } }

    # ---- the values Install.cmd pins (the MSI hash and key fingerprint are checked by the deploy script)
    $cmdText  = [IO.File]::ReadAllText($install.FullName)
    $msiHash  = Get-Pinned $cmdText "ExpectedMsiSha256" "[0-9A-Fa-f]{64}"
    $keyPrint = Get-Pinned $cmdText "ExpectedFingerprint" "[0-9a-f]{64}"
    $policyId = Get-Pinned $cmdText "RequiredPolicyId" "[a-z0-9][a-z0-9._-]{0,63}"
    Log "Package: policy '$policyId', MSI SHA-256 $msiHash, key fingerprint $keyPrint"

    # ---- run the deploy script, loaded as text (no .ps1 file execution), in a child PowerShell
    $q = { param($s) "'" + ($s -replace "'", "''") + "'" }
    $command = "& ([scriptblock]::Create([IO.File]::ReadAllText($(& $q $files.Deploy)))) -Action Install " +
               "-MsiPath $(& $q $files.Msi) -ExpectedMsiSha256 $msiHash " +
               "-PublicKeyFile $(& $q $files.Key) -ExpectedFingerprint $keyPrint " +
               "-PolicyFile $(& $q $files.Policy) -SetRevisionFloor -RequiredPolicyId $policyId -RestartRunning " +
               "-LogDir $(& $q $LogDir); exit `$LASTEXITCODE"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    Log "Installing (logs: $LogDir)"
    $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -ArgumentList "-NoProfile", "-NonInteractive", "-EncodedCommand", $encoded -Wait -PassThru -NoNewWindow
    $ExitCode = $p.ExitCode
    Log "Deploy script exit code: $ExitCode"
    if ($ExitCode -eq 3010) { Log "Installed - a restart completes the file replacement"; $ExitCode = 0 }
    if ($ExitCode -ne 0) { throw "Installation failed with exit code $ExitCode (see $LogDir\Deploy-ClipSanitizerEnterprise.log)" }
    Log "Deployment completed successfully"
}
catch {
    Log "ERROR: $($_.Exception.Message)"
    if ($ExitCode -eq 0) { $ExitCode = 1 }
}
finally {
    if ($WorkDir -and (Test-Path -LiteralPath $WorkDir)) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
        Log "Removed $WorkDir"
    }
}
exit $ExitCode
