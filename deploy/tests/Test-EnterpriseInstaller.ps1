<#
.SYNOPSIS
    End-to-end installer test for ClipSanitizer Enterprise. Run ELEVATED on a disposable machine / CI runner.

.DESCRIPTION
    Exercises the real MSI through Deploy-ClipSanitizerEnterprise.ps1:
      clean install + trust + policy, ACL of the policy folder, enrollment, Policy Studio switch, idempotent
      re-run, tampered / rolled-back policy rejection, atomic policy update, status, upgrade (policy and trust
      preserved), uninstall (policy kept), full cleanup, the script-free organisation MSI (install, same-version
      policy upgrade, older revision refused), and - with -PreviousMsiPath - an upgrade from the previous
      RELEASE (e.g. 0.3.0 -> 0.3.1) without uninstalling first. Exits non-zero if any assertion failed.
      Without -UpgradeMsiPath, the "next version" MSI is made from -MsiPath by raising its ProductVersion.
#>
param(
    [Parameter(Mandatory = $true)][string]$MsiPath,
    [string]$UpgradeMsiPath,
    # MSI of the previous release, built from its own commit (CI: 0.3.0 at 2045d0f).
    [string]$PreviousMsiPath,
    [Parameter(Mandatory = $true)][string]$PolicyTool,
    [string]$LogDir
)
$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "This test installs a per-machine MSI and must run elevated (Administrator)." -ForegroundColor Red
    exit 2
}
$Deploy = Join-Path $PSScriptRoot "..\Deploy-ClipSanitizerEnterprise.ps1"
$Repo = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$Work = Join-Path $env:TEMP ("cs-installer-test-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
if (-not $LogDir) { $LogDir = Join-Path $Work "logs" }
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$DataDir = Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "ClipSanitizer\Enterprise"
$PolicyFile = Join-Path $DataDir "policy.json"
$script:Failures = 0

function Assert([bool]$Condition, [string]$Message) {
    if ($Condition) { Write-Host "PASS  $Message" } else { Write-Host "FAIL  $Message" -ForegroundColor Red; $script:Failures++ }
}

function Invoke-Deploy([hashtable]$Params) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $Deploy)
    foreach ($k in $Params.Keys) {
        if ($Params[$k] -is [switch] -or $Params[$k] -is [bool]) { if ($Params[$k]) { $argList += "-$k" } }
        else { $argList += "-$k"; $argList += [string]$Params[$k] }
    }
    $argList += @("-LogDir", $LogDir)
    # Judge the child by its exit code; PS 5.1 would otherwise turn its stderr into a terminating error.
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $out = & powershell.exe @argList 2>&1 | ForEach-Object { "$_" } | Out-String; $code = $LASTEXITCODE }
    finally { $ErrorActionPreference = $saved }
    Write-Host ($out.Trim() -replace "(?m)^", "      ")
    return $code
}

function New-SignedPolicy([int]$Revision, [string]$Name, [switch]$Legacy) {
    $src = Get-Content -LiteralPath (Join-Path $Repo "policies\examples\default-enterprise.json") -Raw | ConvertFrom-Json
    $src.revision = $Revision
    $src.PSObject.Properties.Remove('$schema')
    if ($Legacy) {
        # Only fields the previous release (0.3.0) understands.
        $src.PSObject.Properties.Remove('support')
        $src.min_agent_version = "0.3.0"
    }
    $plain = Join-Path $Work "$Name.json"
    [IO.File]::WriteAllText($plain, ($src | ConvertTo-Json -Depth 10))
    $signed = Join-Path $Work "$Name.signed.json"
    & $PolicyTool sign $plain --key $script:PrivateKey --out $signed | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "signing $Name failed" }
    return $signed
}

function Get-MsiVersion([string]$Path) { return Get-MsiProperty $Path "ProductVersion" }

# Copy of an MSI with a higher ProductVersion (new product / package code): a real major upgrade without a rebuild.
function New-NextVersionMsi([string]$Path, [string]$Out) {
    $v = [version](Get-MsiVersion $Path)
    $next = "{0}.{1}.{2}" -f $v.Major, $v.Minor, ($v.Build + 1)
    Copy-Item -LiteralPath $Path -Destination $Out -Force
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $db = $wi.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $wi, @($Out, 1))
    foreach ($kv in @(@("ProductVersion", $next), @("ProductCode", ("{" + [guid]::NewGuid().ToString().ToUpper() + "}")))) {
        $q = "UPDATE ``Property`` SET ``Value``='$($kv[1])' WHERE ``Property``='$($kv[0])'"
        $view = $db.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $db, @($q))
        $view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null) | Out-Null
        $view.GetType().InvokeMember("Close", "InvokeMethod", $null, $view, $null) | Out-Null
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
    $si = $db.GetType().InvokeMember("SummaryInformation", "GetProperty", $null, $db, @(20))
    $si.GetType().InvokeMember("Property", "SetProperty", $null, $si, @(9, ("{" + [guid]::NewGuid().ToString().ToUpper() + "}"))) | Out-Null
    $si.GetType().InvokeMember("Persist", "InvokeMethod", $null, $si, $null) | Out-Null
    $db.GetType().InvokeMember("Commit", "InvokeMethod", $null, $db, $null) | Out-Null
    foreach ($o in $si, $db, $wi) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) }
    $si = $null; $db = $null; $wi = $null
    [GC]::Collect(); [GC]::WaitForPendingFinalizers(); [GC]::Collect()
    # The database must be closed before msiexec / the deploy script open it.
    for ($i = 0; $i -lt 20; $i++) {
        try { $fs = [IO.File]::Open($Out, "Open", "ReadWrite", "None"); $fs.Close(); break } catch { Start-Sleep -Milliseconds 250 }
    }
    return $next
}

function Get-MsiProperty([string]$Path, [string]$Name) {
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $db = $wi.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $wi, @($Path, 0))
    $view = $db.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $db, @("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$Name'"))
    $view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null) | Out-Null
    $rec = $view.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $view, $null)
    $v = $null
    if ($rec) { $v = $rec.GetType().InvokeMember("StringData", "GetProperty", $null, $rec, 1) }
    $view.GetType().InvokeMember("Close", "InvokeMethod", $null, $view, $null) | Out-Null
    foreach ($o in $rec, $view, $db, $wi) { if ($o) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) } }
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    return $v
}

# Status JSON from the deploy script (exit code ignored).
function Get-DeployStatus {
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Deploy -Action Status -LogDir $LogDir 2>$null | Out-String }
    finally { $ErrorActionPreference = $saved }
    # The child's log lines are printed before the JSON document: keep only the JSON.
    $start = ([regex]::Match($out, "(?m)^{")).Index; $end = $out.LastIndexOf("}")
    if (-not ($out -match "(?m)^{") -or $end -le $start) { throw "Status printed no JSON: $out" }
    return ($out.Substring($start, $end - $start + 1) | ConvertFrom-Json)
}

# machine-status from the INSTALLED policy tool (what the installed agent version sees).
function Get-MachineStatus {
    $dir = (Get-ItemProperty "HKLM:\SOFTWARE\ClipSanitizer\Enterprise").InstallDir
    return (& (Join-Path $dir "clipsan-policy.exe") machine-status | Out-String | ConvertFrom-Json)
}

$PolicyKey = "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise"

function Invoke-Msi([string]$Path, [string]$Name) {
    $log = Join-Path $LogDir "msiexec-$Name.log"
    $p = Start-Process -FilePath "msiexec.exe" -ArgumentList @("/i", "`"$Path`"", "/qn", "/norestart", "/l*v", "`"$log`"") -Wait -PassThru
    return $p.ExitCode
}

function Get-ActivePolicyRevision {
    $st = Get-DeployStatus
    if (-not $st.policy_valid) { return -1 }
    return [int](($st.policy_verify | Out-String | ConvertFrom-Json).revision)
}

# ---------------------------------------------------------------- keys and policies
$keyOut = & $PolicyTool keygen --out-dir (Join-Path $Work "keys") --comment "installer test" | Out-String
$script:PrivateKey = (Get-ChildItem (Join-Path $Work "keys") -Filter "*.private.json").FullName
$PublicKey = (Get-ChildItem (Join-Path $Work "keys") -Filter "*.public.json").FullName
$Fingerprint = ([regex]::Match($keyOut, "Fingerprint:\s+([0-9a-f]{64})")).Groups[1].Value
$KeyId = ([regex]::Match($keyOut, "Key id:\s+([0-9a-f]{16})")).Groups[1].Value
Assert ($Fingerprint.Length -eq 64 -and $KeyId.Length -eq 16) "keygen produced key $KeyId"
$Rev1 = New-SignedPolicy 1 "rev1"
$Rev2 = New-SignedPolicy 2 "rev2"
$Tampered = Join-Path $Work "tampered.signed.json"
$env1 = Get-Content -LiteralPath $Rev2 -Raw | ConvertFrom-Json
$payload = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env1.payload)).Replace('"standard"', '"strict"')
$env1.payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
$env1.payload | Out-Null
[IO.File]::WriteAllText($Tampered, ($env1 | ConvertTo-Json))

# ---------------------------------------------------------------- pre-created (untrusted) policy folder
# A standard user can create C:\ProgramData\ClipSanitizer before IT installs Enterprise and stay its owner,
# or make ...\Enterprise a junction. Simulate both: owner = Users, Enterprise = junction to a decoy folder.
$Root = Split-Path -Parent $DataDir
if (Test-Path -LiteralPath $Root) { & cmd.exe /d /c rmdir /s /q "$Root" }
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$Decoy = Join-Path $Work "decoy"
New-Item -ItemType Directory -Force -Path $Decoy | Out-Null
Set-Content -LiteralPath (Join-Path $Decoy "keep.txt") -Value "decoy"
$decoySddl = (Get-Acl -LiteralPath $Decoy).Sddl
& cmd.exe /d /c mklink /J "$DataDir" "$Decoy" | Out-Null
& icacls.exe $Root /setowner "*S-1-5-32-545" /L /Q | Out-Null
$setupOwner = (Get-Acl -LiteralPath $Root).GetOwner([Security.Principal.SecurityIdentifier]).Value
Assert ($setupOwner -eq "S-1-5-32-545" -and ((Get-Item -LiteralPath $DataDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) "setup: user-owned folder with a junction pre-created"

# ---------------------------------------------------------------- clean install
$code = Invoke-Deploy @{ Action = "Install"; MsiPath = $MsiPath; PublicKeyFile = $PublicKey; ExpectedFingerprint = $Fingerprint;
                         PolicyFile = $Rev1; SetRevisionFloor = $true }
Assert ($code -eq 0) "clean silent install exits 0 (got $code)"
Assert ((Get-Acl -LiteralPath $Root).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq "S-1-5-32-544") "pre-created folder replaced: now owned by Administrators"
Assert (-not ((Get-Item -LiteralPath $DataDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) "policy folder is a real folder, not the junction"
Assert ((Test-Path -LiteralPath (Join-Path $Decoy "keep.txt")) -and (Get-Acl -LiteralPath $Decoy).Sddl -eq $decoySddl -and -not (Test-Path (Join-Path $Decoy "policy.json"))) "junction target untouched (no ACL rewrite, no files written, nothing deleted)"
$aside = @(Get-ChildItem -LiteralPath (Split-Path -Parent $Root) -Directory -Filter "ClipSanitizer.untrusted-*")
Assert ($aside.Count -ge 1) "untrusted folder moved aside, not adopted"
$rootAcl = Get-Acl -LiteralPath $Root
Assert ($rootAcl.AreAccessRulesProtected) "parent folder does not inherit ProgramData's create rights for Users"
$aside | ForEach-Object { & cmd.exe /d /c rmdir /s /q "$($_.FullName)" }  # rmdir removes the junction, not its target
$inst = Get-ItemProperty "HKLM:\SOFTWARE\ClipSanitizer\Enterprise"
Assert (Test-Path (Join-Path $inst.InstallDir "ClipSanitizerEnterprise.exe")) "main exe installed per-machine at $($inst.InstallDir)"
Assert (Test-Path (Join-Path $inst.InstallDir "clipsan-policy.exe")) "policy tool installed"
Assert ($inst.InstallDir -like "*Program Files*") "installed under Program Files"
Assert ([bool](Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "ClipSanitizer Enterprise" -ErrorAction SilentlyContinue)) "all-users autostart registered"
Assert (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\ClipSanitizer Enterprise") "event log source registered"
$trust = Get-ItemProperty "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys" -ErrorAction SilentlyContinue
Assert ($trust -and $trust.$KeyId) "trusted key provisioned and still present after the revision floor was written"
$floor = Get-ItemProperty "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise" -ErrorAction SilentlyContinue
Assert ($floor -and $floor.MinimumPolicyRevision -eq 1) "machine revision floor written (revision 1)"
Assert (Test-Path $PolicyFile) "policy deployed"
$support = Get-ItemProperty "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise\Support" -ErrorAction SilentlyContinue
Assert ($support -and $support.Contact -eq "Contoso IT Service Desk" -and $support.Email -eq "servicedesk@contoso.example") "IT support contact from the policy recorded for users"
Assert ((Get-ItemProperty $PolicyKey -ErrorAction SilentlyContinue).Enrolled -eq 1) "computer enrolled (agents fail closed without a valid policy)"
$ms = Get-MachineStatus
Assert ($ms.enrolled -eq $true -and $ms.policy_studio_enabled -eq $false) "installed agent sees: enrolled, Policy Studio disabled by default"
$code = Invoke-Deploy @{ Action = "EnableStudio" }
Assert ($code -eq 0 -and (Get-MachineStatus).policy_studio_enabled -eq $true) "EnableStudio turns the Policy Studio on (exit $code)"
$code = Invoke-Deploy @{ Action = "DisableStudio" }
Assert ($code -eq 0 -and (Get-MachineStatus).policy_studio_enabled -eq $false) "DisableStudio turns it off again (exit $code)"
# SIDs directly: registry ACLs hold capability SIDs that cannot be translated to names.
# Write-type rights incl. generic ones: SetValue, CreateSubKey, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL / WRITE.
$keyWriteMask = 0x2 -bor 0x4 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
$usersWriteKey = (Get-Acl -Path $PolicyKey).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
    $_.AccessControlType -eq "Allow" -and $_.IdentityReference.Value -in @("S-1-5-32-545", "S-1-1-0", "S-1-5-11") -and
    ([int64][int]$_.RegistryRights -band $keyWriteMask) -ne 0
}
Assert (-not $usersWriteKey) "Users cannot write the enrollment / Policy Studio switches (HKLM Policies)"

$acl = Get-Acl -LiteralPath $DataDir
Assert ($acl.AreAccessRulesProtected) "policy folder does not inherit ProgramData permissions"
# Write-type rights only (Modify also contains the read / execute bits that Users legitimately have).
$writeMask = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
$nonAdmins = @("S-1-5-32-545", "S-1-1-0", "S-1-5-11")
foreach ($item in $DataDir, $PolicyFile) {
    $usersWrite = (Get-Acl -LiteralPath $item).Access | Where-Object {
        $_.AccessControlType -eq "Allow" -and
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -in $nonAdmins -and
        ([int]$_.FileSystemRights -band $writeMask) -ne 0
    }
    Assert (-not $usersWrite) "Users / Everyone / Authenticated Users cannot write $item"
}
$fileAcl = Get-Acl -LiteralPath $PolicyFile
Assert (@($fileAcl.Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq "S-1-5-32-545" }).Count -ge 1) "Users can read the policy file (agents run as the user)"
Assert (@($fileAcl.Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq "S-1-5-18" }).Count -ge 1) "SYSTEM can access the policy file (no empty DACL)"

# ---------------------------------------------------------------- idempotency, rejection, update
$code = Invoke-Deploy @{ Action = "Install"; MsiPath = $MsiPath; PolicyFile = $Rev1 }
Assert ($code -eq 0) "re-running Install is a no-op (exit $code)"
$before = (Get-FileHash $PolicyFile).Hash
$code = Invoke-Deploy @{ Action = "SetPolicy"; PolicyFile = $Tampered }
Assert ($code -eq 30) "tampered policy rejected with exit 30 (got $code)"
Assert ((Get-FileHash $PolicyFile).Hash -eq $before) "active policy untouched after rejection"
$code = Invoke-Deploy @{ Action = "SetPolicy"; PolicyFile = $Rev2; SetRevisionFloor = $true }
Assert ($code -eq 0) "revision 2 activated (exit $code)"
$code = Invoke-Deploy @{ Action = "SetPolicy"; PolicyFile = $Rev1 }
Assert ($code -eq 30) "rollback to revision 1 refused by the machine floor (exit $code)"
$code = Invoke-Deploy @{ Action = "SetTrust"; PublicKeyFile = $PublicKey; ExpectedFingerprint = ("0" * 64) }
Assert ($code -eq 20) "trust provisioning with a wrong fingerprint refused (exit $code)"
$code = Invoke-Deploy @{ Action = "Status" }
Assert ($code -eq 0) "Status reports installed + valid policy (exit $code)"
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "..\Detect-ClipSanitizerEnterprise.ps1") | Out-Host
Assert ($LASTEXITCODE -eq 0) "detection script detects the install"

# ---------------------------------------------------------------- upgrade
if (-not $UpgradeMsiPath) {
    $UpgradeMsiPath = Join-Path $Work "next-version.msi"
    $nextVersion = New-NextVersionMsi $MsiPath $UpgradeMsiPath
    Write-Host "      next-version MSI $nextVersion made from $MsiPath"
}
if ($UpgradeMsiPath) {
    $policyHash = (Get-FileHash $PolicyFile).Hash
    $code = Invoke-Deploy @{ Action = "Install"; MsiPath = $UpgradeMsiPath; RestartRunning = $true }
    Assert ($code -eq 0 -or $code -eq 3010) "silent upgrade succeeds (exit $code)"
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $codes = @($wi.GetType().InvokeMember("RelatedProducts", "GetProperty", $null, $wi, @("{3E0FDAC5-EE62-4B4B-871D-D2A03A2E1E4A}")))
    Assert ($codes.Count -eq 1) "exactly one Enterprise product registered after upgrade (major upgrade, not side-by-side)"
    Assert ((Get-FileHash $PolicyFile).Hash -eq $policyHash) "policy preserved across upgrade"
    $trust = Get-ItemProperty "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys" -ErrorAction SilentlyContinue
    Assert ($trust -and $trust.$KeyId) "trust key preserved across upgrade"
    $code = Invoke-Deploy @{ Action = "Install"; MsiPath = $MsiPath }
    Assert ($code -eq 12) "downgrade refused (exit $code)"
}

# ---------------------------------------------------------------- uninstall
$code = Invoke-Deploy @{ Action = "Uninstall" }
Assert ($code -eq 0 -or $code -eq 3010) "silent uninstall (exit $code)"
Assert (-not (Test-Path "HKLM:\SOFTWARE\ClipSanitizer\Enterprise")) "machine registration removed"
Assert (-not (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "ClipSanitizer Enterprise" -ErrorAction SilentlyContinue)) "autostart removed"
Assert (Test-Path $PolicyFile) "policy kept by a plain uninstall (reinstall keeps working)"
$code = Invoke-Deploy @{ Action = "Uninstall"; RemovePolicy = $true; RemoveTrust = $true }
Assert ($code -eq 0) "cleanup uninstall (exit $code)"
Assert (-not (Test-Path $DataDir)) "policy folder removed"
Assert (-not (Test-Path "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise")) "trust keys, enrollment and support contact removed"

# ---------------------------------------------------------------- organisation MSI: the whole deployment, no scripts
$Org1 = Join-Path $Work "org-rev1.msi"
$Org2 = Join-Path $Work "org-rev2.msi"
& $PolicyTool build-msi --msi $MsiPath --policy $Rev1 --public-key $PublicKey --out $Org1 | Out-Host
& $PolicyTool build-msi --msi $MsiPath --policy $Rev2 --public-key $PublicKey --out $Org2 | Out-Host
Assert ((Test-Path $Org1) -and (Test-Path $Org2)) "clipsan-policy build-msi made the organisation MSIs"
$code = Invoke-Msi $Org1 "org-rev1"
Assert ($code -eq 0 -or $code -eq 3010) "organisation MSI (revision 1) installs with plain msiexec, no scripts (exit $code)"
Assert ((Get-ActivePolicyRevision) -eq 1) "its policy (revision 1) is active and valid"
Assert ([bool](Get-ItemProperty "$PolicyKey\TrustedKeys" -ErrorAction SilentlyContinue).$KeyId) "its key is trusted"
$pk = Get-ItemProperty $PolicyKey
Assert ($pk.Enrolled -eq 1 -and $pk.RequiredPolicyId -eq "contoso-default" -and $pk.MinimumPolicyRevision -eq 1) "computer enrolled, policy id pinned, revision floor 1"
Assert ((Get-ItemProperty "$PolicyKey\Support" -ErrorAction SilentlyContinue).Contact -eq "Contoso IT Service Desk") "support contact recorded"
Assert ((Get-Acl -LiteralPath $DataDir).AreAccessRulesProtected -and
        (Get-Acl -LiteralPath $DataDir).GetOwner([Security.Principal.SecurityIdentifier]).Value -in @("S-1-5-32-544", "S-1-5-18")) "policy folder protected and owned by Administrators"
$secret = (Get-MsiProperty $Org1 "CS_PROVISION").Substring(0, 60)
Assert (-not (Select-String -LiteralPath (Join-Path $LogDir "msiexec-org-rev1.log") -SimpleMatch $secret -Quiet)) "embedded policy data is hidden from the installation log"
$code = Invoke-Msi $Org2 "org-rev2"
Assert ($code -eq 0 -or $code -eq 3010) "newer organisation MSI (same agent version) upgrades in place (exit $code)"
Assert ((Get-ActivePolicyRevision) -eq 2 -and (Get-ItemProperty $PolicyKey).MinimumPolicyRevision -eq 2) "revision 2 active, floor raised to 2"
$wi = New-Object -ComObject WindowsInstaller.Installer
$codes = @($wi.GetType().InvokeMember("RelatedProducts", "GetProperty", $null, $wi, @("{3E0FDAC5-EE62-4B4B-871D-D2A03A2E1E4A}")))
Assert ($codes.Count -eq 1) "still exactly one Enterprise product"
$code = Invoke-Msi $Org1 "org-rev1-again"
Assert ($code -ne 0 -and $code -ne 3010) "older organisation MSI refused (rollback protection, exit $code)"
Assert ((Get-ActivePolicyRevision) -eq 2) "revision 2 still active after the refused rollback"
$code = Invoke-Deploy @{ Action = "Uninstall"; RemovePolicy = $true; RemoveTrust = $true }
Assert ($code -eq 0 -or $code -eq 3010) "organisation MSI removed with full cleanup (exit $code)"
Assert (-not (Test-Path $PolicyKey) -and -not (Test-Path $DataDir)) "nothing left behind"

# ---------------------------------------------------------------- upgrade from the previous release
if ($PreviousMsiPath) {
    $prev = Get-MsiVersion $PreviousMsiPath
    $cur = Get-MsiVersion $MsiPath
    Assert ([version]$prev -lt [version]$cur) "previous release $prev is older than this build $cur"
    $Legacy1 = New-SignedPolicy 1 "legacy1" -Legacy
    $code = Invoke-Deploy @{ Action = "Install"; MsiPath = $PreviousMsiPath; PublicKeyFile = $PublicKey; ExpectedFingerprint = $Fingerprint;
                             PolicyFile = $Legacy1; SetRevisionFloor = $true; RequiredPolicyId = "contoso-default" }
    Assert ($code -eq 0) "release $prev installed and provisioned (exit $code)"
    Assert ((Get-ItemProperty "HKLM:\SOFTWARE\ClipSanitizer\Enterprise").Version -eq $prev) "installed version reported as $prev"
    # Deployments made with $prev's own deploy script carry no Enrolled marker: the upgrade must still be managed.
    Remove-ItemProperty -LiteralPath $PolicyKey -Name "Enrolled" -ErrorAction SilentlyContinue
    $policyHash = (Get-FileHash $PolicyFile).Hash
    $code = Invoke-Deploy @{ Action = "Install"; MsiPath = $MsiPath; RestartRunning = $true }
    Assert ($code -eq 0 -or $code -eq 3010) "upgrade $prev -> $cur in place, without uninstalling first (exit $code)"
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $codes = @($wi.GetType().InvokeMember("RelatedProducts", "GetProperty", $null, $wi, @("{3E0FDAC5-EE62-4B4B-871D-D2A03A2E1E4A}")))
    Assert ($codes.Count -eq 1) "exactly one Enterprise product registered after $prev -> $cur"
    $inst = Get-ItemProperty "HKLM:\SOFTWARE\ClipSanitizer\Enterprise"
    Assert ($inst.Version -eq $cur) "registry reports version $cur (got $($inst.Version))"
    $exeVersion = (Get-Item (Join-Path $inst.InstallDir "ClipSanitizerEnterprise.exe")).VersionInfo.ProductVersion
    Assert ($exeVersion -like "$cur*") "installed agent executable is $cur (got $exeVersion)"
    $st = Get-DeployStatus
    Assert ($st.version -eq $cur -and $st.policy_valid -eq $true) "Status: version $cur, policy still valid under the new agent"
    Assert ((Get-FileHash $PolicyFile).Hash -eq $policyHash) "policy file preserved across $prev -> $cur"
    $trust = Get-ItemProperty "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys" -ErrorAction SilentlyContinue
    Assert ($trust -and $trust.$KeyId) "trusted key preserved across $prev -> $cur"
    $pk = Get-ItemProperty $PolicyKey
    Assert ($pk.MinimumPolicyRevision -eq 1 -and $pk.RequiredPolicyId -eq "contoso-default") "revision floor and required policy id preserved"
    $ms = Get-MachineStatus
    Assert ($ms.enrolled -eq $true -and $ms.installed_version -eq $cur) "upgraded agent recognises the $prev deployment as managed (fail closed)"
    $code = Invoke-Deploy @{ Action = "SetPolicy"; PolicyFile = $Rev2; SetRevisionFloor = $true }
    Assert ($code -eq 0) "a $cur policy (support section) activates after the upgrade (exit $code)"
    Assert ((Get-ItemProperty "$PolicyKey\Support" -ErrorAction SilentlyContinue).Contact -eq "Contoso IT Service Desk") "support contact recorded after the upgrade"
    $code = Invoke-Deploy @{ Action = "Install"; MsiPath = $PreviousMsiPath }
    Assert ($code -eq 12) "downgrade back to $prev refused (exit $code)"
    $code = Invoke-Deploy @{ Action = "Uninstall"; RemovePolicy = $true; RemoveTrust = $true }
    Assert ($code -eq 0 -or $code -eq 3010) "cleanup after the release upgrade test (exit $code)"
}

Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
if ($script:Failures) { Write-Host "$($script:Failures) assertion(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "All installer assertions passed"
exit 0
