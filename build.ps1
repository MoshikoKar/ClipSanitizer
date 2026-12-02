# Build ClipSanitizer release assets (both editions):
#
#   dist/ClipSanitizer-Setup.exe                 Personal per-user installer (name used by the in-app updater)
#   dist/ClipSanitizer-Personal-Setup.exe        same file, edition-explicit name
#   dist/ClipSanitizer-portable.zip              Personal portable exe + portable.txt (in-app updater)
#   dist/ClipSanitizer-Enterprise-x64.msi        Enterprise per-machine MSI (GPO / Intune / SCCM / RMM)
#   dist/ClipSanitizer-Enterprise-AdminKit.zip   clipsan-policy.exe, schema, example policies, deploy scripts, docs
#   dist/SHA256SUMS.txt
#
# Usage (from repo root, app closed):
#   .\build.ps1                     # everything
#   .\build.ps1 -SkipInstaller      # Personal portable + checksums only
#   .\build.ps1 -Edition Enterprise # Enterprise MSI + admin kit only
#
# Organisation-pinned Enterprise build (trust anchors compiled in, registry keys ignored):
#   $env:CLIPSAN_PINNED_KEYS = "<base64 public key>[,<base64 public key>]"; .\build.ps1 -Edition Enterprise
# Never put a PRIVATE key anywhere near this script.

[CmdletBinding()]
param(
    [switch]$SkipInstaller,
    [ValidateSet("All", "Personal", "Enterprise")]
    [string]$Edition = "All"
)

$ErrorActionPreference = "Stop"
if ($env:CLIPSAN_E2E_ALLOW_USER_WRITABLE_POLICY) {
    throw "CLIPSAN_E2E_ALLOW_USER_WRITABLE_POLICY is set: it disables the policy location check and is for local test builds only. Unset it to build release artifacts."
}
$Root = $PSScriptRoot
$Tauri = Join-Path $Root "src-tauri"
$Dist = Join-Path $Root "dist"
$Target = Join-Path $Root "target"
$EnterpriseTarget = Join-Path $Target "enterprise"
$AppName = "ClipSanitizer"
$BuildPersonal = $Edition -in @("All", "Personal")
$BuildEnterprise = ($Edition -in @("All", "Enterprise")) -and -not $SkipInstaller

# Native tools write progress to stderr. Windows PowerShell 5.1 turns redirected stderr into errors under
# ErrorActionPreference=Stop, so native calls run with Continue and are judged by their exit code only.
function Invoke-Checked([string]$What, [scriptblock]$Command) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $Command } finally { $ErrorActionPreference = $saved }
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

function Invoke-TauriBuild([string[]]$TauriArgs) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        # A locally installed `cargo tauri` wins; otherwise the prebuilt CLI from npm (seconds, instead of
        # compiling tauri-cli for ~10 minutes - this is what CI and the release workflow use).
        if (Get-Command cargo-tauri -ErrorAction SilentlyContinue) {
            cargo tauri build @TauriArgs
        } else {
            Write-Host "cargo-tauri not installed; using the prebuilt @tauri-apps/cli@2 from npm"
            npx --yes @tauri-apps/cli@2 build @TauriArgs
        }
    } finally { $ErrorActionPreference = $saved }
    if ($LASTEXITCODE -ne 0) { throw "tauri build $($TauriArgs -join ' ') failed" }
}

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

$Version = (Select-String -LiteralPath (Join-Path $Root "Cargo.toml") -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
Write-Host "ClipSanitizer version $Version"

New-Item -ItemType Directory -Force -Path $Dist | Out-Null
Get-ChildItem -LiteralPath $Dist -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "$AppName*" -or $_.Name -eq "SHA256SUMS.txt" -or $_.Name -like "*-staging" } |
    Remove-Item -Force -Recurse -ErrorAction SilentlyContinue

# The admin tool is needed by both the Enterprise MSI (bundled resource) and the admin kit.
Push-Location $Root
try {
    Invoke-Checked "cargo build clipsan-policy" { cargo build --release -p clipsan-policy }
} finally { Pop-Location }
$PolicyTool = Join-Path $Target "release\clipsan-policy.exe"

# ------------------------------------------------------------------ Personal
if ($BuildPersonal) {
    if ($env:CLIPSAN_PINNED_KEYS) { Write-Warning "CLIPSAN_PINNED_KEYS only affects Enterprise; ignored for Personal." }
    Push-Location $Tauri
    try {
        Write-Host "Building Personal release binary..."
        Invoke-Checked "cargo build (Personal)" { cargo build --release -p clip-sanitizer }
        if (-not $SkipInstaller) {
            Write-Host "Building Personal NSIS installer..."
            Invoke-TauriBuild @("--bundles", "nsis")
        }
    } finally { Pop-Location }

    $ReleaseExe = Join-Path $Target "release\clip-sanitizer.exe"
    if (-not (Test-Path -LiteralPath $ReleaseExe)) { throw "Missing release exe: $ReleaseExe" }

    $PortableDir = Join-Path $Dist "portable-staging"
    New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null
    Copy-Item -LiteralPath $ReleaseExe -Destination (Join-Path $PortableDir "$AppName.exe") -Force
    Set-Content -LiteralPath (Join-Path $PortableDir "portable.txt") -Value "portable" -NoNewline -Encoding ascii
    $PortableZip = Join-Path $Dist "$AppName-portable.zip"
    Compress-Archive -Path (Join-Path $PortableDir "*") -DestinationPath $PortableZip -Force
    Remove-Item -LiteralPath $PortableDir -Recurse -Force

    if (-not $SkipInstaller) {
        $NsisDir = Join-Path $Target "release\bundle\nsis"
        $SetupSrc = Get-ChildItem -LiteralPath $NsisDir -Filter "*_${Version}_*-setup.exe" -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $SetupSrc) { throw "NSIS setup exe for $Version not found under $NsisDir" }
        Copy-Item -LiteralPath $SetupSrc.FullName -Destination (Join-Path $Dist "$AppName-Setup.exe") -Force
        Copy-Item -LiteralPath $SetupSrc.FullName -Destination (Join-Path $Dist "$AppName-Personal-Setup.exe") -Force
    }
}

# ------------------------------------------------------------------ Enterprise
if ($BuildEnterprise) {
    Write-Host "Building Enterprise MSI (feature 'enterprise', target dir $EnterpriseTarget)..."
    if ($env:CLIPSAN_PINNED_KEYS) { Write-Host "  Organisation-pinned build: trusted keys compiled in." }
    $env:CARGO_TARGET_DIR = $EnterpriseTarget
    Push-Location $Tauri
    try {
        Invoke-TauriBuild @("--bundles", "msi", "--features", "enterprise", "--config", "tauri.enterprise.conf.json")
    } finally {
        Pop-Location
        Remove-Item Env:\CARGO_TARGET_DIR -ErrorAction SilentlyContinue
    }
    $MsiDir = Join-Path $EnterpriseTarget "release\bundle\msi"
    $MsiSrc = Get-ChildItem -LiteralPath $MsiDir -Filter "*_${Version}_x64*.msi" -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $MsiSrc) { throw "Enterprise MSI for $Version not found under $MsiDir" }
    Copy-Item -LiteralPath $MsiSrc.FullName -Destination (Join-Path $Dist "$AppName-Enterprise-x64.msi") -Force

    # Admin kit: everything an administrator needs, and nothing organisation-specific.
    $Kit = Join-Path $Dist "adminkit-staging"
    New-Item -ItemType Directory -Force -Path $Kit | Out-Null
    Copy-Item -LiteralPath $PolicyTool -Destination $Kit
    Copy-Item -Recurse -LiteralPath (Join-Path $Root "policies") -Destination (Join-Path $Kit "policies")
    Copy-Item -Recurse -LiteralPath (Join-Path $Root "deploy") -Destination (Join-Path $Kit "deploy")
    Copy-Item -Recurse -LiteralPath (Join-Path $Root "docs\enterprise") -Destination (Join-Path $Kit "docs")
    $forbidden = Get-ChildItem -LiteralPath $Kit -Recurse -File |
        Where-Object { $_.Name -like "*.private.json" -or $_.Name -like "*.pem" -or $_.Name -like "*.pfx" -or $_.Name -like "*.signed.json" }
    if ($forbidden) { throw "Refusing to package key or signed-policy files: $($forbidden.FullName -join ', ')" }
    Compress-Archive -Path (Join-Path $Kit "*") -DestinationPath (Join-Path $Dist "$AppName-Enterprise-AdminKit.zip") -Force
    Remove-Item -LiteralPath $Kit -Recurse -Force
}

# ------------------------------------------------------------------ checksums
$SumsPath = Join-Path $Dist "SHA256SUMS.txt"
$order = @("$AppName-portable.zip", "$AppName-Setup.exe", "$AppName-Personal-Setup.exe",
           "$AppName-Enterprise-x64.msi", "$AppName-Enterprise-AdminKit.zip")
$lines = foreach ($name in $order) {
    $p = Join-Path $Dist $name
    if (Test-Path -LiteralPath $p) { "$(Get-Sha256Hex $p)  $name" }
}
Set-Content -LiteralPath $SumsPath -Value ($lines -join "`n") -Encoding ascii
Write-Host "Wrote:"
Get-ChildItem -LiteralPath $Dist | ForEach-Object { Write-Host ("  {0,-45} {1,12:N0} bytes" -f $_.Name, $_.Length) }
Get-Content -LiteralPath $SumsPath | ForEach-Object { Write-Host "  $_" }
