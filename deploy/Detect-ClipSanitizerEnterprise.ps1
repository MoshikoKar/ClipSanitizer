<#
.SYNOPSIS
    Detection script for Intune Win32 apps / Configuration Manager script detection.

.DESCRIPTION
    Writes a line to STDOUT and exits 0 when ClipSanitizer Enterprise at -MinimumVersion or newer is installed
    (per Windows Installer, by upgrade code). Otherwise writes nothing and exits 1 - which both Intune and
    Configuration Manager treat as "not detected". Windows PowerShell 5.1, runs as SYSTEM, read-only.

    Edit $MinimumVersion below when you publish a new version (Intune does not pass parameters to detection
    scripts).
#>
param([string]$MinimumVersion = "0.3.2")

$UpgradeCode = "{3E0FDAC5-EE62-4B4B-871D-D2A03A2E1E4A}"
try {
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $codes = $wi.GetType().InvokeMember("RelatedProducts", [Reflection.BindingFlags]::GetProperty, $null, $wi, @($UpgradeCode))
    foreach ($code in $codes) {
        $v = $wi.GetType().InvokeMember("ProductInfo", [Reflection.BindingFlags]::GetProperty, $null, $wi, @($code, "VersionString"))
        if ([version]$v -ge [version]$MinimumVersion) {
            Write-Output "ClipSanitizer Enterprise $v installed"
            exit 0
        }
    }
} catch {
    # Not detected.
}
exit 1
