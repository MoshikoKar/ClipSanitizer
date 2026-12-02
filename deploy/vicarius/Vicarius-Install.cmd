@echo off
rem ClipSanitizer Enterprise - Vicarius vScript (CMD). Install AND update: the same script for every package.
rem
rem In Vicarius: Automation > Run Script > Write Script > Windows > select CMD (NOT PowerShell - in that mode
rem Vicarius saves the script as a .ps1 file, which a GPO enforcing AllSigned blocks) > paste this file >
rem attach the package's .msi (any name, exactly one .msi) > run on the assets. Nothing here needs editing:
rem for a new agent version or a new policy revision, only replace the attached .msi.
rem
rem   not installed      -> installs the agent and the organisation policy
rem   older installed    -> upgrades in place (never uninstall first)
rem   same package       -> nothing changes, exit 0 (safe to run again)
rem   newer installed    -> the older package is refused (rollback protection), exit 1603
rem
rem Computers without the Microsoft Edge WebView2 Runtime (Windows Server 2016/2019): also attach
rem MicrosoftEdgeWebView2RuntimeInstallerX64.exe ("Evergreen Standalone Installer", x64, from
rem https://developer.microsoft.com/microsoft-edge/webview2/); it is installed only where missing.
rem
rem Exit codes: 0 success (3010/1641 "restart pending" reported as 0), 2 installed but WebView2 missing,
rem 1619 no .msi attached, 87 more than one .msi attached, other = msiexec error (log lines are printed).
setlocal EnableExtensions

set "HERE=%~dp0"
set "MSI="
set /a COUNT=0
for %%F in ("%HERE%*.msi") do (set "MSI=%%~fF" & set /a COUNT+=1)
if %COUNT%==0 for %%F in ("%CD%\*.msi") do (set "MSI=%%~fF" & set /a COUNT+=1)
if %COUNT%==0 goto :nomsi
if %COUNT% GTR 1 goto :manymsi

set "WV2=%HERE%MicrosoftEdgeWebView2RuntimeInstallerX64.exe"
if not exist "%WV2%" set "WV2=%CD%\MicrosoftEdgeWebView2RuntimeInstallerX64.exe"

call :state
echo [ClipSanitizer] Before: %STATE%
echo [ClipSanitizer] Package: %MSI%

call :haswv2
if not errorlevel 1 goto :msi
if not exist "%WV2%" goto :msi
echo [ClipSanitizer] Installing the Microsoft Edge WebView2 Runtime
start "" /wait "%WV2%" /silent /install
echo [ClipSanitizer] WebView2 installer exit code %ERRORLEVEL%

:msi
set "LOG=%TEMP%\ClipSanitizer-msiexec-%RANDOM%%RANDOM%.log"
start "" /wait msiexec.exe /i "%MSI%" /qn /norestart /l*v "%LOG%"
set RC=%ERRORLEVEL%
echo [ClipSanitizer] msiexec exit code %RC% - log: %LOG%
if "%RC%"=="3010" set RC=0
if "%RC%"=="1641" set RC=0
call :state
echo [ClipSanitizer] After:  %STATE%
if not "%RC%"=="0" goto :msifailed
call :haswv2
if not errorlevel 1 exit /b 0
echo [ClipSanitizer] ClipSanitizer is installed, but the Microsoft Edge WebView2 Runtime is missing, so it
echo [ClipSanitizer] cannot start. Attach MicrosoftEdgeWebView2RuntimeInstallerX64.exe and run again.
exit /b 2

:msifailed
if "%RC%"=="1603" echo [ClipSanitizer] 1603 also means "older than what is installed" - deploy the newest package.
if exist "%LOG%" findstr /i /c:"error " /c:"return value 3" /c:"refus" "%LOG%"
exit /b %RC%

:nomsi
echo [ClipSanitizer] No .msi found next to the script (%HERE%) or in %CD%. Attach the package's .msi.
exit /b 1619

:manymsi
echo [ClipSanitizer] %COUNT% .msi files are attached - attach only the newest package's .msi.
exit /b 87

rem ---- STATE = installed version and policy revision floor (read-only)
:state
set "VER="
set "REV="
for /f "tokens=3" %%A in ('reg query "HKLM\SOFTWARE\ClipSanitizer\Enterprise" /v Version 2^>nul ^| find "Version"') do set "VER=%%A"
for /f "tokens=3" %%A in ('reg query "HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise" /v MinimumPolicyRevision 2^>nul ^| find "MinimumPolicyRevision"') do set /a REV=%%A
if not defined REV set "REV=none"
if not defined VER (set "STATE=ClipSanitizer Enterprise not installed") else (set "STATE=ClipSanitizer Enterprise %VER%, policy revision %REV%")
exit /b 0

rem ---- errorlevel 0 when the WebView2 Runtime is installed per machine
:haswv2
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" /v pv >nul 2>&1
exit /b %ERRORLEVEL%
