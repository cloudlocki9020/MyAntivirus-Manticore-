@echo off
setlocal
title Manticore Diagnostics

rem Collects everything needed to diagnose "the app does not start" into a
rem single file on the Desktop. Send Manticore-diagnostics.txt back for support.

set "OUT=%USERPROFILE%\Desktop\Manticore-diagnostics.txt"
set "LOGS=%LOCALAPPDATA%\Manticore\logs"
set "APP_ZIP=%LOCALAPPDATA%\Programs\Manticore"
set "APP_MSI=C:\Program Files\Manticore"
set "APP_MSI86=C:\Program Files (x86)\Manticore"
set "APPDIR="

if not exist "%APP_MSI%\Manticore.exe" if exist "%APP_MSI86%\Manticore.exe" set "APP_MSI=%APP_MSI86%"
if exist "%APP_MSI%\Manticore.exe" set "APPDIR=%APP_MSI%"
if exist "%APP_ZIP%\Manticore.exe" set "APPDIR=%APP_ZIP%"
if exist "%APP_MSI%\Manticore.exe" if exist "%APP_ZIP%\Manticore.exe" (
  echo Both installs exist; collecting from both.
)

echo Collecting Manticore diagnostics, please wait...

> "%OUT%" echo === Manticore diagnostics ===
>> "%OUT%" echo Generated: %DATE% %TIME%
>> "%OUT%" echo Computer: %COMPUTERNAME%  User: %USERNAME%
>> "%OUT%" echo OS: %OS%  Arch: %PROCESSOR_ARCHITECTURE%  Proc: %PROCESSOR_IDENTIFIER%

>> "%OUT%" echo.
>> "%OUT%" echo === Is Manticore.exe running right now? ===
>> "%OUT%" tasklist /FI "IMAGENAME eq Manticore.exe" 2>&1

>> "%OUT%" echo.
>> "%OUT%" echo === Installed folders ===
>> "%OUT%" echo --- MSI folder (%APP_MSI%) ---
>> "%OUT%" echo --- MSI x86 folder (%APP_MSI86%) ---
if exist "%APP_MSI86%" (dir /O-N "%APP_MSI86%" >> "%OUT%" 2>&1) else >> "%OUT%" echo not found
if exist "%APP_MSI%" (dir /O-N "%APP_MSI%" >> "%OUT%" 2>&1) else >> "%OUT%" echo not found
>> "%OUT%" echo --- Per-user folder (%APP_ZIP%) ---
if exist "%APP_ZIP%" (dir /O-N "%APP_ZIP%" >> "%OUT%" 2>&1) else >> "%OUT%" echo not found

>> "%OUT%" echo.
>> "%OUT%" echo === File versions ===
if defined APPDIR (
  powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "foreach ($f in @('Manticore.exe','Manticore.dll','Manticore.Core.dll','hostfxr.dll','coreclr.dll')) { $p = Join-Path '%APPDIR%' $f; if (Test-Path $p) { $i = Get-Item $p; '{0}: {1} bytes, version {2}' -f $f, $i.Length, $i.VersionInfo.FileVersion } else { $f + ': MISSING' } }" >> "%OUT%" 2>&1
) else >> "%OUT%" echo No Manticore.exe found in either install folder

>> "%OUT%" echo.
>> "%OUT%" echo === Blocked by Mark-of-the-Web? ===
if defined APPDIR (
  powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "try { Get-Content -LiteralPath '%APPDIR%\Manticore.exe' -Stream Zone.Identifier -ErrorAction Stop } catch { 'No Zone.Identifier: file is not blocked' }" >> "%OUT%" 2>&1
) else >> "%OUT%" echo (skipped)

>> "%OUT%" echo.
>> "%OUT%" echo === Manticore's own logs (%LOGS%) ===
if exist "%LOGS%\startup.log" (
  >> "%OUT%" echo --- startup.log ---
  type "%LOGS%\startup.log" >> "%OUT%" 2>&1
) else >> "%OUT%" echo startup.log NOT FOUND - the app never reached its own logging code (host-level failure)
if exist "%LOGS%\install.log" (
  >> "%OUT%" echo --- install.log ---
  type "%LOGS%\install.log" >> "%OUT%" 2>&1
) else >> "%OUT%" echo install.log not found

>> "%OUT%" echo.
>> "%OUT%" echo === DFA startup-stage diagnosis ===
if defined APPDIR if exist "%APPDIR%\cli\manticore.exe" "%APPDIR%\cli\manticore.exe" diagnose-startup "%LOGS%\startup.log" >> "%OUT%" 2>&1
if defined APPDIR if not exist "%APPDIR%\cli\manticore.exe" >> "%OUT%" echo cli\manticore.exe not found
if not defined APPDIR >> "%OUT%" echo (skipped - no Manticore.exe found)

>> "%OUT%" echo.
>> "%OUT%" echo === Windows Defender: detections mentioning Manticore (last 10) ===
>> "%OUT%" powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "try { Get-MpThreatDetection | Where-Object { $_.Resources -match 'Manticore' } | Select-Object -First 10 | ForEach-Object { '{0}  {1}  {2}' -f $_.InitialDetectionTime, $_.ThreatID, ($_.Resources -join '; ') } } catch { 'Get-MpThreatDetection failed: ' + $_.Exception.Message }; try { Get-MpThreat | Select-Object -First 10 | ForEach-Object { '{0}  {1}' -f $_.ThreatName, $_.Resources } } catch { 'Get-MpThreat failed: ' + $_.Exception.Message }" >> "%OUT%" 2>&1

>> "%OUT%" echo.
>> "%OUT%" echo === Live launch test: start the app, wait, report exit code ===
if defined APPDIR (
  powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$exe = '%APPDIR%\Manticore.exe'; $p = Start-Process -FilePath $exe -PassThru; Start-Sleep -Seconds 6; if ($p.HasExited) { 'EXITED code: 0x{0:X8} ({0})' -f $p.ExitCode } else { 'STILL RUNNING after 6s - the app actually starts. Stopping it.'; Stop-Process -Id $p.Id -Force }" >> "%OUT%" 2>&1
) else >> "%OUT%" echo (skipped - no Manticore.exe found)

>> "%OUT%" echo.
>> "%OUT%" echo === Windows Event Log: crashes and .NET runtime errors (last 30) ===
>> "%OUT%" wevtutil qe Application /q:"*[System[(EventID=1000) or (EventID=1001) or (EventID=1002) or (EventID=1026)]]" /c:30 /rd:true /f:text 2>&1

>> "%OUT%" echo.
>> "%OUT%" echo === End of diagnostics ===

echo.
echo  Done. Now send this file to support:
echo    %OUT%
echo.
start notepad.exe "%OUT%"
pause
exit /b 0
