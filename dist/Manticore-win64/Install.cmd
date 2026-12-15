@echo off
setlocal
title Manticore Setup
set "DEST=%LOCALAPPDATA%\Programs\Manticore"
set "ILOG=%LOCALAPPDATA%\Manticore\logs\install.log"
if not exist "%LOCALAPPDATA%\Manticore\logs" mkdir "%LOCALAPPDATA%\Manticore\logs"
echo.
echo  Manticore Security Suite - per-user install
echo  ------------------------------------------
echo  Target: %DEST%
echo.
echo [%DATE% %TIME%] install started, target %DEST% >> "%ILOG%"
if not exist "%DEST%" mkdir "%DEST%"
xcopy "%~dp0*" "%DEST%\" /E /I /Y /Q >nul
if errorlevel 1 (
  echo [%DATE% %TIME%] ERROR: xcopy failed, errorlevel %errorlevel% >> "%ILOG%"
  echo  [error] Copy failed. Run this file from the extracted folder.
  pause
  exit /b 1
)
echo [%DATE% %TIME%] files copied >> "%ILOG%"
if not exist "%DEST%\Manticore.exe" (
  echo [%DATE% %TIME%] ERROR: Manticore.exe missing after copy (removed by antivirus?) >> "%ILOG%"
  echo  [error] Manticore.exe was not copied. Antivirus software may have removed it.
  echo          Check Windows Security ^> Protection history, allow the file, then run this again.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; $exe = Join-Path $env:LOCALAPPDATA 'Programs\Manticore\Manticore.exe'; $dir = Split-Path $exe; $desk = [Environment]::GetFolderPath('Desktop'); $prog = [Environment]::GetFolderPath('Programs'); foreach ($p in @((Join-Path $desk 'Manticore.lnk'), (Join-Path $prog 'Manticore.lnk'))) { $lnk = $ws.CreateShortcut($p); $lnk.TargetPath = $exe; $lnk.WorkingDirectory = $dir; $lnk.IconLocation = $exe + ',0'; $lnk.Description = 'Manticore Security Suite'; $lnk.Save() }"
echo.
echo  Installed. Shortcuts created on Desktop and Start Menu.
echo  Launching Manticore...
echo [%DATE% %TIME%] shortcuts created, launching >> "%ILOG%"
start "" "%DEST%\Manticore.exe"
timeout /t 6 >nul
tasklist /FI "IMAGENAME eq Manticore.exe" | find /I "Manticore.exe" >nul
if errorlevel 1 (
  echo [%DATE% %TIME%] WARNING: Manticore.exe is NOT running 6s after launch >> "%ILOG%"
  echo.
  echo  [!] Manticore did not start. To find out why, double-click
  echo      Diagnostics.cmd in this folder and send the file it puts on
  echo      your Desktop (Manticore-diagnostics.txt).
) else (
  echo [%DATE% %TIME%] Manticore.exe is running >> "%ILOG%"
  echo  Manticore is running.
)
echo.
echo  If no window appears within a few seconds:
echo    - double-click Diagnostics.cmd in this folder and send the result, and
echo    - check Windows Security ^> Protection history in case the app was blocked.
timeout /t 8 >nul
exit /b 0
