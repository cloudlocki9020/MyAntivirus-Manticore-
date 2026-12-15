@echo off
setlocal
title Manticore Setup
set "DEST=%LOCALAPPDATA%\Programs\Manticore"
echo.
echo  Manticore Security Suite - per-user install
echo  ------------------------------------------
echo  Target: %DEST%
echo.
if not exist "%DEST%" mkdir "%DEST%"
xcopy "%~dp0*" "%DEST%\" /E /I /Y /Q >nul
if errorlevel 1 (
  echo  [error] Copy failed. Run this file from the extracted folder.
  pause
  exit /b 1
)
if not exist "%DEST%\Manticore.exe" (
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
start "" "%DEST%\Manticore.exe"
echo.
echo  If no window appears within a few seconds:
echo    - read %%LOCALAPPDATA%%\Manticore\logs\startup.log for the reason, and
echo    - check Windows Security ^> Protection history in case the app was blocked.
timeout /t 8 >nul
exit /b 0
