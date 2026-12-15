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
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; $exe = Join-Path $env:LOCALAPPDATA 'Programs\Manticore\Manticore.exe'; $desk = [Environment]::GetFolderPath('Desktop'); $lnk = $ws.CreateShortcut((Join-Path $desk 'Manticore.lnk')); $lnk.TargetPath = $exe; $lnk.WorkingDirectory = (Split-Path $exe); $lnk.Save(); $prog = [Environment]::GetFolderPath('Programs'); $lnk2 = $ws.CreateShortcut((Join-Path $prog 'Manticore.lnk')); $lnk2.TargetPath = $exe; $lnk2.WorkingDirectory = (Split-Path $exe); $lnk2.Save()"
echo.
echo  Installed. Shortcuts created on Desktop and Start Menu.
echo  Launching Manticore...
start "" "%DEST%\Manticore.exe"
exit /b 0
