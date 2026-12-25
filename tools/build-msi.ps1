# ساخت MSI با WiX Toolset 3.14 (بدون نیاز به نصب سیستم‌عری: ابزار در tools/wix)
#   powershell -ExecutionPolicy Bypass -File tools/build-msi.ps1 [-Version 2.32.0]
param([string]$Version = "")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root
if (-not $Version) {
  $Version = (Select-String -Path "Directory.Build.props" -Pattern "<Version>([^<]+)</Version>").Matches[0].Groups[1].Value
}
$payload = "dist\Manticore-$Version-win64"
$wix = "tools\wix"
if (-not (Test-Path (Join-Path $wix "candle.exe"))) {
  throw "WiX not found in $wix. Download wix314-binaries.zip from https://github.com/wixtoolset/wix3/releases and extract it there."
}
if (-not (Test-Path $payload)) {
  throw "payload '$payload' missing. Run ./publish.sh first (it builds the app + cli + data tree)."
}
$wxs = Join-Path $wix "Manticore-$Version.wxs"
$obj = Join-Path $wix "Manticore-$Version.wixobj"
$msi = "dist\Manticore-$Version-win64.msi"
python installer/gen-wxs.py $payload $wxs $Version
if ($LASTEXITCODE -ne 0) { throw "gen-wxs.py failed" }
& (Join-Path $wix "candle.exe") -arch x64 -out $obj $wxs
if ($LASTEXITCODE -ne 0) { throw "candle failed" }
& (Join-Path $wix "light.exe") -sval -out $msi $obj
if ($LASTEXITCODE -ne 0) { throw "light failed" }
Remove-Item $wxs, $obj -ErrorAction SilentlyContinue
if (-not (Test-Path $msi)) { throw "MSI not produced" }
$info = Get-Item $msi
Write-Host ("built {0} ({1:N1} MB)" -f $info.FullName, ($info.Length / 1MB))
