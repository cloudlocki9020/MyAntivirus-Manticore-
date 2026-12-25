# بررسی بستهٔ نصب: فایل‌های لازم، payload سالم، نسخهٔ exeها و اجرای CLI در پوشهٔ موقت
param([string]$Package = "dist\Manticore-Setup-2.33.0-win64")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root
$pkg = Join-Path $root $Package
$setup = Join-Path $pkg "ManticoreSetup.exe"
$payload = Join-Path $pkg "payload"
$fail = 0
function Check($name, $cond) {
  if ($cond) { Write-Host "[ok] $name" } else { Write-Host "[FAIL] $name"; $script:fail++ }
}
Check "ManticoreSetup.exe exists" (Test-Path $setup)
Check "payload dir exists" (Test-Path $payload)
Check "payload/Manticore.exe" (Test-Path (Join-Path $payload "Manticore.exe"))
Check "payload/data/signatures.json" (Test-Path (Join-Path $payload "data\signatures.json"))
Check "payload/cli/manticore.exe" (Test-Path (Join-Path $payload "cli\manticore.exe"))
Check "README.txt" (Test-Path (Join-Path $pkg "README.txt"))
$v = (Get-Item (Join-Path $payload "Manticore.exe")).VersionInfo.ProductVersion
Check "app version 2.33.0 (got $v)" ($v -like "2.33.0*")
$sv = (Get-Item $setup).VersionInfo.ProductVersion
Write-Host "[i] setup version: $sv"
$n = (Get-ChildItem $payload -Recurse -File).Count
Write-Host "[i] payload files: $n"

# تست نصب واقعی در پوشهٔ موقت: کپی کامل payload و اجرای CLI نصب‌شده
$tmp = Join-Path $env:TEMP ("manticore-install-test-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
Copy-Item (Join-Path $payload "*") $tmp -Recurse
$cli = Join-Path $tmp "cli\manticore.exe"
Check "installed cli runs" (Test-Path $cli)
if (Test-Path $cli) {
  $out = & $cli selftest 2>&1 | Out-String
  Check "installed cli selftest" ($out -match "all self-test checks passed")
}
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
if ($fail -eq 0) { Write-Host "PACKAGE OK" } else { Write-Host "$fail CHECK(S) FAILED"; exit 1 }
