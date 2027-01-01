# بررسی بستهٔ نصب: فایل‌های لازم، payload سالم، نسخهٔ exeها و اجرای CLI در پوشهٔ موقت
param([string]$Package = "dist\Manticore-Setup-2.37.3-win64")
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
Check "payload/WinDivert.dll" (Test-Path (Join-Path $payload "WinDivert.dll"))
Check "payload/WinDivert64.sys" (Test-Path (Join-Path $payload "WinDivert64.sys"))
Check "README.txt" (Test-Path (Join-Path $pkg "README.txt"))
$v = (Get-Item (Join-Path $payload "Manticore.exe")).VersionInfo.ProductVersion
Check "app version 2.37.3 (got $v)" ($v -like "2.37.3*")
$sv = (Get-Item $setup).VersionInfo.ProductVersion
Write-Host "[i] setup version: $sv"
$n = (Get-ChildItem $payload -Recurse -File).Count
Write-Host "[i] payload files: $n"

# --- یکپارچگی بسته: SHA256SUMS.txt باید همهٔ فایل‌های payload را پوشش دهد ---------
# نصاب همین مانیفست را پیش از کپی بررسی می‌کند؛ اگر اینجا ناموجود یا ناهم‌خوان
# باشد، بسته نباید منتشر شود.
$sums = Join-Path $payload "SHA256SUMS.txt"
Check "payload/SHA256SUMS.txt" (Test-Path $sums)
if (Test-Path $sums) {
  $bad = 0
  $listed = 0
  $map = @{}
  foreach ($line in Get-Content -LiteralPath $sums) {
    if ($line -match '^([0-9a-fA-F]{64})  (.+)$') {
      $map[$Matches[2].Replace('\','/')] = $Matches[1].ToLowerInvariant()
    }
  }
  foreach ($f in Get-ChildItem $payload -Recurse -File) {
    $rel = $f.FullName.Substring($payload.Length).TrimStart('\').Replace('\','/')
    if ($rel -eq "SHA256SUMS.txt") { continue }
    if (-not $map.ContainsKey($rel)) { Write-Host "[warn] not in manifest: $rel"; continue }
    $listed++
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLowerInvariant()
    if ($actual -ne $map[$rel]) { Write-Host "[FAIL] hash mismatch: $rel"; $bad++ }
  }
  Check "manifest hashes match ($listed files)" ($bad -eq 0)
  Check "manifest covers every payload file" ($listed -eq ($n - 1))
}

# --- امضای Authenticode (اختیاری: فقط اگر گواهی نصب است) ------------------------
function Test-Authenticode([string]$path, [string]$label) {
  if (-not (Test-Path $path)) { return }
  try {
    $sig = Get-AuthenticodeSignature -FilePath $path
    if ($sig.Status -eq 'Valid') { Write-Host "[ok] signature: $label" }
    else { Write-Host "[warn] signature: $label ($($sig.Status)) — برای انتشار عمومی لازم است" }
  } catch { Write-Host "[warn] signature check failed: $label ($_)" }
}
Test-Authenticode $setup "ManticoreSetup.exe"
Test-Authenticode (Join-Path $payload "Manticore.exe") "payload/Manticore.exe"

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
