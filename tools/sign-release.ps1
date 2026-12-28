# امضای Authenticode بستهٔ انتشار Manticore + بررسی امضا
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools/sign-release.ps1 `
#       -Path dist\Manticore-2.33.0-win64 `
#       -Pfx C:\keys\manticore.pfx `
#       -PfxPassword (Read-Host -AsSecureString) `
#       -TimestampUrl http://timestamp.digicert.com
#
# بدون -Pfx از گواهی موجود در مخزن کاربر (CurrentUser\My) استفاده می‌شود؛
# برای CI می‌توان گواهی را با -CertificateThumbprint انتخاب کرد.
# کلید خصوصی هرگز چاپ نمی‌شود و در مخزن ذخیره نمی‌شود.
param(
    [Parameter(Mandatory = $true)][string[]]$Path,
    [string]$Pfx = "",
    [System.Security.SecureString]$PfxPassword = $null,
    [string]$CertificateThumbprint = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$SignTool = "",
    [switch]$WhatIfOnly,
    [switch]$SkipVerify
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root

# --- پیدا کردن signtool.exe ---
function Find-SignTool {
    if ($SignTool -and (Test-Path $SignTool)) { return (Resolve-Path $SignTool).Path }
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "$env:ProgramFiles(x86)\Windows Kits\10\bin\*\x64\signtool.exe",
        "$env:ProgramFiles\Windows Kits\10\bin\*\x64\signtool.exe"
    )
    foreach ($pattern in $candidates) {
        $hit = Get-ChildItem $pattern -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    return $null
}

$signtool = Find-SignTool
if (-not $signtool -and -not $WhatIfOnly) {
    throw "signtool.exe not found. Install the Windows SDK (or Visual Studio Build Tools) and/or pass -SignTool <path>."
}
Write-Host "[i] signtool: $(if ($signtool) { $signtool } else { '(not found - what-if only)' })"

# --- اعتبارسنجی ورودی‌ها ---
$hasPfx = -not [string]::IsNullOrWhiteSpace($Pfx)
if ($hasPfx -and -not (Test-Path $Pfx)) { throw "PFX not found: $Pfx" }
if (-not $hasPfx -and -not $CertificateThumbprint -and -not $WhatIfOnly) {
    # اگر نه PFX و نه thumbprint داده نشده، گواهی کد-امضا در مخزن کاربر را جست‌وجو کن.
    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        throw "No code-signing certificate found. Pass -Pfx <file> or -CertificateThumbprint <thumb>, or create one (see docs/code-signing.md)."
    }
    $CertificateThumbprint = $cert.Thumbprint
    Write-Host "[i] using certificate from CurrentUser\My: $($cert.Subject) (thumbprint $CertificateThumbprint)"
}

# --- جمع‌آوری فایل‌های هدف ---
$files = New-Object System.Collections.Generic.List[string]
foreach ($p in $Path) {
    if (-not (Test-Path $p)) { throw "path not found: $p" }
    $item = Get-Item $p
    if ($item.PSIsContainer) {
        # همهٔ exe/dll/msi/sys امضا می‌شوند (از جمله resourceهای چندزبانه، تا بسته یکدست باشد).
        $all = Get-ChildItem $item.FullName -Recurse -File -Include *.exe, *.dll, *.msi, *.sys
        $all | ForEach-Object { $files.Add($_.FullName) }
    } else {
        $files.Add($item.FullName)
    }
}
$files = $files | Sort-Object -Unique
if ($files.Count -eq 0) { throw "no signable files (.exe/.dll/.msi/.sys) found under: $($Path -join ', ')" }
Write-Host "[i] files to sign: $($files.Count)"

if ($WhatIfOnly) {
    $files | ForEach-Object { Write-Host "    $_" }
    Write-Host "[ok] what-if only: nothing was signed."
    exit 0
}

# --- رمز PFX: اگر داده نشده، یک بار از کاربر پرسیده می‌شود (هرگز در لاگ نوشته نمی‌شود) ---
$plainPwd = $null
if ($hasPfx) {
    if ($null -eq $PfxPassword) { $PfxPassword = Read-Host -AsSecureString "PFX password" }
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
    try { $plainPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

$signed = 0
$failed = New-Object System.Collections.Generic.List[string]

foreach ($file in $files) {
    $signArgs = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
    if ($hasPfx) {
        $signArgs += @("/f", $Pfx, "/p", $plainPwd)
    } else {
        $signArgs += @("/sha1", $CertificateThumbprint)
    }
    $signArgs += $file

    $out = & $signtool @signArgs 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        $signed++
        Write-Host "[ok] signed $file"
    } else {
        $failed.Add($file)
        Write-Host "[FAIL] $file"
        Write-Host $out
    }
}

if ($plainPwd) { $plainPwd = $null }

if ($failed.Count -gt 0) {
    Write-Host "[error] $($failed.Count) file(s) failed to sign:"
    $failed | ForEach-Object { Write-Host "    $_" }
    exit 1
}
Write-Host "[ok] signed $signed file(s)."

# --- بررسی امضا ---
if (-not $SkipVerify) {
    $bad = 0
    foreach ($file in $files) {
        $sig = Get-AuthenticodeSignature -FilePath $file
        if ($sig.Status -ne "Valid") {
            Write-Host "[FAIL] signature not valid for $file ($($sig.Status): $($sig.StatusMessage))"
            $bad++
        } else {
            Write-Host "[ok] verified $file - $($sig.SignerCertificate.Subject)"
        }
    }
    if ($bad -gt 0) { Write-Host "[error] $bad file(s) have an invalid signature."; exit 1 }
    Write-Host "[ok] all $($files.Count) signature(s) verified."
}

# --- مانیفست هش بسته (SHA256SUMS.txt) ---
# Install.cmd پیش از کپی، هش Manticore.exe را با این فایل مقایسه می‌کند؛
# بدون آن نصب‌کننده رد می‌کند. فرمت هر خط: «<sha256>  <نام فایل>» (دو فاصله، مثل sha256sum).
$manifestDirs = New-Object System.Collections.Generic.List[string]
foreach ($p in $Path) {
    if (Test-Path $p) {
        $item = Get-Item $p
        if ($item.PSIsContainer) { $manifestDirs.Add($item.FullName) }
    }
}
foreach ($dir in ($manifestDirs | Sort-Object -Unique)) {
    $sumFile = Join-Path $dir "SHA256SUMS.txt"
    $lines = New-Object System.Collections.Generic.List[string]
    # فایل‌های امضا‌شده + فایل‌های داده‌ای بسته (بدون SHA256SUMS.txt خودش).
    Get-ChildItem $dir -Recurse -File |
        Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
        Sort-Object FullName |
        ForEach-Object {
            $rel = $_.FullName.Substring($dir.Length).TrimStart('\')
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant()
            $lines.Add("$hash  $rel")
        }
    Set-Content -LiteralPath $sumFile -Value $lines -Encoding ASCII
    Write-Host "[ok] wrote $sumFile ($($lines.Count) entries)"
}

Write-Host "SIGN OK"
