# امضای کد Manticore (Authenticode) — گام‌به‌گام

این سند فقط دستورهای امضا را می‌دهد؛ کلید خصوصی و گواهی هرگز در مخزن ذخیره
نمی‌شود و نباید در پیام، لاگ یا کامیت بیاید.

## ۱) تهیه گواهی

یکی از این دو مسیر:

- **گواهی تجاری (توصیه‌شده برای توزیع):** گواهی Code Signing از یک CA معتبر
  (EV یا OV). فایل PFX و رمز آن را روی ماشین امضا نگه دارید.
- **گواهی آزمایشی (برای تست داخلی):** روی ویندوز با PowerShell به‌عنوان مدیر:

  ```powershell
  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Manticore Dev" `
      -CertStoreLocation Cert:\CurrentUser\My
  Export-PfxCertificate -Cert $cert -FilePath manticore-dev.pfx -Password (Read-Host -AsSecureString)
  ```

## ۲) امضای فایل‌ها

`signtool.exe` از Windows SDK (یا Visual Studio Build Tools) می‌آید و باید روی
PATH باشد. روی فایل‌های خروجی publish اجرا کنید:

```powershell
$pfx = "C:\keys\manticore.pfx"
$pwd = Read-Host -AsSecureString

# همه فایل‌های اجرایی و DLLها
Get-ChildItem -Recurse -Include *.exe,*.dll |
  ForEach-Object { signtool sign /fd SHA256 /f $pfx /p $pwd /tr http://timestamp.digicert.com /td SHA256 $_.FullName }

# بررسی امضا
Get-ChildItem -Recurse -Include *.exe,*.dll |
  ForEach-Object { signtool verify /pa /v $_.FullName }
```

برای MSI همان دستور را روی فایل `.msi` اجرا کنید (signtool از MSI پشتیبانی
می‌کند؛ بعد از امضا `msiinfo`/`signtool verify` را دوباره بگیرید).

## ۳) امضای درایور مینی‌فیلتر

درایور `.sys` نیاز به امضای **تست‌شده با گواهی EV** و ثبت در Microsoft
Hardware Dev Center (attestation signing) دارد؛ امضای خودساخته فقط با حالت
تست ویندوز (`bcdedit /set testsigning on`) بارگذاری می‌شود:

```powershell
signtool sign /fd SHA256 /f $pfx /p $pwd /tr http://timestamp.digicert.com /td SHA256 ManticoreMinifilter.sys
```

ساخت درایور و کاتالوگ نیاز به WDK دارد (`native/minifilter/README.md`).

## ۴) بعد از امضا

- امضای فایل‌ها را با `signtool verify /pa` (یا `Get-AuthenticodeSignature`) تأیید کنید؛
- در `manifest.json` امضای پایگاه امضا دست‌نخورده می‌ماند (این امضای ECDSA جداست
  و با `manticore sign-manifest` انجام می‌شود)؛
- فایل‌های امضاشده را به‌عنوان release asset منتشر کنید، نه داخل مخزن.
