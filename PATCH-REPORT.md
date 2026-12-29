# PATCH-REPORT — دور سخت‌سازی امنیتی پس از ۲.۳۳.۰

این فایل شاهد هر مورد از بخش `[Unreleased]` در `CHANGELOG.md` است: فایل، نشانگر
کد و نتیجهٔ بررسی. نسخهٔ مبنا: **2.33.0** (`Directory.Build.props`).

---

## ۱) امضا و به‌روزرسانی

| مورد | فایل / نشانگر | وضعیت |
|---|---|---|
| حذف fallback متغیر محیطی امضا | `src/Manticore.Update/SignatureUpdateService.cs:414` (`DefaultVerifier` فقط `PinnedKeys`) | ✅ |
| کلید pin‌شده در موتور ابری | `src/Manticore.Core/Engines/ManticoreCloudEngine.cs:68` (`PinnedKeys`) | ✅ |
| بررسی پایگاه روی دیسک | `SignatureUpdateService.VerifyDatabaseOnDisk` (فراخوانی در `MainWindow.LoadEngine`) | ✅ |
| سقف GunZip | `src/Manticore.Core/Signatures/BoundedGunZip.cs`؛ مصرف در `CompactDb.cs:258`، `KevCatalog.cs:312`، `ThreatIntelIndex.cs:185` | ✅ |
| امضای `release.json` | `manticore sign-release` (`src/Manticore.Cli/Program.cs:49,802`) + گام CI در `release.yml` | ✅ |
| نصب‌کنندهٔ به‌روزرسانی باینری | `src/Manticore.Update/ProductUpdateInstaller.cs:19,133` (`RollbackToBackup`) | ✅ |

## ۲) نصب و بسته

| مورد | فایل / نشانگر | وضعیت |
|---|---|---|
| بررسی یکپارچگی payload | `src/Manticore.Setup/InstallerEngine.cs:264,359` (`VerifyPayloadIntegrity`) | ✅ |
| مانیفست هش | `installer/make-setup-package.py` → `payload/SHA256SUMS.txt` | ✅ ۴۴ فایل |
| بررسی بسته | `tools/check-setup-package.ps1` → `PACKAGE OK` | ✅ |
| MSI | `tools/build-msi.ps1` (WiX 3.14 در `tools/wix`) → `dist/Manticore-2.33.0-win64.msi` (۷٫۰ MB) | ✅ |

## ۳) هسته و محافظت

| مورد | فایل / نشانگر | وضعیت |
|---|---|---|
| احراز هویت مرز مینی‌فیلتر | `native/minifilter/ManticoreMinifilter.c` (کوکی ۳۲ بایتی + `MANTICORE_FLAG_AUTHENTICATED`) | ✅ (بیلد درایور نیازمند WDK) |
| بودجهٔ regex | `src/Manticore.Core/Signatures/YaraLite.cs:17` (`RegexBudget`) | ✅ |
| سقف `_lastSweepSeen` | `src/Manticore.Realtime/RealTimeProtector.cs:56,443,474` (۵۰٬۰۰۰) | ✅ |
| صفر شدن بافر AMSI | `finally` در مسیر اسکن AMSI | ✅ |
| لاگ TLS بالادست نامعتبر | `src/Manticore.Firewall/Tls/TlsInspectionProxy.cs:20,52` | ✅ |
| سقف بایت فیدها | `ReadTextBounded` | ✅ |

## ۴) تنظیمات، مجوز و استثنا

| مورد | فایل / نشانگر | وضعیت |
|---|---|---|
| یکپارچگی تنظیمات | `src/Manticore.Core/Settings/SettingsIntegrity.cs` (`settings.json.sig`, HMAC-SHA256) | ✅ |
| اعتبارسنجی استثناها | `src/Manticore.Core/Settings/ExclusionPolicy.cs`؛ گزارش `RejectedExclusions` در `MainWindow.Settings.cs:79` | ✅ |
| گره‌زدن مجوز به دستگاه | `src/Manticore.Update/DeviceIdentity.cs`، `LicenseStatus.DeviceMismatch`، `manticore license-device` | ✅ |
| وارد کردن مجوز در UI | `src/Manticore.App/MainWindow.License.cs:60,79` (`LicenseService.Deserialize`) | ✅ |

## ۵) مستندات

| مورد | فایل | وضعیت |
|---|---|---|
| سیاست افشا و مدل تهدید | `docs/SECURITY.md` | ✅ (ایمیل تماس جای‌گیر `[your-domain]` دارد) |
| راهنمای امضای کد | `docs/code-signing.md` | ✅ |
| همین گزارش | `PATCH-REPORT.md` | ✅ |

---

## ۶) بیلد و بررسی‌های اجراشده در این دور

```
"C:/Program Files/dotnet/sdk/11.0.101/MSBuild.exe" Manticore.sln -t:Build -p:Configuration=Release
  → Manticore.Core / Manticore.App / Manticore.Cli / Manticore.Setup / سه پروژهٔ تست: بدون خطا

MSBuild src/Manticore.App -t:Publish -p:RuntimeIdentifier=win-x64 -p:SelfContained=false
  → dist/Manticore-win64/  (۴۴ فایل + data/)
MSBuild src/Manticore.Cli -t:Publish … -p:PublishDir=dist/Manticore-win64/cli/
  → dist/Manticore-win64/cli/manticore.exe  (engine 2.33.0)

python installer/make-setup-package.py dist/Manticore-win64 <setup-bin>/win-x64 dist/Manticore-Setup-2.33.0-win64 2.33.0
  → setup files=466 payload files=45
powershell tools/check-setup-package.ps1
  → [ok] app version 2.33.0 · [ok] manifest hashes match (44 files) · PACKAGE OK
powershell tools/build-msi.ps1 -Version 2.33.0
  → dist/Manticore-2.33.0-win64.msi (7.0 MB)
msiexec /a dist\Manticore-2.33.0-win64.msi TARGETDIR=<tmp>  → ۴۷ فایل استخراج شد
  Manticore\cli\manticore.exe selftest  → [ok] all self-test checks passed

dist/Manticore-win64/cli/manticore.exe check-manifest
  → ok hash / ok entry count (10536) / ok version (2.21.13) / ok signature (manticore-release-local)
dist/Manticore-win64/cli/manticore.exe selftest → [ok] all self-test checks passed
dist/Manticore-win64/cli/manticore.exe scan <eicar.com>
  → result: 1 THREAT(S) FOUND (yara-rules-community.eicar, High)
dist/…/cli/manticore.exe compact-db <copy of data>
  → 10536 signatures: 11548032 → 2085765 bytes (82% smaller)
dist/Manticore-win64/cli/manticore.exe probe --json
  → admin: no؛ AMSI ok؛ ETW/WFP fail (نیازمند کنسول Administrator)
```

### نکتهٔ مهم دربارهٔ `SHA256SUMS.txt`

پس از publish دوباره، `dist/Manticore-win64/SHA256SUMS.txt` قدیمی بود و ۱۸ فایل
`hash mismatch` می‌داد. مانیفست از روی درخت فعلی بازتولید شد (۴۴ فایل، مسیرهای
نسبی با `/`) و پس از آن `check-setup-package.ps1` → `PACKAGE OK`.

### تست‌های xUnit

در این محیط `dotnet.exe` واقعی نصب نیست (فقط SDK 11.0.101 و `MSBuild.exe`)، پس
`dotnet test` اجرا نشد. بیلد سه پروژهٔ تست بدون خطا است؛ اجرای ۷۳۴ تست باید در CI
(گام `Test` در `.github/workflows/ci.yml`) یا روی ماشینی با .NET 8 SDK انجام شود.

---

## ۷) باقی‌مانده (نیازمند تصمیم/گواهی کاربر)

- **امضای Authenticode**: نیازمند گواهی Code Signing؛ `SIGNING_CERT_PFX` /
  `SIGNING_CERT_PASSWORD` در CI تنظیم نشده‌اند (اسکریپت `tools/sign-release.ps1` آماده است).
- **`release.json` امضاشده**: پس از آپلود بستهٔ امضاشده به ریلیز ساخته می‌شود.
- **ایمیل تماس `docs/SECURITY.md`**: باید با دامنهٔ واقعی پروژه جای‌گذاری شود.
- **`probe` با Administrator**: ETW/WFP/minifilter در کنسول غیرمدیر قابل تأیید نیستند.
- **درایور مینی‌فیلتر**: بیلد با WDK + امضای Attestation مایکروسافت.

---

## ۸) بستهٔ ۲.۳۴.۰ (بازتولید و تأیید)

```
MSBuild src/Manticore.App -t:Publish -p:Configuration=Release -p:RuntimeIdentifier=win-x64
        -p:SelfContained=false -p:PublishDir=<abs>/dist/Manticore-2.34.0-win64/
  → ۱۳ فایل اپ (Manticore.exe 2.34.0) + cli/ + data/  (۳۵ فایل، SHA256SUMS.txt بازتولید شد)
python installer/make-setup-package.py dist/Manticore-2.34.0-win64
        src/Manticore.Setup/bin/Release/net8.0-windows/win-x64 dist/Manticore-Setup-2.34.0-win64 2.34.0
  → setup files=466 payload files=36
powershell tools/check-setup-package.ps1
  → app version 2.34.0 · manifest hashes match (35 files) · installed cli selftest ok · PACKAGE OK
powershell tools/build-msi.ps1
  → dist/Manticore-2.34.0-win64.msi (4.8 MB)
msiexec /a dist\Manticore-2.34.0-win64.msi TARGETDIR=<tmp> /qn  → ۳۸ فایل، selftest ok
Compress-Archive → Manticore-2.34.0-win64.zip (5.2 MB) و Manticore-Setup-2.34.0-win64.zip (75.6 MB)
```

نکته‌ها: (۱) publish اپ باید با اسلش انتهایی در `PublishDir` انجام شود، وگرنه MSBuild
پوشهٔ تودرتوی `Manticore-2.34.0-win64/Manticore-2.34.0-win64` می‌سازد و بستهٔ پرتابل و
MSI ناقص (فقط cli) می‌مانند؛ (۲) `msiexec /a` مسیر `TARGETDIR` را با `/` نمی‌پذیرد و
باید مسیر ویندوزی با `\` داد؛ (۳) امضای Authenticode هنوز نیست (بدون گواهی) و
`dotnet test` در این محیط اجرا نشد.

---

## ۹) وضعیت CI و انتشار (پس از رفع اشکالات)

- `CI` (`.github/workflows/ci.yml`) روی کامیت `052a01e0`: جاب‌های `build-test`
  (۷۷۶ تست `Manticore.Tests`) و `windows-layers` هر دو **success**.
- جاب `windows-test` (رانر `windows-latest`) برای اجرای `Manticore.App.Tests` و
  `Manticore.Setup.Tests` اضافه شد؛ این دو مجموعه به `Microsoft.WindowsDesktop.App`
  نیاز دارند و روی رانر لینوکس `Test Run Aborted` می‌دادند.
- `Release` برای تگ `v2.34.0` ساخته شد (غیرپیش‌انتشار) با چهار فایل:
  `Manticore-v2.34.0-win64.zip`، `Manticore-Setup-v2.34.0-win64.zip`،
  `Manticore-2.34.0-win64.msi`، `Manticore-Setup-2.34.0-win64.zip`.
- باقی‌مانده: امضای Authenticode (بدون گواهی)، اجرای تأییدی `nightly-feed` روی
  GitHub Actions (نیاز به dispatch دستی)، و اجرای دستی `probe` با Administrator.
