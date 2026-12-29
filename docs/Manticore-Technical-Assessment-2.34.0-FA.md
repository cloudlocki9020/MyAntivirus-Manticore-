# ارزیابی فنی Manticore — نسخه ۲.۳۴٫۰

**سخت‌سازی امنیتی، CI سبز روی لینوکس و ویندوز، و گردش‌کار شبانهٔ فیدها**
دسامبر ۲۰۲۶ · نسخه ۲.۳۴٫۰ · ۸۱۲ تست سبز در `Manticore.Tests` · ۳ جاب CI سبز

---

## ۱) خلاصه اجرایی

نسخه ۲.۳۴٫۰ یک ریلیز سخت‌سازی است: مسیرهای اعتماد امضا، اعتبارسنجی استثناها،
یکپارچگی تنظیمات، نصب‌کننده و به‌روزرسانی باینری سخت شدند و در همان حال CI از
حالت قرمز به سه جاب سبز رسید. گردش‌کار شبانهٔ فیدها (`nightly-feed.yml`) هم پس از
دو رفع باگ، کامل اجرا شد.

| شاخص | مقدار |
|---|---|
| نسخه | 2.34.0 |
| تعداد تست (CI) | ۸۱۲ در `Manticore.Tests` + ۱۲ در `App.Tests` + ۱۹ در `Setup.Tests` (جاب ویندوز) |
| جاب‌های CI | `build-test` · `windows-layers` · `windows-test` — هر سه سبز |
| بسته‌ها | `Manticore-2.34.0-win64.msi` · `Manticore-v2.34.0-win64.zip` · `Manticore-Setup-2.34.0-win64.zip` |
| بررسی بسته | `tools/check-setup-package.ps1` → `PACKAGE OK` |
| تگ و ریلیز | `v2.34.0` |

---

## ۲) تغییرهای نسخه

* **تأیید امضا بدون fallback متغیر محیطی**: کلید عمومی فقط از
  `SignatureUpdateService.PinnedKeys`؛ مسیر `MANTICORE_SIGNING_PUBKEY` حذف شد.
* **بررسی پایگاه روی دیسک پیش از پذیرش** (`VerifyDatabaseOnDisk`) و اولویت
  `signatures.mcd`؛ نامزد نسبی `"data"` حذف شد.
* **سقف GunZip** در برابر بمب فشرده‌سازی (`BoundedGunZip`).
* **احراز هویت مرز مینی‌فیلتر**: کوکی ۳۲ بایتی + بیت `MANTICORE_FLAG_AUTHENTICATED`.
* **اعتبارسنجی استثناها** (`ExclusionPolicy`): رد مسیر نسبی، ریشهٔ درایو، پوشه‌های
  سیستمی/پروفایل، `%VAR%`، نام کوتاه ۸.۳ و پیوند نمادین؛ استثناهای ردشده در
  `RejectedExclusions`.
* **یکپارچگی تنظیمات** (`SettingsIntegrity`، پاکت HMAC-SHA256).
* **گره‌زدن مجوز به دستگاه** (`DeviceIdentity`، `LicenseStatus.DeviceMismatch`).
* **بودجهٔ regex** در سطح اسکن (`RegexBudget`، پیش‌فرض ۱۵۰۰ms).
* **سخت‌سازی به‌روزرسانی باینری** (`ProductUpdateInstaller`، بررسی Authenticode
  آفلاین با `WinVerifyTrust`، `RollbackToBackup`).
* **نصب‌کننده**: بررسی `SHA256SUMS.txt` پیش از هر کپی
  (`InstallerEngine.VerifyPayloadIntegrity`).

---

## ۳) اصلاح‌های CI (بخش ۹ گزارش پچ)

چرخهٔ رفع خطاهای CI در هشت مرحله انجام شد:

1. **خطاهای ساخت با `-warnaserror`**: تبدیل تست‌های مسدودکننده به `async`
   (analyzer rule xUnit1031) در `EngineAndQuarantineTests`، `HardeningUpgradeTests`،
   `IndexConcurrencyRegressionTests`، `CloudSignatureTests`، `TestCloudSignature`؛
   `[SupportedOSPlatform("windows")]` برای `AdminPathGuardTests`؛ `IDisposable` در
   `CveAndPhishingTests`.
2. **۲۰ تست شکسته روی لینوکس**: معناشناسی مسیر ویندوزی در `ExclusionPolicy`،
   `StartupDfa.ForeignHostName`، `ScheduledScanTask`/`StartupRegistration` و
   `SignatureVerification.HasValidAuthenticode`.
3. **ریشه و جداکننده**: `IsDriveOrShareRoot` ریشهٔ POSIX `/` را هم ریشه می‌داند؛
   ریشهٔ مسیر ویندوزی از خود مسیر استخراج می‌شود؛ `NormalizePath` جداکنندهٔ `\` را
   برای مسیرهای ویندوزی روی غیرویندوز حفظ می‌کند و `IsSameOrChild` با
   `UnifySeparators` کار می‌کند.
4. **جاب ویندوز**: `App.Tests`/`Setup.Tests` به جاب `windows-test` منتقل شدند، چون
   به `Microsoft.WindowsDesktop.App` نیاز دارند و روی رانر لینوکس
   `Test Run Aborted` می‌دادند.

نتیجه: `build-test` با ۸۱۲ تست و `windows-layers` و `windows-test` هر سه سبز
(آخرین تأیید: اجرای `52578038680` روی کامیت `f8ece80e`).

---

## ۴) گردش‌کار شبانهٔ فیدها (nightly-feed)

دو باگ رفع شد تا گردش‌کار کامل اجرا شود:

1. **`signature database not found`** — کلون تازه در CI فایل `data/signatures.json`
   را ندارد و `manticore update` بی‌درنگ خطا می‌داد. حالا با پایگاه خالی شروع
   می‌کند و هشدار می‌دهد (کامیت `9327cc24`).
2. **`selftest` پایگاه اشتباه را می‌آزمود** — روی رانر تازه
   `%LOCALAPPDATA%\Manticore\data` وجود ندارد، پس `FindDataDir` به پوشهٔ خالی کنار
   باینری می‌افتاد و `EICAR was NOT detected` می‌گرفت. اکنون `selftest` آرگومان
   اختیاری پوشهٔ داده می‌گیرد (`manticore selftest [data-dir]`) و گام
   «Verify the shipped database» همان `data` را پاس می‌دهد (کامیت `1b3c6b33`).

نتیجهٔ اجرای `52541521621`: هر ۱۱ گام **success** — فیدهای عمومی ۳۸/۴۴ منبع و
+۳۴٬۴۷۱ امضا، امضای مانیفست، `check-manifest`، `selftest` و گام Commit
(«nothing changed»، چون پایگاه مخزن از قبل همین وضع را داشت).

پس از انتشار، دو رفع دیگر هم روی همین گردش‌کار آمد:

3. **`spamhaus-edrop` خالی شد** — Spamhaus آن را در `drop.txt` ادغام کرد و
   `edrop.txt` فقط هدر برمی‌گرداند، پس هر شب
   `[feed --] spamhaus-edrop: no usable indicators in response` می‌داد. منبع از
   `ThreatFeedSources` حذف شد (تعداد فیدها ۴۴ → ۴۳: ۳۸ عمومی + ۵ کلیددار).
4. **`feed-probe` روزانه** — `.github/workflows/feed-probe.yml` هر روز ۰۵:۳۰ UTC
   (۰۹:۰۰ تهران) همان URLهای `ThreatFeedSources` را از رانر گیت‌هاب می‌زند، جدول
   نتیجه را در job summary می‌نویسد و اگر هر منبعی کد ۲۰۰ ندهد با خطا تمام می‌شود.

اجرای شبانهٔ تأییدشده `52574582467` روی `c304cccb`: **سبز**، صفر `[feed --]`،
`Threat feeds updated: 38/43 sources, +34471 signatures` — از جمله `cisa-kev`
(۱۸۷۰ آسیب‌پذیری)، `yara-rules` (۱۵۰ امضا)، `elastic-yara` (۳۰۰)،
`eset-malware-ioc` (۱۲۳۵۵) و `cisco-talos-iocs` (۶۸۰۹ امضا + ۸۱۹۱ نشانگر).

---

## ۵) بسته‌های انتشار و بررسی

```
Manticore-2.34.0-win64.msi
Manticore-v2.34.0-win64.zip
Manticore-Setup-2.34.0-win64.zip
```

حجم و SHA-256 هر سه دارایی در `docs/RELEASE-NOTES-2.34.0-FA.md` آمده است.

بررسی‌ها:

* `tools/check-setup-package.ps1` → `PACKAGE OK` (app version 2.34.0، setup
  version 2.34.0، manifest ۳۵ فایل هم‌خوان، installed cli runs/selftest ok).
* `tools/build-msi.ps1 -Version 2.34.0` → MSI با `ProductVersion = 2.34.0`.
* payload پرتابل ۷۹٫۵ مگابایت با `threat-intel.json` کامل (۶۵ مگابایت).
* تنها هشدارها «NotSigned» برای `ManticoreSetup.exe` و `payload/Manticore.exe` است.

ریلیز: [`v2.34.0`](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/tag/v2.34.0)
با سه دارایی به‌روز (MSI، پرتابل و نصاب WPF).

---

## ۶) جمع‌بندی

۸۱۲ تست سبز در CI (به‌علاوهٔ ۱۲ و ۱۹ تست مجموعه‌های ویندوزی) و سه جاب سبز، بیلد
Release بدون خطا، سخت‌سازی مسیرهای اعتماد و نصب، گردش‌کار شبانهٔ فیدها سبز با
۳۸/۴۳ منبع، پایش روزانهٔ فیدها و بسته‌های نصب بازسازی و بررسی‌شده. امضای کد
(Authenticode) انجام نشد چون گواهی Code Signing و سکرت‌های
`SIGNING_CERT_PFX`/`SIGNING_CERT_PASSWORD` تنظیم نشده‌اند.
