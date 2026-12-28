# پچ امنیتی — رفع مورد ۱ و ۲ گزارش بازبینی

تاریخ: 2026-12-28 · پایه: `Manticore 2.33.0`

## خلاصهٔ تغییرات

### مورد ۱ — جعل پایگاه امضا از راه متغیر محیطی (بحرانی)

| فایل | تغییر |
|---|---|
| `src/Manticore.Update/SignatureUpdateService.cs` | `DefaultVerifier` دیگر `MANTICORE_SIGNING_PUBKEY` را نمی‌خواند. فقط `PinnedKeys` (کلیدهای pin‌شده در باینری) پذیرفته می‌شود؛ `keyId` ناشناخته → `null` → «Unknown signing key». |
| `src/Manticore.Core/Engines/ManticoreCloudEngine.cs` | `MANTICORE_CLOUD_PUBKEY` حذف شد. `ResolvePinnedKey` فقط از `PinnedKeys` می‌خواند؛ `publicKeyBase64` به سازنده اضافه شد تا تست‌ها بتوانند کلید صریح بدهند (در مسیر محصول `null` است). |
| `src/Manticore.Update/SignatureUpdateService.cs` | `UpdateAsync` حالا `manifest.json` امضاشده را کنار پایگاه می‌نویسد (پیش‌تر نوشته نمی‌شد و پایگاه به‌روزشده در بارگذاری بعدی «بی‌امضا» شناخته می‌شد). در rollback هم manifest حذف می‌شود تا پایگاه برگردانده‌شده بی‌امضا نماند. |

### مورد ۲ — بارگذاری پایگاه بدون بررسی امضا (بحرانی)

| فایل | تغییر |
|---|---|
| `src/Manticore.Update/SignatureUpdateService.cs` | تابع جدید `VerifyDatabaseOnDisk(databasePath, manifestPath?)`: امضای `manifest.json` (با کلید pin‌شده) + هش SHA-256 فایل پایگاه + تطابق نسخه/تعداد ورودی را بررسی می‌کند. |
| `src/Manticore.App/MainWindow.xaml.cs` | `LoadEngine` پیش از پذیرش هر پایگاه (و نسخهٔ `.bak`) `VerifyDatabaseOnDisk` را صدا می‌زند؛ پایگاه بی‌امضا/دست‌کاری‌شده رد و در `_dbNote` ثبت می‌شود. |
| `src/Manticore.App/MainWindow.xaml.cs` | نامزد نسبی `"data"` (پوشهٔ کاری) از `DataDirCandidates` حذف شد؛ اکنون فقط پوشهٔ نصب، `%LocalAppData%\Manticore\data` و `%ProgramData%\Manticore\data`. |
| `src/Manticore.Cli/Program.cs` | نامزد نسبی `"data"` از `FindDataDir` حذف شد. |
| `src/Manticore.Core/ManticoreEngine.cs` | `LoadDefault` اگر `signatures.mcd` باشد همان را می‌خواند (پیش‌تر فقط `signatures.json`). |
| `src/Manticore.App/MainWindow.xaml.cs` | دلیل رد شدن پایگاه در گزارش فعالیت (`AddActivity`) نمایش داده می‌شود. |

## تست‌های بازگشتی افزوده‌شده

`tests/Manticore.Tests/HardeningTests.cs`
- `Update_RejectsKeyFromEnvironment_EvenWhenSignatureIsValidForIt` — با ست کردن `MANTICORE_SIGNING_PUBKEY` و امضای معتبر با همان کلید، به‌روزرسانی باید رد شود.
- `Update_RejectsManifestSignedWithUnknownKey` — کنترل مثبت.
- `Update_WritesSignedManifestBesideDatabase_SoNextLoadVerifies` — manifest پس از به‌روزرسانی نوشته و تأیید می‌شود.
- `Update_WritesManifestThatVerifiesOnDisk_WithCompactDatabase` — همان مسیر برای `signatures.mcd`.
- `VerifyDatabaseOnDisk_RejectsUnsignedAndSelfSignedDatabases` — پایگاه بی‌manifest و پایگاه با امضای کلید مهاجم رد می‌شوند.
- `VerifyDatabaseOnDisk_AcceptsDatabaseWhoseManifestSignatureMatchesPinnedKey` — مسیر مثبت + رد پایگاه دست‌کاری‌شده (با تغییر یک بایت در JSON).

`tests/Manticore.Tests/CloudSignatureTests.cs`
- `EnvironmentVariable_DoesNotReplacePinnedCloudKey` — `MANTICORE_CLOUD_PUBKEY` دیگر کلید vendor را جایگزین نمی‌کند.
- `UnsignedResponse_IsRejectedEvenWithoutOverrideKey` (جایگزین تست قدیمی «پذیرش پاسخ بی‌امضا»).

`tests/Manticore.Tests/CliPerformanceTests.cs`
- `FindDataDir_IgnoresDataFolderInWorkingDirectory` — پوشهٔ `data` در cwd انتخاب نمی‌شود.

`tests/Manticore.App.Tests/DatabaseSignatureGateTests.cs`
- `DataDirCandidates_DoesNotIncludeWorkingDirectoryData`
- `DataDirCandidates_IncludesInstallAndPerUserData`
- `VerifyDatabaseOnDisk_RejectsUnsignedDatabaseDroppedInWritableFolder`

`tests/Manticore.Tests/TestCloudSignature.cs` — ابزار امضای پاسخ با کلید P-256 درون‌فرایندی برای تست‌های قرارداد JSON (`CloudEngineTests`).

## وضعیت ساخت و تست (اجرا شده روی همین ماشین)

```
dotnet build Manticore.sln -c Release -warnaserror   → Build succeeded (0 warning, 0 error)
Manticore.Tests        720/720 passed
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   13/13  passed
```

## نکتهٔ سازگاری

از این پس هر پایگاه امضایی که `manifest.json` معتبر کنارش نباشد (مثلاً پایگاه‌های دستی/قدیمی که فقط `signatures.json` دارند) در `LoadEngine` رد می‌شود. پایگاه‌های تولیدشده توسط `manticore update` و `sign-manifest` (که manifest می‌نویسند) و پایگاه‌های همراه باینری (`dist/Manticore-win64/data` با `manifest.json` امضاشده) بی‌مشکل بارگذاری می‌شوند.

---

# پچ مورد ۳ و ۴ (تکمیلی)

## مورد ۳ — احراز هویت پورت مینی‌فیلتر (بحرانی)

مشکل: `ManticorePortConnect` هیچ بررسی‌ای نداشت و پاسخ کلاینت به‌محض داشتن
`Magic` و بیت ۱ «مسدود» شمرده می‌شد. هر پروسه‌ای (حتی کاربر عادی) می‌توانست به
پورت وصل شود، جای کلاینت واقعی را بگیرد، یا با پاسخ دست‌ساز عملیات فایل را در
کل سیستم قفل کند (یا برعکس، مسیر محافظت‌شده را باز کند).

| فایل | تغییر |
|---|---|
| `native/minifilter/ManticoreMinifilter.c` | `ManticorePortConnect` حالا (۱) اتصال دوم را رد می‌کند، (۲) کوکی اتصال ۳۲ بایتی را با فایل `System32\drivers\ManticoreMinifilter.cookie` مقایسه می‌کند و در نبود/عدم تطابق `STATUS_ACCESS_DENIED` می‌دهد. `ManticoreSendEvent` فقط پاسخی را مسدودکننده می‌داند که بیت `MANTICORE_FLAG_AUTHENTICATED (0x0004)` را هم داشته باشد. `ManticoreReadConnectCookie` کوکی را هنگام `DriverEntry` و پیش از باز شدن پورت می‌خواند. |
| `src/Manticore.Realtime/Kernel/MinifilterProtocol.cs` | ثابت‌های `FlagAuthenticated`، `ConnectCookieBytes`، `ConnectCookieFileName` و متد `SerializeAuthenticatedDecisionResponse` (پاسخ با بیت احراز هویت). |
| `src/Manticore.Realtime/Kernel/MinifilterClient.cs` | `LoadConnectCookie` (ساخت/خواندن کوکی در پوشهٔ دادهٔ محافظت‌شده با `DataFolderAcl`)، فرستادن کوکی به‌عنوان context در `FilterConnectCommunicationPort`، پرچم `IsAuthenticated`، و علامت‌زدن پاسخ‌ها در `TryReply` با بیت `FlagAuthenticated`. |
| `src/Manticore.Realtime/AdvancedProtectionHost.cs` | آماده‌سازی کوکی پیش از `TryConnect` و ثبت یادداشت اگر اتصال بدون کوکی برقرار شد. |
| `native/minifilter/README.md` | مستندسازی احراز هویت پورت و این‌که نصب‌کننده باید فایل کوکی را در مسیر درایور قرار دهد. |

تست‌های بازگشتی: `tests/Manticore.Tests/MinifilterProtocolTests.cs`
- `AuthenticatedDecisionResponse_SetsAuthenticatedFlag` — پاسخ جدید بیت‌های BLOCK/AUTHENTICATED را درست می‌گذارد و پاسخ قدیمیِ بی‌بیت احراز هویت دیگر واجد شرایط مسدودکردن نیست.
- `BuildReplyBuffer_Authenticated_MarksTheResponse` — `TryReply` با `authenticated: true` بیت را ست می‌کند و بدون آن ست نمی‌شود.
- `LoadConnectCookie_CreatesAStable32ByteCookie` — کوکی ۳۲ بایتی ساخته و بار دوم همان خوانده می‌شود.

## مورد ۴ — GunZip بدون سقف (بالا)

مشکل: `GZipStream.CopyTo` در چهار نقطه بدون سقف حجم بازشده بود؛ سقف‌های
`MaxFileBytes` فقط روی فایل فشرده اعمال می‌شدند. یک فایل چند کیلوبایتی می‌توانست
گیگابایت‌ها حافظه بگیرد (decompression bomb / OOM). `OpenThreatImporter` هم
`TarReader` را مستقیم روی `GZipStream` می‌نشاند و سقفی روی حجم بازشده و تعداد
عضوهای آرشیو نداشت.

| فایل | تغییر |
|---|---|
| `src/Manticore.Core/Signatures/BoundedGunZip.cs` (جدید) | بازکردن GZip تکه‌تکه با سقف صریح `maxBytes` و پرتاب `InvalidDataException` در صورت تجاوز؛ سه overload (بافر، جریان، بافر با offset برای قالب‌های ۵ بایتی هدر). |
| `src/Manticore.Update/ThreatIntelCodec.cs` | `MaxDecompressedBytes = 512MB`؛ `GunZip` به `BoundedGunZip` منتقل شد. |
| `src/Manticore.Core/Detection/ThreatIntelIndex.cs` | `MaxDecompressedBytes = 256MB`؛ `GunZip` به `BoundedGunZip` منتقل شد. |
| `src/Manticore.Core/Detection/KevCatalog.cs` | `MaxDecompressedBytes = 256MB`؛ `GunZip` به `BoundedGunZip` منتقل شد. |
| `src/Manticore.Core/Signatures/CompactDb.cs` | `MaxDecompressedBytes = 512MB`؛ `GunZip` به `BoundedGunZip` منتقل شد. |
| `src/Manticore.Update/OpenThreatImporter.cs` | `OpenTarGz` (سقف `MaxYaraArchiveBytes = 128MB` روی tar بازشده) در ۹ مسیر tar.gz؛ `MaxYaraArchiveEntries = 50_000` سقف عضوهای `.yar/.yara` در `YaraTarGz`. |

تست‌های بازگشتی: `tests/Manticore.Tests/CompressionBombTests.cs`
- `BoundedGunZip_ReturnsDataUnderTheLimit` / `BoundedGunZip_RejectsBombAboveTheLimit` / `BoundedGunZip_OffsetOverload_HonoursTheLimit`
- `ThreatIntelCodec_RejectsGzipBomb` — فایل MCI1 با بدنهٔ gzip شده که از سقف بازشده بزرگ‌تر است رد می‌شود.
- `ThreatIntelCodec_RoundTripsAValidStore` — مسیر عادی سالم است.
- `YaraTarGz_RejectsGzipBomb` — آرشیو YARA با tar بازشدهٔ بیش از سقف رد می‌شود.
- `YaraTarGz_StillAcceptsAValidArchiveAfterTheLimitWasAdded` — آرشیو سالم همچنان کار می‌کند.

## وضعیت ساخت و تست (پس از پچ ۳ و ۴)

```
dotnet build Manticore.sln -c Release -warnaserror   → Build succeeded (0 warning, 0 error)
Manticore.Tests        730/730 passed
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   13/13  passed
```

نکته: درایور هسته‌ای (`.c`) با WDK روی این ماشین کامپایل نمی‌شود؛ تغییرات آن با
بازبینی دستی بررسی شده است. برای فعال‌شدن مسدودکردن از سمت درایور، نصب‌کننده باید
فایل کوکی را از `%LocalAppData%\Manticore\data\minifilter.cookie` به
`System32\drivers\ManticoreMinifilter.cookie` کپی کند (یا نصب‌کنندهٔ درایور این کار
را انجام دهد).

---

# دور دوم سخت‌سازی (موارد ۵، ۷، ۹، ۱۰، ۱۱، ۱۲، ۱۳، ۱۴، ۱۷، ۶)

## مورد ۵ / ۱۶ — استثناهای اسکن بی‌اعتبارسنجی (بالا)
فایل جدید `src/Manticore.Core/Settings/ExclusionPolicy.cs` تنها منبع حقیقت است:

- سقف‌ها: `MaxExclusions = 256`، `MaxPathLength = 1024`.
- ریشه‌های محافظت‌شده: `Windows`، `System32`، `SysWOW64`، `Program Files`،
  `Program Files (x86)`، `%LocalAppData%\Manticore` → رد می‌شوند.
- ریشه‌های «خیلی کلی»: پروفایل کاربر، Desktop، Documents، Music، Pictures، Videos → رد.
- رد ریشهٔ درایو (`C:\`)، رد متغیر محیطی (`%...%`)، رد نام کوتاه ۸.۳ (`PROGRA~1`).
- `Matches` به‌جای `StartsWith` خام، مقایسهٔ مسیر با مرز جداکننده انجام می‌دهد
  (`C:\Temp` با `C:\Tempx` تطبیق نمی‌خورد).

اعمال شده در: `ManticoreSettings.IsExcluded`، `ManticoreSettings.Normalize()`
(ورودی‌های ردشده حذف و تعدادشان در `RejectedExclusions` ثبت و در UI به‌صورت هشدار
نشان داده می‌شود)، `ManticoreEngine.IsExcluded`، `PidRadarView.IsExcludedPath`،
`MainWindow.BtnAddExclusion_Click` (اعتبارسنجی + سقف تعداد).

## مورد ۷ — نصب‌کنندهٔ به‌روزرسانی محصول (بالا)
`src/Manticore.Update/ProductUpdateInstaller.cs`:

- `MaxExtractedBytes = 2 GB`، `MaxEntries = 100_000`، `MaxCompressionRatio = 200`
  و `BoundedCopy` برای جلوگیری از zip-bomb.
- هر فایل اجرایی (`.exe/.dll/.sys`) پیش از استقرار امضای Authenticode می‌خواهد
  (`SignatureVerification.HasValidAuthenticode` با `WinVerifyTrust`، حالت آفلاین
  `WTD_CACHE_ONLY_URL_RETRIEVAL`)؛ سازنده تابع تأیید تزریق‌پذیر دارد (برای تست).
- پوشهٔ پشتیبان با `DataFolderAcl.Apply` محدود می‌شود.

## مورد ۹ — بودجهٔ زمان regex در YaraLite (متوسط)
`src/Manticore.Core/Signatures/YaraLite.cs`: کلاس `RegexBudget` (`DefaultLimit = 1500ms`،
ساعت `Environment.TickCount64`)؛ پس از اتمام بودجه، الگوهای regex نادیده گرفته می‌شوند
و الگوهای متن/هکس ادامه می‌دهند. `SignatureDatabase` یک `RegexWindowCache` در سطح اسکن
می‌سازد و بودجه‌اش را به `HitContext` و `MatchesWithPatternResults` می‌دهد.

## مورد ۱۰ — نشت حافظهٔ `_lastSweepSeen` (متوسط)
`src/Manticore.Realtime/RealTimeProtector.cs`: `MaxSweepSeenEntries = 50_000`،
`PruneSweepSeenLocked` ورودی‌های چرخه‌های قدیمی را حذف می‌کند و در سقف `Clear()` می‌کند؛
`SweepSeenEvictions`/`SweepSeenCount` برای تست.

## مورد ۱۱ — تزریق آرگومان در schtasks (متوسط)
`src/Manticore.Core/Settings/ScheduledScanTask.cs`: `HasUnsafeTaskArgumentChars`
(`%`, CR/LF, NUL, کاراکترهای کنترلی, `& | ^ > <`) روی `exe` و `target` اعمال می‌شود و
`BuildCreateCommand` در صورت وجود چنین کاراکتری رشتهٔ خالی برمی‌گرداند.

## مورد ۱۲ — اسکریپت‌های توزیع (متوسط)
- `dist/Manticore-win64/Install.cmd`: رد پوشه‌ای که `BUILTIN\Users`/`Everyone` حق
  نوشتن دارند؛ الزام `SHA256SUMS.txt`؛ مقایسهٔ هش `Manticore.exe` با `certutil`.
- `tools/sign-release.ps1`: تولید `SHA256SUMS.txt` در هر پوشهٔ هدف.
- `installer/make-setup-package.py`: کپی `SHA256SUMS.txt` به `payload/`.
- `dist/Manticore-win64/Diagnostics.cmd`: هشدار حریم خصوصی (نام رایانه، کاربر، مسیرها،
  فهرست فایل‌ها، یافته‌های Defender) پیش از ساخت فایل تشخیص.

## مورد ۱۳ — workflowها (متوسط)
- `nightly-feed.yml`، `release.yml`، `package.yml`: `permissions` سطح workflow به
  `contents: read` کاهش یافت و `contents: write` فقط روی job لازم (`refresh`/`publish`/`msi`).
- `nightly-feed.yml`: کلید امضای موقت با ACL محدود به کاربر جاری نوشته می‌شود و در
  `finally` حذف می‌شود.
- یادداشت: `uses:`ها با تگ major pin شده‌اند (`actions/checkout@v4` و ...)، pin با SHA
  انجام نشده — پیشنهاد می‌شود در آینده با `pinact`/Dependabot انجام شود.

## مورد ۱۴ — کلید خصوصی و مجوز بدون ACL (متوسط)
`src/Manticore.Cli/Program.cs`:

- `license-keygen`: پس از نوشتن کلید خصوصی، `DataFolderAcl.ApplyToFile` روی ویندوز ACL
  را به کاربر جاری/Administrators/System محدود می‌کند و در صورت ناتوانی هشدار می‌دهد.
- نوشتن `manifest.json`، فایل کلید عمومی و `license.json` به‌صورت اتمیک
  (`WriteFileAtomic`: نوشتن `.tmp` سپس rename) تا خواننده فایل نیمه‌نوشته نبیند.

## مورد ۱۷ — بافر AMSI (پایین)
`src/Manticore.Realtime/Amsi/AmsiScanner.cs`: بافر thread-static پس از هر اسکن در
`finally` صفر می‌شود تا محتوای فایل قبلی در حافظهٔ فرایند نماند.

## مورد ۶ — گواهی بالادست نامعتبر در پراکسی TLS (بالا)
`src/Manticore.Firewall/Tls/TlsInspectionProxy.cs`: پذیرش گواهی نامعتبر بالادست فقط
با `AllowUntrustedUpstreamCertificates = true` (opt-in، پیش‌فرض false) ممکن است، اما هر
مورد با `AppLog.Warn` ثبت می‌شود (شمارندهٔ `_untrustedUpstreamCount`).

## تست‌های بازگشتی این دور
`tests/Manticore.Tests/HardeningRound2Tests.cs` (۱۲ تست): رد ریشهٔ درایو/پوشهٔ سیستمی/
متغیر محیطی/نام ۸.۳، رد ریشهٔ پروفایل و پذیرش زیرپوشه، تطبیق مرزدار مسیر،
`Settings.Normalize` + `RejectedExclusions`، `IsExcluded`، سقف فرهنگ کاوش،
`ScheduledScanTask` (کاراکترهای خطرناک رد، مسیر معمولی با فاصله پذیرفته)،
`RegexBudget` انقضا + تطبیق واقعی قاعده، `BoundedGunZip` بمب/دادهٔ سالم،
سقف‌های `ProductUpdateInstaller`.

## وضعیت ساخت و تست (پایان دور دوم)

```
dotnet build Manticore.sln -c Release -warnaserror   → Build succeeded (0 warning, 0 error)
Manticore.Tests        745/745 passed
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   13/13  passed
```

---

# مورد ۱۵ — گره‌زدن مجوز به دستگاه و کاربر

## چه چیزی اضافه شد
فایل جدید `src/Manticore.Update/DeviceIdentity.cs`:

- `MachineId`: از `MachineGuid` رجیستری (`HKLM\SOFTWARE\Microsoft\Cryptography`) روی ویندوز،
  و در نبود آن از نام رایانه + دامنه؛ سپس با SHA-256 و یک نمک («manticore-device-v1|…»)
  هش می‌شود و با پیشوند نسخه‌دار `mcd1-` چاپ می‌شود (۱۶ بایت اول، Base64Url).
  مقدار خام سیستم هرگز در فایل مجوز نوشته نمی‌شود.
- `Fingerprint`: هش «دستگاه + نام کاربر» — همان چیزی که در payload مجوز می‌نشیند.
- `Matches` با `CryptographicOperations.FixedTimeEquals` (مقایسهٔ ثابت‌زمان).

`src/Manticore.Update/License.cs`:

- `LicensePayload.DeviceFingerprint` (فیلد `device`) و `MachineId` (فیلد `machine`).
  **خالی بودن اثر انگشت = مجوز دستگاه‌آزاد** (سازگاری کامل با مجوزهای قبلی).
- `LicenseStatus.DeviceMismatch` و `IsDeviceBound`.
- `Verify(file, utcNow, vendorKeyBase64, DeviceIdentity?)` — overload جدید؛
  ترتیب بررسی: کلید/امضا → انقضا → تطبیق دستگاه. اگر امضا یا انقضا بد باشد،
  پیام «دستگاه فرق دارد» نشان داده نمی‌شود تا مهاجم نتواند از پیام خطا به
  معتبر بودن مجوز پی ببرد.
- `Verify(file, utcNow, vendorKeyBase64)` قبلی به همان overload با
  `DeviceIdentity.Current()` وصل شد (بدون شکستن امضا).

`src/Manticore.Cli/Program.cs`:

- دستور جدید `manticore license-device [--fingerprint]` (چاپ شناسهٔ دستگاه، نام کاربر
  و اثر انگشت).
- `license-issue … --device <fingerprint>` مجوز را به دستگاه گره می‌زند.
- `license` (وضعیت) حالا خط `binding:` را نشان می‌دهد و در صورت عدم تطبیق
  `← this device does not match`.

`src/Manticore.App/MainWindow.License.cs`: اگر مجوز امضایش معتبر باشد ولی به دستگاه
دیگری گره خورده باشد، به‌جای «Community» پیام کهربایی «مجوز به دستگاه دیگری گره خورده»
نشان داده می‌شود.

## تست‌های بازگشتی
`tests/Manticore.Tests/LicenseTests.cs` — کلاس جدید `LicenseDeviceBindingTests` (۶ تست):
پایداری/هش‌بودن اثر انگشت و عدم افشای نام کاربر، پیشوند نسخه‌دار `MachineId`،
معتبر بودن مجوز گره‌خورده فقط روی همان دستگاه/کاربر (و رد روی دستگاه یا کاربر دیگر
با `DeviceMismatch`)، مجوز دستگاه‌آزاد روی هر دستگاه، رد دست‌کاری اثر انگشت با امضا،
و اولویت پیام انقضا بر پیام عدم تطبیق دستگاه.

## وضعیت ساخت و تست (پس از مورد ۱۵)

```
dotnet build Manticore.sln -c Release -warnaserror   → Build succeeded (0 warning, 0 error)
Manticore.Tests        751/751 passed   (۱۷ تست مجوز، ۶ تای آن جدید)
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   13/13  passed
```

---

# pin کردن actionهای workflow با SHA

همهٔ `uses:` در `.github/workflows/*.yml` از تگ major به commit SHA کامل تغییر کرد
(کامنت نسخه هم حفظ شد تا Dependabot آن را بشناسد):

| action | pin |
|---|---|
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` (v4، 2026-07-16) |
| `actions/setup-dotnet` | `67a3573c9a986a3f9c594539f4ab511d57bb3ce9` (v4، 2025-03-17) |
| `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` (v4، 2025-03-19) |
| `softprops/action-gh-release` | `3bb12739c298aeb8a4eeaf626c5b8d85266b0e65` (v2، 2026-04-12) |

SHAها از API گیت‌هاب (`git/refs/tags`) گرفته و تاریخ/پیام commit هرکدام بررسی شد
تا مشخص شود commitها واقعاً همان releaseها هستند. هر چهار فایل با `yaml.safe_load`
اعتبارسنجی شد.

## dependabot.yml

فایل `.github/dependabot.yml` اضافه شد: اکوسیستم `github-actions`، پوشهٔ `/`،
زمان‌بندی هفتگی (دوشنبه ۰۶:۰۰ به وقت تهران)، حداکثر ۵ PR باز، گروه‌بندی همهٔ
به‌روزرسانی‌های اکشن در یک PR، پیام commit با پیشوند `ci` و برچسب‌های
`dependencies`/`github-actions`. چون کنار هر `uses:` کامنت `# vN` هست، Dependabot
SHAهای pin‌شده را به‌روز می‌کند و pin باقی می‌ماند.

---

# دور سوم — بازبینی کامل موارد ۵/۷/۹/۱۰/۱۱/۱۲/۱۳/۱۶ + تکمیل شکاف‌ها

## مورد ۱۶ — نرمال‌سازی مسیر در IsExcluded (۸.۳/symlink)
`src/Manticore.Core/Settings/ExclusionPolicy.cs`:

- **مسیر نسبی رد می‌شود**: `IsAbsolutePath` (روی ویندوز `X:\...`، روی یونیکس `/...`).
  قبلاً `..\Windows` با `Path.GetFullPath` به پوشهٔ کاری گره می‌خورد و بعداً معنای
  دیگری پیدا می‌کرد.
- **حل symlink/junction**: `TryResolveLinkTarget` (با `FileSystemInfo.ResolveLinkTarget`)
  — مسیری که ظاهراً بی‌خطر است (مثلاً `C:\Scratch\link`) ولی به `C:\Windows` اشاره
  می‌کند رد می‌شود؛ و اگر استثنا یک لینک باشد، مقصد واقعی‌اش هم در تطبیق مستثنا
  می‌شود (`Matches`). مسیر واقعی نرمال‌شده ذخیره می‌شود.
- `Validate(raw, out reason, resolveLinks)` overload داخلی برای تست (مسیرهای ساختگی
  روی دیسک وجود ندارند).
- `IsBroadRoot` از حلقهٔ تکراری به تابع جدا استخراج شد.
- نام کوتاه ۸.۳ همچنان با `HasShortNameSegment` رد می‌شود.

## مورد ۵ — یکپارچگی فایل تنظیمات (HMAC)
فایل جدید `src/Manticore.Core/Settings/SettingsIntegrity.cs`:

- پاکت کنار فایل: `settings.json.sig` با `{v:"mcs1", sha256, hmac}`؛ هش SHA-256 و
  HMAC-SHA256 با کلید داخلی؛ مقایسه با `CryptographicOperations.FixedTimeEquals`.
- `SettingsStore.Save` پس از نوشتن اتمیک، پاکت را هم می‌نویسد.
- `SettingsStore.Load`: اگر پاکت باشد ولی هش/HMAC نخواند، فایل دست‌کاری‌شده تلقی
  می‌شود، `SettingsIntegrityFailed = true` و **پیش‌فرض‌های امن** برگردانده می‌شود
  (نه مقادیر مشکوک). نبودِ پاکت = فایل قدیمی/دستی → خوانده و `Normalize` می‌شود.
- `ManticoreSettings.SettingsIntegrityFailed` (فقط در حافظه) و دو هشدار در
  `MainWindow.Settings.cs` (`AddActivity("bad", ...)`): یک بار هنگام بارگذاری
  تنظیمات و یک بار در خواندن استثناها.

## مورد ۱۱ — رفع /MO و مسیر اجرایی
`src/Manticore.Core/Settings/ScheduledScanTask.cs`:

- `BuildScheduleFlags(hours)`:
  - بازهٔ ساعتی (۱..۲۳) → `/SC HOURLY /MO n`؛
  - ۲۴ ساعت → `/SC DAILY /MO 1`؛
  - بیشتر → `/SC DAILY /MO days` (سقف ۳۶۵).
  پیش‌تر برای ۱۲ ساعت `Math.Max(1, hours/24) = 1` ساخته می‌شد، یعنی تسک
  **هر ۲۴ ساعت** اجرا می‌شد نه هر ۱۲ ساعت.
- مسیر `.dll` (اجرای CLI با `dotnet manticore.dll`): `/TR` حالا
  `"dotnet.exe" "<path>\manticore.dll" scan ...` می‌سازد.
- `Program.cs` (`schedule`): اگر مسیر فرایند `manticore.exe` نباشد (میزبان dotnet)،
  `manticore.dll` کنار اسمبلی انتخاب می‌شود.
- گاردهای قبلی (`HasUnsafeTaskArgumentChars`، کوتیشن، مسیر مطلق) دست‌نخورده.

## موارد ۷/۹/۱۰/۱۲/۱۳ — بازبینی
همه همچنان برقرارند: سقف‌های `ProductUpdateInstaller` (۲GB/۱۰۰k/نسبت ۲۰۰ +
Authenticode + ACL پشتیبان)، `RegexBudget` ۱۵۰۰ms در `YaraLite`، eviction فرهنگ
کاوش `RealTimeProtector` (۵۰k)، گاردهای `Install.cmd`/`Diagnostics.cmd`،
`SHA256SUMS.txt`، `permissions` سطح job و pin شدن اکشن‌ها با SHA + `dependabot.yml`.

## تست‌های بازگشتی این دور (۸ تست جدید در `HardeningRound2Tests.cs`)
- `ExclusionPolicy_RejectsRelativePaths`
- `ExclusionPolicy_RejectsLinkPointingAtProtectedFolder` (junction به Windows)
- `ExclusionPolicy_MatchesThroughALinkTarget`
- `SettingsStore_SaveWritesIntegrityEnvelope_AndLoadAcceptsIt`
- `SettingsStore_TamperedFileIsDetected_AndSafeDefaultsReturned`
- `SettingsStore_NoEnvelope_IsAcceptedAsLegacyAndNormalized`
- `ScheduledScanTask_UsesHourlyForShortIntervals`
- `ScheduledScanTask_ManagedDllPath_RunsThroughDotnetHost`

## وضعیت ساخت و تست (پایان دور سوم)

```
dotnet build Manticore.sln -c Release -warnaserror   → Build succeeded (0 warning, 0 error)
Manticore.Tests        759/759 passed   (۲۰ تست HardeningRound2)
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   13/13  passed
```

---

# دور چهارم — بازبینی نهایی و پایدارسازی تست

## بازبینی موردبه‌مورد (همه تأیید شد)

| مورد | فایل‌ها | شاهد |
|---|---|---|
| ۵ — استثناها | `ExclusionPolicy.cs` | `MaxExclusions=256`, `MaxPathLength=1024`, `ProtectedRoots()` (SystemRoot/ProgramFiles/ProgramData/پوشهٔ دادهٔ محصول)، `IsBroadRoot` (ریشهٔ پروفایل)، `IsAbsolutePath`، `HasShortNameSegment`، `TryResolveLinkTarget` |
| ۵ — HMAC تنظیمات | `SettingsIntegrity.cs`, `ManticoreSettings.cs`, `MainWindow.Settings.cs` | پاکت `settings.json.sig` (`mcs1`, sha256 + HMAC-SHA256, مقایسهٔ `FixedTimeEquals`)؛ `Load` → پیش‌فرض امن + هشدار UI |
| ۱۰ — eviction | `RealTimeProtector.cs` | `MaxSweepSeenEntries=50_000`, `PruneSweepSeenLocked`, `SweepSeenEvictions`, `SweepSeenCount` |
| ۱۱ — schtasks | `ScheduledScanTask.cs`, `Program.cs` | `BuildScheduleFlags` (HOURLY برای <24h)، `HasUnsafeTaskArgumentChars`، مسیر `.dll` → `dotnet.exe "<dll>" scan ...` |
| ۹ — regex | `YaraLite.cs`, `SignatureDatabase.cs` | `RegexBudget.DefaultLimit=1500ms`, `IsExhausted` در ۵ نقطهٔ اعمال الگو، `RegexWindowCache` مشترک |
| ۱۶ — نرمال‌سازی | `ExclusionPolicy.cs`, `ManticoreEngine.cs:100` | `ExclusionPolicy.Matches` (مرز جداکننده، ۸.۳، symlink، مسیر نسبی) |
| ۷ — نصب‌کننده | `ProductUpdateInstaller.cs`, `SignatureVerification.cs` | `MaxExtractedBytes=2GB`, `MaxEntries=100k`, `MaxCompressionRatio=200`, `ExtractSafely` (zip-slip)، `BoundedCopy`، Authenticode (`WinVerifyTrust` آفلاین)، ACL پشتیبان |
| ۱۲ — اسکریپت‌ها | `dist/Manticore-win64/Install.cmd`, `Diagnostics.cmd`, `tools/sign-release.ps1` | گارد `icacls`، الزام `SHA256SUMS.txt`، مقایسهٔ هش `certutil`، هشدار حریم خصوصی |
| ۱۳ — workflowها | `.github/workflows/*.yml`, `.github/dependabot.yml` | `permissions: contents: read` در سطح workflow و `write` فقط روی job؛ ۱۵/۱۵ `uses:` با SHA چهل‌رقمی؛ کلید موقت با ACL + حذف در `finally` |

## اصلاح تست شکننده (نه مربوط به پچ‌ها)

`tests/Manticore.Tests/StartupEndToEndTests.cs` → `DiagnoseStartup_OnTheRealLog_MatchesTheDfa`:

- **علت شکست**: `startup.log` در `%LocalAppData%\Manticore\logs` مشترک است و تست
  `MainWindowBootTests` پنجرهٔ اصلی را داخل `testhost.exe` می‌سازد؛ آن‌وقت آخرین خط
  «module loaded» با `testhost.exe` نوشته می‌شود و `StartupDfa.Analyze` درست
  `ForeignHost = true` می‌دهد → ادعای تست `Assert.False(d.ForeignHost)` می‌شکست.
- **اصلاح**: اگر آخرین اجرا از میزبان بیگانه بود تست skip می‌شود (DFA درست رفتار
  کرده)؛ در غیر این صورت همان دو ادعای قبلی بررسی می‌شود.

## وضعیت نهایی ساخت و تست

```
dotnet build Manticore.sln -c Release -warnaserror → Build succeeded (0 warning, 0 error)
Manticore.Tests        759/759 passed
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   13/13  passed
```

---

# دور پنجم — شکاف‌های تجاری‌سازی (مسدودکننده‌های فروش)

هدف این دور بستن شکاف‌هایی بود که در `باقی‌مانده‌های-تجاری‌سازی.md` به‌عنوان
مسدودکنندهٔ فروش علامت خورده بودند.

## ۱) یکپارچگی بستهٔ نصب (`src/Manticore.Setup/InstallerEngine.cs`)

تا این دور، نصب‌کننده هر چه در `payload/` بود بی‌قید کپی می‌کرد و هیچ بررسی‌ای
روی فایل‌ها نداشت. حالا:

- `HashManifestName = "SHA256SUMS.txt"` و `ReadHashManifest(path)`:
  خواندن فرمت `«<sha256>  <مسیر نسبی>»` (مثل `sha256sum`)، رد خطوط بی‌ربط،
  مسیرهای دارای `..` و هش‌های کوتاه.
- `HashFileSha256(path)`: هش جریانی با بافر ۶۴KB.
- `VerifyPayloadIntegrity(payloadRoot, manifestPath)` → رکورد
  `PayloadIntegrityResult(HasManifest, Verified, Mismatched, MissingFromManifest)`.
- در `InstallAsync` **پیش از هر کپی**: اگر مانیفست موجود باشد و هش فایلی نخواند،
  نصب با `Engine.IntegrityFailed` متوقف می‌شود؛ نبود مانیفست فقط در لاگ ثبت
  می‌شود (بستهٔ دست‌ساز/توسعه نشکند).
- کلید ترجمهٔ جدید `Engine.IntegrityFailed` در `SetupLanguages.cs` (fa/en).

## ۲) `tools/check-setup-package.ps1`

- بررسی وجود `payload/SHA256SUMS.txt`، تطبیق هش همهٔ فایل‌ها، و اینکه مانیفست
  **همهٔ** فایل‌های payload را پوشش می‌دهد.
- `Test-Authenticode`: اگر گواهی نصب است امضای `ManticoreSetup.exe` و
  `payload/Manticore.exe` گزارش می‌شود (`Valid` → ok، در غیر این صورت warn).

## ۳) وارد کردن مجوز در UI

- `LicenseService.Deserialize(text)` در `src/Manticore.Update/License.cs`
  (متن JSON → `LicenseFile?`؛ ناقص/نامعتبر → `null`).
- `MainWindow.License.cs`: `BtnImportLicense_Click` — انتخاب فایل، اعتبارسنجی
  امضا/انقضا/گره دستگاه، و **فقط در صورت معتبر بودن** نوشتن در
  `LicenseService.DefaultLicensePath` + `DataFolderAcl.ApplyToFile` +
  `RefreshLicenseStatus()` + `ApplyLicenseLimits()`. فایل نامعتبر هرگز جای مجوز
  فعلی را نمی‌گیرد.
- `MainWindow.xaml`: دکمهٔ «وارد کردن مجوز…» زیر نوار کناری و یک
  `RowDefinition` اضافه (شماره‌گذاری ردیف‌های بعدی جابه‌جا شد).

## ۴) به‌روزرسانی باینری برنامه در UI

- `MainWindow.xaml`: کارت «برنامه (باینری)» در صفحهٔ به‌روزرسانی با دکمهٔ
  `BtnCheckAppUpdate` و متن `AppUpdateResultText`.
- `MainWindow.Updates.cs`: `BtnCheckAppUpdate_Click` → `ProductUpdateService.CheckAsync`
  با `AppProductVersion()` (از `AssemblyVersion`)، `DownloadAsync` در پوشهٔ موقت
  اختصاصی، سپس `ProductUpdateInstaller.Install` روی `AppContext.BaseDirectory`.
  نتیجه در نوار فعالیت ثبت می‌شود.

## ۵) سایر اصلاحات همین دور

- `src/Manticore.App/app.manifest`: نسخهٔ `2.15.0.0` → `2.33.0.0` (هم‌راستا با
  `Directory.Build.props`).
- `.github/workflows/ci.yml`: مرحلهٔ Test حالا `Manticore.App.Tests` و
  `Manticore.Setup.Tests` را هم اجرا می‌کند (قبلاً فقط `Manticore.Tests`).

## تست‌های جدید

- `tests/Manticore.Setup.Tests/SetupPerformanceTests.cs` (+۶ تست):
  `ReadHashManifest_ParsesSha256SumFormat`,
  `ReadHashManifest_IgnoresTraversalAndShortHashes`,
  `VerifyPayloadIntegrity_AcceptsMatchingHashes`,
  `VerifyPayloadIntegrity_ReportsTamperedFile`,
  `VerifyPayloadIntegrity_WithoutManifestIsNotAFailure`,
  `VerifyPayloadIntegrity_ExtraUnlistedFileIsReportedSeparately`.
- `tests/Manticore.Tests/LicenseTests.cs` (+۲ تست):
  `Deserialize_RoundTripsAnIssuedLicense`, `Deserialize_RejectsGarbageAndIncompleteFiles`.

## وضعیت ساخت و تست (پایان دور پنجم)

```
dotnet build Manticore.sln -c Release -warnaserror → Build succeeded (0 warning, 0 error)
Manticore.Tests        761/761 passed
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   19/19  passed
```

---

# دور ششم — `release.json` امضاشده در مسیر انتشار

## ۱) دستور جدید `manticore sign-release`

`src/Manticore.Cli/Program.cs` → `CmdSignRelease`:

```
manticore sign-release <private-key.pem> <key-id> <version> <url> <package.zip>
                       [--notes <text>] [--min-version <v>] [--out release.json]
```

- sha256 بسته با `HashFileHex` (جریانی) حساب می‌شود.
- امضا روی همان `ProductUpdateService.CanonicalPayload` زده می‌شود تا
  `ProductUpdateService.CheckAsync` سمت کاربر دقیقاً همان رشته را بازسازی کند.
- پیش از نوشتن فایل، امضا با کلید عمومی همان جفت‌کلید **دوباره تأیید** می‌شود
  (self-check) تا `release.json` ناخوانا منتشر نشود.
- ورودی‌ها اعتبارسنجی می‌شوند: نبود کلید/بسته، URL غیرمطلق یا غیر http(s) → خطا
  با کد ۱.

## ۲) `release.yml` — مرحلهٔ «Build and sign release.json»

پیش از `Create release` و با همان رازهای `SIGNING_KEY_PEM` / `vars.SIGNING_KEY_ID`
که `nightly-feed.yml` استفاده می‌کند:

- کلید خصوصی فقط در `RUNNER_TEMP` با ACL محدود نوشته و در `finally` حذف می‌شود.
- URL از تگ و نام مخزن ساخته می‌شود:
  `https://github.com/<owner>/<repo>/releases/download/<tag>/Manticore-<tag>-win64.zip`.
- اگر راز تنظیم نباشد، مرحله با پیام روشن رد می‌شود و انتشار ادامه می‌یابد.
- `release.json` به فهرست `files:` اکشن `softprops/action-gh-release` اضافه شد.

## ۳) تست‌ها

`tests/Manticore.Tests/CliLicenseTests.cs` (+۲ تست):
- `SignRelease_WritesVerifiableReleaseJson` — فایل ساخته می‌شود، فیلدها درست‌اند و
  امضا با کلید عمومی جفت‌کلید از طریق `ProductUpdateService.Verify` تأیید می‌شود.
- `SignRelease_RejectsNonHttpUrlAndMissingPackage` — دو حالت خطا.

## وضعیت ساخت و تست (پایان دور ششم)

```
dotnet build Manticore.sln -c Release -warnaserror → Build succeeded (0 warning, 0 error)
Manticore.Tests        763/763 passed
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   19/19  passed
```

---

# دور هفتم — مستندات امنیتی و تاریخچهٔ نسخه‌ها

## ۱) `docs/SECURITY.md` (جدید)

سیاست افشای آسیب‌پذیری + مدل تهدید واقعی محصول در هشت بخش:

1. **گزارش آسیب‌پذیری** — کانال رسمی GitHub Security Advisories و اقلام لازم در گزارش.
2. **زمان‌بندی پاسخ** — جدول تأیید/ارزیابی/وصله (۳/۷/۳۰ روز) و اشاره به SLA سطح Enterprise.
3. **محدودهٔ سیاست** — کدام بخش‌های کد «مرز امنیتی» هستند و چه چیزی خارج از محدوده.
4. **مدل تهدید و تضمین‌ها** — دو فهرست جدا و صریح:
   - «آنچه تضمین می‌شود»: امضای ECDSA و `PinnedKeys` بدون fallback، بررسی پایگاه روی
     دیسک، گره دستگاه در مجوز، سقف فشرده‌سازی، `ExclusionPolicy`، `SettingsIntegrity`،
     احراز هویت مرز مینی‌فیلتر، بررسی `SHA256SUMS.txt` در نصب‌کننده، rollback
     به‌روزرسانی، سقف‌های DoS (`RegexBudget`, `MaxSweepSeenEntries`)، صفر شدن بافر AMSI.
   - «آنچه تضمین نمی‌شود»: نبود Authenticode، مینی‌فیلتر فقط سورس، نبود آزمون زندهٔ پیوسته،
     حفاظت لحظه‌ای در حالت کاربر، نبود تلمتری، قابلیت‌های برچسبی Enterprise.
5. **کلیدها و امضا** — جدول چهار ردیفی (پایگاه، release، فروشنده، Authenticode) + قواعد
   چرخش/لو رفتن کلید و رفتار CI با `SIGNING_KEY_PEM`.
6. **مسئولیت‌پذیری و افشا** — ثبت در `CHANGELOG.md`، افشای هماهنگ ۹۰ روزه.
7. **بررسی‌های امنیتی داخلی** — ارجاع به `PATCH-REPORT.md` و تست‌های بازگشتی.
8. **تماس** — کانال‌های سه‌گانه.

## ۲) `CHANGELOG.md` (جدید)

قالب Keep a Changelog. بخش‌ها:

- `[Unreleased]` — همهٔ دورهای سخت‌سازی (۱ تا ۶) با زیربخش‌های امنیت/افزوده/تغییر/اصلاح.
- `2.33.0`، `2.32.0`، `2.31.0`، `2.30.0`، `2.29.0`، `2.28.0`، `2.27.0`، `2.26.0`،
  `2.25.0`، `2.24.0`، `2.23.0`، `2.22.0`، `2.21.0`، `2.20.0`، `2.19.0`، `2.18.0`،
  `2.17.0`، `2.16.0` — هر کدام با اقلام مستندشده در `README.md`.
- ارجاع به `README.md` برای نسخه‌های ۲٫۱۵٫۰ و قدیمی‌تر (تاریخچهٔ کامل آن‌جا هست).

## ۳) ارجاع‌ها

- `README.md`: بخش Documentation حالا `docs/SECURITY.md` و `CHANGELOG.md` را نام می‌برد.
- `docs/RELEASE-CHECKLIST-FA.md:174`: به بخش‌های ۱ و ۸ `docs/SECURITY.md` ارجاع می‌دهد.
- `docs/COMMERCIAL-ROADMAP-FA.md`: مورد «مستندات امنیتی و سیاست افشای آسیب‌پذیری» تیک
  خورد؛ مورد انتشار منظم به `CHANGELOG.md` ارجاع شد.

## وضعیت ساخت و تست (پایان دور هفتم)

این دور فقط سند است و کد را تغییر نمی‌دهد؛ بیلد و تست برای اطمینان تکرار شد:

```
dotnet build Manticore.sln -c Release -warnaserror → Build succeeded (0 warning, 0 error)
Manticore.Tests        763/763 passed
Manticore.App.Tests     12/12  passed
Manticore.Setup.Tests   19/19  passed
```

---

# دور هشتم — صفحهٔ خرید و کانال‌های تماس در landing

`landing/index.html` (سایت تک‌صفحه‌ای محصول):

- **بخش جدید `#buy`** («خرید و پشتیبانی») با سه کارت مرحله‌ای:
  ۱. سفارش (سطح/تعداد نشست/شناسهٔ دستگاه با ایمیل فروش)، ۲. پرداخت و فاکتور،
  ۳. تحویل فایل `license.json` امضاشده برای همان دستگاه + تمدید/ارتقا.
- **جدول کانال‌ها**: خرید/فاکتور/تمدید (`sales@`)، پشتیبانی فنی (`support@`)،
  گزارش آسیب‌پذیری (لینک GitHub Security Advisories + ارجاع به `docs/SECURITY.md`)،
  گزارش خطا (Issues).
- **لینک «خرید» در ناوبری** به `#buy`.
- **فوتر**: دو ایمیل و کانال امنیتی.
- **رفع نقص CSS**: کلاس `.card` در کارت Pro از `var(--accent)` استفاده می‌کرد که
  هیچ‌جا تعریف نشده بود؛ `--accent:var(--gold)` اضافه شد تا حاشیهٔ کارت Pro واقعاً
  رنگ بگیرد.
- ایمیل‌ها عمداً با دامنهٔ `.example` نوشته شده‌اند و در خود صفحه هم یادآوری شده که
  باید با دامنهٔ واقعی فروشنده جایگزین شوند (هیچ نشانی ساختگی به‌عنوان واقعی
  معرفی نشده است).
- `docs/COMMERCIAL-ROADMAP-FA.md`: مورد «صفحهٔ قیمت‌گذاری و خرید در
  `landing/index.html`» تیک خورد.

بررسی ساختار: شمارش تگ‌های `section/div/table/tr/td/th/p/code` متوازن است
(۷/۷، ۳۵/۳۵، ۳/۳، ۲۴/۲۴، ۴۲/۴۲، ۶/۶، ۲۴/۲۴، ۱۳/۱۳).

## اصلاح چیدمان پس از بررسی مرورگر

با باز کردن صفحه در مرورگر (۱۲۸۰px و ۳۸۴px) سه نقص دیده شد و رفع شد:

- **هم‌پوشانی متن در ردیف «گزارش آسیب‌پذیری»**: `<code>` با `display:inline-block` و
  ارتفاع ۳۰px داخل خط ۲۴px می‌نشست. `.contact td code` به `display:inline` تغییر کرد و
  ردیف ساده‌تر نوشته شد (لینک + متن سیاست).
- **سرریز جدول از کارت در ۳۸۴px**: `code` با `max-width:100%;overflow-wrap:anywhere`
  و در موبایل جدول تماس به چیدمان بلوکی (برچسب بالا، مقدار زیر) تبدیل شد:
  `.contact,.contact tr,.contact td{display:block}` با خط جداکننده برای هر ردیف و
  پنهان‌کردن ردیف سرستون.
- **شکستن ایمیل وسط کلمه در ۳۸۴px**: `code.email{display:inline-block;white-space:nowrap}`
  و در موبایل بدون `letter-spacing` منفی.
- رفع `--accent` تعریف‌نشده (حاشیهٔ کارت Pro).

اندازه‌گیری‌های مرورگر پس از اصلاح: ایمیل‌ها تک‌خطی، فاصلهٔ خطوط ردیف آسیب‌پذیری
یکنواخت (۲۱۳/۲۳۷/۲۶۴)، جدول ۲۷۹px داخل کارت ۲۷۹px و بدون سرریز افقی.
چیدمان بلوکی موبایل هنوز با مرورگر دیده نشده است (سهمیهٔ اجرای مرورگر تمام شد؛
بازرسی بعدی از حدود ۱۰ دقیقهٔ دیگر ممکن است).

این دور هم فقط سند/صفحه است و کد C# را تغییر نمی‌دهد.

---

# دور نهم — بزرگ‌کردن پایگاه امضا (۴٬۹۲۸ → ۸٬۷۵۵ ورودی)

## چه شد

- **منبع Neo23x0/signature-base**: ۷۵۴ فایل `.yar` دانلود، با خط لولهٔ موجود
  (`tools/yara-feed-import.py`: استخراج بلوک، نرمال‌سازی شرط به `all of them`،
  حذف قواعد کم‌اختصاص) استخراج و با پارسر واقعی `YaraRule.Parse`
  (`tools/yara-validate --batch`) اعتبارسنجی شد:
  - ۵٬۵۸۰ نامزد → **۳٬۸۲۷ معتبر** → ۱۷۵۳ ردشدهٔ پارسر، ۱۰ بدون شرط، ۳ کم‌اختصاص.
- **پایگاه**: ۴٬۹۲۸ → **۸٬۷۵۵** ورودی؛ قواعد ۴٬۷۶۲ → **۸٬۵۸۹**؛ خانواده‌ها
  ۳۳۶ → **۲٬۲۳۵**؛ نسخهٔ پایگاه 2.21.4 → **2.21.5**.
  فروشندهٔ `neo23x0-signature-base` حالا ۴٬۱۵۸ ورودی دارد (۳۳۱ قبلی + ۳٬۸۲۷ تازه).
- **بازامضای مانیفست**: `manticore sign-manifest` با کلید محلی
  `manticore-release-local`؛ کلید عمومی تازه در
  `data/keys/manticore-release-local.pub` و در `SignatureUpdateService.PinnedKeys`
  تثبیت شد (جای کلید قبلیِ همان شناسه). **این کلید محلی است و کلید خصوصی‌اش
  جایی ذخیره نشد؛ برای انتشار عمومی باید با کلید واقعی دوباره امضا شود.**
- **گزارش**: `data/signature-coverage-report.md` بخش تازهٔ «ارتقای پایگاه به
  ۸٬۷۵۵ ورودی» گرفت.

## اعتبارسنجی

```
dotnet build Manticore.sln -c Release -warnaserror → 0 warning / 0 error
Manticore.Tests 763/763 · App.Tests 12/12 · Setup.Tests 19/19
manticore check-manifest data → hash/count/version/signature همه ok
manticore selftest → all self-test checks passed
اسکن دستی: EICAR → 1 threat (yara-rules-community.eicar)؛
           5 سند متنی سالم (README/یادداشت/JSON/ps1/HTML) → 0 threat
```

نکتهٔ تست شکننده: در یک اجرا `RealtimeRetryTests.BusyFileBeingWritten_IsRescannedAfterLockReleased`
شکست (۰ فایل بررسی‌شده) و در دو اجرای بعدی سبز بود؛ این تست به زمان‌بندی
`FileSystemWatcher` وابسته است و ربطی به پایگاه امضا ندارد.

## نکتهٔ باقی‌مانده

`tools/yara-feed-import.py` منبع `Neo23x0/signature-base` را در
`DEFAULT_SOURCES` ندارد؛ در این دور عمداً تغییر داده نشد تا رفتار
`nightly-feed.yml` عوض نشود. برای رسیدن به ≥ ۵۰٬۰۰۰ ورودی: فیدهای
MalwareBazaar/ThreatFox (کلید abuse.ch)، شاخه‌های دیگر Yara-Rules و
`elastic/protections-artifacts` که در اجرای شبانه کامل پردازش نشد.

---

# دور دهم — پایگاه ۱۰٬۵۴۲ ورودی (نسخهٔ 2.21.7)

- **`elastic/protections-artifacts` کامل**: ۱٬۰۰۰ فایل `.yar` (شامل ۸۵۵ فایلی که
  اجرای شبانه از دست داده بود) → ۲٬۵۴۲ نامزد → **۱٬۷۸۹ معتبر** → فروشندهٔ
  `elastic-protections` ۴۳۹ → **۲٬۲۰۴**.
- **شاخه‌های دیگر `Yara-Rules/rules`** (`antidebug_antivm`, `capabilities`,
  `crypto`, `cve_rules`, `email`, `exploit_kits`, `maldocs`, `utils`): ۶۶ فایل →
  **۵۴ معتبر** (۵۷ کم‌اختصاص رد شد) → `yara-rules-community` ۳٬۵۶۸ → **۳٬۵۹۰**.
- **حذف مثبت کاذب**: `yara-rules-community.contains_base64` و
  `yara-rules-community.url` (regex عمومی، `README.md` سالم را تهدید می‌کرد)
  حذف شدند؛ پس از حذف، اسکن ۵ سند سالم دوباره ۰ تشخیص شد.
- **پایگاه**: ۸٬۷۵۵ → **۱۰٬۵۴۲** ورودی؛ قواعد ۸٬۵۸۹ → **۱۰٬۳۷۶**؛ خانواده‌ها
  ۲٬۲۳۵ → **۲٬۲۵۵**؛ نسخهٔ پایگاه 2.21.5 → **2.21.7** (یک پله برای افزودن، یک پله
  برای حذف دو قاعده).
- مانیفست با کلید محلی `manticore-release-local` بازامضا و
  `check-manifest`/`selftest` سبز شد؛ بیلد `-warnaserror` ۰ اخطار/۰ خطا و
  تست‌ها 763/763 + 12/12 + 19/19.
- **گزارش**: بخش تازه در `data/signature-coverage-report.md`.

## گام بعدی

افزودن منبع `Neo23x0/signature-base` و شاخه‌های اضافهٔ Yara-Rules به
`DEFAULT_SOURCES` در `tools/yara-feed-import.py` تا اجرای شبانهٔ CI هم همین
پوشش را بیاورد؛ سپس فیدهای کلیددار abuse.ch (نیاز به `MANTICORE_ABUSECH_AUTH_KEY`).

---

# دور یازدهم — منابع تازه در `DEFAULT_SOURCES` + رفع تکراری‌ها

## تغییر

- **`tools/yara-feed-import.py`**: `DEFAULT_SOURCES` از ۲ به **۱۱ منبع** رسید
  (۸ شاخهٔ دیگر `Yara-Rules/rules` + `Neo23x0/signature-base` + دو منبع قبلی).
  هر منبع شناسهٔ کش جدا دارد.
- **سه اصلاح در اسکریپت**:
  - مقایسهٔ *بدنهٔ* قاعده (`_rule_body`) برای جلوگیری از ورود دوبارهٔ یک قاعده با
    نام دیگر (پیش‌تر `Neo23x0.X` و `neo23x0-signature-base.X` هر دو وارد شدند).
  - پیشوند نام یکنواخت `Neo23x0.` برای فروشندهٔ `neo23x0-signature-base`.
  - `BLOCKED_RULES` شامل `yara-rules-community.contains_base64` و
    `yara-rules-community.url` (regex عمومی → مثبت کاذب) تا در اجرای شبانه
    برنگردند.
- **پاک‌سازی پایگاه**: ۴٬۱۵۷ ورودی تکراری با نام بلند `neo23x0-signature-base.*`
  (بدنهٔ یکسان با ورودی‌های `Neo23x0.*`) و ۱۲ ورودی همنام حذف شد؛
  `contains_base64`/`url` دوباره حذف شدند.
- **پایگاه**: نسخهٔ **2.21.13**، **۱۰٬۵۳۶** ورودی
  (neo23x0 ۴٬۱۵۲ · yara-rules-community ۳٬۵۹۰ · elastic-protections ۲٬۲۰۴ ·
  manticore-rules ۴۲۴ · eset-malware-ioc ۱۶۶). مانیفست بازامضا شد.

## نتیجهٔ اجرای اسکریپت روی کش کامل

`added 0` — همهٔ قاعده‌های معتبرِ ۱۱ منبع از قبل در پایگاه هستند؛ یعنی
`nightly-feed.yml` حالا همان پوشش را دارد و پایگاه با منابع هم‌تراز است.

## اعتبارسنجی

```
dotnet build Manticore.sln -c Release -warnaserror → 0 warning / 0 error
Manticore.Tests 763/763 · App.Tests 12/12 · Setup.Tests 19/19
manticore check-manifest data → همه ok
manticore selftest → all self-test checks passed
اسکن دستی: EICAR → ۱ تشخیص؛ ۵ سند متنی سالم → ۰ تشخیص
```

---

# دور دوازدهم — اعمال واقعی سیاست سطح مجوز (B6/B7) + رفع کلید pin‌شدهٔ مجوز

## چه شد

- **`LicenseService` (Manticore.Update/License.cs)**:
  - `FeatureNames` (نام قابلیت‌ها به‌صورت ثابت)، `StandardUpdateIntervalHours = 6`،
    `PriorityUpdateIntervalHours = 1`.
  - `UpdateIntervalHours(status)` — Community/Pro هر ۶ ساعت؛ هر مجوزی با قابلیت
    `priority-updates` هر ۱ ساعت؛ بدون مجوز هرگز سریع‌تر از ۶ ساعت نیست.
  - `HasFeature(status, feature)` — بررسی یک‌خطی قابلیت.
  - `IsSeatCountValid(status)` / `EffectiveSeats(status)` — سقف نشست هر سطح
    (Community 1، Pro 5، Enterprise 250) واقعاً اعمال می‌شود.
  - **`Verify` سقف seats را رد می‌کند**: payload امضاشده با `seats` بیرون از بازهٔ
    سطح (۰ یا بیش از سقف) نامعتبر است؛ پیام `license seats (n) is outside ...`.
- **`MainWindow.License.cs`**:
  - `ApplyLicenseLimits` حالا به‌جای «سطح ≥ Pro» هر پرچم را به قابلیت خودش گره
    می‌زند: `EdrAutoResponseEnabled` → `edr-auto-response`،
    `TlsInspectionEnabled` → `tls-inspection`؛ از `IsFeatureLicensed` (نقطهٔ
    بررسی واحد) استفاده می‌کند.
  - متن وضعیت مجوز در نوار کناری seats را نشان می‌دهد: `· 3/5 seats`.
- **`MainWindow.Settings.cs`**: فاصلهٔ ثابت ۶ ساعتهٔ به‌روزرسانی خودکار به
  `LicenseService.UpdateIntervalHours(_licenseStatus)` وصل شد (Enterprise/priority
  هر ۱ ساعت).
- **CLI**:
  - `manticore license <file>` برای مجوز معتبر `seats max: n/max` و
    `update : every Nh` را چاپ می‌کند.
  - `manticore features` صریح می‌گوید چه چیزی در کد اعمال می‌شود
    (`seats`, `edr-auto-response`, `tls-inspection`, `priority-updates`) و
    `central-policy`, `sso`, `sla-24h` «بند قرارداد/SLA هستند، نه پرچم اجراشده».
- **رفع یک باگ واقعی**: `LicenseService.VendorPublicKeyBase64` کلید کهنه‌ای را pin
  کرده بود که با کلید خصوصی فعلی (`data/keys/manticore-release-local.pub`) یکی
  نبود؛ در نتیجه `manticore license-issue` + `manticore license <file>` همیشه
  «license signature is invalid» می‌داد. کلید به
  `MFkw...CU3wlTcLS8IaYaIBX8/vp11in2dRApLD+TLucfOC3OM34soNWYkA0GMf3LdX6pY1cXgLAH3CTNQb6umxnIA7qg==`
  به‌روز شد و حالا `manticore license` روی مجوز صادرشده `licensed to T4 (Pro)` با
  `seats max: 3/5` و `update : every 1h` می‌دهد.
  (توجه: کلید pin‌شدهٔ *مانیفست* در `SignatureUpdateService.PinnedKeys` دست‌نخورده و
  با `check-manifest` سبز است؛ این کلید جداست و برای امضای مجوز است.)

## تست‌ها

`tests/Manticore.Tests/LicenseTests.cs` +۵ تست:
`SeatCount_OutsideTierRange_IsRejected`، `SeatCount_ZeroOrNegative_IsRejected`،
`EffectiveSeats_ClampsToTierMaximum`، `UpdateInterval_HonoursPriorityUpdatesFeature`،
`HasFeature_RequiresValidLicense`.

```
dotnet build Manticore.sln -c Release -warnaserror → 0 warning / 0 error
Manticore.Tests 768/768 · App.Tests 12/12 · Setup.Tests 19/19
manticore check-manifest data → ok · manticore selftest → ok
manticore license-issue + license (pro, 3 seats) → licensed to T4 (Pro), seats max 3/5, update every 1h
```

## باقی‌مانده از B6/B7

- `multi-seat` (شمارش نشست‌های هم‌زمان چند دستگاه)، `central-policy`، `sso` و
  `sla-24h` هنوز در کد اجرا نمی‌شوند؛ در `features` صریح اعلام شد.

---

# دور سیزدهم — شمارش نشست‌های هم‌زمان مجوز (multi-seat)

## چه شد

- **فایل تازه `src/Manticore.Update/SeatLease.cs`**:
  - `SeatLease` (رکورد امضاشدهٔ نشست: license، machine، fingerprint، holder،
    claimed_at، last_seen، expires_at) و `SeatLeaseFile` (payload+signature+key_id).
  - `SeatLeaseService`:
    - `Reserve(status, seatDir, device, utcNow, privateKeyPem)` → `SeatReservation`
      (Allowed/Message/Used/Seats/AlreadyHeld). سقف از `EffectiveSeats` می‌آید و
      **برای مجوز بدون قابلیت `multi-seat` به ۱ محدود می‌شود**؛ بازکردن دوبارهٔ
      همان دستگاه نشست جدید نمی‌گیرد.
    - `LiveLeases(dir, licenseId, utcNow, out unreadable)` — فقط فایل‌های
      **امضاشده و معتبر** با `last_seen` تازه‌تر از `LeaseLifetime` (۶ ساعت)
      شمرده می‌شوند؛ فایل جعلی/دست‌کاری‌شده «ناشمار» می‌شود و در `out unreadable`.
    - `Sign`/`ReadVerified` با همان کلید فروشنده (ECDSA P-256، هر دو قالب امضا).
    - `Renew` (heartbeat) و `Release` (آزاد کردن نشست هنگام خروج).
    - مسیر پیش‌فرض: `%LOCALAPPDATA%\Manticore\seats\<machine>-<fingerprint>.seat.json`.
- **CLI**: `manticore seat reserve|status|release|list [--dir] [--license] [--key]`
  - `status`: `seats : 3 (multi-seat: yes)` و `in use : 1/3`.
  - `reserve`: با `--key` رکورد امضاشده می‌نویسد (`[ok] seat reserved (1/3)`).
  - `release` / `list`؛ `manticore features` هم صریح شد که multi-seat اعمال می‌شود.
- **تست‌ها**: `tests/Manticore.Tests/SeatLeaseTests.cs` (۸ تست):
  `FirstDevice_TakesOneSeat_AndGetsItsLeaseFile`،
  `SameDevice_Reopening_DoesNotTakeASecondSeat`،
  `SeatsAreCapped_AndTheNextDeviceIsDenied`،
  `LicenseWithoutMultiSeat_IsLimitedToOneSeat`،
  `StaleLease_WithoutHeartbeat_FreesTheSeat`،
  `LeaseFile_IsSigned_AndTamperingIsIgnored`،
  `Release_FreesTheSeatForAnotherDevice`، `NoLicense_MeansNoSeat`.

## اعتبارسنجی

```
dotnet build Manticore.sln -c Release -warnaserror → 0 warning / 0 error
Manticore.Tests 776/776 · App.Tests 12/12 · Setup.Tests 19/19
manticore seat reserve --license lic4.json --dir … --key lk3.pem → [ok] seat reserved (1/3)
manticore seat list   → 1/3 · mcd1-7Owa… · last seen 2026-12-28 06:16:36Z
```

## محدودیت (صادقانه)

شمارش نشست **محلی** است: فایل‌های نشست در پوشهٔ دادهٔ همان ماشین/سهم شبکه‌اند و
مقایسه بین دستگاه‌ها فقط وقتی کار می‌کند که پوشهٔ نشست مشترک باشد (مثلاً SMB در
شبکهٔ سازمانی یا سرور مرکزی). بدون سرور مرکزی، دو دستگاه با پوشه‌های جدا از هم
نمی‌توانند یکدیگر را ببینند — این همان چیزی است که کنسول مرکزی (B8) باید حل کند.
`central-policy`، `sso`، `sla-24h` همچنان بند قراردادند نه پرچم اجراشده.
