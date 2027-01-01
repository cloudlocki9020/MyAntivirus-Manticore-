# تغییرات Manticore Security Suite

این فایل تاریخچهٔ نسخه‌ها را یک‌جا نگه می‌دارد. قالب: [Keep a Changelog](https://keepachangelog.com/fa/1.1.0/)
و شماره‌گذاری معنایی (Major.Minor.Patch).

نسخهٔ جاری: **۲٫۳۷٫۳**

---

## [2.37.3] — 2027-01-01

نسخهٔ سخت‌سازی امنیتی: فایروال از COM، پاکت تنظیمات با کلید واقعی، یک
اجراکنندهٔ مشترک فرایند فرزند و دکتر وب بدون پوستهٔ فرمان. همهٔ تغییرات این
نسخه پیش از انتشار باید در CI ویندوزی تأیید شوند (بیلد و تست).

### خلاصهٔ تغییرات نسبت به 2.37.2

- **فایروال از COM اول**: `WindowsFirewallCom` (late-bound `INetFwPolicy2`/
  `INetFwRule`، بدون interop و بدون `dynamic`) مسیر اصلی خواندن/نوشتن قواعد و
  وضعیت پروفایل‌ها شد؛ PowerShell فقط پشتیبان است. `-EncodedCommand` حذف و
  اسکریپت با فایل موقت + `-File` اجرا می‌شود.
- **پاکت یکپارچگی تنظیمات با کلید واقعی**: HMAC-SHA256 با راز تصادفی ۳۲ بایتی
  در `settings.key` (روی ویندوز با DPAPI کاربر جاری) و پیشوند
  `manticore-settings-sig-v2:`؛ پاکت v1 هنوز پذیرفته و در اولین ذخیره ارتقا
  می‌یابد؛ حذف کلید = دست‌کاری.
- **`ChildProcess` مشترک**: خواندن هم‌زمان stdout/stderr، مهلت واقعی، کشتن درخت
  فرایند، آرگومان‌ها با `ArgumentList`؛ پنج مصرف‌کننده به آن منتقل شدند
  (Hardening، Vulnerability، NetworkDoctor، ScheduledScanTask، SmartFirewall).
- **دکتر وب**: hosts مستقیم خوانده می‌شود (نه `cmd /c type`)؛ `` انتهای خط و
  BOM هم تمیز می‌شوند.
- **`SeatLease.ReadVerified`** برای کلید بازنشسته/ناشناخته پیام مشخص می‌دهد
  (`LastReadError`، thread-static) به‌جای `null` بی‌صدا.
- **تست‌ها**: `FirewallComTests`، `ChildProcessTests`، تست‌های تازه در
  `SeatLeaseTests`، `HardeningRound2Tests` (پاکت v2/v1)، `NetworkDoctorTests` و
  `AdminPathGuardTests`.
- **اسناد**: `SECURITY.md`، `DPA-FA.md`، `ARCHITECTURE-SERVICE-FA.md`،
  `README.md` و چک‌لیست انتشار با این تغییرات هم‌تراز شدند.

### نکتهٔ سازگاری

- کاربری که از 2.37.2 می‌آید: پاکت v1 تنظیماتش پذیرفته می‌شود و اولین ذخیره آن
  را به v2 ارتقا می‌دهد. مانیفست v2/v3 هر دو پذیرفته می‌شوند.
- کلید بازنشستهٔ مجوز (`manticore-release-local`) پذیرفته نمی‌شود؛ مجوزها باید با
  `manticore-license-2027q1` صادر شوند.

---

## [Unreleased]

### رفع اشکال (بازبینی 2.37.3)

### کیفیت — دکتر وب فایل hosts را مستقیم می‌خواند (نه با `cmd /c type`)

- `NetworkDoctorService.ReadHostsHijacks` دیگر برای خواندن hosts فرایند فرزند
  نمی‌سازد: فایل مستقیماً با `File.ReadAllText` خوانده می‌شود (بدون پوستهٔ فرمان،
  بدون فرایند اضافه، و بدون الگوی «پوستهٔ فرمان» که ابزارهای EDR روی آن حساس‌اند).
  خطای خواندن/نبود فایل با `AppLog.Swallow` ثبت و «بدون یافته» برگردانده می‌شود.
- قلاب تستی تازهٔ `HostsReadOverride` (داخلی) تا تست‌ها به فایل hosts واقعی
  وابسته نباشند و روی CI لینوکس هم سبز باشند؛ `NetworkDoctorTests` و
  `NetworkDoctorPerformanceTests` در مجموعهٔ `NetworkDoctor` یکی‌یکی اجرا
  می‌شوند تا این قلاب استاتیک نشت نکند.
- تست تازهٔ `Diagnose_NeverShellsOutForHosts` قفل می‌کند که هیچ فرمان `cmd`
  یا `type` برای hosts اجرا نمی‌شود.

### کیفیت — `SmartFirewall` هم به `ChildProcess` منتقل شد

- `SmartFirewall.RunDirect` دیگر خودش `ProcessStartInfo` نمی‌سازد: اسکریپت مثل
  قبل در فایل موقت با ACL محدود (`-File`، بدون `-EncodedCommand`) نوشته می‌شود
  ولی اجرا/مهلت/خواندن لوله‌ها از `ChildProcess` می‌گذرد (خواندن هم‌زمان
  stdout/stderr بدون deadlock، کشتن درخت فرایند در مهلت ۳۰ ثانیه).
- `RunElevated` (runas) عمداً مسیر خودش را نگه می‌دارد چون `UseShellExecute=true`
  برای runas لازم است و `ArgumentList` با آن روی .NET پشتیبانی نمی‌شود؛ رشتهٔ
  `Arguments` با کوتیشن کامل ساخته می‌شود و مسیر اسکریپت خودمان در %TEMP%
  (`manticore-fw-<guid>\run.ps1`) هیچ کاراکتر تزریقی ندارد.

### امنیت — پاکت یکپارچگی تنظیمات با کلید واقعی (HMAC + DPAPI)

- **`SettingsIntegrity`** دیگر کلید را از **مسیر فایل** مشتق نمی‌کند (مسیر را هر
  کسی می‌داند، پس هر کسی می‌توانست پاکت معتبر بسازد). کلید اکنون یک راز
  تصادفی ۳۲ بایتی در فایل `settings.key` کنار `settings.json` است؛ روی ویندوز با
  DPAPI (`CryptProtectData`، محدودهٔ کاربر جاری) بسته‌بندی می‌شود و روی
  سیستم‌های دیگر خام با مجوز فایل ذخیره می‌شود. پیشوند پاکت به
  `manticore-settings-sig-v2:` رفت.
- **پاکت v1 (مشتق از مسیر) هنوز پذیرفته می‌شود** تا ارتقا کاربر را از تنظیماتش
  محروم نکند و در اولین ذخیره به v2 ارتقا می‌یابد.
- **پاکت هست ولی کلید نیست ⇒ دست‌کاری**: حذف `settings.key` پاکت را بی‌اعتبار
  می‌کند (قبلاً مسیر مشتق‌شده این کار را ممکن می‌کرد).
- ساخت کلید با `FileMode.CreateNew` است تا دو نمونهٔ هم‌زمان کلید هم را بازنویسی
  نکنند؛ در برخورد، کلید برنده خوانده می‌شود.
- خواندن کلیدی که با DPAPI کاربر/ماشین دیگری بسته شده یا خراب است، استثنا پرت
  نمی‌کند: با `AppLog.Swallow` ثبت و مثل «نبودِ کلید» رفتار می‌شود (پاکت نامعتبر
  ⇒ پیش‌فرض امن، نه بارگذاری شکست‌خورده).
- **تست‌ها**: پنج تست تازه در `HardeningRound2Tests` — کلید تصادفی و پیشوند v2،
  حذف کلید ⇒ دست‌کاری، پاکت جعلی با کلید دیگر ⇒ رد، پذیرش و ارتقای پاکت v1،
  و پاکت یک فایل روی فایل دیگر با متن متفاوت ⇒ رد.

### کیفیت — یک اجراکنندهٔ مشترک فرایند فرزند (`ChildProcess`)

- **`src/Manticore.Core/Diagnostics/ChildProcess.cs` (تازه)**: اجرای امن فرایند
  فرزند در یک جا با سه قاعده: خواندن هم‌زمان `stdout`/`stderr` (رفع قفل‌شدن
  deadlock با خروجی بزرگ‌تر از بافر ۶۴KB)، مهلت واقعی (خواندن‌ها پیش از
  `WaitForExit` در پس‌زمینه)، و کشتن درخت فرایند در مهلت/لغو. بدون
  `UseShellExecute`، آرگومان‌ها با `ArgumentList` (بدون تزریق آرگومان) و بدون
  پرتاب استثنا.
- **چهار جای تکرارشده به آن منتقل شد**:
  `WindowsHardeningService` (۹۰ ثانیه، اسکریپت از stdin)،
  `VulnerabilityPostureAnalyzer` (اسکریپت از stdin)،
  `NetworkDoctorService` (۱۲۰ ثانیه)، و `ScheduledScanTask`
  (که پیش‌تر `WaitForExit(15000)` را **بعد از** `ReadToEnd()` صدا می‌زد —
  یعنی اگر `schtasks` گیر می‌کرد مهلت بی‌اثر بود؛ حالا `ChildProcess` و
  آرگومان‌ها با `ScheduledScanTask.SplitCommandLine` جدا می‌شوند تا
  `ArgumentList` استفاده شود و همان رشتهٔ دستور دست‌نخورده بماند).
- `using System.Diagnostics;` بلااستفاده از سه فایل حذف شد.
- **تست‌ها**: `tests/Manticore.Tests/ChildProcessTests.cs` (۶ تست: خروجی و کد ۰،
  کد خروج غیرصفر + stderr، خروجی بزرگ روی هر دو لوله بدون deadlock، مهلت و کشتن
  فرایند، stdin، و فرمان ناموجود بدون استثنا) و تست
  `AdminPathGuardTests.ScheduledTask_CommandSplitsIntoArgumentListTokens`.

### امنیت — نشست‌ها (seat lease) دیگر کلید بازنشسته را بی‌صدا رد نمی‌کنند

- **`SeatLeaseService.ReadVerified`** حالا مثل `LicenseService.Verify` تفاوت
  «کلید بازنشسته» و «کلید ناشناخته» را می‌داند: رکوردی که `key_id` آن در
  `LicenseService.RetiredVendorKeyIds` باشد پیام
  `seat lease key '…' is retired; re-sign the lease with the current vendor key '…'.`
  می‌گیرد (با `AppLog.Warn`، نه خطا) و در `SeatLeaseService.LastReadError`
  ثبت می‌شود. `LastReadError` همچنین برای امضای نامعتبر، JSON خراب، `key_id`
  خالی و payload بدون `license` پیام می‌گذارد و با هر فراخوانی موفق پاک می‌شود.
  `[ThreadStatic]` است تا نخ‌های موازی هم را بازنویسی نکنند.
- **تست‌ها**: `SeatLeaseTests` چهار تست تازه گرفت (کلید بازنشسته → پیام
  «retired» + نام کلید تازه؛ کلید ناشناخته → پیام «unknown»؛ `key_id` خالی؛
  امضای نامعتبر و پاک شدن پیام پس از موفقیت).

### امنیت — فایروال از PowerShell به COM (`INetFwPolicy2`) رفت

- **`src/Manticore.Firewall/WindowsFirewallCom.cs` (تازه)**: دسترسی مستقیم به
  Windows Firewall از طریق COM (`HNetCfg.FwPolicy2` / `HNetCfg.FWRule`) —
  خواندن پروفایل‌ها (`ReadProfiles`)، روشن/خاموش کردن همهٔ پروفایل‌ها
  (`SetEnabled`)، فهرست قواعد (`ListRules`)، حذف قاعده با نام
  (`RemoveRulesByName`) و افزودن قاعده (`AddRule`). بدون فرایند فرزند، بدون
  UAC، بدون خروجی متنی locale-محور، و از داخل سرویس SYSTEM هم کار می‌کند.
- **`SmartFirewall` مسیر COM را اول امتحان می‌کند** (`GetStatus`، `SetEnabled`،
  `BlockApplication`، `UnblockApplication`، `AddAddressBlock`، `AddRule`،
  `RemoveRule`، `ListRules`) و اگر COM در دسترس نبود یا خطا داد، همان مسیر
  PowerShell قبلی (با `-File` و بدون `-EncodedCommand`) به‌عنوان پشتیبان اجرا
  می‌شود. `SetEnabled` مثل قبل بعد از اعمال، وضعیت واقعی را دوباره می‌خواند.
- **`SmartFirewall.ComEnabledForTests`** قلاب تستی است تا تست‌های PowerShell
  مسیر پشتیبان را با جایگزین‌کننده بررسی کنند و روی CI هیچ‌وقت COM صدا زده نشود.
  `SmartFirewall.ForceWindowsForTests` حالا `internal` است و
  `WindowsFirewallCom` هم از همان می‌خواند (یک قلاب واحد برای «ویندوز بودن»).
- **تست‌ها**: `FirewallComTests` (ثابت‌های `NET_FW_*` مطابق `netfw.h`، برگشت
  خاموش وقتی خارج از ویندوز است، و اینکه با COM خاموش مسیر PowerShell هنوز
  `Supported=true` می‌دهد) و `FirewallControlTests.SmartFirewallSource_PrefersComBeforePowerShell`
  (قفل‌کردن اینکه مسیر COM بی‌صدا حذف نشود و فایل تازه هیچ PowerShell ای ندارد).

### امنیت — فایروال دیگر `powershell -EncodedCommand` اجرا نمی‌کند

- **`SmartFirewall.RunDirect` اسکریپت را در فایل موقت با ACL محدود می‌نویسد و با
  `-File` اجرا می‌کند** (نه `-EncodedCommand <base64>`). همان الگوی
  «پاورشل کدگذاری‌شده» یکی از نشانه‌هایی است که خودِ محصول در
  `ScriptDeobfuscator` و `StaticDeepAnalyzer` به‌عنوان اجرای مخفی پاورشل علامت
  می‌زند، و EDR/AV سازمانی روی آن هشدار می‌دهد؛ برای یک محصول امنیتی نباید
  امضای رفتار بدافزار باشد. پوشهٔ موقت پیش از نوشتن با `TryRestrictDirectory`
  به کاربر جاری + SYSTEM محدود و پس از اجرا پاک می‌شود.
- تست `SmartFirewallSource_NeverUsesEncodedCommand` (در
  `SmartFirewallValidationTests`) روی خطوط کد (بدون کامنت) بررسی می‌کند که
  `-EncodedCommand` برنگردد و `-File` حاضر باشد.

### پاک‌سازی — دکتر وب دیگر `powershell -Command` اجرا نمی‌کند

- «بازگرداندن فایل hosts» در `NetworkDoctorService.RepairCore` حالا فایل را
  مستقیم می‌نویسد و نه با `powershell -Command <رشته>`؛ همان کار بدون فرایند
  فرزند انجام می‌شود و آن الگو هم نزد EDR/AV سازمانی هشدار دارد.
- قلاب تستی `NetworkDoctorService.HostsResetOverride` تا هیچ تستی فایل hosts
  واقعی را عوض نکند؛ تست `RepairAll_ResetsHostsWithoutSpawningPowerShell` تأیید
  می‌کند دیگر هیچ گامی `powershell` صدا نمی‌زند.

### تست‌ها — پذیرش دوگانهٔ `manifest_version` 2 و 3

- `HardeningTests.Update_AcceptsBothManifestVersions` (Theory با ۲ و ۳): مانیفست
  v2 و v3 با کلید تست امضا و از مسیر واقعی `UpdateAsync` اعمال می‌شوند؛ هر دو
  باید موفق باشند و `manifest.json` نوشته‌شده نسخهٔ خودش را نگه دارد.

## [2.37.2] — هم‌ترازی نسخه‌ها و رفع نواقص مستندات

### نسخه‌ها

- **نسخهٔ اسمبلی و بسته‌ها به ۲٫۳۷٫۲ رسید**: `Directory.Build.props`،
  `installer/Manticore.wxs` و `tools/check-setup-package.ps1` تا این نسخه روی
  ۲٫۳۷٫۰ مانده بودند و بسته‌های ساخته‌شده با تگ `v2.37.1` خودشان را ۲٫۳۷٫۰
  معرفی می‌کردند (نام فایل MSI هم `Manticore-2.37.1-win64.msi` بود ولی نسخهٔ
  داخلی `ProductVersion` ۲٫۳۷٫۰). حالا هر چهار جا هم‌تراز است.

### مستندات

- اشاره‌های نسخهٔ ۲٫۳۷٫۰ در README به «سند ۲٫۳۷٫۰» بدون ادعای جاری‌بودن اصلاح
  شد و چک‌لیست `docs/RELEASE-CHECKLIST-FA.md` به ۲٫۳۷٫۲ به‌روز شد.
- **یادداشت**: `manifest.json` همراه مخزن فیلد `ml_model_sha256` ندارد؛ ابزار
  `manticore sign-manifest` آن را می‌نویسد ولی مانیفست فعلی پیش از این فیلد امضا
  شده و بازامضایش کلید خصوصی انتشار لازم دارد.

### امنیت — هش مدل ML زیر امضا رفت (`manifest_version` 3)

- **`CanonicalPayload` حالا `ml_model_sha256` را هم امضا می‌کند** (فیلد پنجم،
  برای `manifest_version` ≥ 3). پیش از این هش مدل فقط کنار مانیفست نوشته می‌شد و
  امضا نمی‌شد؛ یعنی کسی که یک مانیفست امضاشدهٔ قدیمی را نگه می‌داشت می‌توانست
  `ml-model.json` را عوض کند و هش اعلام‌شده را با فایل تازه بخواند. حالا تغییر
  وزن‌ها امضا را می‌شکند.
- `sign-manifest` از این نسخه `manifest_version: 3` می‌نویسد؛ `UpdateAsync` و
  `VerifyDatabaseOnDisk` هر دو v3 را می‌پذیرند و **v2 و v0 قدیمی هم دست‌نخورده
  پذیرفته می‌شوند** (سازگاری با مشتری‌های موجود).
- `manticore check-manifest` برای v3 یک بررسی پنجم `ml model hash` چاپ می‌کند.
- `data/manifest.json` مخزن با کلید `manticore-release-2027q1` در v3 بازامضا شد
  (نسخهٔ پایگاه 2.21.14، ۱۰٬۵۴۶ ورودی).
- تست‌های تازه: `CanonicalPayload_V3_IncludesMlModelHash_AndTamperingBreaksSignature`،
  `VerifyDatabaseOnDisk_V3Manifest_WithTamperedMlHash_IsRejected`، و
  `ShippedManifest_IsVersion3_AndPinsMlModelHash` (به‌جای نسخهٔ ۲).

## [2.37.1] — ساخت واقعی درایور مینی‌فیلتر در CI

### درایور مینی‌فیلتر (`.sys`)

جاب `Driver (WDK build)` روی `v2.36.0` و `v2.37.0` قرمز بود و هیچ `.sys` تولید
نمی‌شد. زنجیرهٔ خطاها بسته شد:

- **پیدا کردن msbuild**: رانر `windows-latest` دیگر VS 2022 ندارد (VS 18)؛
  کشف با `vswhere` و مسیرهای شناخته‌شدهٔ VS 2022/2026/17.0.
- **نسخهٔ WDK**: `WindowsTargetPlatformVersion` دقیق (`10.0.26100.0`) پاس داده
  می‌شود و وجود `km\fltKernel.h` پس از نصب WDK بررسی می‌شود.
- **تسک DriverKit**: WDK نسخهٔ ۱۷٫۰ تسک دارد و targets نسخهٔ ۱۸٫۰ می‌خواست
  (`MSB4062`)؛ `DriverKitTaskVersion=17.0` و نگاشت موقت dll به نام ۱۸٫۰.
- **کد درایور**: `PMANTICORE_MESSAGE` تعریف شد، امضای `ManticoreUnload` به
  `NTSTATUS(FLT_FILTER_UNLOAD_FLAGS)` اصلاح شد و پارامتر timeout نامعتبر از
  `ZwReadFile` حذف شد (با `/WX` خطا می‌شدند).
- **لینک `FltMgr.lib`**: `AdditionalDependencies`/`AdditionalLibraryDirectories`
  در targets درایور اعمال نمی‌شدند (`LNK2019` × ۱۳)؛ کتابخانه از گروه‌های
  `Library`/`LinkLibraryDependencies` با مسیر کامل `Lib\10.0.26100.0\km\x64`
  لینک می‌شود.
- **امضا**: `EnableSigntask=false`/`SignMode=Off` چون امضای EV/Attestation در
  CI نیست (`SIGNTASK: No file digest algorithm specified`).

جاب `Driver (WDK build)` اکنون سبز است و `.sys`/`.inf` را به‌عنوان آرتیفکت
`minifilter-driver` نگه می‌دارد. امضای EV و Attestation همچنان محیطی است
(`docs/code-signing.md`) و درایور امضانشده در هیچ بسته‌ای نصب نمی‌شود.

## [2.37.0] — پوشش کامل‌تر رمزگشایی PDF و مستندات تازه

### رمزگشایی PDF

- **RunLengthDecode**: فیلتر PDF حالا رمزگشایی می‌شود (قبل‌تر در فهرست فیلترها
  نبود و streamهای RunLength حتی اگر حاوی متن/JavaScript بودند خوانده نمی‌شدند).
  دیکودر `TryDecodeRunLength` با سقف خروجی (limit) کار می‌کند تا بستهٔ بادکننده
  نتواند حافظه را پر کند؛ در فهرست فیلترها هم `/RL` اضافه شد.

### مستندات

- سند «Technical Assessment» نسخهٔ ۲٫۳۷٫۰ (فارسی و انگلیسی) و یادداشت انتشار
  ۲٫۳۷٫۰ اضافه شد؛ اشاره‌های نسخه ۲٫۳۴٫۰ در README به نسخهٔ جاری به‌روز شد.

## [2.36.0] — تثبیت امضای بستهٔ به‌روزرسانی

### امضا و به‌روزرسانی باینری

- **ناشر پیش‌فرضِ pin‌شده**: `ProductUpdateInstaller.ExpectedSignerSubject` حالا
  حتی وقتی `MANTICORE_SIGNER_SUBJECT` تنظیم نشده باشد مقدار
  `DefaultSignerSubject` («Manticore») را دارد. پیش‌تر pin فقط با متغیر محیطی
  فعال می‌شد و در نبود آن هر گواهی معتبری (حتی شخص ثالث) پذیرفته می‌شد. با
  مقدار پیش‌فرض، بستهٔ امضاشده با گواهی دیگر رد می‌شود؛ برای گواهی EV یا نام
  تجاری تازه کافی است `MANTICORE_SIGNER_SUBJECT` را ست کرد.
- دو تست برای حالت پیش‌فرض اضافه شد (رد گواهی شخص ثالث و پذیرش گواهی ناشر) و
  تست‌های نصاب که تأییدکنندهٔ امضا تزریق نمی‌کنند صریحاً
  `ExpectedSignerSubject = null` می‌گذارند تا از بررسی ناشر جدا باشند.

## [2.35.0] — رفع محدودیت‌های شناخته‌شده

این نسخه همان «Known limits» در README را هدف گرفته است: هر مورد تا حدی که در
این مخزن/محیط قابل انجام است رفع یا به گام قابل‌تأیید تبدیل شده و وضعیت واقعی‌اش
در README نوشته شده.

### امضا و به‌روزرسانی باینری

- **ترتیب امضای انتشار اصلاح شد**: در `release.yml` مرحلهٔ امضای Authenticode
  پیش‌تر بعد از zip/MSI/بستهٔ نصب اجرا می‌شد، یعنی بسته‌ها باینری امضاشده نداشتند.
  حالا امضا پیش از بسته‌بندی انجام می‌شود و MSI هم امضا می‌شود (فقط وقتی
  `SIGNING_CERT_PFX` تنظیم باشد).
- **قفل ناشر در نصب به‌روزرسانی**: `ProductUpdateInstaller.ExpectedSignerSubject`
  (یا متغیر محیطی `MANTICORE_SIGNER_SUBJECT`) اجازه می‌دهد بستهٔ به‌روزرسانی فقط
  با گواهی ناشر مورد انتظار پذیرفته شود؛ پیش‌تر هر EXE/DLL با هر امضای معتبر
  (حتی گواهی شخص ثالث) پذیرفته می‌شد. `SignatureVerification.GetSignerSubject`
  ناشر گواهی امضاکننده را از زنجیرهٔ WinVerifyTrust می‌خواند.
- **راه‌اندازی مجدد خودکار پس از به‌روزرسانی**: پس از نصب موفق، برنامه با یک
  cmd کوتاه بسته و دوباره اجرا می‌شود (پیش‌تر فقط پیام «دستی باز کنید» نشان
  داده می‌شد). آرگومان‌ها با `ArgumentList` ساخته می‌شوند، نه چسباندن رشته.

### لایه‌های ویندوزی روی میزبان واقعی

- **دروازهٔ CI**: جاب `windows-layers` حالا خروجی `manticore probe --json` را
  می‌خواند و اگر `amsi`، `tls` یا `firewall` روی ویندوز واقعی `ok` نباشد build را
  می‌شکند. لایه‌های نیازمند Administrator/درایور امضاشده (etw، wfp، minifilter،
  rawsocket، windivert) مثل قبل فقط در آرتیفکت `probe-evidence` ثبت می‌شوند.
- **پروژهٔ WDK و ورک‌فلو درایور**: `native/minifilter/ManticoreMinifilter.vcxproj`
  (msbuild با WDK 10) و `.github/workflows/driver.yml` که `.sys` را روی رانر
  ویندوزی می‌سازد و به‌عنوان آرتیفکت می‌دهد؛ امضای EV/Attestation بیرون از این
  مخزن است (docs/code-signing.md).

### سند PDF

- **فیلترهای بیشتر**: `ASCIIHexDecode`، `ASCII85Decode` و `LZWDecode` علاوه بر
  `FlateDecode` رمزگشایی می‌شوند و زنجیرهٔ فیلترها (`[/ASCII85Decode /FlateDecode]`)
  به ترتیب اعمال می‌شود. نام‌های کوتاه (/Fl, /AHx, /A85, /LZW) هم شناخته می‌شوند.
- **PDF رمزنگاری‌شده**: سندی که با رمز خالی باز می‌شود (Standard security handler،
  RC4، AES-128 و AES-256/V5-R6) برای اسکن رمزگشایی می‌شود؛ سند با رمز واقعی به‌جای «پاک» با
  یافتهٔ `Info.PDF.Encrypted` گزارش می‌شود تا تحلیل ناقص بودنش صریح باشد.
  (رمز واقعی شکسته نمی‌شود؛ فیلترهای تصویری DCT/CCITT/JBIG2/JPX رمزگشایی نمی‌شوند.)

---

## [2.34.0] — سخت‌سازی امنیتی

این تغییرات پس از بستهٔ ۲.۳۳.۰ انجام شده‌اند و در بستهٔ ۲.۳۴.۰ منتشر می‌شوند. جزئیات
کد و شاهد هر مورد در `PATCH-REPORT.md` است.

### امنیت

- **تأیید امضا بدون fallback متغیر محیطی**: کلید عمومی امضا فقط از
  `SignatureUpdateService.PinnedKeys` می‌آید؛ مسیر `MANTICORE_SIGNING_PUBKEY` حذف شد
  (`ManticoreCloudEngine` هم فقط `PinnedKeys` را می‌پذیرد).
- **بررسی پایگاه روی دیسک پیش از پذیرش**: `VerifyDatabaseOnDisk` در
  `MainWindow.LoadEngine` پیش از بارگذاری پایگاه یا `.bak`؛ نامزد نسبی `"data"` حذف شد
  و بارگذاری `signatures.mcd` اولویت گرفت.
- **سقف GunZip در برابر بمب فشرده‌سازی**: `BoundedGunZip` با سقف بایت واقعی
  (۵۱۲MB پایگاه، ۲۵۶MB ایندکس/KEV، ۱۲۸MB آرشیو YARA، ۵۰٬۰۰۰ ورودی).
- **احراز هویت مرز مینی‌فیلتر**: کوکی ۳۲ بایتی + بیت `MANTICORE_FLAG_AUTHENTICATED` +
  اتصال تک‌کلاینتی در `ManticoreMinifilter.c`، `MinifilterProtocol`، `MinifilterClient`.
- **اعتبارسنجی استثناها (`ExclusionPolicy`)**: رد مسیر نسبی، ریشهٔ درایو، پوشه‌های
  سیستمی/پروفایل، `%VAR%`، نام کوتاه ۸.۳ و پیوند نمادین به پوشهٔ محافظت‌شده؛ تطبیق
  از طریق مقصد پیوند. استثناهای ردشده در `RejectedExclusions` با هشدار در UI.
- **یکپارچگی تنظیمات (`SettingsIntegrity`)**: پاکت `settings.json.sig` (HMAC-SHA256)؛
  دست‌کاری فایل به پیش‌فرض‌های امن می‌انجامد.
- **گره‌زدن مجوز به دستگاه/کاربر (`DeviceIdentity`)**: فیلد `device` اختیاری در payload
  مجوز، `LicenseStatus.DeviceMismatch`، ترتیب بررسی امضا → انقضا → دستگاه، دستور
  `license-device` و `license-issue --device`.
- **بودجهٔ regex در سطح اسکن (`RegexBudget`)**: سقف ۱۵۰۰ms پیش‌فرض تا قاعدهٔ بدخیم
  اسکن را قفل نکند؛ سقف `MaxSweepSeenEntries = 50_000` برای `_lastSweepSeen`.
- **سخت‌سازی به‌روزرسانی باینری**: `ProductUpdateInstaller` با سقف ۲GB/۱۰۰٬۰۰۰ ورودی،
  نسبت فشردگی ۲۰۰، بررسی Authenticode (`WinVerifyTrust` آفلاین)، ACL پوشهٔ پشتیبان و
  `RollbackToBackup`.
- **نصب‌کننده**: بررسی یکپارچگی `SHA256SUMS.txt` پیش از هر کپی
  (`InstallerEngine.VerifyPayloadIntegrity`)؛ `Install.cmd` هم هش `Manticore.exe` را با
  `certutil` مقایسه می‌کند؛ `tools/check-setup-package.ps1` هش‌ها و
  `Test-Authenticode` را گزارش می‌کند.
- **امضای `release.json` در انتشار**: دستور جدید `manticore sign-release` و مرحلهٔ
  «Build and sign release.json» در `release.yml` (با `SIGNING_KEY_PEM`).
- **CI/CD**: `permissions` حداقلی، کلید امضای موقت با ACL و حذف در `finally`، همهٔ
  `uses:`ها با SHA چهل‌رقمی pin شدند و `.github/dependabot.yml` هفتگی اضافه شد.
- **نوشتن اتمیک فایل‌ها**: `WriteFileAtomic` در CLI و `DataFolderAcl.ApplyToFile` برای
  کلید مجوز.
- **صفر شدن بافر AMSI** پس از هر اسکن (`Array.Clear` در `finally`).
- **لاگ‌گیری از بالادست TLS نامعتبر** (`TlsInspectionProxy.Upstream`).
- **سقف بایت واقعی در `ReadTextBounded`** برای فیدها.

### افزوده

- **وارد کردن مجوز در UI**: دکمهٔ «وارد کردن مجوز…» در نوار کناری؛ فایل `license.json`
  اعتبارسنجی (امضا/انقضا/گره دستگاه) و فقط در صورت معتبر بودن در مسیر پیش‌فرض
  نوشته می‌شود (`LicenseService.Deserialize`).
- **به‌روزرسانی باینری در UI**: کارت «برنامه (باینری)» در صفحهٔ به‌روزرسانی —
  `CheckAsync` → `DownloadAsync` → `ProductUpdateInstaller.Install`.
- **`docs/SECURITY.md`**: سیاست افشای آسیب‌پذیری، مدل تهدید و تضمین‌ها.
- **`CHANGELOG.md`**: همین فایل.
- **`manticore sign-release`** برای ساخت و امضای `release.json`.
- **`tools/sign-release.ps1`** و `docs/code-signing.md` برای امضای Authenticode.
- **`installer/make-setup-package.py`**، `tools/check-setup-package.ps1`،
  `tools/sign-release.ps1`.

- **مدل ML آموزش‌دیده**: `src/Manticore.Core/Detection/MlModel.cs` (رگرسیون لجستیک روی
  ۱۲ ویژگی PE)، آموزش با `tools/train-ml-model.py` روی ۶۰۰ نمونه (دقت ۰٫۹۹۱۷،
  TPR ۰٫۹۹۰، FPR ۰٫۰۰۶۷)، خروجی `data/ml-model.json` و هش `ml_model_sha256` در
  `data/manifest.json`؛ اتصال به موتور با `Heuristic.PE.MlModel`.
- **سیاست مرکزی**: `src/Manticore.Core/Policy/CentralPolicy.cs` و `CentralReport.cs`
  (`central-policy.json`)، دستور `manticore central status|apply|report|aggregate`
  (فقط با قابلیت `central-policy` سطح Enterprise؛ بدون آن کد خروج ۳) و
  `tests/Manticore.Tests/CentralPolicyTests.cs` (۱۲ تست).
- **SSO/SAML**: `src/Manticore.Update/SamlService.cs` — ساخت AuthnRequest
  (Base64+deflate)، متادیتای SP، و اعتبارسنجی Assertion با امضای RSA-SHA256 روی
  فرم کانونیک قطعی و پنجرهٔ زمانی ۲ دقیقه‌ای؛ دستور
  `manticore sso metadata|request|verify` و `tests/Manticore.Tests/SsoSamlTests.cs`
  (۷ تست). بدون بستهٔ بیرونی (`System.Security.Cryptography.Xml` استفاده نشد).
- **صفحهٔ وضعیت و SLA**: `tools/status-monitor.py` (۱۰ بررسی → `status.json` +
  `landing/status.html`)، `.github/workflows/status-page.yml` (هر ۳۰ دقیقه،
  `*/30 * * * *`) و `docs/SLA-FA.md` (سطح‌های S1–S4، `sla-24h` = پاسخ ۲۴ ساعته).
- **فیدهای کلیددار**: `manticore feed-ids --keyed|--keyed-ready`،
  `KeyedFeedSelectionTests.cs` و گام «Run authenticated feeds» در
  `nightly-feed.yml` (رازهای `MANTICORE_ABUSECH_AUTH_KEY` / `MANTICORE_OTX_API_KEY`؛
  بدون راز، گام بی‌صدا رد می‌شود و فیدهای عمومی دست‌نخورده می‌مانند).
- **MalwareBazaar به منبع کلیددار `mb-api` سوییچ شد**: مسیر قدیمی ZIP/datalake
  بالا دست‌بالادست بازنشسته شد (۴۱۰/۴۰۳). منبع اکنون
  `https://mb-api.abuse.ch/v2/files/exports/{auth-key}/recent.csv` با
  `ThreatFeedFormat.AbuseChCsv`، `RequiresAuthKey = true` و هدر `Auth-Key`؛
  جای‌نگهدار `{auth-key}` هم به شکل خام و هم به شکل percent-encoded
  (`%7Bauth-key%7D`) پر می‌شود و `mb-api.abuse.ch` به `AllowedHosts` اضافه شد.
- **شواهد probe با دسترسی Administrator** در CI (گام «Record elevated probe evidence»
  و آرتیفکت `probe-evidence`).

### تغییر

- `app.manifest` به نسخهٔ `2.33.0.0` هم‌راستا شد.
- CI حالا هر سه مجموعهٔ تست را اجرا می‌کند: `Manticore.Tests`، `Manticore.App.Tests`،
  `Manticore.Setup.Tests`.
- زمان‌بندی اسکن (`ScheduledScanTask`): بازهٔ ۱..۲۳ ساعت مستقیم `/SC HOURLY /MO n`،
  ۲۴ ساعت `/SC DAILY /MO 1`، بیشتر از آن روزانه با سقف ۳۶۵ روز؛ پشتیبانی مسیر `.dll`
  از طریق `dotnet.exe`.
- `Diagnostics.cmd` هشدار حریم خصوصی را نشان می‌دهد.

### اصلاح

- تست شکنندهٔ `StartupEndToEndTests.DiagnoseStartup_OnTheRealLog_MatchesTheDfa` که به
  `startup.log` مشترک وابسته بود (در حضور میزبان بیگانه skip می‌کند).
- `ScheduledScanTask.BuildScheduleFlags` که بازهٔ ۱۲ ساعت را `/MO 1` روزانه می‌ساخت.
- **CI سبز روی رانر لینوکس**: ۳۶ خطای `-warnaserror` (تبدیل تست‌های مسدودکننده به
  `async`، `IDisposable` در `CveAndPhishingTests`، `[SupportedOSPlatform]` در
  `AdminPathGuardTests`) و ۲۰ تست شکسته در `ExclusionPolicy`/`StartupDfa`/
  `StartupRegistration`/`ScheduledScanTask`/`SignatureVerification` که رفتار
  ویندوزی را روی لینوکس فرض می‌کردند. تست‌های `net8.0-windows`
  (`App.Tests`، `Setup.Tests`) در جاب `windows-test` روی رانر ویندوز اجرا می‌شوند.
- **`manticore update --feed a b c`**: مقدارهای بعد از `--feed` همه شناسهٔ فید
  شمرده می‌شوند؛ پیش‌تر `usage` چاپ و با کد ۱ خارج می‌شد و گردش‌کار شبانهٔ فیدها
  (`nightly-feed.yml`) را می‌شکست.

### فیدها و پایش (پس از انتشار)

- **`spamhaus-edrop` حذف شد**: Spamhaus آن را در `drop.txt` ادغام کرده و
  `edrop.txt` فقط هدر برمی‌گرداند («This list has been merged into
  https://www.spamhaus.org/drop/drop.txt»)، پس هر شب `[feed --] spamhaus-edrop: no
  usable indicators in response` می‌داد. محدوده‌هایش در `spamhaus-drop` هست؛ تعداد
  فیدها ۴۴ → ۴۳ (۳۸ عمومی + ۵ کلیددار).
- **`.github/workflows/feed-probe.yml`**: همان URLهای `ThreatFeedSources` را از رانر
  گیت‌هاب می‌زند، خلاصه را در job summary می‌نویسد و اگر هر منبعی کد ۲۰۰ ندهد با
  خطا تمام می‌شود؛ **هر روز ۰۵:۳۰ UTC (۰۹:۰۰ تهران)** اجرا می‌شود. اجرای آزمایشی
  `52577402744`: سبز، ۱۲/۱۲ کد ۲۰۰.
- **`tools/status-monitor.py`**: هر منبع یک آینه دارد (`raw.githubusercontent`,
  jsDelivr)؛ اگر URL اصلی جواب نداد آینه زده می‌شود تا قطعی شبکهٔ محلی با «سرویس از
  دسترس خارج» اشتباه نشود. اجرای محلی: ۸ فعال از ۱۰.
- **اجرای شبانهٔ تأییدشده**: `52574582467` روی `c304cccb` سبز، صفر `[feed --]`،
  `Threat feeds updated: 38/43 sources, +34471 signatures` — از جمله `cisa-kev`
  (۱۸۷۰ آسیب‌پذیری)، `yara-rules` (۱۵۰ امضا)، `elastic-yara` (۳۰۰)،
  `eset-malware-ioc` (۱۲۳۵۵) و `cisco-talos-iocs` (۶۸۰۹ امضا + ۸۱۹۱ نشانگر).
- **وضعیت تست‌ها**: ۸۱۲ تست در `Manticore.Tests` + ۱۲ تست `Manticore.App.Tests` +
  ۱۹ تست `Manticore.Setup.Tests`، هر سه جاب CI سبز (`52578038680` روی `f8ece80e`).

---

## [2.33.0] — 2026 — ریلیز بسته‌بندی (بدون تغییر رفتاری)

### تغییر

- **نسخهٔ محصول به ۲٫۳۳٫۰** در `Directory.Build.props` (AssemblyVersion/FileVersion
  هم به‌روز شد) و بسته‌های `dist/`: `Manticore-2.33.0-win64.zip` (پرتابل)،
  `Manticore-2.33.0-win64.msi` (WiX v3) و `Manticore-Setup-2.33.0-win64.zip` (نصاب
  WPF + payload).
- **بنر CLI دیگر نسخهٔ دستی ندارد**: `manticore --version` عدد نسخه را از
  `AssemblyVersion` می‌خواند (`Program.ProductVersion`).

---

## [2.32.0] — رفع باگ‌های زندهٔ اجرا

### اصلاح

- **`IndexOutOfRangeException`/`ArgumentOutOfRangeException` در `MatchRules`**:
  `ReleaseIndexes` و `MatchRules`/`MatchPlainPatterns` زیر قفل `_indexGate`؛ سه تست
  هم‌زمانی در `IndexConcurrencyRegressionTests`.
- **رگکس «همه‌گیر» در فیدها** (`/([\w\.-]+)/`): `YaraRule.IsCatchAllRegex` چنین
  الگوهایی را در زمان تجزیه رد می‌کند (`CatchAllRegexRegressionTests`).
- **دو باگ ایندکس اینتل**: نوع‌های `sha256_hash`/`md5_hash`/`sha1_hash` در ایندکس هش
  ثبت می‌شوند؛ `Match` برخورد هش را برای فایل‌های خالی هم انجام می‌دهد.

### افزوده

- **سوئیچ `--multi-instance`** برای اجرای یک نمونهٔ دوم هنگام دیباگ.
- **بستهٔ نصب ۲٫۳۲٫۰** و `./publish.sh` برای ساخت بستهٔ اپ و setup.
- **پشتیبانی `.mcd` و فشرده‌سازی اینتل تهدید**: قالب `MCI1` برای `threat-intel.json`
  (`ThreatIntelCodec`)، دستور `manticore compact-db [data-dir] [--intel]`.
  روی دادهٔ واقعی: پایگاه ۸۳٪ و اینتل ۹۳٪ کوچک‌تر.
- **تنظیمات زنده**: `SandboxAnalysisEnabled`/`MemoryAnalysisEnabled`/
  `StaticDeepScanEnabled` به لایه‌های واقعی وصل شدند؛ `EdrSelfDefense` با
  `MemorySnapshot` (سقف ۲MiB).
- **سیاست `Untrusted`/`Confidence`**: امضای بدون اعتماد با اطمینان کمتر از ۵۰ یک پله
  تنزل می‌یابد (`UntrustedConfidencePolicyTests`).

### سخت‌سازی نصب‌کننده و CLI

- `InstallCli` واقعاً اثر دارد (پوشهٔ `cli/` کپی نمی‌شود)، `UninstallString` درست شد،
  کلید `App Paths\Manticore.exe` نوشته می‌شود.
- شکست میان‌بر/رجیستری دیگر کل نصب را ناموفق نمی‌کند.
- `--report` بدون مقدار پیام usage می‌دهد و با کد ۱ خارج می‌شود.
- کارایی: Aho-Corasick DFA، `ProductVersion` کش‌شده، بافرهای `[ThreadStatic]` و
  `ArrayPool<byte>` (به `OPTIMIZATION-NOTES.md` نگاه کنید).
- **تست‌ها**: دو پروژهٔ تست جدید `tests/Manticore.App.Tests` و
  `tests/Manticore.Setup.Tests`.

---

## [2.31.0] — تعمیر فیدهای مرده

### اصلاح

- منابعی که دیگر پاسخ نمی‌دادند جایگزین شدند: `database.clamav.net` (403)،
  `talosintelligence.com/documents/ip-blacklist` (403)،
  `urlhaus.abuse.ch/downloads/hostfile/` (410).

### افزوده

- منابع جدید: IPsum سطح ۲/۳/۴، OSINT.digitalside.it.

---

## [2.30.0] — به‌روزرسانی فیدها که واقعاً تمام می‌شود

### اصلاح

- پایان دادن به به‌روزرسانی‌هایی که نیمه‌کاره می‌ماندند (فیدهای بزرگ و مهلت).

---

## [2.29.0] — فایروال هوشمند در همهٔ سطوح حفاظت

### تغییر

- `WfpFirewall` روی همهٔ سطوح حفاظت فعال است (نه فقط سطح Full)؛ مسدودسازی
  دامنه/آدرس و پاسخ خودکار به نشت شبکه به بالا بردن سطح حفاظت وابسته نیست.
- `WinDivertCapture` روی همهٔ سطوح فعال است؛ نبود درایور فقط یادداشت است.

---

## [2.28.0] — ایندکس‌های سبک و اسکن منصفانه

### تغییر

- ایندکس‌های امضا/قاعده سبک‌تر و اسکن منصفانه‌تر (نوبت‌دهی `ScanFairness`).

---

## [2.27.0] — انتشار فقط نسخه

`Directory.Build.props` روی `2.27.0`؛ اسکریپت‌های نصب و بنر CLI هم‌راستا شدند. بدون
تغییر در تشخیص/حفاظت/رابط کاربری.

---

## [2.26.0] — سخت‌سازی، اسکن فایل بزرگ و قرنطینهٔ جریانی

### امنیت

- **کلیدهای امضای pin‌شده**: `SignatureUpdateService.PinnedKeys` (چهار کلید)؛ کلید عمومی
  تزریق‌شده در پوشهٔ داده دیگر پذیرفته نمی‌شود.
- **قرنطینهٔ جریانی** برای فایل‌های بزرگ.
- **اسکن فایل بزرگ** تا ۱۲۸MiB.

### اصلاح

- **قضاوت منصفانه**: تشخیص هیوریستیک به‌تنهایی قرنطینه نمی‌کند؛ `ProcessSuspicion` با
  امتیازدهی بازنویسی شد.
- حافظهٔ محدود (سقف‌های صریح)، پس‌زمینهٔ بی‌صدا.

---

## [2.25.0] — تم روشن برای برنامه و نصاب

- تم روشن (`LightTheme`) در UI و `Manticore.Setup`؛ `SetupTheme` روی `settings.json`
  برنامه می‌نویسد.

---

## [2.24.0] — جادوگر نصب، دکتر وب و رفع یخ‌زدگی UI

- **دکتر وب (Web Doctor)**: تعمیر یک‌کلیکی شبکه در برنامه و در CLI
  (`manticore netdoctor check | fix | run`).
- **جادوگر نصب** (`src/Manticore.Setup`).
- رفع یخ‌زدگی رابط کاربری هنگام اسکن.

---

## [2.23.0] — رادار پروسه‌ها قرنطینه را رعایت می‌کند، استثناها همه‌جا اعمال می‌شوند

- `PidRadarView` مسیرهای قرنطینه‌شده را نادیده می‌گیرد.
- استثناها در همهٔ مسیرهای اسکن اعمال می‌شوند.

---

## [2.22.0] — بازگردانی گروهی قرنطینه و انتخاب سطر‌به‌سطر

- انتخاب چندتایی و بازگردانی گروهی در صفحهٔ قرنطینه.

---

## [2.21.0] — پایگاه امضای بزرگ‌تر

- آرشیوهای زندهٔ abuse.ch، ClamAV و حافظهٔ محلی؛ ادغام در پایگاه `+feeds`.

---

## [2.20.0] — منابع به‌روزرسانی، شکار لحظه‌ای، خودبازیابی، کنترل فایروال

- منابع به‌روزرسانی چندگانه و آینه‌ها (`MANTICORE_UPDATE_SOURCE`,
  `MANTICORE_UPDATE_MIRRORS`).
- شکار لحظه‌ای و خودبازیابی سرویس.
- کنترل فایروال از CLI: `manticore firewall status | on | off | secure | block | unblock`.

---

## [2.19.0] — IOCهای هش، دسته‌بندی پروسه‌ها با ETW، probeهای آگاه به دسترسی

- پشتیبانی IOC هش SHA-1/SHA-256/MD5 در فیدها.
- دسته‌بندی پروسه‌ها با ETW.
- `manticore probe` کد خروج ۳ برای «نیازمند کنسول Administrator» می‌دهد.

---

## [2.18.0] — لایه‌های کرنل/شبکه، پشتیبانی SHA-1، مسدودسازی فیدمحور

- لایه‌های کرنل و شبکه (WFP، WinDivert، مینی‌فیلتر).
- مسدودسازی دامنه‌های فید زندهٔ تهدید.

---

## [2.17.0] — رادار پروسه‌ها، پرداخت UI و موتور

- `ProcessSuspicion.Score` و رادار پروسه‌ها؛ نمایش پروسه‌های مشکوک.
- نمایش CPU درصدی و نشان مشکوک در پایشگر پروسه‌ها.
- `VirusTotalEngine` با سقف ۴ درخواست در دقیقه.

---

## [2.16.0] — سخت‌سازی امنیتی

- **پیش‌فرض‌های امن**: `ProtectionMode = normal`، `EdrAutoResponseEnabled = false`،
  `TlsInspectionEnabled = false`.
- **اعمال استثناها** در موتور و محافظت لحظه‌ای.
- **پاسخ EDR واقعی** با `ThreatResponseExecutor` و بررسی مسیر ایمیج پروسه پیش از
  پایان دادن به آن (fail-closed).
- **بودجهٔ آرشیو ۶۴MiB** که درست محاسبه می‌شود.
- **تجزیهٔ مقاوم YARA-lite** (کلمهٔ `rule` واقعی، نه اولین زیررشته).
- فایل‌های ردشده در خلاصهٔ اسکن صریح گزارش می‌شوند.
- `MANTICORE_UPDATE_SOURCE` برای مبدأ به‌روزرسانی خودمیزبان.

---

## [2.15.0] و پیش از آن

تاریخچهٔ کامل نسخه‌های ۲٫۱۵٫۰ و قدیمی‌تر در بخش نسخه‌ها در `README.md` آمده است
(بخش‌های `## 2.15.0` تا `## 2.1.0`).
