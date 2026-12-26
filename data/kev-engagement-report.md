# اتصال فیدهای زندهٔ abuse.ch و CISA KEV به تشخیص — گزارش

تاریخ: 2026-12-26 · موتور: Manticore 2.33.0 · پایگاه: v2.21.3 (۹۲۱ امضا)

## آنچه پیدا شد

- **فیدها از قبل کد داشتند:** `ThreatFeedUpdater` (۲۲ منبع) و
  `ThreatFeedImporter` (MalwareBazaar/ThreatFox/URLhaus + CISA KEV) در
  `src/Manticore.Update` بودند و `manticore update` هم آنها را اجرا می‌کند.
- **دادهٔ زنده از قبل روی دیسک بود:** `data/threat-intel.json` (۶۵ مگابایت) شامل
  **۵۰۰٬۰۰۰ نشانهٔ شبکه** و **۶٬۳۲۵ رکورد آسیب‌پذیری** است که **۱٬۴۱۶ رکورد آن
  CISA KEV** است (۳۶۲ مورد با کاربرد باج‌افزاری، تاریخ ۲۰۲۱-۱۱-۰۳ تا
  ۲۰۲۶-۱۲-۲۳). بقیه از Nuclei/MITRE می‌آیند.
- **شکاف واقعی:** این داده‌ها فقط به‌صورت «شاخص شبکه/هش» مصرف می‌شدند و بخش
  **KEV (آسیب‌پذیری‌ها) هیچ اثری در تشخیص نداشت** — نه در `ThreatIntelIndex`
  (که بخش KEV را هنگام خواندن قالب فشرده رد می‌کرد) و نه در موتور.
- **دسترسی شبکه در این محیط:** `cisa.gov` و `raw.githubusercontent.com` (آینهٔ
  KEV و IPsum) پاسخ ۲۰۰ می‌دهند؛ `datalake.abuse.ch` و
  `threatfox-api.abuse.ch` از این شبکه پاسخ نمی‌دهند (کد فید همچنان سر جایش
  است و در شبکهٔ عادی کار می‌کند).

## کاری که انجام شد

### ۱) لایهٔ تشخیص KEV در موتور — `src/Manticore.Core/Detection/KevCatalog.cs`

- خواندن فهرست KEV از `threat-intel.json` (JSON) و همچنین قالب فشردهٔ `MCI1`.
- فقط رکوردهایی که منبعشان CISA KEV (یا Known Exploited) است نگه داشته می‌شوند؛
  CVEهای فیدهای دیگر (Nuclei و…) وارد این لایه نمی‌شوند تا نرخ خطای مثبت بالا نرود.
- `RansomwareUse` ردیابی می‌شود (۳۶۲ مورد).
- تطبیق: استخراج متن ASCII و UTF-16LE از بایت‌های فایل و یافتن نخستین
  `CVE-YYYY-NNNNN` که در فهرست KEV باشد (`Match`/`MatchCve`).

### ۲) اتصال به موتور — `src/Manticore.Core/ManticoreEngine.cs`

- فیلد `_kev` + `ReplaceKev()` + `KevCount`، بارگذاری در `LoadDefault`،
  و بازخوانی پس از هر به‌روزرسانی در `AutomaticUpdateService`.
- در `Detect` (پیش از `CveExploitScanner`): اگر فایل به CVE موجود در KEV ارجاع
  دهد → `Exploit.<CVE>` با شدت **Critical** برای موارد باج‌افزاری و **High**
  برای بقیه، `Source = "manticore-kev"`.
- این لایه با هر بار به‌روزرسانی فید، خودکار پوشش می‌گیرد (نیازی به انتشار
  پایگاه امضای جدید نیست).

### ۳) اعتبارسنجی

| بررسی | نتیجه |
|---|---|
| `KevCatalogTests` (تازه) | **۸/۸** — پارس JSON و شکل lowercase، فیلتر منبع، RansomwareUse، تطبیق ASCII و UTF-16، نادیده‌گرفتن CVE ناشناس، بارگذاری از `threat-intel.json`، تشخیص موتور با `Exploit.CVE-2021-44228` (Critical) |
| `Manticore.Tests` | **۷۰۳/۷۰۳** |
| `Manticore.App.Tests` | ۹/۹ · `Manticore.Setup.Tests` ۱۳/۱۳ |
| اسکن دستی با دادهٔ زنده | فایل `exploit script for CVE-2021-44228 jndi` → `Critical Exploit.CVE-2021-44228` با توضیح «Apache Log4j2 Remote Code Execution Vulnerability · known ransomware campaign use»؛ سند عادی پاک ماند |

## گام بعدی پیشنهادی

- **MalwareBazaar**: از این شبکه دسترسی ندارد؛ در شبکهٔ عادی با
  `manticore update` آرشیو ساعتی ZIP خوانده می‌شود (نام فایل‌ها = SHA-256) و
  به‌عنوان امضای هش وارد پایگاه می‌شود. برای ThreatFox/URLhaus باید
  `MANTICORE_ABUSECH_AUTH_KEY` تنظیم شود.
- افزودن **۲۵۰ هزار هش** از فیدها به پایگاه امضاشده (نه فقط کش فید) نیازمند
  بررسی سقف `SignatureDatabase.MaxEntries` و زمان بارگذاری است — کار بعدی.
- اتصال KEV به UI (نمایش «آسیب‌پذیری‌های در حال بهره‌برداری») و به
  `VulnerabilityPostureAnalyzer`.

## افزودهٔ بعدی: صفحهٔ «در حال بهره‌برداری» در برنامه

- `MainWindow.Kev.cs` + `ViewKev` در `MainWindow.xaml`: آیتم «در حال بهره‌برداری»
  در نوار کناری با شمارندهٔ زنده (۱۴۱۶ مورد)، سه کارت خلاصه (کل KEV، کاربرد
  باج‌افزاری ۳۶۲، پوشش الگوهای موتور ۱۵ از ۱۵)، فهرست ۳۰۰ مورد جدیدترین با
  فیلتر «همه / فقط باج‌افزاری / دارای الگوی موتور»، دکمهٔ «بارگذاری مجدد» و
  «به‌روزرسانی فیدها».
- `KevCatalog` حالا رکورد کامل هر CVE را نگه می‌دارد (`KevEntry`: شناسه، نام،
  فروشنده، محصول، تاریخ افزوده‌شدن، کاربرد باج‌افزاری، منبع، شدت، بردار حمله، CWE)
  و `Entries`/`Find`/`Newest`/`RansomwareCount` را در اختیار UI می‌گذارد.
- سوئیچ خط فرمان `--kev` صفحه را مستقیم باز می‌کند (مثل `--quarantine`).
- آزمون زنده: `Manticore.exe --kev` روی بستهٔ همراه (data واقعی) بالا آمد و
  صفحه با ۱۴۱۶ مورد، ۳۶۲ باج‌افزاری، ۱۵/۱۵ پوشش و فهرست جدیدترین CVEها نمایش
  داده شد — اسکرین‌شات: `data/kev-page-screenshot.png`.
- تست‌های تازه: `Entries_CarryVendorProductDateAndRansomwareFlag`،
  `Newest_SortsByDateAddedDescending_AndCapsTheList`،
  `Newest_OnRealThreatIntelFeed_IsOrderedAndComplete` → KEV **۱۱/۱۱**،
  `Manticore.Tests` **۷۰۵/۷۰۶** (تک تست خطا: `DiagnoseStartup_OnTheRealLog_MatchesTheDfa`
  که به لاگ واقعی اجرای `Manticore.exe` وابسته است).

## افزودهٔ بعدی: اتصال KEV به ارزیابی وضعیت امنیتی

- `CveExposureMapper.Map(snapshot, kev)` اکنون هر اکسپوژر CVE را با کاتالوگ KEV
  تطبیق می‌دهد و `InKev` / `KevRansomware` / `KevDateAdded` را روی رکورد
  `CveExposure` می‌گذارد؛ نگاشت قدیمی `Map(snapshot)` برای سازگاری حفظ شد.
- `VulnerabilityPostureAnalyzer.Analyze(snapshot, kev)` شواهد یافته را با
  «CISA KEV: added <date>[, known ransomware campaign use]» تکمیل می‌کند، مرجع
  کنترل را به «CISA Known Exploited Vulnerabilities (live feed)» تغییر می‌دهد و
  اگر CVE در KEV با کاربرد باج‌افزاری باشد، شدت یافته به Critical ارتقا می‌یابد.
- در UI، دکمهٔ ارزیابی وضعیت از `_engine.Kev` استفاده می‌کند؛ در CLI دستور
  `manticore threat posture` کاتالوگ KEV را از پوشهٔ داده می‌خواند (و اگر فید
  نباشد، مثل قبل گزارش بدون برچسب می‌سازد).
- تست‌های تازه: `ExposureMapper_WithKevCatalog_TagsKnownExploitedCves`،
  `PostureReport_WithKevCatalog_AddsFeedEvidenceAndEscalatesRansomwareCve`،
  `PostureReport_WithoutKevCatalog_KeepsLegacyEvidence` → `Manticore.Tests`
  **۷۰۹/۷۰۹**، App ۹/۹، Setup ۱۳/۱۳.

## بازگشت دستی به نسخهٔ قبل (Rollback) — افزوده‌شده

`ProductUpdateInstaller.RollbackToBackup()` به نصب‌کننده اضافه شد: اگر نسخهٔ جدید نصب شده باشد ولی
مشکل داشته باشد، آخرین پوشهٔ `install.backup-*` (که هنگام نصب ساخته شده) را روی پوشهٔ نصب برمی‌گرداند.
پشتیبان‌ها حذف نمی‌شوند تا بازگشت همیشه ممکن باشد.

- تست‌ها: `RollbackToBackup_RestoresPreviousInstallation` و `RollbackToBackup_WithoutBackup_Fails`
  (در `tests/Manticore.Tests/ProductUpdateInstallerTests.cs`) — ۷ تست نصب‌کننده همه سبز.
- نتیجهٔ کل مجموعه: ۷۰۹ تست سبز، ۱ تست وابسته به لاگ واقعی `startup.log` (نیازمند اجرای `Manticore.exe`).
