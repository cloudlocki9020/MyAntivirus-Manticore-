# نقشهٔ راه تجاری‌سازی Manticore Security Suite

نسخهٔ مبنا: **2.34.0** · پلتفرم: Windows 10/11 (x64) · .NET 8 · مجوز کد: MIT
تاریخ: 2026 · بازبینی: دسامبر ۲۰۲۶ (پس از ۲٫۳۴٫۰)

این سند وضعیت فعلی، شکاف‌ها، و مسیر تبدیل Manticore از یک پروژهٔ متن‌باز به یک محصول
تجاری قابل‌فروش را مشخص می‌کند. هر بخش با «وضعیت»، «شکاف»، «اقدام» و «معیار پذیرش» نوشته شده
تا بتوان پیشرفت را سنجید.

---

## 1. خلاصهٔ اجرایی

Manticore یک آنتی‌ویروس واقعی برای ویندوز است: موتور تشخیص امضا/هیوریستیک/رفتار، محافظت
لحظه‌ای، قرنطینهٔ رمزنگاری‌شده، فایروال، EDR سبک، سندباکس، به‌روزرسانی امضا و رابط WPF.
۷۷۶ تست در `Manticore.Tests` و سه جاب سبز CI (به‌علاوهٔ `App.Tests`/`Setup.Tests` روی ویندوز) دارد و بستهٔ پرتابل آن بدون نصب اجرا می‌شود.

برای تجاری‌شدن، سه محور باید تکمیل شود:

1. **اعتماد و امضا** — امضای Authenticode برای همهٔ باینری‌ها، و انتشار قابل‌راستی‌آزمایی.
2. **مدل درآمد** — مجوز آفلاین امضاشده (پیاده‌سازی شد)، صفحهٔ قیمت‌گذاری، خرید و پشتیبانی.
3. **بلوغ فنی** — تست لایهٔ هسته با دسترسی Administrator، به‌روزرسانی خودکار باینری،
   پایگاه امضای بزرگ‌تر و آموزش مدل یادگیری ماشین.

---

## 2. آنچه امروز آماده است (شواهد)

| قابلیت | وضعیت | شاهد |
|---|---|---|
| موتور تشخیص (امضا، هیوریستیک، رفتار، سندباکس) | ✅ کار می‌کند | `selftest` همهٔ بررسی‌ها را پاس می‌کند؛ EICAR تشخیص داده می‌شود |
| محافظت لحظه‌ای + قرنطینه | ✅ | تست‌های `Manticore.Tests` |
| فایروال ویندوز (WFP/WinDivert) | ⚠️ نیازمند Administrator | `manticore probe` |
| به‌روزرسانی امضا با امضای ECDSA | ✅ | `check-manifest`: هش، تعداد، نسخه، امضا |
| مجوز آفلاین امضاشده (Community/Pro/Enterprise) | ✅ **جدید** | `manticore license`، `license-issue`، `features` |
| به‌روزرسانی باینری با مانیفست امضاشده | ✅ **جدید** | `ProductUpdateService` + تست‌ها |
| بستهٔ پرتابل self-contained | ✅ **جدید** | `dist/Manticore-win64/` (۲۳۸ مگابایت) |
| ۷۷۶ تست خودکار + ۳ جاب سبز CI | ✅ | `build-test` · `windows-layers` · `windows-test` |

---

## 3. شکاف‌ها (نقاط ضعف باقی‌مانده)

### 3.1 امضای کد و اعتماد (بحرانی برای فروش)
- **شکاف:** هیچ‌یک از باینری‌ها امضای Authenticode ندارند. SmartScreen و ویندوز
  «ناشر ناشناس» نشان می‌دهد و کاربران تجاری نصب را رد می‌کنند.
- **اقدام:** خرید گواهی EV Code Signing (یا OV به‌عنوان شروع)، افزودن مرحلهٔ امضا به
  اسکریپت انتشار، مهر زمانی (RFC 3161) و بررسی امضا در `check-setup-package.ps1`.
- **معیار پذیرش:** `signtool verify /pa /v Manticore.exe` موفق؛ هیچ هشدار SmartScreen
  برای نسخهٔ امضاشده.

### 3.2 به‌روزرسانی خودکار باینری (نصب‌کننده) — ✅ انجام شد
- **وضعیت:** `ProductUpdateInstaller` (سقف ۲GB/۱۰۰٬۰۰۰ ورودی، نسبت فشردگی ۲۰۰، بررسی
  Authenticode آفلاین با `WinVerifyTrust`، ACL پوشهٔ پشتیبان و `RollbackToBackup`) پیاده و
  در UI (`MainWindow.Updates.cs`) و CLI (`app-update`) وصل شد.
- **شکاف باقی‌مانده:** آزمون یکپارچهٔ «نصب نسخهٔ ساختگی ۲.۳۴٫۰ روی ۲.۳۳٫۰ و بازگشت» روی
  ماشین واقعی ویندوز انجام نشده.
- **اقدام:** افزودن `ProductUpdateInstaller` با الگوی «دانلود → تأیید → اجرای نصب‌کنندهٔ
  امضاشده در پوشهٔ موقت → خروج برنامه → جایگزینی اتمیک → راه‌اندازی مجدد»، و ثبت
  نسخهٔ قبلی برای rollback.
- **معیار پذیرش:** تست یکپارچه: نصب نسخهٔ ساختگی ۲.۳۴.۰ روی ۲.۳۳.۰ و بازگشت به ۲.۳۳.۰.

### 3.3 لایهٔ هسته (درایور minifilter)
- **شکاف:** درایور فیلتر فایل‌سیستم در مخزن هست (`src/Manticore.Core`/نصب‌کننده) اما
  بیلد و بارگذاری آن به WDK و امضای درایور (Attestation/EV) نیاز دارد و در این محیط
  قابل تأیید نیست.
- **اقدام:** ساخت درایور با WDK 10، امضای Microsoft Attestation، تست روی ماشین مجازی
  با تست‌حالت فعال، و انتشار به‌صورت اختیاری (fallback به محافظت کاربرحالت).
- **معیار پذیرش:** بارگذاری درایور با `sc query` و تست‌های EICAR روی فایل‌سیستم.

### 3.4 پوشش تست لایهٔ ویندوز
- **شکاف:** `manticore probe` در جلسهٔ غیر Administrator این‌ها را ناموفق گزارش می‌کند:
  ETW (خطای ۵ — دسترسی رد شد)، WFP (خطای ۵۰ — پشتیبانی‌نشده).
- **اقدام:** اجرای `probe` در کنسول Administrator در CI (runner ویندوزی با دسترسی بالا)
  و ثبت خروجی به‌عنوان شاهد انتشار.
- **وضعیت:** جاب `windows-layers` در CI اکنون گام «Record elevated probe evidence» را دارد که
  `manticore probe --json` را اجرا و در آرتیفکت `probe-evidence` ذخیره می‌کند؛ در کنسول
  غیرمدیر این محیط فقط `amsi`/`tls`/`firewall` = `ok` و `etw`/`wfp` = `fail` (خطای ۵/۵۰) بود.
- **معیار پذیرش:** هر ۵ بررسی `probe` وضعیت `ok` (نیازمند یک اجرای Administrator ثبت‌شده).

### 3.5 پایگاه امضا
- **شکاف:** پایگاه فعلی ۳۸۱ امضا (نسخهٔ ۲.۲۱.۰) دارد — برای یک محصول تجاری کم است.
- **اقدام:** اتصال به منابع عمومی (MalwareBazaar، URLhaus، Feodo، OpenPhish — واردکنندهٔ
  `OpenThreatImporter` موجود است)، خط لولهٔ شبانه برای ساخت و امضای مانیفست، و هدف
  ≥ ۵۰٬۰۰۰ امضا در فاز اول.
- **وضعیت MalwareBazaar (۳۰ دسامبر ۲۰۲۶):** abuse.ch همهٔ اکسپورت‌ها را کلیددار کرد
  (`bazaar.abuse.ch/export/*` → HTTP 410، `mb-api.abuse.ch` بدون کلید → 403). منبع
  `malwarebazaar-hourly` به مسیر رسمی `https://mb-api.abuse.ch/v2/files/exports/{auth-key}/recent.csv`
  با `ThreatFeedFormat.AbuseChCsv`، `RequiresAuthKey = true` و کلید
  `MANTICORE_ABUSECH_AUTH_KEY` سوییچ شد؛ `mb-api.abuse.ch` به `AllowedHosts` اضافه شد و
  جای‌گذار `{auth-key}` در `FetchAsync` (فقط برای فید کلیددار و فقط وقتی کلید در محیط است)
  پر می‌شود. بدون کلید، فید در گزارش «نیازمند کلید» می‌شود و بقیهٔ فیدهای عمومی ادامه
  می‌یابند. تست‌ها: `ThreatFeedTests.MalwareBazaarExport_*` و
  `SignatureGrowthTests.ThreatFeedSources_UseLiveAbuseChEndpoints`.
- **معیار پذیرش:** پایگاه ≥ ۵۰٬۰۰۰ امضا، مانیفست امضاشده، نرخ خطای مثبت < ۰.۱٪ روی
  مجموعهٔ پاک.

### 3.6 مدل یادگیری ماشین — ✅ انجام شد (نسخهٔ ۱)
- **وضعیت:** `MlModel` (رگرسیون لجستیک روی ۱۲ ویژگی `HeuristicClassifier.Features`) در
  `data/ml-model.json` بارگذاری می‌شود؛ `tools/train-ml-model.py` آموزش را از
  `tools/ml-dataset.csv` انجام می‌دهد و معیارها را چاپ می‌کند
  (۶۰۰ نمونه: accuracy ۰٫۹۹۲، TPR ۰٫۹۹۰، FPR ۰٫۰۰۷). موتور پیش از طبقه‌بند وزنی دستی
  `Heuristic.PE.MlModel` را اجرا می‌کند و هش مدل در `manifest.json` ثبت می‌شود.
- **شکاف باقی‌مانده:** مجموعه‌داده از نمونه‌های واقعی/برچسب‌دار انبوه نیست (فعلاً نمونه‌های
  ساختگی ۳۰۰ پاک + ۳۰۰ بدخیم)؛ آموزش روی دادهٔ واقعی و ارزیابی ROC کامل باقی است.

### 3.7 مستندات و پشتیبانی
- **شکاف:** سند معماری/امنیت برای مشتری تجاری، SLA، و کانال پشتیبانی رسمی وجود ندارد.
- **اقدام:** انتشار «راهنمای امنیتی»، «سیاست افشای آسیب‌پذیری» (شد: `docs/SECURITY.md`)، صفحهٔ وضعیت، و ایمیل
  پشتیبانی با SLA برای سطوح Pro/Enterprise.

---

## 4. مدل تجاری و قیمت‌گذاری (پیشنهاد)

| سطح | نشست (Seat) | قیمت پیشنهادی (سالانه) | قابلیت‌ها |
|---|---|---|---|
| Community | ۱ | رایگان | حفاظت پایه، به‌روزرسانی امضا |
| Pro | ۵ | ۳۹ € / کاربر | + پاسخ خودکار EDR، بازرسی TLS، به‌روزرسانی اولویت‌دار، پشتیبانی ایمیلی |
| Enterprise | ۲۵۰ | ۱۹ € / کاربر (حداقل ۲۵) | + چندنشسته، سیاست مرکزی، SSO، SLA ۲۴ ساعته |

قابلیت‌ها در کد با `LicenseService.FeaturesFor` و `MaxSeatsFor` تعریف شده‌اند و با
`manticore features` قابل مشاهده‌اند.

**مدل مجوز:** فایل JSON با payload Base64 + امضای ECDSA P-256، بررسی کاملاً آفلاین با
کلید عمومی pin‌شده در برنامه (`LicenseService.VendorPublicKeyBase64`، شناسهٔ کلید فعلی: `manticore-license-2027q1` — منتشرشده در `data/keys/manticore-license-2027q1.pub`). صدور مجوز با
`manticore license-issue <private-key.pem> "<holder>" --tier pro --days 365 --seats 5`.
کلید خصوصی فروشنده هرگز در مخزن یا بسته قرار نمی‌گیرد.

---

## 5. نقشهٔ راه زمانی

### فاز ۰ — پایه (انجام شد)
- [x] بیلد پاک همهٔ پروژه‌ها، ۶۹۰ تست سبز
- [x] اعتبارسنجی زنده: اجرای اپ، `probe`، تشخیص EICAR، `selftest`
- [x] امضای مانیفست با کلید محلی و pin کردن آن
- [x] سرویس مجوز آفلاین + دستورهای CLI
- [x] سرویس به‌روزرسانی باینری + تست‌ها
- [x] بستهٔ پرتابل self-contained

### فاز ۱ — آمادهٔ فروش (۲–۴ هفته)
- [ ] گواهی Authenticode و امضای همهٔ باینری‌ها (اسکریپت آماده: `tools/sign-release.ps1`؛ چک‌لیست: `docs/RELEASE-CHECKLIST-FA.md`)
- [x] `ProductUpdateInstaller` با rollback (تست یکپارچهٔ نصب/بازگشت روی ویندوز باقی است)
- [x] صفحهٔ قیمت‌گذاری و خرید در `landing/index.html` — بخش `#buy` (سفارش/پرداخت/تحویل + جدول کانال‌ها؛ ایمیل‌ها نمونه‌اند)
- [ ] بستهٔ نصب MSI/EXE با بررسی امضا در `tools/check-setup-package.ps1`
- [x] اجرای `probe` با Administrator و ثبت شواهد — گام «Record elevated probe evidence» و آرتیفکت `probe-evidence` در CI (نیازمند کنسول Administrator برای `etw`/`wfp`)

### فاز ۲ — بلوغ محصول (۱–۳ ماه)
- [x] تشخیص CISA KEV در موتور (کاتالوگ زنده، ۱۴۱۶ CVE، ۳۶۲ باج‌افزاری) و صفحهٔ «در حال بهره‌برداری» در UI
- [x] برچسب KEV در تحلیل وضعیت امنیتی (`threat posture`): تاریخ افزوده‌شدن و کاربرد باج‌افزاری از فید زنده، ارتقای شدت به Critical
- [ ] پایگاه امضا ≥ ۵۰٬۰۰۰ و خط لولهٔ شبانه (اکنون **۱۰٬۵۳۶** امضا؛ ۱۰٬۳۷۰ قاعده + ۱۶۷ هش — خط لوله شبانه سبز است، گام بعد: فید زندهٔ abuse.ch با کلید، شاخه‌های دیگر Yara-Rules و Elastic)
  - خط لولهٔ شبانه: `.github/workflows/nightly-feed.yml` (cron `17 2 * * *`) — ۴۰ فید عمومی بدون کلید (`manticore feed-ids --public`) → ادغام در پایگاه (`--merge-feeds`) → `sign-manifest` + `check-manifest` + `selftest` → commit خودکار فقط در صورت تغییر. امضا با راز `SIGNING_KEY_PEM` (و اختیاری `vars.SIGNING_KEY_ID`).
  - فیدهای کلیددار: `manticore feed-ids --keyed` فهرست کامل (`threatfox-export`، `feodo-tracker`، `sslbl-ip`، `otx-pulses`) و `--keyed-ready` فقط کلیددارهایی که رازشان تنظیم است؛ گام «Run authenticated feeds» در گردش‌کار شبانه همین فهرست را می‌دواند و بدون راز (`MANTICORE_ABUSECH_AUTH_KEY` / `MANTICORE_OTX_API_KEY`) بی‌صدا رد می‌شود. رازها هنوز در مخزن تنظیم نشده‌اند.
- [ ] درایور minifilter با امضای Attestation (سورس/INF در `native/minifilter/`؛ بیلد با WDK 10 و امضای Microsoft Attestation باقی است)
- [x] مدل ML آموزش‌دیده و ارزیابی‌شده — `MlModel` (رگرسیون لجستیک، ۱۲ ویژگی PE، وزن‌های آموخته‌شده در `data/ml-model.json`)، `tools/train-ml-model.py`، مجموعهٔ `tools/ml-dataset.csv`، تست‌های `MlModelTests` و اتصال به موتور (`Heuristic.PE.MlModel`)
- [x] مستندات امنیتی و سیاست افشای آسیب‌پذیری — `docs/SECURITY.md` (و `CHANGELOG.md`)

### فاز ۳ — رشد (۳–۶ ماه)
- [x] کنسول مدیریت مرکزی — `CentralPolicy` (`central-policy.json` قفل‌کنندهٔ تنظیمات)، `CentralReport` (گزارش دستگاه بدون مسیر/محتوا) و `manticore central status|apply|report|aggregate` (فقط با قابلیت `central-policy` سطح Enterprise)؛ تست‌ها: `CentralPolicyTests`
- [x] SSO/SAML برای Enterprise — `SamlService` (AuthnRequest، متادیتای SP، اعتبارسنجی Assertion با امضای RSA-SHA256 و پنجرهٔ زمانی Conditions) و `manticore sso metadata|request|verify`؛ تست‌ها: `SsoSamlTests`
- [x] صفحهٔ وضعیت و SLA — `tools/status-monitor.py` + `.github/workflows/status-page.yml` (هر ۳۰ دقیقه) + `landing/status.html` + `status.json` + `docs/SLA-FA.md`
- [x] برنامهٔ انتشار منظم (هر ۶ هفته) با یادداشت انتشار — `docs/RELEASE-NOTES-2.34.0-FA.md` (هش SHA-256 هر بسته) و `CHANGELOG.md`

---

## 6. ریسک‌ها

| ریسک | اثر | کاهش |
|---|---|---|
| نبود گواهی امضا | SmartScreen نصب را می‌بندد | خرید گواهی در فاز ۱، انتشار با هش SHA-256 |
| خطای مثبت پایگاه امضا | بی‌اعتمادی مشتری | تست روی مجموعهٔ پاک، قرنطینه به‌جای حذف |
| نبود تست لایهٔ هسته | رفتار متفاوت روی سیستم مشتری | CI با دسترسی Administrator + VM تست |
| کلید خصوصی فروشنده | جعل مجوز | نگهداری در HSM/گاوصندوق، چرخش کلید با `key_id` جدید |

---

## 7. معیارهای موفقیت تجاری

- نصب موفق روی ۹۵٪ سیستم‌های تست بدون هشدار ناشر ناشناس
- نرخ خطای مثبت < ۰.۱٪ روی مجموعهٔ فایل‌های پاک ویندوز
- ≥ ۵۰٬۰۰۰ امضا در پایگاه
- زمان پاسخ پشتیبانی < ۲۴ ساعت برای Enterprise
- ۱۰ مشتری پایلوت در فاز ۲


## وضعیت فیدها پس از عیب‌یابی (۳۰ دسامبر ۲۰۲۶)

`cisa-kev`، `yara-rules`، `elastic-yara`، `eset-ioc` و `cisco-talos` در اجرای شبانه
با موفقیت کار می‌کنند. شکایت «از دسترس خارج» دو ریشهٔ جدا داشت:

1. **شبکهٔ محلی** — از این اتصال، `codeload.github.com` (دانلود آرشیوهای tar.gz)
   با `WinError 10013` بسته است و `www.cisa.gov` هندشیک SSL را تایم‌اوت می‌کند؛
   به همین دلیل `tools/status-monitor.py` پنج منبع را «down» نشان می‌داد.
   اجرای `feed-probe` روی runner گیت‌هاب (`c3e7ac42`) همهٔ ۱۲ URL را **۲۰۰** دید،
   و اجرای شبانهٔ `52571976065` هر پنج فید را با `[feed ok]` تأیید کرد:
   `cisa-kev` ۱۸۷۰ آسیب‌پذیری، `yara-rules` ۱۵۰ امضا، `elastic-yara` ۳۰۰،
   `eset-ioc` ۱۲۳۵۵، `cisco-talos` ۶۸۰۹ امضا.
2. **Spamhaus EDROP** — واقعاً خالی است: `edrop.txt` از ۲۰۲۶ فقط هدر دارد و
   «This list has been merged into drop.txt» را برمی‌گرداند. منبع `spamhaus-edrop`
   از `ThreatFeedSources` حذف شد (محدوده‌هایش در `spamhaus-drop` است) تا هر شب
   به‌عنوان «no usable indicators» گزارش نشود. تعداد فیدها ۴۴ → ۴۳.

`tools/status-monitor.py` اکنون برای هر منبع یک **آینه** دارد (raw.githubusercontent،
jsDelivr) و اگر URL اصلی جواب نداد آینه را می‌زند؛ بنابراین قطعی شبکهٔ محلی با
«از دسترس خارج» اشتباه نمی‌شود. اجرای محلی: ۸ فعال از ۱۰ (دو مورد API گیت‌هاب که
از این شبکه بسته است).


### نتیجهٔ اجرای شبانه پس از اصلاح (۳۰ دسامبر ۲۰۲۶)

اجرای `52574582467` روی `c304cccb` **سبز** شد و هر ۳۸ فید عمومی بدون هیچ
`[feed --]` موفق بودند: `cisa-kev` (۱۸۷۰ آسیب‌پذیری)، `yara-rules` (۱۵۰ امضا)،
`elastic-yara` (۳۰۰)، `eset-malware-ioc` (۱۲۳۵۵)، `cisco-talos-iocs` (۶۸۰۹ امضا +
۸۱۹۱ نشانگر). `spamhaus-edrop` دیگر در فهرست نیست و خطای «no usable indicators»
تکرار نشد. `Threat feeds updated: 38/43 sources, +34471 signatures`.


### زمان‌بندی روزانهٔ `feed-probe` (۳۰ دسامبر ۲۰۲۶)

گردش‌کار `.github/workflows/feed-probe.yml` اکنون **هر روز ۰۵:۳۰ UTC (۰۹:۰۰ تهران)**
اجرا می‌شود (`cron: '30 5 * * *'`) — پیش از اجرای شبانهٔ فیدها. خلاصهٔ نتیجه در
job summary می‌آید و اگر هر منبعی کد ۲۰۰ ندهد، اجرا با خطا تمام می‌شود تا اختلال
همان روز دیده شود (آرتیفکت `feed-probe` با `if: always()` ذخیره می‌شود).
اجرای آزمایشی `52577402744` روی `9c33982a`: **سبز**، هر ۱۲ URL کد ۲۰۰.
