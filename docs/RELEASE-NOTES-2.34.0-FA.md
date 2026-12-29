# یادداشت انتشار — Manticore Security Suite 2.34.0

**تاریخ انتشار:** ۲۹ دسامبر ۲۰۲۶ · **برچسب:** `v2.34.0` · **تگ سبک (lightweight) روی `main`**

این یادداشت با `manticore sign-release` امضا نمی‌شود (امضای یادداشت‌ها در
`release.json` انجام می‌گیرد)؛ هش SHA-256 هر بستهٔ منتشرشده در جدول پایین آمده است.

---

## ۱) فایل‌های انتشار (Release assets)

اعداد این جدول مستقیماً از API گیت‌هاب (`releases/tags/v2.34.0`) و با دانلود کامل هر
دارایی و محاسبهٔ SHA-256 روی بایت‌های واقعی به‌دست آمده است (۳۰ دسامبر ۲۰۲۶).

| فایل | حجم (بایت) | SHA-256 |
|---|---|---|
| `Manticore-2.34.0-win64.msi` | ۷۱٬۳۴۳٬۰۸۴ | `b01bd7600e937dd3923146fb3b335a75950aea8000fa13df67bd5674c2238ae3` |
| `Manticore-v2.34.0-win64.zip` (پرتابل) | ۱۰۹٬۶۵۶٬۹۹۰ | `fb058b3d2efb4a54803017e0bcd0b0f6229fea06c0a7fa1ffdb10cdf0f69328a` |
| `Manticore-Setup-2.34.0-win64.zip` (نصاب) | ۱۷۸٬۳۸۷٬۱۷۳ | `e275226e8d18434e4febfea5209d80c0f0d91e7af34bd2007129e53494bace8f` |

> **دارایی تکراری:** `Manticore-Setup-v2.34.0-win64.zip` هنوز روی ریلیز هست
> (۱۷۸٬۳۸۹٬۳۴۸ بایت، SHA-256
> `20c83f43dca10485f7e6204aa7e0fc1851b338a3e61918eb2468a14a27436dec`) و باید
> حذف شود تا هر نصاب فقط با یک نام منتشر شود. حذف دارایی بازگشت‌ناپذیر است و منتظر
> تأیید صریح است.

## ۲) تغییرات این نسخه

### امنیت
- کلید عمومی امضا فقط از `SignatureUpdateService.PinnedKeys` — مسیر `MANTICORE_SIGNING_PUBKEY` حذف شد.
- `VerifyDatabaseOnDisk` پیش از بارگذاری پایگاه؛ اولویت `signatures.mcd`.
- سقف GunZip (`BoundedGunZip`) در برابر بمب فشرده‌سازی.
- احراز هویت مرز مینی‌فیلتر (کوکی ۳۲ بایتی + پرچم `MANTICORE_FLAG_AUTHENTICATED`).
- `ExclusionPolicy`: رد مسیر نسبی، ریشهٔ درایو، پوشه‌های سیستمی، `%VAR%`، نام ۸.۳ و پیوند به پوشهٔ محافظت‌شده.
- `SettingsIntegrity`: پاکت HMAC-SHA256 برای `settings.json`.
- `DeviceIdentity`: گره‌زدن مجوز به دستگاه/کاربر (`license-issue --device`).
- `RegexBudget` (سقف ۱۵۰۰ms) و `MaxSweepSeenEntries = 50_000`.
- `ProductUpdateInstaller` با سقف ۲GB/۱۰۰٬۰۰۰ ورودی، نسبت فشردگی ۲۰۰، بررسی Authenticode و `RollbackToBackup`.
- نصب‌کننده: بررسی `SHA256SUMS.txt` پیش از هر کپی.

### قابلیت‌های تجاری (این نسخه)
- **مدل ML**: `MlModel` (رگرسیون لجستیک، ۱۲ ویژگی PE، `data/ml-model.json`، دقت ۰٫۹۹۱۷ روی ۶۰۰ نمونهٔ آموزشی)، اتصال به موتور (`Heuristic.PE.MlModel`) و هش مدل در `manifest.json` (`ml_model_sha256`).
- **سیاست مرکزی**: `CentralPolicy` (`central-policy.json`) + `CentralReport` + دستور `manticore central status|apply|report|aggregate` — فقط با قابلیت `central-policy` سطح Enterprise.
- **SSO/SAML**: `SamlService` (AuthnRequest، متادیتای SP، اعتبارسنجی Assertion با امضای RSA-SHA256 و پنجرهٔ زمانی) + `manticore sso metadata|request|verify`.
- **صفحهٔ وضعیت و SLA**: `tools/status-monitor.py`، `.github/workflows/status-page.yml` (هر ۳۰ دقیقه)، `landing/status.html` و `docs/SLA-FA.md`.
- **فیدهای کلیددار**: `manticore feed-ids --keyed|--keyed-ready` و گام «Run authenticated feeds» در `nightly-feed` (با رازهای `MANTICORE_ABUSECH_AUTH_KEY` / `MANTICORE_OTX_API_KEY`).
- **شواهد probe با Administrator**: گام «Record elevated probe evidence» در CI و آرتیفکت `probe-evidence`.

### اصلاحات
- `MlModel`: catchهای فیلترشده (بدون بلعیدن خطا) طبق `CatchAuditTests`.
- تست `MlModelTests`: مدل کمینه (۱ وزن) به‌جای «نامعتبر»، با امتیاز صفر روی بردار ناهم‌اندازه.
- **MalwareBazaar به `mb-api` کلیددار**: مسیر قدیمی ZIP/datalake بازنشسته شد (۴۱۰/۴۰۳)؛ منبع اکنون `https://mb-api.abuse.ch/v2/files/exports/{auth-key}/recent.csv` با هدر `Auth-Key` است.
- **`spamhaus-edrop` حذف شد**: ادغام EDROP در DROP؛ `edrop.txt` دیگر CIDR ندارد.
- **`status-monitor` با آینه**: اگر URL اصلی جواب نداد، آینه (`raw.githubusercontent`، jsDelivr) زده می‌شود.
- **CI**: ۸۱۲ تست `Manticore.Tests` + ۱۲ `App.Tests` + ۱۹ `Setup.Tests` — هر سه جاب سبز.

## ۳) وضعیت شناخته‌شده

- بسته‌ها **بدون امضای Authenticode** منتشر شده‌اند (گواهی کد امضا در دسترس نیست).
- درایور minifilter با امضای Attestation مایکروسافت منتشر نشده است.
- رازهای فید کلیددار abuse.ch/OTX در GitHub Actions تنظیم نشده‌اند؛ فیدهای عمومی
  (**۳۸ فید**) فعال‌اند و ۵ فید کلیددار (`malwarebazaar-hourly`، `threatfox-export`،
  `feodo-tracker`، `sslbl-ip`، `otx-pulses`) تا تنظیم رازها بی‌صدا رد می‌شوند.
- `spamhaus-edrop` از فهرست فیدها حذف شد: Spamhaus آن را در DROP ادغام کرده و
  `edrop.txt` دیگر هیچ CIDR ندارد. تعداد فیدها ۴۴ → ۴۳ (۳۸ عمومی + ۵ کلیددار).
- پایگاه امضا: ۱۰٬۵۳۶ ورودی (نسخهٔ ۲٫۲۱٫۱۳)؛ هدف ۵۰٬۰۰۰ در نقشهٔ راه.

## ۴) پایش پس از انتشار (۳۰ دسامبر ۲۰۲۶)

| مورد | وضعیت |
|---|---|
| `feed-probe` (`.github/workflows/feed-probe.yml`) | هر روز ۰۵:۳۰ UTC (۰۹:۰۰ تهران)؛ اجرای آزمایشی `52577402744` سبز — ۱۲/۱۲ URL کد ۲۰۰ |
| اجرای شبانهٔ فیدها `52574582467` | سبز — ۳۸/۴۳ منبع، +۳۴٬۴۷۱ امضا، صفر `[feed --]` |
| `cisa-kev` / `yara-rules` / `elastic-yara` / `eset-ioc` / `cisco-talos` | همه `[feed ok]`: ۱۸۷۰ آسیب‌پذیری · ۱۵۰ · ۳۰۰ · ۱۲۳۵۵ · ۶۸۰۹ امضا |
| `tools/status-monitor.py` | آینه برای هر منبع؛ اجرای محلی ۸ فعال از ۱۰ |
| CI | سه جاب سبز (`52578038680` روی `f8ece80e`): ۸۱۲ + ۱۲ + ۱۹ تست |

## ۵) ارتقا از نسخهٔ قبلی

- نصب MSI یا جایگزینی پوشهٔ پرتابل؛ `ProductUpdateInstaller` پشتیبان `install.backup-<timestamp>` می‌سازد و در خطا خودکار بازمی‌گردد.
- `release.json` برای به‌روزرسانی باینری با `manticore sign-release` امضا می‌شود.
