# ارزیابی فنی Manticore — نسخه ۲.۲۱.۰

**رشد پایگاه امضاها: آرشیوهای زنده‌ی abuse.ch، ClamAV و حافظه‌ی قرنطینه**
دسامبر ۲۰۲۶ · نسخه ۲.۲۱.۰ · ۳۵۰ تست سبز · ۰ هشدار کامپایل

---

## ۱) خلاصه اجرایی

نسخه ۲.۲۱.۰ مسیر رشد پایگاه امضاها را باز می‌کند. پایگاه موجود همان بسته‌ی امضاشده‌ی
۲.۱۵.۰ با ۳۸۱ ورودی است؛ اما اکنون به‌روزرسانی می‌تواند ده‌ها هزار ورودی از منابعی
بگیرد که واقعاً پاسخ می‌دهند.

| شاخص | مقدار |
|---|---|
| نسخه | 2.21.0 |
| تعداد تست | ۳۵۰ (همه سبز) |
| ورودی پایگاه امضا | ۳۸۱ (امضای مانیفست دست‌نخورده) |
| مجموعه تست تازه | ۱۱ (SignatureGrowthTests) |
| سقف حجم پایگاه | ۳۲ مگابایت → ۶۴ مگابایت |

---

## ۲) abuse.ch خروجی CSV را بازنشسته کرد

سه آدرس قدیمی (`bazaar.abuse.ch/export/csv/recent/`، `threatfox.abuse.ch/export/csv/recent/` و
`urlhaus.abuse.ch/downloads/csv_recent/`) اکنون **HTTP 410 Gone** برمی‌گردانند؛ یعنی
`ThreatFeedSources` دیگر نمی‌توانست از آن‌ها امضا بگیرد. تغییرات:

- **MalwareBazaar** از `https://datalake.abuse.ch/malware-bazaar/hourly/` خوانده می‌شود:
  آرشیو ZIP که نام هر عضو آن هش SHA-256 نمونه است (`…e5cc.elf`). پیاده‌سازی
  `OpenThreatImporter.MalwareBazaarZip` فقط فهرست مرکزی ZIP را می‌خواند و فایل‌ها را
  استخراج نمی‌کند؛ کم‌حافظه و امن.
- **ThreatFox** از اکسپورت جدید `https://threatfox-api.abuse.ch/v2/files/exports/<AUTH-KEY>/full.csv.zip`
  با کلید `MANTICORE_ABUSECH_AUTH_KEY`.
- هر دو میزبان به `UpdatePolicy.AllowedHosts` اضافه شدند.
- ورودی‌های حذف‌شده از فهرست منابع پاک شدند و `ThreatFeedSources_UseLiveAbuseChEndpoints`
  زنده بودن آدرس‌های جدید را تست می‌کند.

---

## ۳) ClamAV و امضاهای الگو

`OpenThreatImporter.ClamAvCvd` از قبل `.hdb/.mdb/.ndb` را می‌خواند: هش‌ها به‌علاوه
الگوهای بایتی که به قاعده‌ی YARA-lite تبدیل می‌شوند. `database.clamav.net/daily.cvd`
(۲۳ مگابایت) پاسخ می‌دهد و تا ۸۰٬۰۰۰ ورودی اضافه می‌کند — یعنی ترکیب هش و الگو،
نه فقط تعداد امضا.

---

## ۴) SHA-1 در تکراری‌گیری و ستون `sha1_hash`

- `SignatureDatabase.Merge` حالا `Sha1` را هم برای حذف تکراری بررسی می‌کند؛ قبلاً فقط
  `Name`، `Sha256` و `Md5`.
- `ThreatFeedImporter.MalwareBazaar` ستون `sha1_hash` را می‌خواند (ThreatFox از قبل داشت).

---

## ۵) حافظه‌ی ایمنی قرنطینه

- `QuarantineManager` کنار SHA-256، هش‌های MD5 و SHA-1 نمونه‌ی قرنطینه‌شده را ثبت می‌کند.
- `ManticoreEngine.RememberQuarantined` (از طریق `QuarantineSignatureMemory`) امضای محلی
  می‌سازد و به پایگاه زنده اضافه می‌کند؛ همان فایل بار بعد در لحظه مسدود می‌شود.
- در `MainWindow.HuntFile` هر قرنطینه‌ی موفق بلافاصله هش‌هایش را ثبت می‌کند.

---

## ۶) سقف حجم پایگاه

`UpdatePolicy.MaxDatabaseBytes` از ۳۲ به ۶۴ مگابایت رسید تا بسته‌ی ۲۰۰٬۰۰۰ ورودی
قابل دریافت باشد (`UpdatePolicy_Allows64MbDatabase`).

---

## ۷) جمع‌بندی

۳۵۰ تست سبز، بدون هشدار کامپایل، پایگاه امضا و مانیفست دست‌نخورده. رشد واقعی پایگاه
اکنون به فیدهای زنده و حافظه‌ی محلی سپرده شده است؛ برای رسیدن این رشد به کاربر،
مانیفست باید با کلید خصوصی خودِ کاربر امضا شود (`manticore sign-manifest`).
