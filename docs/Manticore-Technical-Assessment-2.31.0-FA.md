# ارزیابی فنی Manticore — نسخه ۲.۳۱.۰

**جای‌گزینی فیدهای خراب، پایگاه امضای بزرگ‌تر و بستهٔ نصبی خودکار**
دسامبر ۲۰۲۶ · نسخه ۲.۳۱.۰ · ۴۰۵ تست سبز · ۰ خطای کامپایل

---

## ۱) خلاصه اجرایی

نسخه ۲.۳۱.۰ سه فید عمومی را که دیگر پاسخ نمی‌دادند با منابع تازه جای‌گزین می‌کند،
خواننده‌ای تازه برای مخزن رسمی Cisco Talos اضافه می‌کند و ساخت MSI را به CI می‌سپارد.
نتیجهٔ اجرای واقعی روی همین کامپیوتر: **۳۵ فید از ۴۵ فید پاسخ دادند** و پایگاه امضا
از **۹۴٬۹۶۵** به **۱۰۱٬۷۱۶** امضا رسید.

| شاخص | مقدار |
|---|---|
| نسخه | 2.31.0 |
| تعداد تست | ۴۰۵ (همه سبز) |
| بیلد Release | ۰ خطا، ۰ هشدار |
| فیدهای پاسخ‌ده | ۳۵ از ۴۵ |
| امضاهای پایگاه | ۹۴٬۹۶۵ → ۱۰۱٬۷۱۶ (+۶٬۷۵۱) |
| بسته‌های انتشار | `Manticore-2.31.0-win64.msi` (۶۸ مگابایت) · `Manticore-Setup-2.31.0-win64.zip` (۱۷۰ مگابایت) · `Manticore-v2.31.0-win64.zip` (۱۰۴ مگابایت) |
| API تازه | `OpenThreatImporter.TalosIocTarGz`، `ThreatFeedFormat.TalosIocTarGz` |

---

## ۲) فیدهایی که از کار افتاده بودند

| فید قدیمی | نشانه | جای‌گزین |
|---|---|---|
| `clamav-daily` (database.clamav.net) | HTTP 403 از دیتاسنتر | `ipsum-level2` و `ipsum-level4` |
| `cisco-talos-ip-blacklist` (talosintelligence.com) | HTTP 403 (WAF) | `cisco-talos-iocs` — مخزن رسمی GitHub |
| `urlhaus-hostfile` (abuse.ch) | HTTP 410 Gone | `ipsum-level3` + `digitalside-ips` + `digitalside-domains` |

`phishing-database` هم که به ۴۰۴ خورده بود حذف شد: مخزن
`mitchellkrogza/Phishing.Database` به `Phishing-Database/Phishing.Database` منتقل
شده و فایل‌های مسطح قبلی دیگر وجود ندارند؛ Phishing Army و Blocklist Project
جای آن را می‌گیرند.

---

## ۳) خوانندهٔ تازهٔ Cisco Talos

مخزن `Cisco-Talos/IOCs` در GitHub ساختاری سال/ماه دارد و در هر پوشه یک فایل
`.txt` از IP/دامنه/هش و یک `.json` از STIX. متد تازه
`OpenThreatImporter.TalosIocTarGz(byte[] archive, int maxEntries, List<string> warnings)`
آرشیو `tar.gz` را باز می‌کند و:

- از فایل‌های `.txt` هر خط را به IP، دامنه یا هش (۳۲ یا ۶۴ رقم هگز) تفسیر می‌کند؛
  IPهای sinkhole (`0.0.0.0`، `127.0.0.1` و معادل‌های IPv6) دور ریخته می‌شوند.
- از فایل‌های `.json` رشته‌های هش را با regex برمی‌دارد و از ساختار کامل STIX
  صرف‌نظر می‌کند تا حافظه کم بماند.
- نام کمپین را از نام فایل می‌سازد و به هر دو خروجی (`SignatureEntry` و
  `NetworkIndicator`) می‌چسباند.
- سقف `MaxEntries` (پیش‌فرض ۱۵٬۰۰۰) را رعایت می‌کند و فایل‌های بزرگ‌تر از
  `MaxIocFileBytes` را با هشدار رد می‌کند.

---

## ۴) نتیجهٔ اجرای واقعی

```
success=True  v=2.21.0+feeds  total=101716  added=6751  ok=35/45
```

فیدهای ناموفق باقی‌مانده دو دسته‌اند و هر دو رفتار درست دارند:

- **کلید لازم دارند**: `malwarebazaar-hourly`، `threatfox-export`، `otx-pulses` —
  با گذاشتن `MANTICORE_ABUSECH_AUTH_KEY` یا `MANTICORE_OTX_API_KEY` فعال می‌شوند.
- **در این شبکه بسته‌اند**: `openphish`، `cins-badguys`، `exploitdb`،
  `chaitin-xray-pocs` — خطای سوکت `10013` که به‌عنوان «منبع ناموفق» ثبت می‌شود و
  بقیهٔ فیدها را متوقف نمی‌کند.

---

## ۵) پایداری به‌روزرسانی (از ۲.۳۰.۰)

- تایم‌اوت یک فید (`TaskCanceledException` وقتی کاربر لغو نکرده) دیگر کل
  `UpdateAsync` را لغو نمی‌کند؛ فقط همان منبع ناموفق می‌شود.
- اجرای ناموفق هرگز `signatures.json` را بازنویسی و کوچک نمی‌کند.
- مقایسهٔ نسخه پسوند `+feeds` را نادیده می‌گیرد، پس بستهٔ امضاشدهٔ هم‌نسخه پذیرفته
  می‌شود و اگر کمتر از پایگاه غنی‌شده باشد، در آن ادغام می‌شود نه جای‌گزین.

---

## ۶) بستهٔ نصبی و CI

ورک‌فلو تازهٔ `.github/workflows/package.yml` (۱۱ استپ) اضافه شد:

1. نسخه را از ورودی دستی، تگ `v*` یا `Directory.Build.props` می‌خواند.
2. `Manticore.App`، `Manticore.Cli` و `Manticore.Setup` را برای win-x64
   self-contained منتشر می‌کند.
3. WiX v3 را نصب و با `installer/gen-wxs.py` فایل `.wxs` را می‌سازد.
4. `candle.exe` و `light.exe` را اجرا و MSI را تولید می‌کند.
5. بستهٔ `Manticore-Setup-<ver>-win64.zip` را می‌سازد.
6. هر دو را هم به‌عنوان artifact آپلود می‌کند و هم به ریلیز تگ می‌چسباند.

با تگ `v2.31.0` هر دو ورک‌فلو (`Release` و `Package (MSI)`) با موفقیت اجرا شدند و
ریلیز
[`v2.31.0`](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/tag/v2.31.0)
با MSI و zipها منتشر شد.

---

## ۷) جمع‌بندی

۴۰۵ تست سبز، بیلد Release بدون خطا، پایگاه امضای ۱۰۱٬۷۱۶ موردی، ۴۵ فید فعال که
۳۵ تای آن‌ها در اجرای واقعی پاسخ دادند، و بستهٔ نصبی که دیگر دستی ساخته نمی‌شود.
