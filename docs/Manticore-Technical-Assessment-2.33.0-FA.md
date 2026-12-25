# ارزیابی فنی Manticore — نسخه ۲.۳۳٫۰

**بستهٔ نصبی خودکار، پایگاه فشردهٔ `.mcd` و ۵۹۲ تست سبز**
دسامبر ۲۰۲۶ · نسخه ۲.۳۳٫۰ · ۵۹۲ تست سبز · ۰ خطای کامپایل

---

## ۱) خلاصه اجرایی

نسخه ۲.۳۳٫۰ یک ریلیز بسته‌بندی است: نسخهٔ محصول به ۲٫۳۳٫۰ رسید، بنر CLI دیگر
عدد نسخه را دستی نگه نمی‌دارد و از `AssemblyVersion` می‌خواند، و بسته‌های انتشار
(MSI، پرتابل و نصاب WPF) ساخته و بررسی شدند. از نظر رفتار، این نسخه همان
۲٫۳۲٫۰ است با اصلاح دو تست CI که پیش‌تر قرمز بودند.

| شاخص | مقدار |
|---|---|
| نسخه | 2.33.0 |
| تعداد تست (CI) | ۵۹۲ (همه سبز) |
| بیلد Release | ۰ خطا |
| بسته‌ها | `Manticore-2.33.0-win64.msi` (۶۸MB) · `Manticore-2.33.0-win64.zip` (۷٫۱MB) · `Manticore-Setup-2.33.0-win64.zip` (۷۸٫۸MB) |
| بررسی بسته | `tools/check-setup-package.ps1` → `PACKAGE OK` |
| تگ و ریلیز | `v2.33.0` روی کامیت `14076b1998` |

---

## ۲) تغییرهای نسخه

* **نسخهٔ محصول ۲٫۳۳٫۰** در `Directory.Build.props` (AssemblyVersion/FileVersion هم به‌روز).
* **بنر CLI پویا**: `manticore --version` نسخه را از اسمبلی می‌خواند؛ پیش‌تر رشتهٔ
  ثابت «engine 2.32.0» جا می‌ماند.
* **`tools/check-setup-package.ps1`**: مسیر پیش‌فرض و بررسی نسخه به ۲٫۳۳٫۰.
* **README و OPTIMIZATION-NOTES**: بخش ۲٫۳۳٫۰ و بخش ۴۵.

---

## ۳) اصلاح دو تست CI (بخش ۴۴)

اجرای CI روی `main` پس از پوش، دو تست `CompactStorageTests` را قرمز نشان داد؛
هر دو اشتباه در خودِ تست بود، نه کد محصول:

1. `CompactDb_ToBytes_IsStableAndGzipFlagged` انتظار داشت پرچم GZip برای پایگاه
   ۴۰۰ امضایی روشن باشد، ولی آستانهٔ فشرده‌سازی ۶۴KB است و بدنه کوچک‌تر است.
   `CompactDb.GzipThresholdOverride` (internal، فقط تست) اضافه شد تا هر دو مسیر
   آزموده شود: پرچم ۰ برای دادهٔ کوچک، و با آستانهٔ ۱ بیت روشن و
   `LoadFromBytes` درست.
2. `SignedUpdate_AcceptsCompactSignaturePack` از میزبان `https://update.example/`
   استفاده می‌کرد که در allow-list سیاست به‌روزرسانی نیست؛ تست حالا `UpdatePolicy`
   خودش را می‌سازد و فقط برای همین آزمون میزبان را اضافه می‌کند. allow-list
   تولیدی دست‌نخورده ماند.

نتیجهٔ CI روی کامیت `6eb6aa5f85`: `completed success` — ۵۹۲/۵۹۲ تست.

---

## ۴) پایگاه امضای فشرده و `.mcd` (بخش ۴۳)

* **قالب `MCD3`** برای `signatures.json`: جدول رشتهٔ مشترک + ردیف‌های varint، با
  GZip خودکار بالای ۶۴KB. روی دادهٔ واقعی مخزن: ۱۴۸٬۶۸۷ → ۲۵٬۹۰۵ بایت (۸۳٪
  کوچک‌تر).
* **قالب `MCI1`** برای `threat-intel.json` (`ThreatIntelCodec`): ستونی + varint +
  GZip. روی اینتل واقعی: ۶۵٬۰۶۶٬۹۳۷ → ۴٬۶۱۶٬۸۴۵ بایت (۹۳٪ کوچک‌تر).
* **همهٔ مسیرهای بارگذاری** اول `signatures.mcd` را می‌بینند و بعد
  `signatures.json` (`ResolveDatabaseFile`).
* **دستور CLI**: `manticore compact-db [data-dir] [--intel]`.
* **دو باگ ایندکس اینتل**: نوع‌های `sha256_hash`/`md5_hash`/`sha1_hash` فیدها حالا
  در ایندکس هش ثبت می‌شوند (قبلاً به‌عنوان دامنه) و `Match` برخورد هش را برای
  فایل‌های خالی هم انجام می‌دهد.

---

## ۵) لایه‌های حفاظتی و سیاست اعتماد (بخش ۴۲)

* `ProtectionLevelGate` دوآرگومانی، `SandboxEmulationEnabled`،
  `EdrSelfDefense.MemorySensorEnabled` و `MemorySnapshot` (سقف ۲MiB).
* کارت «لایه‌های حفاظتی پیشرفته» در `MainWindow.xaml` وضعیت را نشان می‌دهد.
* **سیاست `Untrusted`/`Confidence`**: امضای بدون اعتماد با اطمینان کمتر از ۵۰ یک
  پله تنزل می‌یابد (`UntrustedConfidencePolicyTests`).

---

## ۶) بسته‌های انتشار و بررسی

```
Manticore-2.33.0-win64.msi        6.5 MB  (داخل ریلیز 68 MB)
Manticore-2.33.0-win64.zip        7.1 MB
Manticore-Setup-2.33.0-win64.zip 78.8 MB
```

بررسی‌ها:

* `tools/check-setup-package.ps1` → `PACKAGE OK` (app version 2.33.0، setup
  version 2.33.0، installed cli runs/selftest ok).
* استخراج MSI با `msiexec /a` → `rc 0`، `Manticore.exe` نسخهٔ 2.33.0،
  `manticore --version` → «engine 2.33.0».
* `manticore selftest` در پوشهٔ استخراج‌شده: `[ok] all self-test checks passed`.
* `manticore compact-db <data>`: ۳۸۱ امضا ۱۴۸٬۶۸۷ → ۲۵٬۹۰۵ بایت (۸۳٪).
* `manticore scan Manticore.exe`: بدون تهدید.

ریلیز: [`v2.33.0`](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/tag/v2.33.0)
با چهار دارایی (MSI، پرتابل، نصاب WPF و نسخهٔ `v`-دار از گردش‌کار Release).

---

## ۷) جمع‌بندی

۵۹۲ تست سبز در CI، بیلد Release بدون خطا، پایگاه امضا و اینتل تهدید با فرمت‌های
فشردهٔ `.mcd`/`MCI1`، بسته‌های نصب ساخته و بررسی‌شده و ریلیز `v2.33.0` منتشر شد.
امضای کد (Authenticode) انجام نشد چون گواهی Code Signing و سکرت‌های
`SIGNING_CERT_PFX`/`SIGNING_CERT_PASSWORD` تنظیم نشده‌اند.
