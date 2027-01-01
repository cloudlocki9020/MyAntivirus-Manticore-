# یادداشت انتشار — Manticore Security Suite 2.37.2

**تاریخ انتشار:** ۱ ژانویهٔ ۲۰۲۷ · **برچسب:** `v2.37.2`

این یادداشت هش بسته‌ها را ندارد؛ هش SHA-256 هر بستهٔ منتشرشده در `release.json`
می‌آید و پیش از نصب بررسی می‌شود.

---

## ۱) فایل‌های انتشار

| فایل | توضیح |
|---|---|
| `Manticore-2.37.2-win64.msi` | نصب‌کنندهٔ WiX v3 |
| `Manticore-v2.37.2-win64.zip` | نسخهٔ پرتابل |
| `Manticore-Setup-2.37.2-win64.zip` | نصاب WPF |

---

## ۲) تغییرهای این نسخه

### بسته‌بندی (رفع مسدودکنندهٔ تجاری)
- **پوشهٔ داده دیگر از بسته جا نمی‌افتد.** گام تازهٔ «Stage data tree and
  SHA256SUMS.txt into the payload» در `release.yml` و `package.yml` (اسکریپت
  `installer/stage-payload.py`) پایگاه امضا، `manifest.json`، `keys/` و
  `ml-model.json` را در `payload/data` و `payload/cli/data` می‌ریزد. پیش‌تر
  فقط `publish.sh` این کار را می‌کرد و هیچ گردش‌کاری آن را صدا نمی‌زد، یعنی
  MSI و بستهٔ نصبیِ CI بدون پایگاه امضا منتشر می‌شدند.
- **`SHA256SUMS.txt` در بسته ساخته می‌شود.** نصب‌کننده بدون آن بررسی یکپارچگی
  payload را بی‌صدا رد می‌کرد (`integrity: no SHA256SUMS.txt in payload
  (skipped)`).
- **گام «Verify the setup package before upload»** در `package.yml` و
  `release.yml` اضافه شد که `tools/check-setup-package.ps1` را اجرا می‌کند؛
  پیش‌تر هیچ گردش‌کاری آن را صدا نمی‌زد.

### امضای Authenticode (سخت‌گیری)
- گام امضای باینری‌ها دیگر `continue-on-error: true` نیست. اگر
  `SIGNING_CERT_PFX` تنظیم نشده باشد و متغیر مخزن `SIGNING_REQUIRED` برابر
  `false` نباشد، انتشار با خطا متوقف می‌شود. خروجی `signtool` هم پس از امضا
  با `Get-AuthenticodeSignature` بررسی می‌شود (هم باینری‌ها، هم MSI).
- تا زمان خرید گواهی، برای انتشار موقت بدون امضا می‌توان
  `SIGNING_REQUIRED=false` را در Settings مخزن ست کرد.

### مستندات
- `docs/SECURITY.md` نسخهٔ جاری را **2.37.2** اعلام می‌کند (پیش‌تر 2.33.0 بود)
  و جدول نسخه‌های پشتیبانی‌شده به 2.37.x به‌روز شد.
- `docs/RELEASE-CHECKLIST-FA.md` از 2.34.0 به 2.37.2 هم‌تراز شد و شمار تست‌ها
  به‌جای عدد ثابت ۷۳۴ به خروجی CI ارجاع می‌دهد.
- یادداشت‌های انتشار 2.37.1 و 2.37.2 اضافه شدند (چک‌لیست آن‌ها را الزامی
  می‌کند).

---

## ۳) شناخته‌شده‌ها

- `manifest.json` همراه مخزن فیلد `ml_model_sha256` ندارد و `manifest` فعلی با
  پایگاه امضا هم‌خوان نیست؛ بازامضای آن کلید خصوصی انتشار لازم دارد.
- امضای Authenticode فقط وقتی انجام می‌شود که رازهای `SIGNING_CERT_PFX` و
  `SIGNING_CERT_PASSWORD` تنظیم شده باشند.
- درایور مینی‌فیلتر هنوز امضای Attestation ندارد و در هیچ بسته‌ای نصب نمی‌شود.
