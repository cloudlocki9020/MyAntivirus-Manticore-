# یادداشت انتشار — Manticore Security Suite 2.37.1

**تاریخ انتشار:** ۳۱ دسامبر ۲۰۲۶ · **برچسب:** `v2.37.1`

این یادداشت هش بسته‌ها را ندارد؛ هش SHA-256 هر بستهٔ منتشرشده در `release.json`
می‌آید و پیش از نصب بررسی می‌شود.

---

## ۱) فایل‌های انتشار

| فایل | توضیح |
|---|---|
| `Manticore-2.37.1-win64.msi` | نصب‌کنندهٔ WiX v3 |
| `Manticore-v2.37.1-win64.zip` | نسخهٔ پرتابل |
| `Manticore-Setup-2.37.1-win64.zip` | نصاب WPF |

---

## ۲) تغییرهای این نسخه

### هم‌ترازی نسخه‌ها
- `Directory.Build.props`، `installer/Manticore.wxs` و
  `tools/check-setup-package.ps1` هم‌تراز شدند تا `ProductVersion` بسته‌های
  ۲٫۳۷٫۱ واقعاً ۲٫۳۷٫۱ باشد.

### رفع خطا
- بررسی `entry_count` مانیفست با پایگاه امضا هم‌تراز شد تا به‌روزرسانی
  امضاشده روی نصب‌های موجود رد نشود.
- `check-manifest` پس از هر به‌روزرسانی داده اجرا می‌شود.

---

## ۳) شناخته‌شده‌ها

- `manifest.json` همراه مخزن فیلد `ml_model_sha256` ندارد؛ ابزار
  `manticore sign-manifest` آن را می‌نویسد ولی مانیفست فعلی پیش از این فیلد
  امضا شده است.
- امضای Authenticode فقط وقتی انجام می‌شود که رازهای `SIGNING_CERT_PFX` و
  `SIGNING_CERT_PASSWORD` تنظیم شده باشند.
