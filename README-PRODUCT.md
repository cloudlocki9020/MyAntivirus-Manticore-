# Manticore Security Suite

**مجموعهٔ امنیتی ویندوز** — محافظت لحظه‌ای، اسکن امضایی، فایروال هوشمند، و
پایش رفتار روی ویندوز ۱۰ و ۱۱ (x64).

نسخهٔ جاری: **2.37.3** · [یادداشت انتشار](docs/RELEASE-NOTES-2.37.3-FA.md) ·
[تاریخچه](CHANGELOG.md)

---

## چه می‌کند؟

| قابلیت | توضیح |
|---|---|
| **محافظت لحظه‌ای** | هر فایل نوشته‌شده پیش از اجرا اسکن می‌شود (موتور امضا + YARA + heuristic) |
| **اسکن امضایی** | پایگاه امضا با مانیفست امضاشده (ECDSA P-256) و کلیدهای pin‌شده در باینری |
| **فایروال هوشمند** | پایش اتصال‌ها با WFP و WinDivert، قواعد ورودی/خروجی برای هر برنامه |
| **پایش رفتار** | ETW، AMSI، تحلیل حافظهٔ پروسه‌ها (تزریق کد، heap spray، قلاب API) |
| **قرنطینه** | فایل مشکوک با رمزگشایی قابل بازگردانی قرنطینه می‌شود |
| **به‌روزرسانی امضا** | فیدهای CISA KEV، URLhaus، Feodo، threat-intel با بررسی امضا |
| **آسیب‌پذیری‌ها** | فهرست KEV با فیلتر باج‌افزاری و پوشش الگوی موتور |
| **بازرسی TLS** | (Pro) باز کردن HTTPS با گواهی محلی برای دیدن نشانی‌های مخرب |
| **پاسخ خودکار EDR** | (Pro) بستن پروسه/اتصال در واکنش به رخداد |
| **سیاست مرکزی** | (Enterprise) اعمال `central-policy.json` سازمان روی همهٔ دستگاه‌ها |

## سطح‌ها

| سطح | دستگاه (نشست) | قابلیت‌ها |
|---|---|---|
| **Community** | ۱ | محافظت پایه، اسکن، فایروال، به‌روزرسانی امضا — **رایگان** |
| **Pro** | تا ۵ | بازرسی TLS، پاسخ خودکار EDR، به‌روزرسانی اولویت‌دار، پشتیبانی ایمیلی |
| **Enterprise** | تا ۲۵۰ | همهٔ Pro + سیاست مرکزی، SSO، SLA ۲۴ ساعته |

قیمت‌ها در [صفحهٔ محصول](landing/index.html#pricing) آمده است. سطح مجوز خود را با
`manticore license` و قابلیت‌ها را با `manticore features` ببینید.

## نصب

1. بستهٔ `Manticore-Setup-<version>-win64.zip` را باز کنید.
2. `ManticoreSetup.exe` را اجرا کنید (مسیر و گزینه‌ها را انتخاب می‌کند).
3. برنامه با UAC اجرا می‌شود (نسخهٔ ۲٫۳۷٫۲ هنوز `requireAdministrator` است؛
   معماری سرویس در [سند طراحی](docs/ARCHITECTURE-SERVICE-FA.md) آمده).
4. برای مجوز Pro/Enterprise، فایل `license.json` را از «وارد کردن مجوز» بدهید.

### نصب بی‌صدا

```powershell
ManticoreSetup.exe /quiet
ManticoreSetup.exe --uninstall "C:\Program Files\Manticore"
```

### نسخهٔ پرتابل

`Manticore-v<version>-win64.zip` را باز کنید و `Manticore.exe` را اجرا کنید؛
پوشهٔ `data/` کنار آن باید بماند.

## مجوز و شرایط

- [شرایط استفاده (EULA)](EULA.md)
- [سیاست حریم خصوصی](PRIVACY.md)
- [توافق‌نامهٔ پردازش داده (DPA)](docs/DPA-FA.md)
- [سیاست امنیتی](SECURITY.md) — گزارش آسیب‌پذیری: `security@manticore.security`
- [سطح خدمات (SLA)](docs/SLA-FA.md)

## پشتیبانی

| موضوع | کانال |
|---|---|
| خرید، فاکتور، تمدید | `sales@manticore.security` |
| پشتیبانی فنی | `support@manticore.security` |
| گزارش آسیب‌پذیری | [GitHub Security Advisories](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/security/advisories/new) |
| خطا و درخواست قابلیت | [Issues](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/issues) |

## وضعیت شناخته‌شده (صادقانه)

- **مدل ML** روی مجموعهٔ نمونهٔ ساختگی آموزش دیده و دقت آن روی بدافزار واقعی
  اندازه‌گیری نشده است — ببینید
  [docs/ML-EVALUATION-FA.md](docs/ML-EVALUATION-FA.md).
- **امضای Authenticode** فقط وقتی انجام می‌شود که گواهی کد امضا تنظیم شده باشد.
- **درایور مینی‌فیلتر** هنوز امضای Attestation ندارد و در هیچ بسته‌ای نصب
  نمی‌شود.
- **`data/manifest.json`** همراه مخزن هنوز `ml_model_sha256` ندارد (بازامضایش
  کلید خصوصی انتشار لازم دارد).
- نصب با دسترسی مدیر انجام می‌شود؛ انتقال به سرویس SYSTEM در نقشه است
  ([docs/ARCHITECTURE-SERVICE-FA.md](docs/ARCHITECTURE-SERVICE-FA.md)).

## برای توسعه‌دهندگان

- [تاریخچهٔ کامل و جزئیات فنی](README.md) (۷۸۲ خط، مستند مهندسی)
- [چک‌لیست انتشار](docs/RELEASE-CHECKLIST-FA.md)
- [سیاست امنیتی کامل](docs/SECURITY.md) — از جمله [چرخش کلید](docs/SECURITY.md#8-key-rotation)
- [نقشهٔ راه تجاری](docs/COMMERCIAL-ROADMAP-FA.md)
- [چک‌لیست پایلوت](docs/PILOT-CHECKLIST-FA.md)

## مجوز کد

کد این مخزن با مجوز MIT ارائه می‌شود (`LICENSE`)؛ اجزای شخص ثالث (از جمله
WinDivert) مجوز خودشان را دارند که در بستهٔ نصب همراه است
(`WinDivert-LICENSE.txt`).
