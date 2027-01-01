# سیاست امنیتی / Security policy

این فایل در ریشهٔ مخزن است تا GitHub بتواند آن را در زبانهٔ **Security →
Report a vulnerability** و در صفحهٔ مخزن نمایش دهد. نسخهٔ کامل‌تر و فارسی‌تر
سیاست در [`docs/SECURITY.md`](docs/SECURITY.md) است.

## گزارش آسیب‌پذیری

هرگز در Issue عمومی گزارش ندهید. از یکی از این دو مسیر استفاده کنید:

1. **GitHub Security Advisories** —
   [Report a vulnerability](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/security/advisories/new)
   (خصوصی، فقط بین شما و نگه‌دارنده).
2. **ایمیل:** `security@manticore.security` — با موضوع
   `Manticore security report — <short title>`.

در گزارش بنویسید: نسخهٔ آسیب‌دیده (`manticore --version`)، مؤلفه (موتور، CLI،
نصب‌کننده، به‌روزرسان، فایروال، مینی‌فیلتر)، مراحل بازتولید و پیامد.

| مرحله | هدف |
|---|---|
| دریافت و تأیید | ۲۴ ساعت کاری |
| ارزیابی و پاسخ اولیه | ۷۲ ساعت |
| رفع یا کاهش اثر | بسته به شدت؛ برای شدت بالا ۳۰ روز |

اگر رفع در دسترس باشد، پیش از انتشار عمومی هماهنگ می‌کنیم و نام شما را (اگر
بخواهید) در یادداشت انتشار می‌آوریم.

## نسخه‌های پشتیبانی‌شده

| نسخه | پشتیبانی |
|---|---|
| 2.37.x | ✅ رفع‌های امنیتی |
| ≤ 2.36.x | ⛔ به نسخهٔ جاری ارتقا دهید |

## دامنهٔ اعتماد (خلاصه)

- پایگاه امضا با `manifest.json` امضاشده با ECDSA P-256 و کلیدهای pin‌شده در
  باینری بررسی می‌شود (`SignatureUpdateService.PinnedKeys`).
- هش مدل ML (`ml_model_sha256`) در مانیفست بررسی می‌شود
  (`MlModel.ResolveVerifiedModelFile`) و مدل دست‌کاری‌شده بارگذاری نمی‌شود.
- `settings.json` پاکت HMAC-SHA256 دارد؛ ناسازگاری به پیش‌فرض امن برمی‌گردد.
- بستهٔ نصب پیش از استخراج، `SHA256SUMS.txt` را بررسی می‌کند
  (`InstallerEngine.VerifyPayloadIntegrity`).
- **خارج از دامنه:** مدیر محلیِ ویندوز که به پوشهٔ نصب دسترسی نوشتن دارد، دیباگر
  پروسه، و حمله‌های سخت‌افزاری/فریمور.

جزئیات کامل در [`docs/SECURITY.md`](docs/SECURITY.md).
