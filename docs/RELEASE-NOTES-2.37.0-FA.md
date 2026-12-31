# یادداشت انتشار — Manticore Security Suite 2.37.0

**تاریخ انتشار:** ۳۰ دسامبر ۲۰۲۶ · **برچسب:** `v2.37.0` · **تگ سبک روی `main`**

این یادداشت هش بسته‌ها را ندارد؛ هش SHA-256 هر بستهٔ منتشرشده در `release.json`
می‌آید و پیش از نصب بررسی می‌شود.

---

## ۱) فایل‌های انتشار

| فایل | توضیح |
|---|---|
| `Manticore-2.37.0-win64.msi` | نصب‌کنندهٔ WiX v3 |
| `Manticore-v2.37.0-win64.zip` | نسخهٔ پرتابل |
| `Manticore-Setup-2.37.0-win64.zip` | نصاب WPF |

> امضای Authenticode فقط وقتی انجام می‌شود که `SIGNING_CERT_PFX` و
> `SIGNING_CERT_PASSWORD` در مخزن تنظیم شده باشند.

---

## ۲) تغییرهای این نسخه

### رمزگشایی PDF
- فیلتر `RunLengthDecode` (و `/RL`) حالا رمزگشایی می‌شود: دیکودر
  `TryDecodeRunLength` با سقف خروجی کار می‌کند تا بستهٔ بادکننده نتواند حافظه را
  پر کند. پیش‌تر streamهای RunLength فقط بایت خام دیده می‌شدند و یافته‌هایی مثل
  `/JavaScript` داخلشان از دست می‌رفت.
- streamهای رمزدار با آخرین سرآیند شیء پیش از stream پیدا می‌شوند و `/Length` از
  دیکشنری همان شیء خوانده می‌شود؛ اگر رمزگشایی چیزی را عوض نکند، سند
  «رمزنگاری‌شده» گزارش می‌شود نه پاک.

### به‌روزرسانی و امضا
- ناشر بستهٔ به‌روزرسانی به‌صورت پیش‌فرض پین شده است
  (`ProductUpdateInstaller.DefaultSignerSubject` = «Manticore»)؛ بستهٔ امضاشده با
  گواهی شخص ثالث رد می‌شود، مگر `MANTICORE_SIGNER_SUBJECT` چیز دیگری بگوید.
- ترتیب امضای Authenticode در `release.yml` پیش از ساخت بسته‌هاست و MSI هم امضا
  می‌شود.
- برنامه پس از نصب موفق به‌روزرسانی خود را دوباره راه‌اندازی می‌کند.

### لایه‌های ویندوزی
- جاب `windows-layers` با `manticore probe --json` بررسی می‌کند که `amsi`، `tls` و
  `firewall` وضعیت `ok` دارند؛ لایه‌های نیازمند ادمین/درایور امضاشده فقط در
  آرتیفکت `probe-evidence` ثبت می‌شوند.

---

## ۳) راستی‌آزمایی

- `build-test` ✅ · `windows-test` ✅ · `windows-layers` ✅
- تست‌های تازه در `PdfRtfDocumentTests`:
  `Pdf_RunLengthEncodedStreamWithJavaScript_IsDecoded`، و در
  `ProductUpdateInstallerTests`:
  `Install_RejectsPayloadWhoseSignerIsNotThePinnedPublisherByDefault`،
  `Install_AcceptsPayloadSignedByDefaultPinnedPublisher`.

---

## ۴) محدودیت‌های باقی‌مانده

موارد محیطی (مینی‌فیلتر و امضای EV، لایه‌های نیازمند ادمین، فیدهای کلیددار،
گواهی امضای کد) در بخش «Known limits» در README و در
`docs/Manticore-Technical-Assessment-2.37.0-FA.md` مستند شده‌اند.
