# ارزیابی فنی Manticore — نسخه ۲.۳۷٫۰

**بستن محدودیت‌های شناخته‌شده: رمزگشایی RunLength در PDF، پین ناشر به‌روزرسانی، اتصال امضای انتشار و دروازهٔ لایه‌های ویندوزی**
دسامبر ۲۰۲۶ · نسخه ۲.۳۷٫۰ · سه جاب CI سبز (`build-test`، `windows-test`، `windows-layers`)

---

## ۱) خلاصه اجرایی

نسخهٔ ۲.۳۷٫۰ آخرین موارد کدمحورِ بخش «Known limits» در README را می‌بندد و موارد
محیطی را مستند می‌کند. این نسخه فیلتر RunLengthDecode را به رمزگشای streamهای PDF
اضافه می‌کند، ناشر بستهٔ به‌روزرسانی را به‌صورت پیش‌فرض پین می‌کند، امضای
Authenticode را به گردش‌کار انتشار متصل می‌کند، مینی‌فیلتر هسته را روی رانر ویندوزی
می‌سازد و جاب `windows-layers` را به دروازه‌ای واقعی روی
`manticore probe --json` تبدیل می‌کند.

| شاخص | مقدار |
|---|---|
| نسخه | 2.37.0 |
| جاب‌های CI | `build-test` · `windows-test` · `windows-layers` — هر سه سبز |
| فیلترهای رمزگشایی‌شدهٔ PDF | FlateDecode · ASCIIHexDecode · ASCII85Decode · LZWDecode · RunLengthDecode |
| ناشر پین‌شدهٔ به‌روزرسانی | `ProductUpdateInstaller.DefaultSignerSubject` (`Manticore`) |
| تگ و ریلیز | `v2.37.0` |

---

## ۲) تغییرهای نسخه

### بازرسی اسناد PDF

* **RunLengthDecode** (`/RunLengthDecode`، `/RL`): دیکودر `TryDecodeRunLength`
  حالا قالب RunLength در PDF را رمزگشایی می‌کند — بایت طول `n` در ۱۲۸ پایان
  stream است، در `n < 128` به‌اندازهٔ `n + 1` بایت خام کپی می‌شود و در `n > 128`
  یک بایت `257 − n` بار تکرار می‌شود. خروجی با همان سقف هر stream محدود است، پس
  یک RunLength bomb نمی‌تواند حافظه را پر کند. streamهای این‌شکلی پیش‌تر فقط
  به‌صورت بایت خام به تحلیل می‌رسیدند و `/JavaScript` یا `/OpenAction` داخلشان
  دیده نمی‌شد.
* **PDF رمزدار**: سندی که با رمز خالی باز می‌شود (Standard security handler:
  RC4، AES-128 `/AESV2`، AES-256 `/AESV3` V5/R6) رمزگشایی و اسکن می‌شود؛ سند با
  رمز واقعی به‌صورت `Info.PDF.Encrypted` (نه پاک) گزارش می‌شود. stream‌ها با
  *آخرین* سرآیند شیء پیش از stream پیدا می‌شوند و `/Length` فقط از دیکشنری همان
  شیء خوانده می‌شود.

### به‌روزرسانی باینری و امضای کد

* **پین ناشر به‌صورت پیش‌فرض**: `ProductUpdateInstaller.ExpectedSignerSubject`
  حالا به‌جای `null` مقدار `DefaultSignerSubject` (`Manticore`) را دارد. پیش از
  این تغییر، پین ناشر فقط وقتی اعمال می‌شد که `MANTICORE_SIGNER_SUBJECT` ست شده
  باشد، پس هر گواهی معتبر — از جمله گواهی شخص ثالث — پذیرفته می‌شد. دو تست این
  پیش‌فرض را پوشش می‌دهند
  (`Install_RejectsPayloadWhoseSignerIsNotThePinnedPublisherByDefault` و
  `Install_AcceptsPayloadSignedByDefaultPinnedPublisher`).
* **ترتیب امضای Authenticode**: `release.yml` فایل‌های EXE/DLL را *پیش از* ساخت
  zip/MSI/بستهٔ نصب امضا می‌کند (و MSI را هم امضا می‌کند)، مشروط به
  `SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD`.
* **راه‌اندازی مجدد پس از نصب**: `MainWindow.Updates.cs` برنامه را پس از نصب
  موفق دوباره اجرا می‌کند؛ آرگومان‌ها با `ProcessStartInfo.ArgumentList`
  ساخته می‌شوند.

### لایه‌های ویندوزی و درایور هسته

* **دروازهٔ `windows-layers`**: این جاب `manticore probe --json` را روی ویندوز
  واقعی اجرا می‌کند و اگر `amsi`، `tls` یا `firewall` وضعیت `ok` نداشته باشد
  بیلد را می‌شکند. لایه‌هایی که کنسول ادمین یا درایور امضاشده می‌خواهند (`etw`،
  `wfp`، `minifilter`، `rawsocket`، `windivert`) در آرتیفکت `probe-evidence`
  ضبط می‌شوند و گیت بیلد نیستند.
* **ساخت مینی‌فیلتر**: `native/minifilter/ManticoreMinifilter.vcxproj` و
  `.github/workflows/driver.yml` درایور را روی رانر ویندوزی می‌سازند. امضای
  `.sys` گواهی EV و Microsoft Attestation Signing می‌خواهد (`docs/code-signing.md`)
  و هیچ بسته‌ای درایور امضانشده را نصب نمی‌کند.

---

## ۳) محدودیت‌های شناخته‌شده پس از این نسخه

| مورد | وضعیت |
|---|---|
| مینی‌فیلتر هسته | سورس + پروژهٔ WDK + بیلد CI؛ امضا گواهی EV می‌خواهد — محیطی |
| لایه‌های ویندوزی | دروازهٔ `windows-layers` برای AMSI/TLS/Firewall؛ ETW/WFP/minifilter نیازمند ارتقا یا درایور امضاشده |
| امضای Authenticode | در `release.yml` سیم‌کشی شده؛ نیازمند رازهای `SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD` |
| پایگاه امضا | ۱۰٬۵۳۶ ورودی (v2.21.13)، مانیفست امضاشده؛ فیدها در پایگاه `+feeds` بدون امضا ادغام می‌شوند |
| طبقه‌بند ML | رگرسیون لجستیک روی ۱۲ ویژگی PE، ۶۰۰ نمونه، دقت 0.9917؛ مدل کوچک |
| فیدهای کلیددار | ۵ فید تا ست‌شدن `MANTICORE_ABUSECH_AUTH_KEY` / `MANTICORE_OTX_API_KEY` رد می‌شوند |
| فیلترهای PDF | FlateDecode، ASCIIHexDecode، ASCII85Decode، LZWDecode، RunLengthDecode رمزگشایی می‌شوند؛ CCITTFax/DCT/JBIG2/JPX دادهٔ تصویری‌اند |

---

## ۴) راستی‌آزمایی

* `build-test` — ساخت با `-warnaserror` و اجرای `Manticore.Tests` روی لینوکس.
* `windows-test` — ساخت و اجرای پروژه‌های تست ویندوزی روی `windows-latest`.
* `windows-layers` — اجرای `manticore probe --json` و بررسی `ok` بودن `amsi`،
  `tls`، `firewall`.
* رمزگشایی PDF: `PdfRtfDocumentTests` شامل Flate، ASCIIHex، ASCII85، زنجیرهٔ
  فیلترها، LZW (`Pdf_LzwEncodedStreamWithJavaScript_IsDecoded`)، RunLength
  (`Pdf_RunLengthEncodedStreamWithJavaScript_IsDecoded`) و اسناد رمزدار
  (RC4، AES-128، AES-256، کلید کاربر اشتباه).

---

## ۵) تگ و ریلیز

`v2.37.0` روی `main` — `Manticore-2.37.0-win64.msi`،
`Manticore-v2.37.0-win64.zip`، `Manticore-Setup-2.37.0-win64.zip`.
