# چک‌لیست انتشار Manticore Security Suite

هر بار که نسخه‌ای منتشر می‌شود، این چک‌لیست به‌ترتیب اجرا می‌شود. هدف: هیچ بسته‌ای
بدون امضا، بدون تست و بدون شواهد منتشر نشود.

نسخهٔ جاری: **2.37.3** · پلتفرم: Windows x64 · .NET 8

---

## 0) پیش‌نیازها (یک‌بار)

- [ ] .NET 8 SDK روی ماشین ساخت (`dotnet --version` = 8.x)
- [ ] Windows SDK یا Build Tools (برای `signtool.exe`)
- [ ] گواهی Code Signing:
  - [ ] گواهی تجاری EV/OV به‌صورت PFX + رمز (فقط روی ماشین امضا / CI secret)
  - [ ] یا گواهی آزمایشی برای تست داخلی (مسیر `docs/code-signing.md`)
- [ ] WiX Toolset 3.14 در `tools/wix` (فقط اگر MSI می‌سازید)
- [ ] کلید خصوصی امضای مانیفست (`manticore-release.pem`) در جای امن، بیرون از مخزن

---

## 1) آماده‌سازی کد

- [ ] نسخه در `Directory.Build.props` به‌روز است (`<Version>2.37.3</Version>`)
- [ ] `CHANGELOG.md` / یادداشت انتشار نوشته شده
- [ ] همهٔ تغییرات commit شده و شاخه پاک است
- [ ] هیچ کلید خصوصی/رمز/توکن در مخزن یا لاگ نیست (`grep -ri "PRIVATE KEY" .`)

## 2) بیلد و تست

```bash
dotnet build Manticore.sln -c Release
dotnet test tests/Manticore.Tests/Manticore.Tests.csproj -c Release
dotnet test tests/Manticore.App.Tests/Manticore.App.Tests.csproj -c Release
dotnet test tests/Manticore.Setup.Tests/Manticore.Setup.Tests.csproj -c Release
```

- [ ] بیلد با ۰ هشدار و ۰ خطا
- [ ] همهٔ تست‌ها سبز (`Manticore.Tests` + `Manticore.App.Tests` + `Manticore.Setup.Tests`؛ شمارش دقیق از خروجی `dotnet test` در CI)
- [ ] `dotnet format --verify-no-changes` (اگر در CI فعال است)

## 3) ساخت بستهٔ پرتابل و بستهٔ نصب

```bash
# بستهٔ پرتابل (win-x64) + بستهٔ نصب: publish.sh هر دو را می‌سازد
./publish.sh
```

خروجی‌ها:
- `dist/Manticore-2.37.3-win64/` — برنامهٔ WPF (`Manticore.exe`) + `cli/` + `data/`
- `dist/Manticore-Setup-2.37.3-win64/` — بستهٔ نصب کامل (نصاب WPF + payload) و `.zip`
  - `ManticoreSetup.exe` — نصاب (self-contained؛ پوشهٔ نصب و گزینه‌ها را می‌پرسد)
  - `payload/` — همان درخت برنامه که در پوشهٔ نصب کپی می‌شود (`Manticore.exe`, `*.dll`, `cli/`, `data/`)
  - `README.txt` — راهنمای نصب/حذف

ساخت دستی بستهٔ نصب (اگر `publish.sh` در دسترس نیست):

```bash
dotnet publish src/Manticore.Setup/Manticore.Setup.csproj -c Release -r win-x64 --self-contained true -o "$TEMP/setuppub"
python installer/make-setup-package.py dist/Manticore-win64 "$TEMP/setuppub" dist/Manticore-Setup-2.37.3-win64 2.37.3
```

- [ ] `dist/Manticore-2.37.3-win64/Manticore.exe` وجود دارد
- [ ] `dist/Manticore-2.37.3-win64/cli/manticore.exe` وجود دارد
- [ ] `dist/Manticore-2.37.3-win64/data/manifest.json` و `signatures.json` و `keys/` هستند
- [ ] `dist/Manticore-2.37.3-win64/cli/data/` هم داده را دارد (تا CLI نصب‌شده بدون پوشهٔ `data` بالاتر کار کند)
- [ ] `dist/Manticore-Setup-2.37.3-win64/ManticoreSetup.exe` و `payload/` و `README.txt` وجود دارند
- [ ] `data/threat-intel.json` (فید KEV/CISA) در `payload/data/` و `payload/cli/data/` هست
- [ ] حجم بستهٔ نصب معقول است (اندازه‌گیری ۲.۳۳.۰: ۵۴۷ مگابایت / ۱۱۵۱ فایل؛ payload ۳۷۶ مگابایت / ۶۸۴ فایل)

## 4) اعتبارسنجی زنده

```bash
./dist/Manticore-win64/cli/manticore.exe selftest
./dist/Manticore-win64/cli/manticore.exe check-manifest
./dist/Manticore-win64/cli/manticore.exe probe --json
./dist/Manticore-win64/cli/manticore.exe scan <eicar-file> --action LogOnly
```

- [ ] `selftest`: `all self-test checks passed`
- [ ] `check-manifest`: `manifest and database are consistent`
- [ ] `probe`: همهٔ بررسی‌ها `ok` (برای ETW/WFP/minifilter باید کنسول **Administrator** باشد)
- [ ] خروجی `manticore probe --json` با `admin: true` ذخیره شده (`artifacts/probe-evidence.json`؛ در CI جاب `windows-layers` آن را به‌عنوان آرتیفکت `probe-evidence` آپلود می‌کند)
- [ ] اسکن EICAR تهدید را تشخیص می‌دهد
- [ ] اجرای `Manticore.exe` پنجره و آیکون ترِی را بالا می‌آورد (لاگ `startup complete`)

## 5) امضای Authenticode

```powershell
# همهٔ exe/dll/msi/sys زیر بسته امضا و تأیید می‌شوند
powershell -NoProfile -ExecutionPolicy Bypass -File tools/sign-release.ps1 `
    -Path dist\Manticore-win64 `
    -Pfx C:\keys\manticore.pfx
# (رمز PFX یک بار پرسیده می‌شود و در لاگ نوشته نمی‌شود)
# برای CI: -PfxPassword (ConvertTo-SecureString $env:PFX_PASSWORD -AsPlainText -Force)
# یا با گواهی نصب‌شده در مخزن: -CertificateThumbprint <thumb>
# آزمایش بدون امضا: -WhatIfOnly
```

- [ ] خروجی: `SIGN OK` و `[ok] all N signature(s) verified.`
- [ ] `signtool verify /pa /v dist\Manticore-win64\Manticore.exe` موفق است
- [ ] `signtool verify /pa /v dist\Manticore-Setup-2.37.3-win64\ManticoreSetup.exe` موفق است
- [ ] `signtool verify /pa /v dist\Manticore-Setup-2.37.3-win64\payload\Manticore.exe` موفق است
- [ ] برای MSI: `signtool verify /pa /v dist\Manticore-2.37.3-win64.msi` موفق است
- [ ] درایور `.sys` (اگر ساخته شد) با گواهی EV + attestation مایکروسافت امضا شده است

## 6) امضای پایگاه امضا و مانیفست

```bash
manticore sign-manifest <private-key.pem> manticore-release-2027q1 data
manticore check-manifest data
```

> از ۲٫۳۷٫۲ مانیفست مخزن با کلید `manticore-release-2027q1` امضا شده است؛ کلید
> `manticore-release-local` بازنشسته است ولی برای تأیید بسته‌های قدیمی در
> `PinnedKeys` می‌ماند. کلید خصوصی باید در گاوصندوق/HSM باشد و در CI همان
> `SIGNING_KEY_PEM` است.
>
> `sign-manifest` از این نسخه `manifest_version: 3` می‌نویسد: payload امضا علاوه بر
> نسخه/هش پایگاه/تاریخ/تعداد ورودی، **هش مدل ML (`ml_model_sha256`) را هم** پوشش
> می‌دهد. مانیفست‌های v2 قدیمی هنوز پذیرفته می‌شوند.

- [ ] `check-manifest` هر چهار بررسی (هش، تعداد، نسخه، امضا) را `ok` می‌دهد
      — از `manifest_version` 3 یک بررسی پنجم (`ml model hash`) هم چاپ می‌شود و باید `ok` باشد
- [ ] `manifest.json` امضاشده در بسته و در مسیر به‌روزرسانی منتشر شده است
- [ ] مجوزهای در گردش با کلید فروشندهٔ فعلی (`manticore-license-2027q1`) دوباره صادر شده‌اند
      (کلید قدیمی `manticore-release-local` بازنشسته است)
- [ ] کلید عمومی متناظر در `SignatureUpdateService.PinnedKeys` هست

## 7) بررسی بستهٔ نصب

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\check-setup-package.ps1 -Package dist\Manticore-Setup-2.37.3-win64
```

این اسکریپت وجود `ManticoreSetup.exe`، `payload/Manticore.exe`، `payload/data/signatures.json`،
`payload/cli/manticore.exe` و `README.txt` را می‌سنجد، نسخهٔ `Manticore.exe` را با نسخهٔ انتشار
مقایسه می‌کند و **در پوشهٔ موقت** یک نصب واقعی می‌سازد: فایل‌های اصلی + `cli/` + `data/` را کپی
می‌کند و `manticore.exe selftest` را اجرا می‌کند (بدون کپی کل payload تا فضای دیسک کم نشود؛ اگر
`coreclr.dll` در `cli/` نبود، کل `cli/` را کپی می‌کند).

- [ ] `PACKAGE OK` (همهٔ بررسی‌ها `[ok]` و در پایان `PACKAGE OK`)
- [ ] `installed cli selftest` موفق است
- [ ] نسخهٔ `Manticore.exe` با نسخهٔ انتشار یکی است
- [ ] `setup version` چاپ‌شده با نسخهٔ انتشار یکی است
- [ ] شمار `payload files` گزارش‌شده با بستهٔ ساخته‌شده هم‌خوان است
- [ ] اگر فضای دیسک کم است، پیش از این بررسی `src/*/bin`, `tests/*/bin`, `tests/*/obj` و پوشه‌های
      publish موقت پاک می‌شوند (بستهٔ نصب به‌تنهایی ۵۴۷ مگابایت است؛ نسخهٔ قبل از سبک‌سازی
      اعتبارسنج، کپی کل payload را می‌خواست و با «not enough space» شکست می‌خورد)

### نصب واقعی روی ماشین آزمایشی

```powershell
.\dist\Manticore-Setup-2.37.3-win64\ManticoreSetup.exe
# حذف از خط فرمان:
.\dist\Manticore-Setup-2.37.3-win64\ManticoreSetup.exe --uninstall "C:\Program Files\Manticore"
```

- [ ] نصاب پوشهٔ نصب را می‌پرسد و نصب را کامل می‌کند
- [ ] برنامه در «Programs and Features» با نام «Manticore Security Suite» ثبت می‌شود
- [ ] حذف نصب از کنترل پنل یا `--uninstall` پوشه را پاک می‌کند
- [ ] `Manticore.exe` نصب‌شده بالا می‌آید و `cli\manticore.exe selftest` موفق است

## 8) انتشار

- [ ] فایل‌های امضاشده به‌عنوان release asset آپلود می‌شوند (نه داخل مخزن)
- [ ] `release.json` برای به‌روزرسانی باینری ساخته و **امضا** شده است (در `release.yml` خودکار: `manticore sign-release <key.pem> <key-id> <version> <url> <zip> --out release.json`):
  ```json
  { "version": "2.37.3", "published_at": "...", "url": "https://.../Manticore-2.37.3-win64.zip",
    "sha256": "...", "notes": "...", "min_version": "2.37.2",
    "signing_key_id": "manticore-release-2027q1", "signature": "..." }
  ```
  (امضا روی `ProductUpdateService.CanonicalPayload`: نسخه، تاریخ ISO، url، sha256، notes، min_version با `\n`)
- [ ] یادداشت انتشار با فهرست تغییرات و هش SHA-256 هر فایل نوشته شده
- [ ] صفحهٔ `landing/index.html` (نسخه/قیمت) به‌روز است
- [ ] `docs/COMMERCIAL-ROADMAP-FA.md` موارد انجام‌شده تیک خورده‌اند
- [ ] برچسب نسخه (tag) در مخزن زده شده است

## 9) پس از انتشار (بازگشت‌پذیری)

- [ ] نسخهٔ قبلی بسته و `release.json` قبلی نگه‌داری می‌شود (برای rollback)
- [ ] `ProductUpdateInstaller` پشتیبان `install.backup-<timestamp>` می‌سازد؛ در صورت خطا خودکار بازمی‌گردد
- [ ] مسیر بازگشت دستی: `ProductUpdateInstaller.RollbackToBackup()` آخرین `install.backup-*` را
      روی پوشهٔ نصب برمی‌گرداند (پشتیبان‌ها حذف نمی‌شوند)؛ معادل خط فرمان آن، جایگزینی پوشهٔ نصب
      با پشتیبان است
- [ ] برای نصب‌های Setup: بستهٔ نسخهٔ قبلی (`Manticore-Setup-<prev>-win64`) و `README.txt` آن نگه‌داری می‌شود
- [ ] گزارش مشکل: کانال پشتیبانی قرارداد + `docs/SECURITY.md` (سیاست افشای آسیب‌پذیری، بخش‌های ۱ و ۸)

---

## خط لولهٔ شبانه (GitHub Actions)

- فایل: `.github/workflows/nightly-feed.yml` · اجرا: هر شب `17 2 * * *` UTC یا دستی (workflow_dispatch با گزینهٔ `merge_feeds`)
- رازهای لازم: `SIGNING_KEY_PEM` (PEM کلید ECDSA که کلید عمومی‌اش در `SignatureUpdateService.PinnedKeys` تثبیت است)، اختیاری `vars.SIGNING_KEY_ID`، اختیاری `MANTICORE_ABUSECH_AUTH_KEY` برای فیدهای abuse.ch، اختیاری `MANTICORE_OTX_API_KEY` برای `otx-pulses`.
- فیدهای کلیددار: `manticore feed-ids --keyed` همهٔ آن‌ها را می‌دهد (`threatfox-export`، `feodo-tracker`، `sslbl-ip`، `otx-pulses`) و `--keyed-ready` فقط آن‌هایی را که رازشان در محیط هست. گام «Run authenticated feeds» همین فهرست را می‌دواند و اگر هیچ رازی نباشد بی‌صدا رد می‌شود.
- گام‌ها: بیلد CLI → `manticore feed-ids --public` → `manticore update --feeds-only --merge-feeds --feed <id>...` → فیدهای کلیددار (اختیاری) → **فید YARA** (`tools/yara-feed-import.py` + `tools/yara-validate`: دانلود از Yara-Rules/rules و elastic/protections-artifacts، اعتبارسنجی دسته‌ای با `YaraRule.Parse`، فیلتر قواعد کم‌اختصاص PEiD/ماجیک‌بایتی/برچسب عمومی) → `sign-manifest` → `check-manifest` + `selftest` → commit خودکار (`data/signatures.json`, `data/manifest.json`, `data/keys/`).
- اگر `SIGNING_KEY_PEM` تنظیم نباشد، مرحلهٔ امضا رد می‌شود و مانیفست قبلی دست‌نخورده می‌ماند؛ اجرای بعدی CI ممکن است به‌خاطر ناسازگاری پایگاه/مانیفست قرمز شود، پس راز امضا را حتماً تنظیم کنید.

## خلاصهٔ وضعیت فعلی (۲.۳۴.۰)

| مرحله | وضعیت |
|---|---|
| بیلد و تست | ✅ بیلد بدون خطا؛ اجرای تست‌ها در CI |
| بستهٔ پرتابل | ✅ `dist/Manticore-2.37.3-win64` + `.zip` (۵٫۲ MB) |
| بستهٔ نصب Setup (نصاب WPF + payload) | ✅ `dist/Manticore-Setup-2.37.3-win64` |
| اعتبارسنجی بستهٔ نصب | ✅ `PACKAGE OK` (بدون کپی کل payload) |
| اعتبارسنجی زنده (selftest/check-manifest/EICAR) | ✅ |
| `probe` با Administrator | ⚠️ نیازمند کنسول مدیر |
| امضای Authenticode | ⛔ نیازمند گواهی (اسکریپت آماده: `tools/sign-release.ps1`) |
| امضای مانیفست | ✅ `manticore-release-2027q1` (کلید بوت‌استرپ؛ پیش از GA به HSM منتقل شود) |
| MSI با WiX | ✅ `dist/Manticore-2.37.3-win64.msi` (۴٫۸ MB) |
| `release.json` امضاشده | ⛔ پس از امضا و آپلود |
