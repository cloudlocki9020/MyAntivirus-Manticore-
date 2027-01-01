# ارزیابی فنی Manticore — نسخه ۲.۳۷٫۲

**ساخت واقعی درایور مینی‌فیلتر در CI، هم‌ترازی نسخه‌ها و رفع نواقص مستندات**
دسامبر ۲۰۲۶ · نسخه ۲.۳۷٫۲ · چهار جاب سبز (`CI`، `Driver (WDK build)`، `Package (MSI)`، `Release`)

---

## ۱) خلاصه اجرایی

نسخهٔ ۲.۳۷.۲ دو کار را تمام می‌کند: جاب `Driver (WDK build)` را که از ۲٫۳۶٫۰ قرمز
بود به بیلد واقعی `.sys` می‌رساند، و نسخهٔ اعلام‌شده در اسمبلی/نصب‌کننده/چک‌لیست را
که روی ۲٫۳۷٫۰ عقب مانده بود هم‌تراز می‌کند. هیچ تغییر رفتاری در موتور تشخیص یا
لایه‌های امنیتی رخ نداده است.

| شاخص | مقدار |
|---|---|
| نسخه | 2.37.2 |
| جاب‌های CI | `CI` · `Driver (WDK build)` · `Package (MSI)` · `Release` — همه سبز |
| آرتیفکت درایور | `minifilter-driver` (`.sys` + `.inf`) |
| تگ و ریلیز | `v2.37.2` با چهار دارایی |

---

## ۲) تغییرهای نسخه

### ساخت درایور مینی‌فیلتر (`.sys`)

زنجیرهٔ خطاهایی که جاب `Driver (WDK build)` را قرمز نگه می‌داشت، یکی‌یکی بسته شد:

* **کشف msbuild**: رانر `windows-latest` دیگر VS 2022 ندارد (VS 18)؛ کشف با
  `vswhere -latest -products * -requires Microsoft.Component.MSBuild` و سپس
  مسیرهای شناخته‌شدهٔ VS 2022 / 2026 / 17.0 و در نهایت `Get-Command msbuild.exe`.
* **نسخهٔ WDK**: `WindowsTargetPlatformVersion` دقیق (`10.0.26100.0`) پاس داده
  می‌شود و وجود `km\fltKernel.h` پس از نصب WDK بررسی می‌شود.
* **تسک DriverKit**: WDK نسخهٔ ۱۷٫۰ تسک دارد و targets نسخهٔ ۱۸٫۰ می‌خواست
  (`MSB4062`)؛ `DriverKitTaskVersion=17.0` پاس می‌شود و dll نسخهٔ ۱۷٫۰ برای همان
  رانر با نام ۱۸٫۰ کپی می‌شود.
* **کد درایور**: `PMANTICORE_MESSAGE` تعریف شد، امضای `ManticoreUnload` به
  `NTSTATUS(FLT_FILTER_UNLOAD_FLAGS)` اصلاح شد و پارامتر timeout نامعتبر از
  `ZwReadFile` حذف شد (با `/WX` خطا می‌شدند).
* **لینک `FltMgr.lib`**: `AdditionalDependencies`/`AdditionalLibraryDirectories`
  در targets درایور اعمال نمی‌شدند (`LNK2019` × ۱۳)؛ کتابخانه از گروه‌های
  `Library`/`LinkLibraryDependencies` با مسیر کامل
  `Windows Kits\10\Lib\10.0.26100.0\km\x64\FltMgr.lib` لینک می‌شود.
* **امضا**: `EnableSigntask=false` و `SignMode=Off` چون امضای EV/Attestation در
  CI نیست (`SIGNTASK: No file digest algorithm specified`).

جاب اکنون سبز است و `.sys`/`.inf` را به‌عنوان آرتیفکت `minifilter-driver` نگه
می‌دارد؛ درایور امضانشده در هیچ بسته‌ای نصب نمی‌شود.

### هم‌ترازی نسخه‌ها و مستندات

* **نسخهٔ اسمبلی و بسته‌ها**: `Directory.Build.props`، `installer/Manticore.wxs` و
  `tools/check-setup-package.ps1` روی ۲٫۳۷٫۰ مانده بودند؛ بسته‌های ساخته‌شده با تگ
  `v2.37.1` نامشان ۲٫۳۷٫۱ بود ولی `ProductVersion` داخلشان ۲٫۳۷٫۰. هر چهار جا
  (به‌همراه `docs/RELEASE-CHECKLIST-FA.md`) به ۲٫۳۷٫۲ هم‌تراز شد.
* **ارجاع‌های README**: سند ۲٫۳۷٫۰ دیگر «current» معرفی نمی‌شود.
* **یادداشت مانیفست**: `manifest.json` همراه مخزن فیلد `ml_model_sha256` ندارد؛
  ابزار `manticore sign-manifest` آن را می‌نویسد ولی مانیفست فعلی پیش از این فیلد
  امضا شده و بازامضایش کلید خصوصی انتشار لازم دارد. این نکته در `CHANGELOG` ثبت شد.
  **به‌روزرسانی ۲۰۲۷-۰۱-۰۱:** مانیفست با کلید `manticore-release-2027q1` در
  `manifest_version` ۳ بازامضا شد؛ `ml_model_sha256` اکنون هم هست و هم زیر امضاست
  (`CanonicalPayload` آن را به‌عنوان فیلد پنجم گرفت).

---

## ۳) محدودیت‌های شناخته‌شده پس از این نسخه

| مورد | وضعیت |
|---|---|
| مینی‌فیلتر هسته | در CI ساخته می‌شود؛ امضا گواهی EV + Attestation می‌خواهد — محیطی |
| لایه‌های ویندوزی | دروازهٔ `windows-layers` برای AMSI/TLS/Firewall؛ ETW/WFP/minifilter نیازمند ارتقا یا درایور امضاشده |
| امضای Authenticode | در `release.yml` سیم‌کشی شده؛ نیازمند رازهای `SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD` |
| پایگاه امضا | ۱۰٬۵۳۶ ورودی (v2.21.13)، مانیفست امضاشده؛ فیدها در پایگاه `+feeds` بدون امضا ادغام می‌شوند — **به‌روزرسانی ۲۰۲۷-۰۱-۰۱: ۱۰٬۵۴۶ ورودی (v2.21.14) و بازامضا با `manticore-release-2027q1`** |
| طبقه‌بند ML | رگرسیون لجستیک روی ۱۲ ویژگی PE، ۶۰۰ نمونه، دقت 0.9917؛ مدل کوچک |
| فیدهای کلیددار | ۵ فید تا ست‌شدن `MANTICORE_ABUSECH_AUTH_KEY` / `MANTICORE_OTX_API_KEY` رد می‌شوند |
| فیلترهای PDF | FlateDecode، ASCIIHexDecode، ASCII85Decode، LZWDecode، RunLengthDecode رمزگشایی می‌شوند؛ CCITTFax/DCT/JBIG2/JPX دادهٔ تصویری‌اند |

---

## ۴) راستی‌آزمایی

* `CI` — ساخت با `-warnaserror` و اجرای `Manticore.Tests` روی لینوکس، تست‌های
  ویندوزی، و دروازهٔ `windows-layers`.
* `Driver (WDK build)` — بیلد x64 Release درایور با WDK و بررسی وجود
  `native\minifilter\x64\Release\ManticoreMinifilter.sys`، سپس آپلود آرتیفکت
  `minifilter-driver`.
* `Package (MSI)` — ساخت MSI و بسته‌های نصب.
* `Release` — انتشار دارایی‌های نسخه روی تگ.

---

## ۵) تگ و ریلیز

`v2.37.2` روی `main` — `Manticore-2.37.2-win64.msi`،
`Manticore-v2.37.2-win64.zip`، `Manticore-Setup-2.37.2-win64.zip`،
`Manticore-Setup-v2.37.2-win64.zip`.
