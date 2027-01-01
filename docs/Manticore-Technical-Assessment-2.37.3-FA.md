# ارزیابی فنی Manticore — نسخه ۲.۳۷٫۳

**سخت‌سازی امنیتی: فایروال از COM، پاکت تنظیمات با کلید واقعی، یک اجراکنندهٔ مشترک فرایند فرزند**
ژانویه ۲۰۲۷ · نسخه ۲.۳۷٫۳

---

## ۱) خلاصه اجرایی

نسخهٔ ۲.۳۷٫۳ تغییر رفتاری در موتور تشخیص ندارد و روی سه محور سخت‌سازی است:

1. **فایروال** دیگر PowerShell اول نیست: `WindowsFirewallCom` با COM
   (`INetFwPolicy2`/`INetFwRule`) قواعد و وضعیت پروفایل‌ها را می‌خواند و
   می‌نویسد و PowerShell فقط پشتیبان است. `-EncodedCommand` هم حذف شد.
2. **پاکت یکپارچگی تنظیمات** کلید مشتق‌شده از مسیر را کنار گذاشت: راز تصادفی
   ۳۲ بایتی در `settings.key` که روی ویندوز با DPAPI کاربر جاری بسته‌بندی
   می‌شود، و پیشوند `manticore-settings-sig-v2:`.
3. **یک اجراکنندهٔ مشترک فرایند فرزند** (`ChildProcess`) جای سه الگوی متفاوت
   را گرفت: خواندن هم‌زمان لوله‌ها، مهلت واقعی، کشتن درخت فرایند و آرگومان‌های
   `ArgumentList`.

| شاخص | مقدار |
|---|---|
| نسخه | 2.37.3 |
| فایل‌های تازهٔ اصلی | `WindowsFirewallCom.cs`، `ChildProcess.cs` |
| تست‌های تازه | `FirewallComTests`، `ChildProcessTests`، تست‌های `SeatLease`/`HardeningRound2`/`NetworkDoctor` |
| وضعیت تأیید | بیلد/تست واقعی باید در CI ویندوزی تأیید شود (`dotnet` در محیط تهیه نبود) |

---

## ۲) تغییرهای نسخه

### فایروال: COM اول، PowerShell پشتیبان

* `WindowsFirewallCom` (internal static) با `Type.GetTypeFromProgID("HNetCfg.FwPolicy2")`
  و `InvokeMember` کار می‌کند: بدون interop assembly، بدون `dynamic`، سازگار با
  publish `-r win-x64 --self-contained` بدون AOT/Trim.
* ثابت‌های `NET_FW_*` (پروفایل‌ها، جهت، اکشن، پروتکل) همان مقادیر SDK هستند و
  تست `NetFwConstants_MatchTheWindowsSdkValues` آن را قفل می‌کند.
* `SmartFirewall` برای `GetStatus`، `SetEnabled`، `BlockApplication`،
  `UnblockApplication`، `AddAddressBlock`، `AddRule`، `RemoveRule` و
  `ListRules` اول COM را صدا می‌زند؛ اگر COM در دسترس نبود به PowerShell
  برمی‌گردد. قلاب `ComEnabledForTests` تست‌های موجود را از COM واقعی روی CI
  جدا می‌کند.
* اسکریپت پشتیبان در `%TEMP%\manticore-fw-<guid>\run.ps1` با ACL محدود نوشته و
  با `-File` اجرا و در `finally` پاک می‌شود (بدون `-EncodedCommand`).

### پاکت یکپارچگی تنظیمات (HMAC + DPAPI)

* کلید از مسیر فایل مشتق نمی‌شود (مسیر را هر کسی می‌داند). کلید یک راز تصادفی
  ۳۲ بایتی در `settings.key` کنار `settings.json` است؛ روی ویندوز با
  `CryptProtectData` (crypt32، محدودهٔ کاربر جاری) بسته‌بندی می‌شود.
* پیشوند پاکت `manticore-settings-sig-v2:`؛ پاکت v1 هنوز پذیرفته و در اولین
  ذخیره ارتقا می‌یابد. نبودِ پاکت = فایل قدیمی/دستی (معتبر)؛ پاکت هست ولی کلید
  نیست = دست‌کاری.
* ساخت کلید با `FileMode.CreateNew` تا دو نمونهٔ هم‌زمان هم را بازنویسی نکنند.
* خواندن کلید خراب/متعلق به کاربر دیگر استثنا پرت نمی‌کند: مثل «نبودِ کلید»
  رفتار می‌شود (پاکت نامعتبر ⇒ پیش‌فرض امن).

### `ChildProcess`

* `ChildProcess.Run(fileName, arguments, timeout, standardInput, cancellationToken)`
  هم‌زمان `stdout` و `stderr` را می‌خواند (بدون deadlock)، مهلت واقعی دارد،
  درخت فرایند را در مهلت/لغو می‌کشد و هرگز استثنا پرت نمی‌کند.
* منتقل‌شده‌ها: `WindowsHardeningService`، `VulnerabilityPostureAnalyzer`،
  `NetworkDoctorService`، `ScheduledScanTask` (باگ `WaitForExit` بعد از
  `ReadToEnd` رفع شد) و `SmartFirewall.RunDirect`.

### دکتر وب و مجوز

* `NetworkDoctorService` فایل hosts را مستقیم می‌خواند (نه `cmd /c type`) و
  `\r`/BOM را تمیز می‌کند؛ `HostsReadOverride` برای تست‌ها.
* `SeatLease.ReadVerified` پیام خطای مشخص می‌دهد (`LastReadError`) به‌جای
  `null` بی‌صدا؛ `manifest_version` 3 با پوشش هش مدل ML.

---

## ۳) وضعیت تأیید

* **Not verified**: بیلد و اجرای تست‌ها در این محیط انجام نشد (`dotnet`/`git`
  در دسترس نبودند). CI ویندوزی باید سبز شود تا این نسخه منتشر شود.
* بررسی استاتیک انجام‌شده: توازن آکولاد فایل‌های تغییریافته، نبود
  `catch (Exception)` بی‌فیلتر، و هم‌ترازی نسخه در `Directory.Build.props`،
  `Manticore.wxs`، `app.manifest`، `AboutWindow.xaml`، `check-setup-package.ps1`
  و یادداشت‌های انتشار.
