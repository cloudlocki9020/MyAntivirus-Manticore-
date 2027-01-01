# یادداشت انتشار — Manticore Security Suite 2.37.3

**تاریخ انتشار:** ۱ ژانویهٔ ۲۰۲۷ · **برچسب:** `v2.37.3`

این یادداشت هش بسته‌ها را ندارد؛ هش SHA-256 هر بستهٔ منتشرشده در `release.json`
می‌آید و پیش از نصب بررسی می‌شود.

---

## ۱) فایل‌های انتشار

| فایل | توضیح |
|---|---|
| `Manticore-2.37.3-win64.msi` | نصب‌کنندهٔ WiX v3 |
| `Manticore-v2.37.3-win64.zip` | نسخهٔ پرتابل |
| `Manticore-Setup-2.37.3-win64.zip` | نصاب WPF |

---

## ۲) تغییرهای این نسخه

### فایروال: COM اول، PowerShell پشتیبان
- **`WindowsFirewallCom`** (تازه، `src/Manticore.Firewall/WindowsFirewallCom.cs`):
  دسترسی late-bound به `HNetCfg.FwPolicy2`/`HNetCfg.FWRule` با `InvokeMember`
  — بدون interop assembly، بدون `dynamic` و بدون وابستگی بیرونی. خواندن
  وضعیت پروفایل‌ها، فعال/غیرفعال کردن، فهرست/افزودن/حذف قاعده و مسدودسازی
  برنامه و آدرس از این مسیر می‌رود.
- **`SmartFirewall`** برای همهٔ عملیات اول COM را صدا می‌زند و اگر COM در دسترس
  نبود (یا تست آن را خاموش کرده باشد) به PowerShell برمی‌گردد. قلاب‌های
  `ComEnabledForTests` و `ForceWindowsForTests` (internal) تست بدون ویندوز را
  ممکن می‌کنند.
- **`-EncodedCommand` حذف شد**: اسکریپت پشتیبان در پوشهٔ موقت با ACL محدود
  (`manticore-fw-<guid>\run.ps1`) نوشته و با `-File` اجرا می‌شود و در `finally`
  پاک می‌شود — یک محصول امنیتی نباید امضای رفتاری بدافزار داشته باشد.

### پاکت یکپارچگی تنظیمات با کلید واقعی (HMAC + DPAPI)
- کلید امضا دیگر از **مسیر فایل** مشتق نمی‌شود. راز تصادفی ۳۲ بایتی در
  `settings.key` کنار `settings.json` است؛ روی ویندوز با DPAPI
  (`CryptProtectData`، محدودهٔ کاربر جاری) بسته‌بندی می‌شود. پیشوند پاکت
  `manticore-settings-sig-v2:`.
- پاکت v1 (مشتق از مسیر) هنوز پذیرفته می‌شود و در اولین ذخیره به v2 ارتقا
  می‌یابد؛ **حذف `settings.key` = دست‌کاری** (پاکت هست ولی کلید نیست).
- خواندن کلید خراب یا بسته‌شده با DPAPI کاربر دیگر استثنا پرت نمی‌کند: مثل
  «نبودِ کلید» رفتار می‌شود (پاکت نامعتبر ⇒ پیش‌فرض امن).

### یک اجراکنندهٔ مشترک فرایند فرزند
- **`ChildProcess`** (`src/Manticore.Core/Diagnostics/ChildProcess.cs`): خواندن
  هم‌زمان stdout/stderr (بدون deadlock)، مهلت واقعی، کشتن درخت فرایند در
  مهلت/لغو، آرگومان‌ها با `ArgumentList` (بدون رشتهٔ فرمان) و بدون پرتاب استثنا.
- پنج مصرف‌کننده منتقل شدند: `WindowsHardeningService`،
  `VulnerabilityPostureAnalyzer`، `NetworkDoctorService`، `ScheduledScanTask`
  (باگ واقعی: `WaitForExit` بعد از `ReadToEnd` بود و مهلت بی‌اثر) و
  `SmartFirewall.RunDirect`.

### دکتر وب
- فایل `hosts` مستقیم خوانده می‌شود (نه `cmd /c type`): بدون فرایند فرزند و
  بدون الگوی پوستهٔ فرمان. `\r` انتهای خط و BOM هم تمیز می‌شوند.
- قلاب تستی `HostsReadOverride` و مجموعهٔ `NetworkDoctor` تا تست‌ها به فایل
  واقعی hosts وابسته نباشند.

### مجوز و به‌روزرسانی
- `SeatLease.ReadVerified` برای کلید بازنشسته/ناشناخته/امضای نامعتبر پیام
  مشخص می‌دهد (`LastReadError`، thread-static) به‌جای `null` بی‌صدا.
- `manifest_version` 3 (پوشش هش مدل ML در امضا) و پذیرش v0/v2/v3؛
  `PinnedKeys` شامل `manticore-release-2027q1` و `manticore-license-2027q1`.
- کلید بازنشستهٔ مجوز (`manticore-release-local`) پذیرفته نمی‌شود؛ مجوزها باید
  با `manticore-license-2027q1` صادر شوند.

### تست‌ها و اسناد
- تست‌های تازه: `FirewallComTests`، `ChildProcessTests`، تست‌های تازهٔ
  `SeatLeaseTests`، `HardeningRound2Tests` (پاکت v2/v1)، `NetworkDoctorTests`،
  `AdminPathGuardTests`.
- `docs/SECURITY.md`، `docs/DPA-FA.md`، `docs/ARCHITECTURE-SERVICE-FA.md`،
  `README.md` و چک‌لیست انتشار با این تغییرات هم‌تراز شدند.

---

## ۳) شناخته‌شده‌ها

- امضای Authenticode فقط وقتی انجام می‌شود که رازهای `SIGNING_CERT_PFX` و
  `SIGNING_CERT_PASSWORD` تنظیم شده باشند (تا آن زمان `SIGNING_REQUIRED=false`).
- درایور مینی‌فیلتر هنوز امضای Attestation ندارد و در هیچ بسته‌ای نصب نمی‌شود.
- بیلد و تست این نسخه باید در CI ویندوزی تأیید شود؛ در محیط تهیهٔ این یادداشت
  `dotnet` و `git` در دسترس نبودند.
