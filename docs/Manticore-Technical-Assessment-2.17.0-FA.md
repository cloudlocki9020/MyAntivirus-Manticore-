# ارزیابی فنی Manticore — نسخه ۲.۱۷.۰

**چک‌لیست ضعف‌ها، اصلاحات این نسخه و نقشه راه باقی‌مانده**
دسامبر ۲۰۲۶ · نسخه ۲.۱۷.۰ · پایگاه امضا ۳۸۱ ورودی · ۲۹۲ تست سبز

---

## ۱) خلاصه اجرایی

نسخه ۲.۱۷.۰ روی سه محور سخت‌تر شده است: **امنیت پیش‌فرض‌ها** (پروفایل حفاظت
`normal`، خاموش‌بودن پاسخ خودکار EDR و بازرسی TLS به‌صورت opt-in)، **اجرای
واقعی استثناها** در موتور، حفاظت لحظه‌ای و CLI، و **رادار فرآیند** با امتیازدهی
مشکوک‌بودن. علاوه بر آن دو ابزار تازه به CLI اضافه شد: `sign-manifest` برای
امضای مجدد `manifest.json` با کلید خودِ کاربر، و `layers` برای تست زندهٔ
لایه‌های ویندوزی.

| شاخص | مقدار |
| --- | --- |
| نسخه | ۲.۱۷.۰ |
| تست واحد | ۲۹۲ سبز (۰ خطا) |
| پایگاه امضای امضاشده | ۳۸۱ ورودی · v2.15.0 |
| منبع به‌روزرسانی | `MANTICORE_UPDATE_SOURCE` قابل تغییر |
| لایه‌های ویندوزی | AMSI · ETW · WFP · مینی‌فیلتر · WinDivert · TLS |

---

## ۲) مؤلفه‌ها و وضعیت عملکرد

| مؤلفه | وضعیت | پوشش تست |
| --- | --- | --- |
| موتور امضا و YaraLite | تطبیق متن/هگز/regex، ماژول PE، `at`/`in`، filesize، xor، N of | تست‌های واحد + selftest |
| تحلیل PE | packer، TLS callback، overlay، imphash/fuzzy | DetectionUpgrade، SelfTest |
| اسناد و اسکریپت | PDF/RTF/Office/HTML/URL/Reg/LNK/HTA؛ FlateDecode | PdfRtfDocumentTests |
| تحلیل حافظه | صفر صفحه، API hook، PE تزریقی، Heap spray | تست‌های واحد |
| به‌روزرسانی امضاشده | ECDSA P-256، ضدتنزل نسخه، `sign-manifest` | Hardening، RootkitSignature |
| حفاظت لحظه‌ای | `FileSystemWatcher` + AMSI + ETW + مینی‌فیلتر (سورس) | تست‌های واحد + `layers` |
| شبکه و فایروال | DPI، WFP، WinDivert، TLS proxy/ClientHello | تست‌های واحد + `layers` |
| رابط کاربری | WPF (رادار فرآیند، مانیتور فرآیند، داشبورد) | بیلد ۰ خطا |
| CLI | scan، monitor، update، firewall، quarantine، **layers**، **sign-manifest** | selftest ۶/۶ |

---

## ۳) ضعف‌های رفع‌شده در ۲.۱۶.۰ و ۲.۱۷.۰

### ۳-۱ امنیت پیش‌فرض‌ها
- `ProtectionMode` پیش‌فرض از `full` به `normal` تغییر کرد.
- `EdrAutoResponseEnabled` و `TlsInspectionEnabled` پیش‌فرض `false` شدند.
- `EdrSelfDefense` حالا هم به `ProtectionLevelGate` و هم به `EdrAutoResponseEnabled` وابسته است؛ CLI هرگز فرآیندی را نمی‌کشد (`allowProcessTermination: false`).

### ۳-۲ اجرای استثناها
- `ManticoreSettings.IsExcluded` و `ManticoreEngine.IsExcluded` اضافه شد؛ `ScanFile` برای مسیرهای مستثنی `Skipped` برمی‌گرداند و `CollectFiles` زیردرخت‌های مستثنی را رد می‌کند.
- `RealTimeProtector.Enqueue` مسیرهای مستثنی را نادیده می‌گیرد.
- CLI همان `%LOCALAPPDATA%\Manticore\settings.json` را می‌خواند تا رفتار اسکن خط فرمان با برنامهٔ گرافیکی یکی باشد.

### ۳-۳ کشتن فرآیند اشتباه
- `ThreatResponseExecutor.MatchesProcessPath` (fail-closed) قبل از `Kill(entireProcessTree: true)` مسیر پردازش را با مسیر هدف مقایسه می‌کند.
- responder واقعی به `EdrSelfDefense` وصل شد (قبلاً پاسخ‌دهندهٔ خالی بود و EDR بی‌اثر).

### ۳-۴ بودجهٔ آرشیو
- باگ بودجه در سه نقطهٔ `ManticoreEngine` رفع شد؛ فایل‌های بزرگ‌تر از سقف حالا `Skipped` می‌شوند و در خلاصهٔ اسکن و `ScanStatus.ToolTip` هشدار داده می‌شود.

### ۳-۵ `MultiPatternIndex` و YARA
- جدول متراکم ۲۵۶‌راهی به‌جای پیمایش لیست پیوندی؛ سقف ۱٬۰۰۰٬۰۰۰ گره با `_denseRefused` و بازگشت به `ScanSparse`.
- `YaraLite.FindRuleKeyword` جای `IndexOf("rule")` خام را گرفت (کلمهٔ `rule` داخل رشته دیگر دیگر قاعدهٔ جعلی نمی‌سازد).

### ۳-۶ رادار فرآیند و رابط کاربری
- `ProcessSuspicion.Score` (در `Manticore.Core.Detection`) مسیرهای کاربرنویس، جعل نام سیستمی، CPU بالا بدون مسیر، والد ناشناس و پسوندهای `.scr/.pif/.hta/.cpl/.js/.vbs` را امتیاز می‌دهد.
- نقطه‌های قرمز/کهربایی روی صفحهٔ رادار، نوار دلیل، آمار **مشکوک**، و ارسال به «فعالیت‌های اخیر» از طریق `PidRadarView.SuspiciousObserved`.
- `PidRadarView.SetSuspended` رادار را وقتی روی صفحه نیست خواب می‌کند (دیگر هر ثانیه پیمایش کامل فرآیندها انجام نمی‌شود).
- مانیتور فرآیند فایروال: ستون CPU٪، نشان مشکوک با tooltip، مرتب‌سازی مشکوک‌اول، ۴۰ ردیف، شمارش مشکوک‌ها در نوار وضعیت، و گارد re-entrancy.
- کارت عملکرد داشبورد: ردیف «پردازنده (کل سیستم)» با `GetSystemTimes` (بدون WMI/PerformanceCounter).

### ۳-۷ به‌روزرسانی و سهمیه
- `VirusTotalEngine` پنجرهٔ لغزان ۴ درخواست در دقیقه را رعایت می‌کند.
- `SignatureUpdateService.Primary` متغیر محیطی `MANTICORE_UPDATE_SOURCE` را محترم می‌شمارد.
- `ScanFile` با بافر ۶۴KiB و `FileOptions.SequentialScan` باز می‌کند.

### ۳-۸ امضای مجدد manifest با کلید خودِ کاربر
- دستور `manticore sign-manifest <private-key.pem> <key-id> [data-dir]`: `version`/`published_at`/`entry_count` را از دیتابیس می‌خواند، `database_sha256` را حساب می‌کند، امضای ECDSA P-256 روی `SignatureUpdateService.CanonicalPayload` می‌زند، `manifest.json` را می‌نویسد و کلید عمومی را در `data/keys/<key-id>.pub` می‌گذارد. کلید خصوصی هرگز چاپ یا کپی نمی‌شود.

### ۳-۹ تست زندهٔ لایه‌های ویندوزی
- دستور `manticore layers [all|amsi|etw|wfp|minifilter|rawsocket|windivert]`: هر لایه یک‌بار باز، یک فراخوانی واقعی، و بستن؛ بدون باقی‌گذاشتن اثر.
- `AmsiScanner.ProbeNative()` کد HResult دقیق `AmsiInitialize` را برمی‌گرداند.
- دو باگ `EtwSession`: نشتی حافظهٔ `LoggerName` (آزاد نمی‌شد) و گزارش‌شدن کد خطای واقعی `StartTraceW` (قبلاً همیشه ۰ بود).
- تست `WindowsLayerProbeTests` (۷ تست) رفتار fail-soft را روی لینوکس و ویندوز تضمین می‌کند.

---

## ۴) نتایج اجرای زنده روی ویندوز

```
== AMSI ==
  amsi.dll: available=True  initialized=False  hr=0x80070103
  clean → False   eicar → True   amsiInitFailed → True
  [info] native provider not initialized; using managed fallback
  [ok] AMSI fallback سالم

== ETW ==        [fail] Failed to start ETW session: 5 → نیاز به کنسول ادمین
== WFP ==        [fail] FwpmEngineOpen0 failed: Win32 error 50 → همان مشکل دسترسی
== Minifilter == [info] درایور نصب نیست (باید با WDK build شود)
== Raw sockets == [info] دسترسی raw socket رد شد → ادمین لازم است
== WinDivert ==  [info] WinDivert.dll پیدا نشد
```

`0x80070103` یعنی `amsi.dll` بارگذاری می‌شود ولی هیچ provider ثالثی ثبت نشده؛
مسیر fallback مدیریت‌شده EICAR و رشتهٔ بای‌پس AMSI را می‌گیرد.

---

## ۵) ضعف‌های باقی‌مانده و نقشه راه

### اولویت P0 — پیش از انتشار عمومی
- **تست زندهٔ لایه‌های ویندوزی با دسترسی ادمین**: ETW، WFP، raw socket و WinDivert در حالت elevated باید `[ok]` بدهند (با `manticore layers` روی کنسول ادمین).
- **کامپایل و امضای درایور مینی‌فیلتر با WDK** و افزودن نصب/حذف امن آن به MSI.
- **امضای Authenticode** باینری‌ها و MSI.

### اولویت P1 — ارتقای کیفیت تشخیص
- جایگزینی طبقه‌بندی وزن‌دار فعلی با مدل آموزش‌دیده روی پیکرهٔ PE با اعتبارسنجی متقاطع.
- پشتیبانی از شرط‌های OR/پرانتز و سینتکس کامل‌تر YARA.
- افزودن فیلد SHA-1 به مدل امضا برای مصرف هش‌های ESET/Sophos/Gen Digital.
- امضای مجدد پایگاه `+feeds` یا نگهداری آن در فایل جدا با manifest مستقل.
- رمزگشایی PDFهای رمزدار/فیلترهای غیر FlateDecode و پشتیبانی کامل object streamها.

### اولویت P2 — بلوغ محصول
- CI (GitHub Actions) برای بیلد و تست خودکار روی هر push.
- خواندن تکه‌ای فایل‌های بزرگ (به‌جای `ReadAllBytes`) و سنجش مصرف حافظه پس از اصلاح `O(n²)`.
- منابع QuickHeal/BullGuard/Kaspersky فید عمومی ندارند؛ در صورت توافق تجاری باید از API رسمی با کلید استفاده شود.

---

## ۶) جمع‌بندی

Manticore ۲.۱۷.۰ از نظر پیش‌فرض‌های امن، اجرای استثناها، رادار فرآیند و
ابزارهای عیب‌یابی یک گام محسوس جلوتر از ۲.۱۵.۰ است و ۲۹۲ تست آن سبز است.
تمرکز بعدی باید روی **اعتبارسنجی زندهٔ لایه‌های کرنل/شبکه با دسترسی ادمین**،
**امضای کد** و **انتشار بسته‌های نصب** باشد.
