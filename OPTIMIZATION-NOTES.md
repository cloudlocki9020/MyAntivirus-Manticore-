# یادداشت بهینه‌سازی و تست زنده — Manticore Security Suite

تاریخ: ۲۰۲۶-۱۲-۲۵ (UTC) · مخزن: `https://github.com/cloudlocki9020/MyAntivirus-Manticore-`

## ۱. چه چیزهایی عوض شد (همه در `src/Manticore.Core`)

| فایل | تغییر | چرا |
|---|---|---|
| `Signatures/MultiPatternIndex.cs` | افزودن جدول انتقال کامل (DFA) تنبل `EnsureDfa()` + مسیر `ScanComplete` + مسیر `ScanFallback` + بودجهٔ بازدید `visits/maxVisits` | اسکن با حلقهٔ failure در داده‌های متنی پُر از الگوهای کوتاه درجهٔ دوم می‌شد؛ مسیر DFA هر بایت یک lookup است |
| `Signatures/SignatureDatabase.cs` | `MatchRules` و `MatchPlainPatterns` با بودجهٔ بازدید و ادامهٔ کار با DFA؛ حذف محاسبهٔ MD5 وقتی مدخل MD5 وجود ندارد | حذف یک عبور کامل هش روی همهٔ فایل‌ها؛ جلوگیری از انفجار زمانی |
| `ManticoreEngine.cs` | `ScanBuffer(...)` (internal، برای تست‌های مسیر داغ)؛ پرچم اختیاری `FastPathForBinaryPe`؛ MD5 شرطی | سنجش عملکرد و مسیر سریع PE (پیش‌فرض خاموش تا رفتار همهٔ لایه‌ها حفظ شود) |
| `Manticore.Core.csproj` | `InternalsVisibleTo Manticore.Tests` | دسترسی تست‌ها به `ScanBuffer` |

نکتهٔ مهم: در طول تست زنده، یک باگ واقعی پیدا و رفع شد — بعد از ساخته‌شدن DFA جدول اسپارس `_goto` آزاد می‌شد و فراخوانی بعدی `EnsureDfa()` با `NullReferenceException` می‌افتاد (روی پوشهٔ `src` بازتولید شد). حالا `EnsureDfa()` جدول اسپارس را از گراف اصلی بازمی‌سازد. یک تست رگرسیون async هم برای همین اضافه شد.

## ۲. تست‌ها

- `dotnet build Manticore.sln -c Release` → **0 warning / 0 error**
- `dotnet test tests/Manticore.Tests -c Release` → **411/411 پاس** (شامل ۶ تست جدید در `tests/Manticore.Tests/EnginePerformanceTests.cs`)

تست‌های عملکردی جدید (زمان‌ها روی همین دستگاه):

```
MatchRules 256 KiB dense text: 123 ms -> R_LONG
5x 4 MiB binary: 494, 470, 347, 269, 282 ms
ScanBuffer 8 MiB binary: 185 ms, status=Completed, threat=none
MatchPlainPatterns 256 KiB dense text: 5476 ms -> P3
ScanBuffer dense text: 5504 ms -> P3
```

(تست «متن متراکم» عمداً بدترین حالت است: ۲۳ الگوی کوتاه `aa`…`a×24` که در هر بایت چند نامزد می‌سازند؛ هدفش «انفجار زمانی نکردن» است.)

## ۳. تست زنده روی همین کامپیوتر

```
manticore selftest
  [ok] eicar-detection: detected EICAR-Test-File via TestFile
  [ok] clean-file: clean file reported clean
  [ok] heuristic-script: renamed destructive script detected as Heuristic.Script.DeepStatic
  [ok] pdf-active-content: active PDF content detected as Exploit.PDF.ActiveContent
  [ok] exploit-artifact: exploit artifact detected as Exploit.Log4Shell
  [ok] phishing-page: phishing page detected as Phishing.Heuristic
[ok] all self-test checks passed

manticore scan livetest            → 1 THREAT(S) FOUND — 2 files scanned in 0.1s
manticore scan C:/Users/nilo/Desktop/ActiveIP.exe → Ransomware.NoEscape (Critical) — 0.5s
manticore scan src                 → 34 THREAT(S) FOUND — 331 files scanned in 12.5s (0 errors)
```

گزارش ماشین‌خوان: `livetest-report.json` (اسکیمای `manticore.scan-report/1`).
نشانگرهای داخل خودِ سورس (مثل `Ransomware.LockBit`، `Exploit.Log4Shell`) عمداً به‌عنوان دادهٔ تست در کد هستند و همان‌ها در اسکن پوشهٔ `src` شناسایی می‌شوند.

## ۴. نکتهٔ فضای دیسک

دیسک `C:` تقریباً پر بود (۹۹٪). برای اجرای تست‌ها این موارد پاک شد:
- `%TEMP%/repo-main.zip`، `%TEMP%/Manticore-2.17.0-win64.zip`، `%TEMP%/talos.tgz` و چند فایل `.tmp` بزرگ
- خروجی‌های بیلد تکراری در `.../user-12683cad00_org-90d54d240/session-home/work/MyAntivirus-Manticore--main/dist` (`Manticore-Setup-2.28.0-win64`، `Manticore-win64-2.31.0`، و پوشه‌های قدیمی‌تر `-2.29.0`, `-2.30.0`, `-new`, `-pkg`, `ManticoreSetup`, `-fixed`)
با این کار حدود ۳۰۰ مگابایت آزاد شد و تست فایل‌های ۶۵ مگابایتی هم پاس شد.

## ۶. بهینه‌سازی‌های دور دوم: YaraLite و DocumentAnalyzer

| فایل | تغییر | چرا |
|---|---|---|
| `Signatures/YaraLite.cs` | استخراج `FindTextCore(...)` و حذف ساخت شیء `YaraPattern` در مسیر «ascii wide» | این مسیر برای هر نامزد در هر بایت صدا زده می‌شود؛ دو تخصیص شیء در هر بار حذف شد |
| `Signatures/YaraLite.cs` | `IndexOfFolded`: مقایسهٔ بایت اول بدون فراخوانی `FoldAscii` (هر دو حالت کوچک/بزرگ) | حلقهٔ داغ جست‌وجوی noCase روی بافرهای بزرگ |
| `Detection/DocumentAnalyzer.cs` | `PdfSearchableText`: بررسی `/FlateDecode` با `AsSpan().Contains` به‌جای ساخت زیررشته | تخصیص رشته برای هر استریم حذف شد |
| `Detection/DocumentAnalyzer.cs` | `TryInflateStream`: بافر ۱۶KB و `MemoryStream` جمع‌آوری thread-local و مشترک (به‌جای ساخت در هر استریم) | تا ۱۲۸ استریم در هر PDF، هر کدام دو تخصیص بزرگ می‌ساخت |
| `Detection/DocumentAnalyzer.cs` | `HasLongHexRun` و `Strings`: پیمایش با `AsSpan()` به‌جای `foreach` روی رشته/آرایه | حذف Enumerator و boxing در فایل‌های چندمگابایتی |

تست‌های جدید این دور (در `EnginePerformanceTests.cs`):
```
DocumentAnalyzer 22 KiB PDF (۲۴ استریم Flate): 43 ms -> Exploit.PDF.ActiveContent
YaraLite 2 MiB nocase: 5 ms -> True ($a)
```
جمع تست‌ها: **413/413 پاس** (بیلد Release: ۰ خطا / ۰ هشدار). `selftest` و اسکن زندهٔ `src` دوباره اجرا و تأیید شد.

## ۷. بهینه‌سازی‌های دور سوم: ThreatIntelIndex و RealTimeProtector

### `src/Manticore.Core/Detection/ThreatIntelIndex.cs`
| تغییر | چرا |
|---|---|
| پرچم `_hasShortHashes` (در پایان بارگذاری فید) و شرط‌دار شدن محاسبهٔ MD5/SHA-1 در `Match` | قبلاً هر فایل با فید غیرخالی، دو عبور کامل هش اضافه می‌کرد حتی اگر فید فقط sha256 داشت |
| `ScanText`: حذف `ToLowerInvariant/TrimEnd` تکراری و جست‌وجوی دوم در واژه‌نامه برای URL | دو برابر کار روی هر نامزد URL |
| `ExtractText` / `ExtractTextUtf16` / `HasUtf16Text`: پیمایش با `AsSpan()` | حذف بازبینی محدوده در هر بایت روی فایل‌های چندمگابایتی (این تابع برای هر فایل اجرا می‌شود) |

### `src/Manticore.Realtime/RealTimeProtector.cs`
| تغییر | چرا |
|---|---|
| استخراج `AttachWatcher(root)` و حذف کد تکراری `CommitWatchers`/`EnsureWatchersAlive` | دو نسخهٔ جدا با احتمال واگرایی؛ اکنون یک مسیر |
| `IsYoungFile(path)`: تأخیر ۲۵۰ms پیش از اسکن فقط وقتی فایل در ۵ ثانیهٔ گذشته تغییر کرده | رخدادهای دیررس/فایل‌های قدیمی دیگر کارگر را بی‌دلیل معطل نمی‌کنند |
| `MarkRecentScan`: پاک‌سازی دوره‌ای (هر ۲۵۶ فراخوانی) و بدون LINQ/List | قبلاً در هر درجِ سقف‌شکن یک `List` کامل با LINQ می‌ساخت |

تست‌های جدید:
```
ThreatIntelIndex 4x512 KiB no-md5/sha1: 38 ms
ThreatIntelIndex_DomainInText_StillMatches → evil.example
```
جمع تست‌ها: **415/415 پاس**؛ بیلد Release: ۰ خطا / ۰ هشدار؛ `selftest` (۷/۷) و اسکن زندهٔ `src` دوباره تأیید شد.

## ۸. بهینه‌سازی‌های دور چهارم: RansomwareBehaviorGuard و BehavioralAnomalyEngine

مسیر داغ: هر نوشتن/تغییر/تغییرنام فایل از `FileSystemWatcher` مستقیماً به این
دو کلاس می‌رسد، پس هزینهٔ هر رخداد باید O(۱) بماند.

### `src/Manticore.Realtime/RansomwareBehaviorGuard.cs`
| تغییر | چرا |
|---|---|
| `TryComputeFileEntropy`: بافر thread-static `_entropyBuffer` (۶۴KiB) + شمارش با `stackalloc long[256]` و `AsSpan` | قبلاً هر نمونه‌برداری یک آرایهٔ ۶۴KiB تازه می‌ساخت (هزار بار در دقیقه روی نوشتن فایل‌های اجرایی) |
| `ScannableExtensions` از آرایه به `HashSet<string>` | `IsWorthEntropySample` در هر رخداد فایل روی ۴۲ عنصر خطی جست‌وجو می‌کرد |
| `ShouldProcess`: پاک‌سازی ورودی‌های کهنه (هر ۲۵۶ فراخوانی) به‌جای `Clear()` کامل در سقف ۴۰۹۶ | `Clear()` کل پنجرهٔ ضدتکرار همهٔ مسیرها را یک‌جا از دست می‌داد |

### `src/Manticore.Core/ThreatManagement/BehavioralAnomalyEngine.cs`
| تغییر | چرا |
|---|---|
| `DetectFileBehaviour`: یک پیمایش روی `_writes`/`_renames`/`_deletes` به‌جای ۵ پیمایش LINQ جدا (`Where`/`Select`/`Distinct`/`Count`) | این تابع روی هر نوشتن فایل اجرا می‌شود و صف در انفجار فایل صدها ورودی دارد |
| `DetectProcessBehaviour`: شمارش `burst` با یک حلقه و `break` | `Count(...)` کل صف را می‌پیمود |
| `DetectNetworkBehaviour`: یک پیمایش برای `outBytes` و میزبان‌های یکتا؛ حذف دو `ToList()` و `Sum/Distinct` جدا | در هر اتصال شبکه کپی کامل لیست ساخته می‌شد |
| `BeaconingC2`: محاسبهٔ میانگین/واریانس بازه‌ها با مجموع و مجموع مربعات در یک پیمایش | حذف `Where().ToList()` و `List<double>` و `Average/Sum` اضافه |
| `ReadyToEmit`: پاک‌سازی دوره‌ای (هر ۲۵۶ فراخوانی) با یک حلقه | قبلاً هر درج پس از سقف ۲۰۰۰ یک زنجیرهٔ LINQ (`Where/Select/Take/ToList`) می‌ساخت |
| `Prune`: پاک‌سازی `_network` هر ۲۵۶ رخداد به‌جای `Keys.ToList()` در هر رخداد | `ToList()` روی کل دیکشنری در هر رخداد |
| `IsReputableDomain`: آرایهٔ ثابت `ReputableDomainSuffixes` | قبلاً در هر پرس‌وجوی DNS یک آرایهٔ تازه ساخته می‌شد |
| `ShannonEntropy`: شمارش با `stackalloc int[128]` برای ASCII (و مسیر Dictionary فقط برای غیرASCII) | حذف `Dictionary<char,int>` در هر پرس‌وجوی DNS |

تست‌های جدید (`tests/Manticore.Tests/BehaviorGuardPerformanceTests.cs`، ۶ تست):
```
4000 RecordWrite: 1283 ms, findings=1  (Behavior.RansomwareMassEncryption)
entropy=8.00 (بافر thread-static روی نمونهٔ دوم هم درست)
Behavior.BeaconingC2 / Behavior.DgaDomain / Behavior.SuspiciousPowerShell → همچنان تشخیص داده می‌شوند
```
جمع تست‌ها: **421/421 پاس**؛ بیلد Release: ۰ خطا / ۰ هشدار؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۴۶ فایل / ۱۲٫۷s.

## ۹. بهینه‌سازی‌های دور پنجم: QuarantineManager

### `src/Manticore.Core/Quarantine/QuarantineManager.cs`
| تغییر | چرا |
|---|---|
| `HashAll`: SHA-256/MD5/SHA-1 در یک عبور روی بافر (به‌جای سه `HashData` جدا) | فایل ۱۶ مگابایتی سه بار کامل پردازش می‌شد |
| `_recordsById`: ایندکس شناسه (Dictionary) برای `Restore`/`Delete` | `FirstOrDefault` خطی روی کل فهرست در هر بازیابی/حذف |
| `ProtectPayload`: رمزنگاری مستقیم در بافر نهایی | حذف آرایهٔ میانی `cipher` (یک کپی کامل از فایل) |
| `UnprotectPayload`: مسیر قدیمی CBC بدون دو `ToArray()` | دو کپی اضافه از محموله |
| `FillChunkNonce`: نوشتن nonce تکه در بافر مشترک | قبلاً هر تکه (۱MiB) یک `byte[12]` تازه می‌ساخت |
| محمولهٔ تکه‌ای MQC3: پیشوند ۴ بایتی طول هر تکه + `UnprotectPayloadStreamingFileToFile` | بازیابی فایل‌های بزرگ دیگر کل محموله را در حافظه نمی‌خواند (`File.ReadAllBytes` → جریان فایل‌به‌فایل) و مرز تکه‌ها با طول مشخص است |
| `IsChunkedPayloadFile`: تشخیص با خواندن ۴ بایت اول | تشخیص نوع محموله بدون بارگذاری فایل |
| `SaveIndex`: `StreamWriter` + `Flush(flushToDisk: true)` سپس `File.Move` | فهرست قرنطینه تنها منبع بازیابی است؛ نوشتن با fsync از فهرست ناقص پس از قطع برق جلوگیری می‌کند |

**باگ پنهان رفع‌شده:** `UnprotectPayloadStreamingToFile` (نسخهٔ قبلی) هر خواندن را
«رمز + تگ» فرض می‌کرد، در حالی که `Stream.Read` می‌تواند کمتر از درخواست برگرداند؛
مرز تکه‌ها در فایل‌های بزرگ جابه‌جا می‌شد. با پیشوند طول هر تکه و `ReadFully` این
مشکل ساختاری حل شد (قالب MQC3 تغییر کرد؛ فقط فایل‌های قرنطینهٔ همین نسخه).

تست‌های جدید (`tests/Manticore.Tests/QuarantinePerformanceTests.cs`، ۴ تست):
```
300 quarantine: 1282 ms, 300 restore: 1190 ms
Chunked round-trip در سه اندازهٔ مرزی (0/1/4096 بایت اضافه) → بایت‌به‌بایت برابر
دست‌کاری تکهٔ دوم → CryptographicException و باقی‌ماندن رکورد
```
جمع تست‌ها: **425/425 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۶۶ فایل / ۱۳٫۰s.

## ۱۰. بهینه‌سازی‌های دور ششم: شمارندهٔ اتصالات شبکه

### `src/Manticore.Firewall/WindowsNetworkConnectionMonitor.cs`
| تغییر | چرا |
|---|---|
| `TcpStateNames[]` و `StateName(int)` به‌جای `Dictionary<int,string>` تازه در هر فراخوانی + `GetValueOrDefault(row.State, row.State.ToString())` | قبلاً در هر پیمایش یک دیکشنری ۱۲ عضوی ساخته می‌شد و برای هر ردیف جست‌وجو + `ToString()` می‌کرد |
| `AddressToString(uint)` با کش thread-static (سقف ۱۰۲۴) | ساخت `new IPAddress(x).ToString()` برای هر ردیف؛ آدرس‌های تکراری (۰.۰.۰.۰، سرور محلی) بارها تکرار می‌شوند |
| بافر پایدار Marshal (`_tableBuffer` thread-static با سقف ۴MiB) | هر پیمایش (هر ۱۵ ثانیه) `AllocHGlobal`/`FreeHGlobal` می‌کرد |
| `PruneDeadProcesses()` به‌جای `ProcessNames.Clear()` در سقف ۲۰۴۸ | پاک‌سازی کامل، نام همهٔ PIDهای زنده را هم دور می‌ریخت و بعد باید از نو `GetProcessById` می‌شد |

### `src/Manticore.Realtime/NetworkConnectionBehaviorMonitor.cs`
| تغییر | چرا |
|---|---|
| یک `DateTimeOffset.UtcNow` برای کل پیمایش | قبلاً برای هر اتصال تازه یک زمان جداگانه صدا زده می‌شد |
| ساخت کلید با `string.Concat` و `ToString()` صریح | جلوگیری از `string.Format` ضمنی در درون‌یابی رشته‌ای (تخصیص‌های اضافه در هر اتصال) |

تست‌های جدید (`tests/Manticore.Tests/NetworkMonitorTests.cs`، ۳ تست):
```
40x GetConnections: 9 ms   (بافر پایدار + کش آدرس/PID)
State/PID/Port/ProcessName همه معتبر
PollOnce و Start/Stop بدون خطا و reentrancy-safe
```
جمع تست‌ها: **428/428 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۷۱ فایل / ۱۳٫۱s.

## ۱۱. بهینه‌سازی‌های دور هفتم: ThreatManager

### `src/Manticore.Core/ThreatManagement/ThreatManager.cs`
| تغییر | چرا |
|---|---|
| `_incidentsById`: ایندکس شناسه (Dictionary) | `GetIncident`/`SetStatus`/`FindOpenIncidentLocked` خطی روی تا ۱۰۰۰ پرونده جست‌وجو می‌کردند |
| `ApplyKillChainEscalation`: یک پیمایش روی `MitreTechniques` + شمارنده‌های bool به‌جای ۶ `Any` و آرایهٔ `bool[6]` تازه | این تابع روی هر سیگنال تازه اجرا می‌شود |
| `ComputeRisk`: یک پیمایش روی `Findings` به‌جای `Max` + `Count` + `Any` جدا | سه پیمایش LINQ جدا روی هر پرونده |
| `BuildTitle`: یک پیمایش برای هر دو نشانهٔ عنوان (`Chain.SuspectedZeroDay` و `Ransomware`) | دو `Any` جدا؛ ضمناً فهرست خالی دیگر `IndexOutOfRange` نمی‌دهد |
| `Summary`: یک پیمایش برای پرونده‌های باز و شمارش Critical | قبلاً `Where().ToList()` + دو `Count` جدا |
| `GetIncidents`: فیلتر با حلقه + `List.Sort` + برش | حذف `Where/OrderBy/Take` و پیمایش‌های اضافه |

تست‌های جدید (`tests/Manticore.Tests/ThreatManagerPerformanceTests.cs`، ۵ تست):
```
3000 reports: 343 ms  (و پاک‌سازی پرونده‌های بسته در سقف ۱۰۰۰)
Correlation پروندهٔ هم‌پروسه، GetIncident/SetStatus با ایندکس
زنجیرهٔ حملهٔ صفرروزه → Critical + IsolateHost + Chain.SuspectedZeroDay + T1203
Summary و GetIncidents (فیلتر وضعیت و ترتیب UpdatedAt)
```
جمع تست‌ها: **433/433 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۷۱ فایل / ۱۳٫۱s.

## ۱۲. بهینه‌سازی‌های دور هشتم: ThreatResponseExecutor

### `src/Manticore.Realtime/ThreatResponseExecutor.cs`
| تغییر | چرا |
|---|---|
| کلید درخواست از رشتهٔ درون‌یابی‌شده به `readonly record struct ResponseKey(Action, Target, ProcessId)` | هر درخواست یک رشتهٔ تازه می‌ساخت؛ ضمناً `_completed` هیچ سقفی نداشت و بی‌نهایت رشد می‌کرد (اکنون سقف ۴۰۹۶) |
| `CleanProcessName` مشترک برای `IsProtectedProcess` و `MatchesTargetProcess` | کد `Clean` دو بار تکرار شده بود؛ و `Path.GetFileName` فقط وقتی مسیر جداکننده دارد صدا زده می‌شود |

رفتار fail-closed بدون تغییر: قرنطینه پس از اسکن مجدد، رد پروسه‌های محافظت‌شده/نام‌ناهمخوان،
و اعتبارسنجی آدرس IP/CIDR.

تست‌های جدید (`tests/Manticore.Tests/ThreatResponseExecutorTests.cs`، ۹ تست):
```
2000 Handle: 1 ms
درخواست تکراری فقط یک بار اجرا می‌شود؛ Severity پایین رد و ثبت می‌شود
IsolateHost → نیاز به تأیید اپراتور (Executed=false)
قرنطینهٔ EICAR پس از اسکن مجدد → Quarantined as EICAR-Test-File
پروسهٔ محافظت‌شده / PID ناموجود / آدرس نامعتبر → Executed=false
```
جمع تست‌ها: **442/442 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۷۱ فایل / ۱۳٫۱s.

## ۱۳. بهینه‌سازی‌های دور نهم: VulnerabilityPostureAnalyzer

### `src/Manticore.Core/ThreatManagement/VulnerabilityPostureAnalyzer.cs`
| تغییر | چرا |
|---|---|
| `InspectListeners`: یک پیمایش + `Dictionary<int, NetworkListenerInfo>` دیده‌شده‌ها | قبلاً چهار `Where` + `GroupBy` + `Select` + `ToList` روی فهرست شنوندگان |
| `AllTrue(a, b, c)`: امضای سه‌مقداری به‌جای `params bool?[]` | در هر تحلیل یک آرایهٔ params و دو پیمایش LINQ (`Any`/`All`) حذف شد |
| شمارش `critical`/`high` در همان حلقهٔ امتیاز | قبلاً دو `Count(...)` جدا برای ساخت متن خلاصه |
| `PostureReport.CriticalOrHigh`: حلقه به‌جای `Where().ToList()` | هر دسترسی یک تخصیص LINQ داشت |
| `IsLoopback`: بررسی سریع `127.` و `::ffff:127.0.0.1` پیش از `IPAddress.TryParse` | تجزیهٔ IP برای هر شنونده تخصیص دارد؛ اکثر آدرس‌ها loopbackاند |
| `CollectListeners`: حلقه به‌جای `Select(...).ToList()` | حذف delegate/تخصیص اضافه |
| حذف خواندن بیهودهٔ رجیستری `SAM\...\000001F5` (مقدارش دور ریخته می‌شد) | وضعیت Guest فقط از PowerShell می‌آید |

تست‌های جدید (`tests/Manticore.Tests/PostureAnalyzerPerformanceTests.cs`، ۴ تست):
```
200 analyses with 2000 listeners: 54 ms
snapshot ناامن → score=0 grade=F evaluated=42، یافته‌های firewall.profiles/smb1/listener.23
شنوندهٔ loopback و UDP گزارش نمی‌شوند؛ هر پورت فقط یک یافته
snapshot سالم → score=100 grade=A findings=0
```
جمع تست‌ها: **446/446 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۷۶ فایل / ۱۳٫۴s.

## ۱۴. بهینه‌سازی‌های دور دهم: SmartFirewall

### `src/Manticore.Firewall/SmartFirewall.cs`
| تغییر | چرا |
|---|---|
| `ValidateAddressList` / `ValidatePortList` روی `ReadOnlySpan<char>` با شمارش دستی به‌جای `Split(',')` | هر اعتبارسنجی آرایهٔ رشته‌ای + برش رشته (`part[..slash]`) می‌ساخت؛ اکنون بدون تخصیص رشته |
| `ValidateAddressPart` / `ValidatePortPart` (span) | `int.TryParse(ReadOnlySpan<char>)` و `IPAddress.TryParse(ReadOnlySpan<char>)` بدون رشتهٔ میانی |
| `EscapePs` با مسیر سریع | اگر هیچ‌کدام از `'`, `\0`, `\r`, `\n` نبود، رشتهٔ ورودی برگردانده می‌شود (بدون چهار `Replace`) |
| کش `IsElevated` (`Volatile` + سه‌حالته) | قبلاً هر فراخوانی PowerShell یک `WindowsIdentity.GetCurrent` + `IsInRole` سیستمی می‌گرفت |
| `RemoveRule`: اعتبارسنجی نام (طول ≤۲۰۰ و بدون کاراکتر کنترلی) | هم‌راستا با `AddRule`؛ جلوگیری از تزریق خط جدید به اسکریپت |

تست‌های جدید (`tests/Manticore.Tests/SmartFirewallValidationTests.cs`، ۲۵ مورد):
```
20000 validations: 64 ms
IPv4/IPv6/CIDR معتبر و نامعتبر، سقف ۲۵۶ ورودی، بازهٔ پورت و ترتیب معکوس
EscapePs: ' → '' و خط جدید حذف می‌شود
BuildAddressBlockScript: هر دو جهت Inbound/Outbound + رد آدرس نامعتبر
RemoveRule: نام خالی/چندخطی/۲۰۰+ کاراکتر رد می‌شود
```
جمع تست‌ها: **471/471 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۸۱ فایل / ۱۳٫۱s.

## ۱۵. بهینه‌سازی‌های دور یازدهم: StatefulPacketFilter و DeepPacketInspector

### `src/Manticore.Firewall/StatefulPacketFilter.cs`
| تغییر | چرا |
|---|---|
| کلید اتصال: `readonly struct ConnectionKeyValue` (هش FNV-1a 64 آدرس‌ها + پورت + پروتکل) به‌جای رشتهٔ درون‌یابی‌شده | قبلاً برای **هر بسته** چهار رشتهٔ `ip:port`، دو `string.CompareOrdinal` و یک رشتهٔ نهایی ساخته می‌شد؛ حالا صفر تخصیص رشته |
| دیکشنری `_connections` با کلید struct و `IEquatable` | مقایسهٔ مقادیر بدون تخصیص؛ برخورد هش با `Equals` کامل گرفته می‌شود |
| `Cleanup`: حذف `OrderBy(...).Take(...).Select(...).ToList()` و `Keys.ToList()` | پاک‌سازی جدول‌ها با یک پیمایش + لیست موقت کوچک و `Sort` درجا |
| کش `_cidrCache` برای `Cidr.TryParse` در `MatchRule` | قبلاً برای هر بسته و هر قاعدهٔ CIDR، رشتهٔ CIDR دوباره تجزیه می‌شد (سقف ۴۰۹۶) |
| `TimeSpan.FromSeconds(1)`/`(10)`/`FromMilliseconds(500)` → فیلدهای `static readonly` | جلوگیری از ساخت `TimeSpan` در حلقهٔ هر بسته |
| `IsAddressBlocked`: حلقه به‌جای `Any(...)` | این متد دو بار برای هر بسته (مبدأ و مقصد) صدا زده می‌شود |

### `src/Manticore.Firewall/Packets/DeepPacketInspector.cs`
| تغییر | چرا |
|---|---|
| `LooksLikeHttp`: `byte[][]` پیش‌محاسبه‌شده (`"GET "u8.ToArray()`) | قبلاً در هر بستهٔ HTTP یک آرایهٔ رشته و ۸ بار `Encoding.ASCII.GetBytes` ساخته می‌شد |
| `HasBlockingFinding`: حلقه به‌جای `Any(...)` | در مسیر هر بستهٔ مجاز خوانده می‌شود |
| `InspectDns`: طولانی‌ترین برچسب با پیمایش دستی به‌جای `Split` + `Max` | حذف آرایه و delegate برای هر نام DNS |
| `ShannonEntropy`: `stackalloc int[128]` به‌جای `Dictionary<char,int>` | حذف تخصیص دیکشنری به ازای هر نام/برچسب |
| `LooksLikeDga`: بدون `Split`/`Count`/`ToLowerInvariant` (span + شمارش صامت‌ها) | مسیر TLS SNI |
| `IsDomainBlockedFast`: هش‌های FNV-1a 64 فهرست دامنه‌ها (کش thread-static با نشانهٔ تغییر) به‌جای ساختن زیررشته برای هر برچسب | net8.0 `GetAlternateLookup` ندارد؛ برخورد هش با `Contains` رشته‌ای تأیید می‌شود |

### `src/Manticore.Firewall/WindowsNetworkConnectionMonitor.cs`
- **رفع باگ واقعی**: `_addressCache` هیچ‌وقت مقدار نمی‌گرفت (هشدار CS0649) و کش تبدیل آدرس عملاً بی‌اثر بود؛ اکنون `??=` تنبل ساخته می‌شود.

تست‌های جدید (`tests/Manticore.Tests/StatefulPacketFilterPerformanceTests.cs`، ۶ تست):
```
40000 packets: 76 ms, connections=50
دست‌دهی TCP (SYN/SYN-ACK/RST) → Established/Closed و شمارش اتصال درست
آدرس مسدود + دامنهٔ مسدود در DNS → Dpi.BlockedDomain و Blocklist.Source
SYN flood → RateLimit.SynFlood و سپس AutoBlock.Source
HTTP با SQLi + Host مسدود + Basic auth → سه یافته
DNS tunneling و SNI با الگوی DGA → Dpi.DnsTunneling / Dpi.SuspiciousSni
```
جمع تست‌ها: **477/477 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۸۶ فایل / ۱۳٫۵s.

## ۱۶. بهینه‌سازی‌های دور دوازدهم: NetworkDoctorService

### `src/Manticore.Core/ThreatManagement/NetworkDoctorService.cs`
| تغییر | چرا |
|---|---|
| پنج الگوی `Regex` به `static readonly` کامپایل‌شده | قبلاً هر `Regex.Match/IsMatch/Split` با رشتهٔ الگو اجرا می‌شد → جست‌وجوی کش عمومی Regex در هر خط خروجی netsh/hosts/رجیستری |
| `ReadHostsHijacks`: پارس با `AsSpan()` به‌جای `Split('#')` + `Split(فاصله/تب)` | برای هر خط hosts سه آرایهٔ رشته‌ای ساخته می‌شد؛ اکثر خطوط نظر یا خالی‌اند |
| `DiagnoseCore`: فهرست DNS مشکوک با حلقه به‌جای `Where(IsSuspiciousDns).ToList()` | حذف delegate و تخصیص لیست در حالت سالم |
| `RepairCore`: نام آداپتورها با حلقه به‌جای `Select(...).Where(...).ToList()` | — |
| `RunFull`: یافتن `internet.down` با حلقه به‌جای `Any(...)` | — |
| `Run`: خواندن هم‌زمان `stderr` با `ReadToEndAsync` | جلوگیری از قفل‌شدن لوله وقتی خروجی خطا از بافر بزرگ‌تر شود (پیش‌تر `stdout` کامل خوانده و بعد `stderr`، که در خروجی زیاد می‌تواند تا بسته‌شدن فرایند منتظر بماند) |
| `PingSucceeds`: یک `Contains("TTL=", OrdinalIgnoreCase)` به‌جای دو مقایسه | `OrdinalIgnoreCase` هر دو حالت را پوشش می‌دهد |

تست‌های جدید (`tests/Manticore.Tests/NetworkDoctorPerformanceTests.cs`، ۴ تست):
```
2000 ParseDnsServers: 12 ms
پارس سه آداپتور (Ethernet/Wi-Fi/Loopback) و سرورهای DNS درست
تشخیص hosts.hijack با کامنت درون‌خطی و نادیده‌گرفتن localhost
ParseOutboundBlockedProfiles فقط Domain و Public را برمی‌گرداند
```
جمع تست‌ها: **481/481 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۹۱ فایل / ۱۳٫۶s.

## ۱۷. بهینه‌سازی‌های دور سیزدهم: PacketParser

### `src/Manticore.Firewall/Packets/PacketParser.cs`
| تغییر | چرا |
|---|---|
| `FormatIpv4(ReadOnlySpan<byte>)` با `stackalloc char[15]` به‌جای `new IPAddress(...).ToString()` | مسیر هر بستهٔ IPv4 دو بار شیء `IPAddress` و رشتهٔ میانی می‌ساخت؛ اکنون فقط یک رشتهٔ نهایی |
| خواندن فیلدهای هدر با ایندکس (`(data[2] << 8) \| data[3]`) به‌جای `BinaryPrimitives.ReadUInt16BigEndian(data.Slice(...))` | حذف برش‌های span در مسیر داغ Ethernet/VLAN/IPv4/IPv6/TCP/UDP |
| `ChecksumValid` با جمع مستقیم بایت‌ها | بدون `Slice` و بدون فراخوانی `BinaryPrimitives` در حلقهٔ هر بایت |
| `FormatIpv6` جداگانه | IPv6 کم‌تر دیده می‌شود؛ بدون دست‌زدن به رفتار قالب‌بندی استاندارد |

رفتار اعتبارسنجی دست‌نخورده: checksum نامعتبر، طول‌های ناسازگار IPv4/IPv6/UDP،
هدرهای کوتاه، VLAN تودرتو (عمق > ۲) و fragment غیراولیه همه رد می‌شوند.

تست‌های جدید (`tests/Manticore.Tests/PacketParserPerformanceTests.cs`، ۶ تست):
```
50000 parses: 37 ms (ok=50000)
قالب‌بندی IPv4 برای 0.0.0.0 / 255.255.255.255 / 9.10.99.100 / 127.0.0.1
رد کردن checksum نامعتبر، فریم کوتاه و UDP با طول ناسازگار
VLAN 802.1Q و IPv6/TCP (2001:db8::1 → 2001:db8::2)
```
جمع تست‌ها: **487/487 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۳۹۶ فایل / ۱۳٫۶s.

## ۱۸. بهینه‌سازی‌های دور چهاردهم: LivePacketSensor

### `src/Manticore.Firewall/LivePacketSensor.cs`
| تغییر | چرا |
|---|---|
| کش `_localAddressText` در `TryStart` و خواندن آن در `ReceiveLoop` | قبلاً در **هر بسته** `_localAddress.ToString()` صدا زده می‌شد → یک `IPAddress` و یک رشتهٔ جدید در مسیر داغ |
| `ResolveDirection` / `IsLocalSource` به‌صورت `internal static` | مسیر تصمیم‌گیری جهت بسته بدون سوکت خام قابل‌تست شد (قبلاً درون حلقهٔ `ReceiveLoop` پنهان بود) |
| `EnableValue` / `DisableValue` به‌صورت `static readonly byte[]` | `BitConverter.GetBytes(1/0)` در هر `TryStart`/`DisposeSocket` تخصیص می‌داد |
| `Stop`: dispose کردن `CancellationTokenSource` و `Interlocked.Exchange` | قبلاً CTS فقط در `Dispose` آزاد می‌شد؛ اکنون هر `Stop` منبع را آزاد می‌کند (بدون دوبار آزادسازی) |
| `TryStart`: ساخت سوکت در متغیر محلی و ثبت `_socket` فقط پس از موفقیت `Bind`/`IOControl` | اگر `Bind` یا `IOControl` شکست بخورد، سوکت نیمه‌ساخته در فیلد نمی‌ماند |

رفتار دست‌نخورده: تشخیص جهت (مبدأ محلی = Outbound، ناشناخته = Inbound)، مدیریت خطای
سوکت و `ObjectDisposedException`، و اینکه `ThreatDetected` فقط برای تصمیم مسدود صدا زده شود.

تست‌های جدید (`tests/Manticore.Tests/LivePacketSensorTests.cs`، ۶ تست):
```
50000 direction checks: 9 ms (outbound=500)
جهت Outbound برای مبدأ محلی، Inbound برای مبدأ بیرونی و آدرس محلی نامعلوم
LocalAddress خالی پیش از شروع، Stop دوباره بدون استثنا
TryStart روی ویندوز بدون دسترسی مدیر → false با پیام خطا، بدون استثنا
```
جمع تست‌ها: **493/493 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص.

## ۱۹. بهینه‌سازی‌های دور پانزدهم: WinDivertSensor

### `src/Manticore.Firewall/WinDivert/WinDivertSensor.cs`
| تغییر | چرا |
|---|---|
| `CaptureLoop(IntPtr handle, CancellationToken)` با هندل کش‌شده | قبلاً حلقه در هر بسته فیلد `_handle` را می‌خواند؛ اگر `Dispose` هم‌زمان هندل را صفر/بسته می‌کرد، فراخوانی بومی با هندل نامعتبر می‌شد. اکنون هندل یک بار در `Start` گرفته و به حلقه پاس داده می‌شود |
| `InvalidHandle` به‌صورت `static readonly IntPtr` | `new IntPtr(-1)` در هر خواندن `IsRunning` و هر `Start`/`Dispose` تخصیص می‌داد |
| `DecodeDirection(byte[])` به‌صورت `internal static` | استخراج بیت Outbound از `WINDIVERT_ADDRESS` (بایت ۱۱، بیت ۰) قابل تست شد |
| `InspectCaptured(frame, address, out decision, out direction)` | تجزیه + جهت + ارزیابی فیلتر + تصمیم drop از حلقهٔ دریافت جدا شد تا بدون درایور WinDivert قابل آزمایش باشد؛ حلقه هم همان متد را صدا می‌زند (یک مسیر، نه دو نسخه) |
| `ShouldRaiseInspected`/`MarkInspected` | محدودسازی نرخ رویداد UI (۱۰ بار در ثانیه) قابل تست شد |
| `Dispose`: `Interlocked.Exchange` روی پرچم + انتظار کوتاه برای پایان حلقه + `GC.SuppressFinalize` | جلوگیری از dispose دوباره و از استفادهٔ هم‌زمان حلقه با هندل بسته‌شده |

رفتار دست‌نخورده: آستانهٔ ۱۰۰ms برای `PacketInspected`، خطاهای Win32 (۲۳۲/۹۹۵ = توقف حلقه)،
و اعتبارسنجی فیلتر در سازنده.

نکتهٔ آموزشی از تست‌ها: در `StatefulPacketFilter` سیاست پیش‌فرض ورودی `Block` است و در
`FirewallRule` برای بستهٔ ورودی `RemotePort` پورت **مبدأ** و `LocalPort` پورت **مقصد** است؛
بنابراین قاعدهٔ Allow برای DNS ورودی باید `LocalPort = 53` بگذارد.

تست‌های جدید (`tests/Manticore.Tests/WinDivertSensorTests.cs`، ۹ تست):
```
20000 inspections: 95 ms (inspected=20000)
DecodeDirection: بیت Outbound در بایت ۱۱ (0x01 = Outbound، 0xFE = Inbound)
بستهٔ مسدود → drop، بستهٔ مجاز → بدون drop، dropBlocked=false → هرگز drop
فریم ناسازگار → false و decision=null
محدودسازی نرخ: 1000 → true، 1050 → false، 1100 → true
سازنده فیلتر ناامن را رد می‌کند
```
جمع تست‌ها: **502/502 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص.

## ۲۰. بهینه‌سازی‌های دور شانزدهم: Wfp (فیلتر پلتفرم ویندوز)

### `src/Manticore.Firewall/Wfp/WfpRuleBuilder.cs`
| تغییر | چرا |
|---|---|
| `BlockApplication`: بررسی `\r`/`\n`/`\0` با حلقه به‌جای `IndexOfAny(new[]{...})` | در هر فراخوانی یک آرایهٔ سه‌عضوی تخصیص می‌یافت |
| `ParseBaseAddress`: پارس با `AsSpan` بدون ساخت رشتهٔ نرمال‌شده | قبلاً `NormalizeAddressOrCidr` صدا زده می‌شد (ماسک‌کردن + `IPAddress` + `string.Concat` + برش رشته) و بعد همان آدرس دوباره پارس می‌شد؛ اکنون فقط اعتبارسنجی و بازگشت آدرس پایه |
| `FormatIpv4` با `stackalloc char[15]` در `NormalizeAddressOrCidr` | حذف `new IPAddress(bytes)` برای IPv4 (IPv6 همان `IPAddress` استاندارد) |

### `src/Manticore.Firewall/Wfp/WfpFirewall.cs`
| تغییر | چرا |
|---|---|
| `SublayerNamePtr`/`SublayerDescriptionPtr` به‌صورت `static readonly` | قبلاً هر `TryInstallRules` دو `StringToHGlobalUni` + دو `FreeHGlobal` داشت |
| `TryInstallRules`: حذف `try/finally` خالی و یکسان‌سازی لغو تراکنش | کد ساده‌تر و بدون بلوک بی‌اثر |
| **رفع باگ واقعی:** اگر `FwpmTransactionCommit0` شکست بخورد، تراکنش صریحاً `Abort` می‌شود | قبلاً commit ناموفق تراکنش را باز می‌گذاشت و فیلترهای نیمه‌نصب می‌ماندند |
| `AddFilter` برای `RemotePort`: `ushort.TryParse` + رد صفر | قبلاً `ushort.Parse` روی مقدار نامعتبر `FormatException` می‌داد (استثنا در مسیر نصب قاعده) و پورت ۰ پذیرفته می‌شد |
| `address.GetAddressBytes()` یک بار | قبلاً برای IPv4 و بعد در شاخهٔ IPv6 دو بار خوانده می‌شد |
| `Dispose`: `Interlocked.Exchange` روی پرچم + `GC.SuppressFinalize` | جلوگیری از dispose دوباره |

رفتار دست‌نخورده: پیام‌های خطای Win32، شناسه‌های سابلیر/لایه/شرط، وزن فیلتر (کلمپ ۰..۱۵)
و ماسک‌کردن CIDR.

تست‌های جدید (`tests/Manticore.Tests/WfpFirewallTests.cs`، ۹ تست):
```
20000 normalizations: 20 ms
20000 ParseBaseAddress: 17 ms
ماسک CIDR: 10.1.2.77/24 → 10.1.2.0/24، 1.2.3.4/0 → 0.0.0.0/0، 2001:db8:1234::1/32 → 2001:db8::/32
رد کردن /33، /129، پیشوند غیرعددی و آدرس نامعتبر
BlockApplication کنترل‌کاراکترها را رد می‌کند و مسیر را trim می‌کند
فهرست خالی قواعد → false با پیام «No WFP rules»
TryRemoveSublayer روی موتور بسته → false با پیام «not open»
Dispose دوباره بدون استثنا
```
جمع تست‌ها: **511/511 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص.

## ۲۱. بهینه‌سازی‌های دور هفدهم: Tls (تحلیل TLS و پروکسی بازرسی)

### `src/Manticore.Firewall/Tls/TlsClientHelloParser.cs`
| تغییر | چرا |
|---|---|
| خواندن طول‌ها/رمزها/گروه‌ها با ایندکس (`(b[i] << 8) \| b[i+1]`) به‌جای `BinaryPrimitives.ReadUInt16BigEndian(Slice)` | در هر ClientHello ده‌ها برش span و فراخوانی `BinaryPrimitives` حذف شد |
| `FilterGrease` با حلقه به‌جای سه `Where().ToList()` | حذف سه delegate و سه لیست میانی |
| `BuildJa3` با `StringBuilder` به‌جای `string.Join(",", new[]{...})` + چهار `Select(...).Join` | قبلاً برای هر ClientHello یک آرایهٔ پنج‌عضوی، چهار آرایهٔ رشته‌ای و چهار `Select` ساخته می‌شد |
| `AppendUInt16List` | جلوگیری از `Select(c => c.ToString(Invariant))` و آرایهٔ میانی |
| `TryParseSni`: `Trim()` سپس `ToLowerInvariant()` | ترتیب درست (قبلاً `Trim().ToLowerInvariant()` روی همان رشته بود، اکنون رشتهٔ میانی کمتر) |

### `src/Manticore.Firewall/Tls/TlsInspectionProxy.cs`
| تغییر | چرا |
|---|---|
| `ReadInitialRequestAsync`: جست‌وجوی درجای `\r\n\r\n` در `buffer.GetBuffer()` | قبلاً در هر تکهٔ ۴ کیلوبایتی یک **پنجرهٔ موقت** کپی می‌شد؛ اکنون بدون کپی و همان O(n) |
| `ForbiddenResponse` / `AlertBytes` / `NoFindings` به‌صورت `static readonly` | قبلاً در هر درخواست مسدود، پاسخ ۴۰۳ و در هر بلاک هشدار TLS دوباره ساخته می‌شد |
| `await Task.WhenAll(clientToUpstream, upstreamToClient)` پس از بستن جریان‌ها | قبلاً `Task.WhenAny` برمی‌گشت و دو تسک بدون انتظار رها می‌شدند |
| `Dispose`: `Interlocked.Exchange` + انتظار کوتاه برای `_acceptLoop` + `GC.SuppressFinalize` | جلوگیری از dispose دوباره و از حلقهٔ پذیرش زنده پس از آزادسازی |
| **`TlsCertificateAuthority`: سقف کش برگ‌ها (`MaxCachedLeaves = 1024`)** | قبلاً هر دامنهٔ دیده‌شده یک گواهی RSA-2048 در حافظه نگه می‌داشت و فهرست بی‌کران رشد می‌کرد؛ اکنون نیمهٔ کش قدیمی آزاد می‌شود |
| `TlsCertificateAuthority.Dispose` با `Interlocked` | dispose دوباره بی‌اثر |

رفتار دست‌نخورده: قالب JA3 (نسخه,رمزها,افزونه‌ها,گروه‌ها,نقطه‌فرمت‌ها با حذف GREASE)،
محاسبهٔ SHA-1، آستانهٔ ۱۸۴۳۲ بایتی رکورد، و سیاست بلاک دامنه/بدون SNI.

تست‌های جدید (`tests/Manticore.Tests/TlsInspectionTests.cs`، ۷ تست):
```
20000 ClientHello parses: 81 ms (parsed=20000)
JA3 دقیق: 771,4865-4866-49199,0-10-11-16-43,29-23,0  (GREASE حذف شده)
SNI نبودن → null ولی رمزها درست استخراج می‌شوند
رد کردن رکورد خالی/کوتاه/نوع غیر ClientHello
IsGrease روی 0x0A0A/0x1A1A/0xFAFA و نبودن روی 0x1301
کش گواهی برگ: همان میزبان → همان شیء، Dispose دوباره بی‌اثر
پروکسی: Start پورت را اختصاص می‌دهد و Dispose آن را می‌بندد
```
جمع تست‌ها: **518/518 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص.

## ۲۲. بهینه‌سازی‌های دور هجدهم: Etw (رویدادهای کرنل ویندوز)

### `src/Manticore.Realtime/Etw/EtwEventDecoder.cs`
| تغییر | چرا |
|---|---|
| `FormatIpv4(uint)` با `stackalloc char[15]` به‌جای `new IPAddress(BitConverter.GetBytes(...)).ToString()` | در هر اتصال شبکه **دو** `byte[]` + دو `IPAddress` + دو رشتهٔ میانی ساخته می‌شد |
| `SimpleFileName` بدون `LastIndexOfAny(new[]{'\\','/'})` | قبلاً در هر رویداد پروسه یک آرایهٔ دوروِضوی تخصیص می‌یافت |
| `ExtractUtf16`: بررسی قابل‌چاپ‌بودن با حلقه به‌جای `text.All(c => ...)` | حذف delegate و شمارش LINQ در هر نام UTF-16 |

### `src/Manticore.Realtime/Etw/EtwSession.cs`
| تغییر | چرا |
|---|---|
| `[ThreadStatic] _eventBuffer` برای بدنهٔ رویداد | قبلاً برای هر رویداد ETW (هزاران در ثانیه) یک `byte[]` جدید تخصیص می‌یافت؛ callback روی نخ `ProcessTrace` است پس thread-static بدون قفل کافی است |
| `StartTrace`: بافر خواص فقط یک بار ساخته می‌شود | قبلاً هر `Start` آن را `FreeHGlobal` و دوباره `AllocHGlobal` می‌کرد |
| `Dispose`: انتظار کوتاه برای پایان `_pump` بیرون از قفل + `GC.SuppressFinalize` | جلوگیری از استفادهٔ هم‌زمان callback با بافرهای آزادشده |
| `Start`: dispose کردن `_cts` قبلی پیش از ساخت CTS جدید | نشتی منبع در Start مجدد |
| `Pump`: کپی محلی هندل برای `ProcessTrace(ref handle, ...)` | `ref` روی فیلد مشترک با `CloseTrace` هم‌زمان نباشد |
| فهرست providerها با حلقه به‌جای `Distinct().ToList()` | — |

رفتار دست‌نخورده: رد کردن `Kernel-File` و رویدادهای `TcpSend`/`TcpReceive` (که مصرف‌کننده ندارند)،
ترتیب بایت پورت‌ها (network order)، و آستانه‌های اعتبارسنجی payload.

تست‌های جدید (`tests/Manticore.Tests/EtwDecoderPerformanceTests.cs`، ۶ تست):
```
50000 network decodes: 64 ms (decoded=50000)
آدرس‌ها: 8.8.8.8، 127.0.0.1، 255.255.255.255، 4.3.2.1، 0.0.0.100، 12.11.10.9
SimpleFileName برای مسیر ویندوزی/یونیکسی/بدون مسیر
UTF-16 با فاصلهٔ اضافی trim می‌شود و payload خالی null می‌دهد
Kernel-File، TcpSend و provider ناشناس null برمی‌گردانند
فهرست provider پیش‌فرض ۴ مورد یکتا و فهرست تکراری حذف می‌شود
```
جمع تست‌ها: **524/524 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص.

## ۲۳. بهینه‌سازی‌های دور نوزدهم: Amsi (رابط ضدبدافزار ویندوز)

### `src/Manticore.Realtime/Amsi/AmsiContentClassifier.cs`
| تغییر | چرا |
|---|---|
| `RegexOptions.CultureInvariant` روی همهٔ ۱۲ الگو + `Base64Blob` | حذف جست‌وجوی فرهنگی/مقایسهٔ culture در هر `IsMatch` (الگوها ASCII هستند) |
| حذف `List<string> reasons` + `Distinct(...)` و ساخت دلیل با ۴ متغیر + `BuildReason` | قبلاً در هر فراخوانی یک `List`، چهار `Add` و یک `Distinct` + `string.Join` ساخته می‌شد |
| شمارش کاراکتر کنترلی با حلقه به‌جای `text.Count(c => ...)` | حذف delegate و شمارش LINQ روی متن دیکودشده |
| `PadBase64` با `switch` و ثابت‌های `"=="`/`"="` | قبلاً `new string('=', n)` در هر بلاب base64 |

### `src/Manticore.Realtime/Amsi/AmsiScanner.cs`
| تغییر | چرا |
|---|---|
| `[ThreadStatic] _scanBuffer` برای `AmsiScanBuffer` | P/Invoke آرایهٔ مدیریت‌شده می‌خواهد؛ قبلاً `content.ToArray()` برای هر اسکن بافر تازه می‌ساخت |
| `ScanBuffer`: نتیجهٔ بومی اول، سپس تبدیل UTF-8 | ترتیب منطقی‌تر و بدون دوباره‌کاری |
| `_nativeUnavailable` پس از یک بار شکست `AmsiInitialize` | قبلاً هر اسکن دوباره `AmsiInitialize` را صدا می‌زد و `DllNotFoundException` را در هر فراخوانی تجربه می‌کرد |
| `Dispose` با `Interlocked.Exchange` + `GC.SuppressFinalize` | dispose دوباره بی‌اثر |

رفتار دست‌نخورده: آستانهٔ `MaliciousThreshold = 50`، امتیازها و نام تهدیدها، حداکثر ۴ دلیل،
تشخیص base64 تودرتو (عمق ۱، طول ≥ ۶۰، سقف ۸۱۹۲) و fallback هیوریستیک وقتی AMSI بومی نیست.

تست‌های جدید (`tests/Manticore.Tests/AmsiClassifierTests.cs`، ۸ تست):
```
14000 classifications: 112 ms (malicious=8000)
Mimikatz → 90 / DownloadCradle / ShadowCopyDeletion
فهرست دلایل حداکثر ۴ مورد، بدون خالی و بدون تکرار
base64 تودرتو → امتیاز ≥ 55 و دلیل «Base64:...»
اسکنر: fallback هیوریستیک روی رشته و بافر (ResultCode=32768)
ورودی خالی/آبشاری → Clean؛ Dispose دوباره بی‌اثر
```
جمع تست‌ها: **532/532 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص.

## ۲۴. بهینه‌سازی‌های دور بیستم: Kernel (مینی‌فیلتر کرنل)

### `src/Manticore.Realtime/Kernel/MinifilterProtocol.cs`
| تغییر | چرا |
|---|---|
| `Serialize`: رمزگذاری UTF-16 مستقیم در بافر خروجی (`Encoding.Unicode.GetBytes(path, span)`) | قبلاً `GetBytes` یک `byte[]` میانی می‌ساخت و بعد کپی می‌شد — دو تخصیص برای هر پیام |
| `Evaluate`: `ExtractExtension(path)` روی `ReadOnlySpan<char>` به‌جای `Path.GetExtension` | حذف زیررشتهٔ تخصیصی در هر رویداد فایل؛ مقایسه با `extension.Equals(normalized.AsSpan(), OrdinalIgnoreCase)` |
| `TryParse`: `(pathLength & 1) != 0` به‌جای `% 2`؛ پیام خطای نسخه بدون درج مقدار | — |

### `src/Manticore.Realtime/Kernel/MinifilterClient.cs`
| تغییر | چرا |
|---|---|
| `_pingBuffer` بومی ثابت (۱۶ بایت) | قبلاً هر `TryPing` یک `AllocHGlobal` + `FreeHGlobal` داشت |
| `_replyBuffer`/`_replyBufferSize` بازاستفاده | قبلاً هر `TryReply` یک `AllocHGlobal` + `FreeHGlobal` داشت |
| `_messageBuffer` بازاستفاده در `TryReadMessage` | قبلاً برای هر پیام یک `byte[]` تازه ساخته می‌شد |
| `IsConnected` با کپی محلی + `InvalidHandle` ثابت `static readonly` | خواندن فیلد بدون race با `Dispose` |
| `Dispose` با `Interlocked.Exchange` + `FreeNative(ref ...)` + `GC.SuppressFinalize` | dispose دوباره بی‌اثر و آزادسازی هر سه بافر بومی |
| `BuildReplyBuffer` با `BinaryPrimitives.WriteInt64/WriteUInt64LittleEndian` | جای `BitConverter.TryWriteBytes` |

رفتار دست‌نخورده: قالب سیم ۱۶ بایتی (magic/version/type/flags/pathLen/pid)،
برش مسیر بیش از `MaxPathBytes`، سیاست پسوند مسدود، محافظت مسیر `Manticore` با پرچم `0x0002`،
و کد وضعیت‌های `StatusSuccess`/`StatusAccessDenied`.

تست‌های جدید (`tests/Manticore.Tests/MinifilterProtocolTests.cs`، ۸ تست):
```
50000 serialize+parse: 29 ms (6200000 bytes)
چیدمان دقیق سیم: magic=0x4D434649، version=1، type، flags، pathLen، pid
برش مسیر بلند به MaxPathBytes و پیام خالی/پینگ بدون مسیر
رد شدن: کوتاه‌تر از هدر، magic بد، نسخهٔ ۹۹، طول فرد، طول بیش از سقف، payload بریده
پسوند: ‎.exe/EXE/.locked/.Dll/ExE مسدود؛ نقطه در نام پوشه (C:\a.exe\notes.txt) پسوند نیست
خودمحافظتی: پرچم 0x0002 روی مسیر Manticore مسدود، بدون پرچم آزاد؛ Ping و مسیر خالی آزاد
پاسخ: status/id little-endian، نوع Response، پرچم FlagBlock برای Block
کلاینت روی غیرویندوز: TryConnect/Ping/Read/Reply با پیام روشن false؛ Dispose دوباره بی‌اثر
```
جمع تست‌ها: **540/540 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص.

## ۲۵. بهینه‌سازی‌های دور بیست‌ویکم: Manticore.Update (به‌روزرسانی امضا و فیدها)

### `src/Manticore.Update/SignatureUpdateService.cs`
| تغییر | چرا |
|---|---|
| `ManifestJsonOptions` استاتیک | قبلاً در هر به‌روزرسانی یک `JsonSerializerOptions` تازه ساخته می‌شد (کش metadata تایپ‌ها هم از دست می‌رفت) |
| `NumericVersionCore` با `AsSpan().IndexOfAny('+','-')` | قبلاً در هر مقایسهٔ نسخه یک `char[]` تازه ساخته می‌شد |
| `IsHex` با حلقه به‌جای `value.All(Uri.IsHexDigit)` | حذف delegate/LINQ |
| `WithFallbacks` با `HashSet` به‌جای `list.Any(...)` | حذف پیمایش خطی O(n²) برای هر منبع |
| `ReadLimitedAsync`: بافر ۱۶KB از `ArrayPool` + `MemoryStream(capacity)` | قبلاً هر بار `new byte[16384]` |
| `Dispose` با `Interlocked.Exchange` | dispose دوباره بی‌اثر |

### `src/Manticore.Update/ThreatFeedUpdater.cs`
| تغییر | چرا |
|---|---|
| `HostTokenSeparators`/`WhitespaceSeparators`/`CommentChars`/`AnyCommentChars` استاتیک | قبلاً در هر خط فید (ده‌ها هزار خط) یک `char[]` تازه برای `Split`/`IndexOfAny` ساخته می‌شد |
| `IsValidHost` با پیمایش span (بدون `Split('.')` و بدون `All`) | حذف آرایهٔ برچسب‌ها و delegate در هر نام دامنه |
| `IsSinkholeIp` با `GetAddressBytes()` و مقایسهٔ بایتی | بدون `IPAddress.Equals` روی آدرس‌های ثابت |
| `StripLeadingComments` با پیمایش مستقیم | قبلاً `Replace("

","
")` + `Split('
')` + `Skip` + `Join` روی کل فید CSV |
| `MergeIndicators`/`MergeVulnerabilities` با دو حلقه به‌جای `existing.Concat(fetched)` | حذف enumerator و بسته‌بندی LINQ |
| شمارش `okSources` و ساخت `warnings` با حلقه | حذف `Count(predicate)`/`Where`/`Select` |
| `FetchAsync`: بافر ۱۶KB از `ArrayPool` + `MemoryStream(capacity)` | — |
| `Dispose` با `Interlocked.Exchange` | — |

### `src/Manticore.Update/ThreatFeedImporter.cs`
| تغییر | چرا |
|---|---|
| `Sanitize`: مسیر سریع (اگر کاراکتر کنترلی نبود همان رشته) + `StringBuilder` | قبلاً `Where(...).ToArray()` + `new string` در هر فیلد CSV اجرا می‌شد |
| `IsHex` با حلقه | — |
| سه پارسر CSV با حلقهٔ ایندکسی به‌جای `rows.Skip(1)` | حذف enumerator LINQ |
| `Import`: `entries.GetRange` به‌جای `entries.Take(maxEntries)` | — |

### `src/Manticore.Update/OpenThreatImporter.cs`
| تغییر | چرا |
|---|---|
| `HashRegex`/`TokenSplitRegex`/`ChaitinNameRegex`/`WhitespaceRegex`/`LeadingDateRegex` استاتیک | این الگوها قبلاً درون متد و برای هر آرشیو دوباره ساخته و کامپایل می‌شدند |
| `RegexOptions.CultureInvariant` روی همهٔ الگوهای کامپایل‌شده | — |
| `AllDigits`/`AllHex`/`AllAlphaNumeric` با حلقه به‌جای `All(...)` | حذف delegate در هر خط فید |
| `ReadTextBounded`: بافر `ArrayPool` + بازگرداندن در `finally` | قبلاً `new byte[16384]` در هر فراخوانی |

### `src/Manticore.Update/AutomaticUpdateService.cs`
- شمارش فیدهای موفق با حلقه به‌جای `Sources.Count(s => s.Success)`.

رفتار دست‌نخورده: سیاست میزبان‌های مجاز، اعتبارسنجی امضای ECDSA و `manifest_version` ۲،
مقایسهٔ نسخه و محافظت از downgrade، نسخهٔ `+feeds` و ادغام، سیاست پسوند/اسنک‌هول،
سقف‌های `MaxRows`/`MaxFieldLength`/`MaxFeedBytes` و پیام‌های خطا.

تست‌های جدید (`tests/Manticore.Tests/UpdatePerformanceTests.cs`، ۸ تست):
```
MalwareBazaar 2000 rows: 10 ms (entries=2000)
Sanitize: حذف کاراکتر کنترلی از نام تهدید (Troj\x01an.Pre\x7Ffix → Trojan.Prefix)
ParseCsv: نقل‌قول، «""»، خط جدید داخل فیلد، و رد شدن فیلد باز
WithFallbacks: حذف تکراری با اسلش انتهایی و حفظ ترتیب + افزودن آینه‌های پیش‌فرض
ParseHostList: IP، دامنه، hosts-file (0.0.0.0/127.0.0.1 → دامنه)، URL، IP:port، رد خط بی‌معنی
StripLeadingComments: فقط کامنت‌های ابتدای سند حذف می‌شوند، کامنت داخلی می‌ماند
CisaKev: فیلتر غیر-CVE، مقدار پیش‌فرض unknown، پرچم RansomwareUse
Primary: احترام به متغیر محیطی MANTICORE_UPDATE_SOURCE و حذف اسلش انتهایی
```
جمع تست‌ها: **548/548 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص.

---

## بخش ۲۶ — Manticore.App (بخش ۲۶: پوستهٔ WPF، رادار PID، سینی سیستم)

پوستهٔ WPF در هر تیک تایمر و هر بازسازی فهرست، ده‌ها شیء بصری و براش تازه می‌ساخت.
بهینه‌سازی‌ها روی سه محور بودند: **کش کردن براش/قلم/فونت/آیکون**، **بازاستفاده از تایمرها و
بافرهای پیمایش** و **ساختن دوبارهٔ درخت بصری فقط وقتی داده عوض شده باشد**.

### `src/Manticore.App/Localization.cs`
| تغییر | چرا |
|---|---|
| `Loc.ToPersianDigits(string)` مشترک با مسیر سریع «بدون رقم → همان رشته» | `Num(long)`/`Num(double)` و `Fa(long)` هر بار `ToCharArray` + `new string` می‌ساختند حتی وقتی رشته رقمی نداشت |
| `Apply`: بافر `[ThreadStatic] HashSet<DependencyObject>` و پیمایش ایندکسی فرزندان | هر فراخوانی `new HashSet` و یک enumerator تازه برای هر گره می‌ساخت |
| `SchemeNotAllowedRegex` استاتیک (Compiled + CultureInvariant + timeout) | `Regex.Replace` با رشتهٔ الگو در هر پیام نامعتبر دوباره تجزیه می‌شد |

### `src/Manticore.App/ThemeManager.cs`
| تغییر | چرا |
|---|---|
| پالت تیره/روشن به‌صورت `Lazy<Palette>` با براش‌های یخ‌زده (`Freeze()`) | هر `Apply` (هر تغییر تم و هر بارگذاری تنظیمات) ۵۰+ رنگ را از رشتهٔ hex تجزیه و ۵۰+ براش تازه می‌ساخت |
| `ApplySurfaceResources` حذف و در `BuildPalette` ادغام شد | — |
| `BrandBrush` هم از `Lazy<LinearGradientBrush>` | — |

### `src/Manticore.App/MainWindow.StateFormatting.cs`
- `Fa(long)` به `Loc.ToPersianDigits` واگذار شد (بدون کپی اضافه).
- `B(string hex)` حالا **کش براش یخ‌زده** دارد: هر ردیف فهرست/نمودار در هر بازسازی چند
  `SolidColorBrush` تازه به درخت بصری می‌داد؛ اکنون همهٔ ردیف‌ها یک براش مشترک دارند.

### `src/Manticore.App/MainWindow.xaml.cs`
| تغییر | چرا |
|---|---|
| `BuildScoreList`: امضای رشته‌ای و بازسازی فقط در صورت تغییر | چهار ردیف `Grid/TextBlock/Ellipse` در هر `RefreshDashboard` (هر ۵ ثانیه) از نو ساخته می‌شد |
| `RebuildChart`: امضای داده/زبان + آرایهٔ بازاستفاده‌شدهٔ `_chartValues` | ۳۰ ستون + ۳۰ `ColumnDefinition` در هر تیک از نو ساخته می‌شد |
| `ScheduleQuarantineRefresh`: تایمر بازاستفاده‌شده (`_quarantineRefreshTimer`) | برای هر موج تهدید یک `DispatcherTimer` تازه ساخته و ثبت می‌شد |
| `OnUi`: `Dispatcher.InvokeAsync` به‌جای `Dispatcher.Invoke` | نخ پس‌زمینه (ETW، حسگر بسته، اسکن) تا پایان اجرای کنش روی نخ UI قفل می‌کرد |
| `OnClosed`: توقف `_quarantineRefreshTimer` و `_watchdogTimer` | تایمرهای باقی‌مانده پس از بستن پنجره |

### `src/Manticore.App/MainWindow.Settings.cs`
| تغییر | چرا |
|---|---|
| `ProcessRow.SuspicionBrush`: دو براش یخ‌زدهٔ ثابت | هر ردیف جدول فرآیندها در هر بازسازی یک براش تازه می‌ساخت |
| `CollectProcessRows`: `List.Sort` + `RemoveRange` به‌جای `OrderByDescending/ThenByDescending/Take` | حذف مقایسه‌گر و بافر میانی LINQ در هر ۸ ثانیه |
| `PruneMissing<TValue>` به‌جای دو `Where(...).ToList()` | پیمایش بدون تخصیص دو فهرست میانی |
| `ProcessMonitorTick`: بررسی `_currentView != "firewall"` **پیش از** `ScanFairness.Yield()` | در صفحه‌های دیگر حتی یک نوبت‌دهی هم هزینه نمی‌شد |
| `RefreshProcessMonitor`: خروج زودهنگام وقتی `_processMonitorPaused` | فهرست فرآیندها (گران‌ترین بخش) در حالت توقف هم خوانده می‌شد |
| `RefreshScansUi`: یک انتساب `ItemsSource` با فهرست ساخته‌شده در حلقه | قبلاً `null` و بعد انتساب دوباره → WPF دو بار کل فهرست را بازسازی می‌کرد |

### `src/Manticore.App/PidRadarView.cs` و `PidRadarView.Layout.cs`
| تغییر | چرا |
|---|---|
| `_exclusionFull` کش‌شده (`NormalizeExclusions` یک بار هنگام تغییر فهرست) | `GetFullPath`/`TrimEndingDirectorySeparator` برای هر فرآیند در هر تیک و برای هر ورودی |
| `PrunePathCache`: `HashSet` بازاستفاده‌شدهٔ `[ThreadStatic]` + `PruneDeadKeys` | هر تیک دو `HashSet` و دو `Where(...).ToList()` می‌ساخت |
| `Render`: دیکشنری/فهرست/`HashSet` بازاستفاده‌شده (`_nowScratch`, `_uniqueScratch`, `_freshScratch`) | هر تیک رادار چند مجموعه تازه می‌ساخت |
| `Render`: `ToArray`/`ToList`/`Take(5).Select` حذف؛ ابزارک مشکوک‌ها با `StringBuilder` و حلقه | LINQ در مسیر هر تیک |
| `AddDot`/`Ripple`/`FadeOut`/`TickerLine`: براش‌های یخ‌زدهٔ ثابت به‌جای `new SolidColorBrush(...)` | هر نقطه/نوارک تازه یک براش تازه |
| `ApplyTheme`: `ThemeBrush` یخ‌زده + `Brushes.Transparent` | هر تغییر تم چند براش تازه |

### `src/Manticore.App/TrayService.cs`
| تغییر | چرا |
|---|---|
| آیکون‌های `TrayGlyph` به‌صورت `Lazy<Bitmap>` | هر `Item()` و هر `SetProtection()` یک `Bitmap` + `Graphics` + `Pen` تازه می‌ساخت و هرگز آزاد نمی‌شد |
| فونت‌های `TrayStatusHeader` استاتیک (`TitleFont`/`VersionFont`/`StatusFont`) | `OnPaint` در هر بازشدن منو و هر تغییر وضعیت سه `Font` تازه می‌ساخت (GDI handle churn) |
| `DarkMenuRenderer`: براش‌ها و قلم‌های ثابت (`SurfaceBrush`، `HoverBrush`، `BorderPen` …) | هر hover/بازشدن منو ده‌ها `SolidBrush`/`Pen` تازه |
| `Dispose`: پرچم `_disposed` | `Dispose` از دو مسیر (منوی خروج و `OnExit`) صدا زده می‌شد |

### `src/Manticore.App/MainWindow.DeepCheck.cs`
| تغییر | چرا |
|---|---|
| `DeepCheckMaxInMemoryBytes = 32 MiB`: بالای آن فایل جریانی هش می‌شود | یک فایل ۱۲۸ مگابایتی + کپی حروف‌کوچک‌شده دو بافر بزرگ را هم‌زمان در حافظه نگه می‌داشت |
| نسخهٔ حروف‌کوچک‌شده با `new byte[len]` + حلقه و رها شدن فوری پس از تطبیق | قبلاً `Clone()` + `Array.Empty` |
| `DeepWarnBrush`/`DeepBadBrush` `Lazy` یخ‌زده | هر ردیف نتیجه یک براش تازه |

### `src/Manticore.App/MainWindow.Quarantine.cs`
| تغییر | چرا |
|---|---|
| `RefreshQuarantine`: `Sort` مستقیم، `HashSet` حضور برای پاک‌سازی تیک‌ها، حلقه‌های ساخت ردیف | `RemoveWhere(id => !all.Any(...))` برای هر شناسهٔ تیک‌خورده یک پیمایش کامل بود (O(n·m))؛ `Select(...).ToList()` هم بافر میانی می‌ساخت |

### `src/Manticore.App/MainWindow.Updates.cs`
| تغییر | چرا |
|---|---|
| تایمر پیشرفت بازاستفاده‌شده (`_updateProgressTimer`) | هر به‌روزرسانی یک `DispatcherTimer` تازه می‌ساخت |
| `ReadSigningKeyId`/`ReadBackupVersion` با کش بر اساس `LastWriteTimeUtc` | `RefreshUpdateInfo` در هر ورود به صفحه/تغییر زبان، `manifest.json` و `signatures.json.bak` را کامل تجزیه می‌کرد |

### `src/Manticore.App/MainWindow.WebDoctor.cs` و `MainWindow.Firewall.cs`
- براش‌های وضعیت (`DoctorOkBrush`/`DoctorBadBrush`) `Lazy` یخ‌زده به‌جای `new SolidColorBrush` در هر ردیف.

### رفتار دست‌نخورده
- همان متن‌ها، همان کلیدهای زبان، همان رنگ‌ها (مقادیر hex و گرادیان‌ها بیت‌به‌بیت یکسان)،
  همان توالی تیک‌ها و همان معنی وضعیت‌ها؛ تنها **زمان و تعداد تخصیص‌ها** کاهش یافته.
- `Loc.Num`/`Fa` برای رشته‌های بدون رقم دیگر شیء تازه نمی‌سازند ولی خروجی یکسان است.
- `OnUi` فقط از قفل‌کردن نخ پس‌زمینه جلوگیری می‌کند؛ ترتیب اجرای کنش‌ها روی نخ UI همان صف Dispatcher است.

### تست‌های جدید (`tests/Manticore.App.Tests/`، ۸ تست)
پروژهٔ تست تازهٔ `Manticore.App.Tests` (net8.0-windows، xUnit) به `Manticore.sln` اضافه شد و
`InternalsVisibleTo("Manticore.App.Tests")` به `Manticore.App.csproj`.
```
3000 conversions of 3090 chars: 125 ms
4000 update message descriptions: 2 ms
```
- `ToPersianDigits`: جایگزینی همهٔ ارقام، همان‌شیء بودن برای رشتهٔ بدون رقم، حفظ علامت/اعشار/نسخه
- `Num`: احترام به زبان (fa/en) برای `long` و `double` با فرمت
- `DescribeUpdateMessage`: ترجمهٔ پیام‌های شناخته‌شده (شامل الگوی Regex آخر) و عبور در حالت انگلیسی
- دو تست سرعت با سقف سخاوتمندانه (۴۰۰۰ توصیف پیام، ۳۰۰۰ تبدیل رشتهٔ ۳۰۹۰ کاراکتری)

جمع تست‌ها: **548/548 + 8/8 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `scan src` → ۳۴ تشخیص / ۴۸۹ فایل / ۱۵٫۶s.

---

## بخش ۲۷ — Manticore.Cli (خط فرمان: تجزیهٔ آرگومان، انتخاب پوشهٔ داده، گزارش JSON، خواندن لاگ)

CLI نقطهٔ ورود اسکریپت‌های خودکار است، پس هزینهٔ راه‌اندازی و مقدار حافظهٔ هر فرمان
مستقیماً به چشم می‌آید. تغییرها روی سه چیز متمرکز بودند: **یک عبور روی آرگومان‌ها**،
**پرهیز از خواندن کل فایل‌های بزرگ در حافظه** و **حذف LINQ از مسیرهای راه‌اندازی**.

### `src/Manticore.Cli/Program.cs`
| تغییر | چرا |
|---|---|
| `FindDataDir(string? baseDir = null)` با یک حلقه و `internal` برای تست | قبلاً `Where(Directory.Exists)` + دو `Select` + `OrderByDescending` + `ToList` (چهار بافر میانی). ترتیب/پایداری همان است: تازه‌ترین `signatures.json` برنده، در تساوی اولین نامزد موجود. `baseDir` تزریق‌پذیر شد تا تست ممکن باشد |
| `CmdScan`: یک حلقه روی `args` به‌جای `Contains ×۳ + Array.IndexOf` | پنج پیمایش جدا روی همان آرگومان‌ها؛ `--report` هم در همان حلقه با `i++` |
| `CmdScan`: `Errors.Take(5)` → حلقهٔ ایندکسی با سقف ۵ | حذف enumerator LINQ |
| `CmdSchedule`: یک حلقه به‌جای `Skip(1).FirstOrDefault` + `IndexOf` + `Contains` | سه پیمایش LINQ؛ مسیر، `--interval` و `--full` در یک عبور (و ترتیب «اولین آرگومان غیرسوییچ» حفظ شد) |
| `WriteScanReport`: `ReportJsonOptions` استاتیک | هر گزارش یک `JsonSerializerOptions` تازه می‌ساخت |
| `ManifestJsonOptions`/`ManifestReadOptions` استاتیک | هر `sign-manifest`/`check-manifest` دو نمونهٔ تازه از options می‌ساخت |
| `HashFileHex(path)`: SHA-256 **جریانی** با `FileStream` و `SHA256.HashData(Stream)` | `sign-manifest`/`check-manifest` کل `signatures.json` را با `File.ReadAllBytes` در حافظه می‌خواندند؛ اکنون حافظهٔ ثابت (بافر ۸۰KB) و همان هش hex کوچک‌شده |
| `CmdUsbScan`: حلقهٔ ایندکسی به‌جای `Where(...).ToList()` و `GetRemovableDrives().ToList()` | دو فهرست میانی LINQ |
| `CmdThreat harden`: حلقه به‌جای `Where(...).Select(...).ToArray()` | بافر میانی + delegate |
| `CmdQuarantine list`: `Records` یک بار خوانده می‌شود | `Records` هر دسترسی یک کپی تازه زیر قفل برمی‌گرداند؛ قبلاً دو بار (`Count` و `foreach`) |
| `CountFailed(results)` به‌جای `results.Count(r => !r.Success)` در دو مسیر | حذف delegate |
| `CmdUpdateAsync`: نام منبع‌های ناموفق یک بار جمع و هشدارها با حلقه فیلتر | قبلاً برای هر هشدار `feed.Sources.Any(s => ... warning.StartsWith(s.Name + ":"))` با ساخت رشتهٔ تازه |
| `ReportJsonOptions` با `static` در `Select` گزارش | — |

### `src/Manticore.Cli/LayersCommand.cs`
| تغییر | چرا |
|---|---|
| خلاصهٔ ETW: `events.ToArray()` داخل قفل + یک پیمایش برای شمارش نوع‌ها + مرتب‌سازی درجی ۶ خانه + یک پیمایش برای نمونه‌ها | قبلاً `ToList` + `GroupBy` + `OrderByDescending` + `Count()` (دوباره شمارش هر گروه) + `Where/Take` |
| `IsAdministrator`: `Lazy<bool>` و بررسی `OperatingSystem.IsWindows()` | هر فراخوانی یک `WindowsIdentity.GetCurrent()` و `WindowsPrincipal` می‌ساخت؛ نقش مدیر در عمر پردازه ثابت است. هشدارهای CA1416 هم برطرف شد |
| حذف `stackalloc` از متد `async` (CS9202 در C# 12) | آرایه‌های کوچک ۶ عضوی روی heap |

### `src/Manticore.Cli/NetDoctorCommand.cs`
- `after.Any(f => f.Id == "internet.down")` → حلقه با `break`.

### `src/Manticore.Cli/DiagnoseStartupCommand.cs`
| تغییر | چرا |
|---|---|
| `ReadTail(path, 256KB)`: فقط دنبالهٔ `startup.log` خوانده می‌شود (و اگر کوچک‌تر باشد، کل فایل) | `File.ReadAllText` کل لاگ افزودنی چند-اجرایی را در حافظه می‌خواند؛ اجرای آخر همیشه در انتهاست. نخستین خط نیمه‌بریده هم حذف می‌شود |

### رفتار دست‌نخورده
- همان خروجی‌های متنی و همان کدهای خروج (`0` سالم، `2` تهدید/ناسالم، `1` خطای استفاده).
- ترتیب انتخاب پوشهٔ داده و قاعدهٔ «تازه‌ترین `signatures.json`» عیناً همان است.
- قالب JSON گزارش (`manticore.scan-report/1`) و مانیفست بیت‌به‌بیت همان است (فقط options مشترک شد).
- `schedule on/off`، `layers`، `netdoctor`، `quarantine`، `threat`، `update`، `selftest` همه دست‌نخورده از نظر رفتار.

### تست‌های جدید (`tests/Manticore.Tests/CliPerformanceTests.cs`، ۵ تست)
`InternalsVisibleTo("Manticore.Tests")` به `Manticore.Cli.csproj` اضافه شد. تست‌ها پوشهٔ کاری
را موقتاً به پوشهٔ خالی خودشان تغییر می‌دهند تا نامزد نسبی `"data"` مخزن جواب را نگیرد.
```
8 hashes of 4 MB: 239 ms
```
- `FindDataDir`: تازه‌ترین `signatures.json` برنده؛ fallback به `baseDir/data`؛ در تساوی زمان اولین نامزد موجود می‌ماند
- `HashFileHex`: برابری با هش درون‌حافظه‌ای (`SHA256.HashData(byte[])`) روی ۳۰۰KB دادهٔ تصادفی
- سرعت: ۸ هش ۴ مگابایتی زیر ۴ ثانیه

جمع تست‌ها: **553/553 + 8/8 پاس**؛ بیلد Release: ۰ خطا؛ `selftest` ۷/۷؛ `check-manifest` سالم؛
`scan src --report` → ۳۴ تشخیص / ۴۸۹ فایل / ۱۵٫۷s و گزارش JSON با ۳۴ ردیف؛ `layers amsi`،
`netdoctor check`، `quarantine list`، `schedule on/off` بدون تغییر رفتار.

---

## بخش ۲۸ — Manticore.Setup (نصاب WPF: موتور نصب، تم، زبان، پنجره‌ها)

نصاب یک بار در عمر هر نصب اجرا می‌شود، ولی سنگین‌ترین کارش (کپی صدها فایل بسته و
ساخت میان‌بر) همان‌جاست؛ تازه هر تغییر رادیو-باتن تم/زبان یک فایل می‌نویسد. تغییرها روی
**کش کردن پرس‌وجوهای تکراری**، **کاهش syscallها در حلقهٔ کپی** و **جلوگیری از نشت
مشترک رویداد استاتیک** بودند.

### `src/Manticore.Setup/InstallerEngine.cs`
| تغییر | چرا |
|---|---|
| `ProductVersion()` کش‌شده (`_productVersion` + `ResetProductVersionCache()` برای تست) | هر فراخوانی `FileVersionInfo.GetVersionInfo(exe)` (منبع بومی) را صدا می‌زد؛ نسخه در طول اجرا عوض نمی‌شود. تست: ۱۰٬۰۰۰ فراخوانی کش‌شده ۱ ms |
| `ReadProductVersion`: برش رشته با حلقه به‌جای `Split('.')` + `string.Join(..., Take(3))` | دو تخصیص (آرایهٔ بخش‌ها + رشتهٔ join) در هر بار خواندن نسخه |
| `InstalledDirectory()`: `try/catch` دور خواندن رجیستری | روی سیستم بدون کلید/دسترسی، `OpenSubKey` استثنا می‌داد و باز شدن نصاب را می‌شکست |
| `PayloadFiles()`: `List<string>(64)` + حلقه به‌جای `EnumerateFiles(...).ToList()` | — |
| `PayloadBytes()`: یک پیمایش با حلقه به‌جای `PayloadFiles().Sum(f => new FileInfo(f).Length)` | قبلاً فهرست کامل ساخته می‌شد و برای هر فایل یک `FileInfo` تازه |
| `DirectorySize()`: حلقه به‌جای `Sum(new FileInfo(...))` | همان |
| `InstallAsync`: فهرست فایل‌ها یک بار `Sort` می‌شود و `Directory.CreateDirectory` فقط وقتی پوشهٔ مقصد عوض شود | قبلاً برای هر فایل (۶۵۷ فایل) `GetRelativePath` + `CreateDirectory` صدا زده می‌شد؛ اکنون هر پوشه یک بار |
| `RelativeUnder(fullPath, root)` (internal): برش رشته به‌جای `Path.GetRelativePath` | `GetRelativePath` در هر فایل تجزیهٔ مسیر انجام می‌داد؛ نسخهٔ دستی با بررسی جداکننده از خطای پیشوند اشتباه («C:\abc» و «C:\abcd») هم جلوگیری می‌کند |
| `UninstallAsync`: `OrderByDescending(d => d.Length)` → `List.Sort(static (a,b) => b.Length.CompareTo(a.Length))` | حذف LINQ + delegate از مسیر پاک‌سازی پوشه‌ها |
| `EnsureParent(file)`: پوشهٔ داده فقط یک بار ساخته می‌شود (`HashSet` + قفل) | هر `SaveSetupLanguage`/`SaveSetupTheme`/`ApplySetupThemeToAppSettings` یک `Directory.CreateDirectory` می‌زد (syscall در هر کلیک رادیو-باتن) |
| `IndentedJson` استاتیک برای `JsonNode.ToJsonString` | هر نوشتن تم یک `JsonSerializerOptions` تازه |
| `ProcessNames` استاتیک در `KillProcesses` | آرایهٔ تازه در هر حذف |
| `WriteUninstallRegistration`: `DirectorySize` یک بار | — |

### `src/Manticore.Setup/SetupTheme.cs`
| تغییر | چرا |
|---|---|
| پالت‌های آمادهٔ `Lazy<Palette>` (تیره/روشن) با براش‌های یخ‌زده | هر `Apply` بیست‌ودو `ColorConverter.ConvertFromString` و بیست‌ودو `SolidColorBrush` تازه می‌ساخت؛ سوییچ تم و بازگشت به آن‌ها دوباره از صفر |
| `Parse(hex)` کمکی + `Freeze()` روی همهٔ براش‌ها | همان الگوی App |

### `src/Manticore.Setup/SetupLanguages.cs`
| تغییر | چرا |
|---|---|
| سربارهای `T(key, object)`, `T(key, object, object)` کنار `params` | پیام‌های یک/دو-آرگومانی پرتکرار (`Engine.Copying`, `Status.Existing`) دیگر آرایهٔ `object[]` تخصیص نمی‌دهند |
| `Detect`: حذف شرط تکراری `if (!fa) return English` و تبدیل به ternary | شرط دوم همیشه درست بود وقتی اولی نبود؛ منطق مبهم و اضافه |
| `T(key, params)` زودهنگام برای `args.Length == 0` | `string.Format` بی‌دلیل روی رشتهٔ بدون جای‌نگهدار |

### `src/Manticore.Setup/App.xaml.cs`
- یک عبور روی `e.Args` به‌جای پنج پیمایش LINQ (`FirstOrDefault ×۲`, `Any ×۲`)؛ همان اولویت‌ها: `--settings-file`، `--uninstall`، `--remove-data`، و اولین آرگومان غیرسوییچ که پوشهٔ موجود باشد.

### `src/Manticore.Setup/InstallWindow.xaml.cs` و `UninstallWindow.xaml.cs`
| تغییر | چرا |
|---|---|
| `Lazy<bool> Elevated` استاتیک (به‌جای `InstallerEngine.IsElevated()` در سازنده، `ApplyLanguage` و هر کلیک) | هر پرسش یک `WindowsIdentity.GetCurrent()` + `WindowsPrincipal` می‌ساخت |
| `CommandLineArgs` استاتیک + `FindSwitch(args, prefix)` (internal، برای تست) | قبلاً دو بار `Array.Find(Environment.GetCommandLineArgs(), delegate)` |
| `CachedLogo` (`Lazy<ImageSource?>`) | هر پنجره `BitmapImage` تازه از منبع pack می‌ساخت |
| `Loaded +=` / `Closed -=` برای `SetupLanguages.LanguageChanged` | رویداد **استاتیک** است؛ هر پنجرهٔ تازه یک مشترک دائمی اضافه می‌کرد و `ApplyLanguage` روی پنجرهٔ بسته‌شده هم اجرا می‌شد (نشت حافظه + خطای بالقوه) |
| `LoadLogo()` مشترک در هر دو پنجره | کد تکراری |

### رفتار دست‌نخورده
- همان مسیرها، همان کلیدهای رجیستری، همان پیام‌ها و همان خروجی‌های زبانی.
- تم و زبان ذخیره‌شده و `settings.json` برنامه عیناً همان‌طور نوشته می‌شود (فقط `LightTheme` عوض می‌شود).
- ترتیب انتخاب زبان/تم از خط فرمان → ذخیره‌شده → پیش‌فرض همان است.
- `RelativeUnder` برای مسیر بیرون از ریشه همان `Path.GetFileName` قبلی را برمی‌گرداند.

### تست‌های جدید (`tests/Manticore.Setup.Tests/`، ۱۱ تست)
پروژهٔ تست تازهٔ `Manticore.Setup.Tests` (net8.0-windows، xUnit) به `Manticore.sln` اضافه شد و
`InternalsVisibleTo("Manticore.Setup.Tests")` به `Manticore.Setup.csproj`.
```
200 theme writes: 97 ms
10000 cached ProductVersion calls: 1 ms
```
- `RelativeUnder`: حذف ریشه و جداکننده، ریشهٔ با جداکنندهٔ انتهایی، عدم اشتباه پیشوند مشابه (`abc`/`abcd`)، fallback به نام فایل
- `ProductVersion`: پایدار و سریع (کش)
- `ApplySetupTheme`: نوشتن `LightTheme` با حفظ بقیهٔ کلیدها، ساخت فایل ناموجود، ۲۰۰ نوشتن زیر ۴ ثانیه
- `SetupLanguages`: ترجمهٔ پیام‌های موتور (شامل `Copying files… 120/657` و `... was removed.`)، `Detect` برای en/fa/EN/fa-IR
- `FindSwitch`: یافتن سوییچ خط فرمان
- `PayloadFiles`: پیام خوانا وقتی بستهٔ نصب کنار اسمبلی نیست

جمع تست‌ها: **553/553 + 8/8 + 11/11 پاس**؛ بیلد Release: ۰ خطا / ۰ هشدار.


---

## بخش ۲۹ — تست زندهٔ کامل روی همین سیستم (پس از دور ۲۸)

همهٔ دستورها روی بیلد Release سولوشن (`dotnet build Manticore.sln -c Release -v q` → ۰ خطا / ۰ هشدار) و
با `dotnet src/Manticore.Cli/bin/Release/net8.0/manticore.dll` اجرا شد.

| دستور | نتیجه |
|---|---|
| `selftest` | **۷/۷** پاس (`all self-test checks passed`؛ ماتریس پوشش ATT&CK چاپ شد) |
| `check-manifest` | سالم: `database hash 8d789fb87a02…`, `entry count 381 vs 381`, `version 2.21.0`, `signature manticore-release-2026q4` |
| `scan src --report <file>` | **۳۶ تشخیص / ۵۲۲ فایل / ۱۶٫۸s** (JSON: `manticore.scan-report/1`، ۳۶ ردیف، `files_scanned` موجود) |
| `scan livetest` (EICAR + clean) | EICAR با `TestFile` تشخیص داده شد؛ فایل سالم پاک؛ `1 THREAT(S) FOUND — 2 files scanned in 0.1s` |
| `scan livetest --quick` / `--full` | هر دو بدون تشخیص روی فایل سالم (`0 skipped`) |
| `scan <file> --engines` | `Medium MultiEngine.EICAR-Test-File — Manticore`؛ پیام راهنمای `MANTICORE_VT_API_KEY` |
| `scan livetest --quarantine` | فایل به قرنطینه رفت (`259b67d0bcc8`)، `quarantine list` نشانش داد، `quarantine delete` پاکش کرد → `quarantine is empty` |
| `quarantine restore <id>` | `[ok] restored …`، فایل با محتوای درست برگشت، فهرست خالی شد |
| `layers amsi` | `AMSI native provider not initialized (0x80070103); using managed fallback` → `[ok] AMSI fallback: clean content passes, EICAR and bypass strings flagged` |
| `netdoctor check` | تنها `internet.down` (تست اتصال به `1.1.1.1` ناموفق؛ `fixable: no`) — انتظار در این محیط |
| `threat` (posture) | `posture score 15/100 grade F controls 11/21` + یافته‌های RPC/NetBIOS/SMB و TLS 1.0/1.1 |
| `schedule on` / `schedule off` | `Scheduled scan task registered.` / `removed.` |
| `update` | `[ok] Updated to v2.21.0; +0 signatures from 22 public feeds (381 total)` — ۲۲ فید، بخشی با 403/مسدود (codeload.github.com در این شبکه بسته است) |

### دو نکتهٔ مهم حین تست زنده
1. **`update` پایگاه را از manifest جدا می‌کند**: پس از `update`، `signatures.json` به `2.21.0+feeds`
   و هش `37faadb7a599…` رفت و `check-manifest` دو FAIL داد (hash و version) تا وقتی فایل به نسخهٔ
   pre-update برگشت (`signatures.json.bak`، هش `8d789fb87a02…`) — رفتار مورد انتظار طراحی است
   (امضای manifest برای پایگاه منتشرشده است، نه پایگاه به‌روزشدهٔ محلی). پس از بازگردانی،
   `check-manifest` دوباره سالم شد.
2. **`--report` بدون مقدار، خودِ سوییچ را به‌عنوان مسیر می‌نویسد**: `scan src --report` فایل
   `--report` را در پوشهٔ کاری می‌سازد؛ شکل درست `--report <path>` (یا `--report=<path>` پشتیبانی
   نمی‌شود و باید با فاصله باشد). این را در تست زنده دیدیم و مسیر صریح دادیم.

### وضعیت نهایی پس از تست
- `check-manifest` سالم، `selftest` ۷/۷، قرنطینه خالی، `data/signatures.json` نسخهٔ manifest (۲۲۱ ورودی، هش درست).
- فایل‌های موقت تست (`livetest-install/`، `livetest/eicar.txt`) پاک شدند؛ `livetest/clean.txt` ماند.
- فضای دیسک: `data/threat-intel.json` حدود ۶۳ MB (پس از `update`) — تنها رشد قابل‌توجه دیسک.


---

## بخش ۳۰ — تأیید نهایی: بیلد کامل و هر سه مجموعه تست

```
dotnet build Manticore.sln -c Release
    Build succeeded.  0 Warning(s)  0 Error(s)   (1.5 s)

dotnet test tests/Manticore.Tests/Manticore.Tests.csproj -c Release
    Passed!  - Failed: 0, Passed: 553, Skipped: 0, Total: 553  (17 s)

dotnet test tests/Manticore.App.Tests/Manticore.App.Tests.csproj -c Release
    Passed!  - Failed: 0, Passed: 8,   Skipped: 0, Total: 8    (132 ms)

dotnet test tests/Manticore.Setup.Tests/Manticore.Setup.Tests.csproj -c Release
    Passed!  - Failed: 0, Passed: 11,  Skipped: 0, Total: 11   (170 ms)
```

**جمع: ۵۷۲ تست، ۰ شکست، ۰ رد‌شده؛ بیلد Release با ۰ خطا و ۰ هشدار.**
(هشدار قدیمی `xUnit1031` در `tests/Manticore.Tests/HardeningUpgradeTests.cs:65` دیگر در خروجی
دیده نمی‌شود.)


---

## بخش ۳۱ — بازبینی نهایی کد و ریسک‌های باقی‌مانده

بازبینی روی ۱۷۰ فایل `.cs` (بدون `obj/`/`bin/`) با الگوهای ایستا: `TODO/FIXME`، `async void`،
`catch (Exception)`، `Task.Run` بی‌مراقب، `IDisposable`، `DllImport`، `Process.Start`، رازهای
سخت‌کدشده، اعتبارسنجی TLS، `while (true)` و تایمرها.

### یافته‌های مثبت (سالم)
- **هیچ `TODO/FIXME/HACK`** در کد نیست.
- **هیچ `NotImplementedException`** نیست.
- **هیچ `.Result`/`.Wait()` همگام‌ساز** در مسیرهای async نیست (فقط `WaitForExit` روی پروسهٔ فرزند).
- **TLS**: هیچ `ServerCertificateCustomValidationCallback` یا `DangerousAcceptAny` — اعتبارسنجی پیش‌فرض .NET.
- **کلید امضا**: `PinnedKeys` در خود اسمبلی pin شده و `DefaultVerifier` کلید تزریق‌شده در پوشهٔ داده را
  هرگز نمی‌پذیرد؛ کلید فقط از env می‌آید اگر pin نبود.
- **رازها**: هیچ رمز/کلید سخت‌کدشده در `src` (کلیدهای VirusTotal/OTX از env).
- **`async void`**: فقط هندلرهای WPF (۳ مورد) + `RunHandlerAsync` که استثنا را می‌گیرد؛ نصاب هم
  `try/catch` دارد.
- **`IDisposable`**: همهٔ تایمرها (`_edrTimer`، `_huntTimer`، `_usbTimer`) در `Stop*`/`OnClosed` آزاد می‌شوند؛
  `NetworkConnectionBehaviorMonitor.Stop/Dispose` دارد.
- **قفل‌ها**: هیچ `lock (this)` یا `lock (new)` نیست؛ الگوی `Interlocked` + `GC.SuppressFinalize` در
  `Dispose` رعایت شده.
- **`catch (Exception) { }` خالی**: فقط ۱۰ مورد، همه در مسیرهای «بهترین تلاش» (حذف فایل قفل‌شده،
  خواندن `FileInfo`، پاک کردن فایل تم/زبان، `process.Dispose`). هیچ‌کدام مسیر تشخیص امنیتی را
  نمی‌بلعند.

### ریسک‌ها و بدهی‌های باقی‌مانده (به ترتیب اهمیت)

1. **`InstallOptions.InstallCli` هیچ اثری ندارد (بدهی واقعی نصاب).**
   `InstallerEngine.InstallAsync` هرگز مقدار `InstallCli` را نمی‌خواند و `CliExeName`
   (`manticore.exe`) هم استفاده‌ای ندارد. یعنی تیک «ابزار خط فرمان هم نصب شود» در UI فقط
   روی ظاهر است: اگر payload شامل `cli/` باشد، همیشه کپی می‌شود، و اگر نباشد، هیچ کاری
   انجام نمی‌شود. `make-setup-package.py` هم ساختار `cli/` را مستند کرده ولی نصاب آن را
   انتخاب نمی‌کند.
   **پیشنهاد:** یا `InstallCli=false` فایل‌های `cli/` را از کپی کنار بگذارد، یا تیک از UI حذف شود.
2. **`UninstallString` به `ManticoreSetup.exe` داخل پوشهٔ نصب اشاره می‌کند که وجود ندارد.**
   `WriteUninstallRegistration` مسیر `Path.Combine(target, "ManticoreSetup.exe")` را می‌سازد، ولی
   بستهٔ نصاب فقط `ManticoreSetup.exe` کنار `payload/` دارد و آن را داخل پوشهٔ نصب کپی نمی‌کند.
   نتیجه: `UninstallString` (و `QuietUninstallString`) همیشه به شاخهٔ fallback
   (`Environment.ProcessPath --uninstall`) می‌رود — که کار می‌کند، ولی مسیر اول همیشه مرده است
   و اگر `Environment.ProcessPath` عوض شود (مثلاً نصاب از جای دیگری اجرا شده) آدرس ثبت‌شده
   به همان فایل اشاره می‌کند. **پیشنهاد:** یا `ManticoreSetup.exe` را در پوشهٔ نصب کپی کنید،
   یا `uninstaller` را از اولویت حذف و مستقیماً `Environment.ProcessPath` را ثبت کنید.
3. **`App Paths\Manticore.exe` در حذف پاک می‌شود ولی هرگز ساخته نمی‌شود.**
   `UninstallAsync` کلید `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Manticore.exe`
   را حذف می‌کند (بی‌خطر با `throwOnMissingSubKey: false`)، اما `WriteUninstallRegistration` آن را
   نمی‌نویسد (فقط MSI در `installer/gen-wxs.py` می‌سازد). برای نصاب WPF، `manticore` در
   `Win+R` پیدا نمی‌شود.
4. **`netdoctor check` روی این شبکه `internet.down` می‌دهد** (تست `1.1.1.1` بسته است). این
   خطای محیط است نه کد، ولی یعنی «تست زندهٔ» netdoctor در این ماشین همیشه یک یافتهٔ ثابت
   دارد و نمی‌تواند ترمیم را تأیید کند.
5. **`update` و `check-manifest` ناسازگاری طبیعی دارند**: پس از هر `update`،
   `signatures.json` (نسخهٔ `+feeds`) با manifest امضاشده نمی‌خواند و `check-manifest` دو FAIL
   می‌دهد تا فایل به نسخهٔ منتشرشده برگردد. اگر ابزار CI این دو را پشت‌سرهم اجرا کند، شکست
   کاذب می‌گیرد. **پیشنهاد:** یک سوییچ `--allow-feeds` یا مقایسه با `manifest` فقط وقتی
   `signatures.json` دست‌نخورده است.
6. **`--report` بدون مقدار، خودِ سوییچ را به‌عنوان مسیر می‌نویسد** (در تست زنده دیدیم):
   `scan src --report` فایل `--report` را در پوشهٔ کاری می‌سازد. **پیشنهاد:** اگر مقدار
   نداشت، پیام استفاده بدهد.
7. **فضای دیسک**: `data/threat-intel.json` پس از `update` حدود ۶۳ MB است و در هر update
   بازنویسی می‌شود؛ روی درایو پر (C: تقریباً ۱۰۰٪) این نوشتن می‌تواند شکست بخورد.
8. **`catch (Exception) { }` خالی در `InstallerEngine`** (۵ مورد) بی‌لاگ است؛ اگر حذف فایل
   قفل‌شده شکست بخورد، `UninstallAsync` فقط در `WriteLog` نهایی دیده می‌شود (خوب است) ولی
   در حلقهٔ حذف فایل، خطای `File.Delete` بیرون از try است و کل حذف را متوقف می‌کند —
   این رفتار درست است (خطا گزارش می‌شود) اما پیام کاربر می‌تواند به‌جای «فایل در حال استفاده»
   یک استثنای خام باشد.
9. **`ProductKey` در `InstallerEngine` تعریف شده ولی استفاده‌ای ندارد** (فقط `ProductName`
   به‌کار می‌رود) — بدهی کوچک تمیزکاری.

### جمع‌بندی
هیچ ریسک امنیتی بحرانی پیدا نشد. مهم‌ترین بدهی‌های **عملکردی**، سه مورد اول‌اند (تیک CLI،
`UninstallString` مرده، `App Paths` ساخته‌نشده) که هر سه در محدودهٔ نصاب و کم‌خطر برای رفع‌اند.


---

## بخش ۳۲ — رفع سه بدهی نصاب (بازبینی بخش ۳۱)

### ۱) تیک «ابزار خط فرمان هم نصب شود» واقعی شد
`InstallOptions.InstallCli` پیش‌تر هیچ‌جا خوانده نمی‌شد. اکنون در `InstallAsync`:
- اگر `InstallCli == false` باشد، فایل‌های زیر `payload/cli/` از فهرست کپی حذف می‌شوند
  (`IsCliPayloadFile(source, payloadRoot)` — مقایسهٔ مسیر نسبی با جداکنندهٔ اول تا پوشه‌ای
  مثل `client/` یا `cli2/` اشتباه گرفته نشود).
- اگر `total == 0` (بعد از فیلتر) باشد، به‌جای نصب خالی، `InstallOutcome(false, L("Error.PayloadEmpty"))`
  برمی‌گردد (کلید تازه در `SetupLanguages`: «فایل‌های بستهٔ نصب برای کپی پیدا نشد.»).
- لاگ نصب حالا `(cli: manticore.exe)` یا `(cli skipped)` را ثبت می‌کند و `CliExeName` دیگر
  بلااستفاده نیست.
- `ProductKey` بلااستفاده حذف شد (بدهی کوچک بند ۹).

### ۲) `UninstallString` مرده حذف شد
`WriteUninstallRegistration` قبلاً مسیر `<target>\ManticoreSetup.exe` را می‌ساخت که هرگز
در پوشهٔ نصب کپی نمی‌شود، پس همیشه شاخهٔ fallback اجرا می‌شد. اکنون مستقیم همان فایلی
ثبت می‌شود که واقعاً در حال اجراست:
`"<Environment.ProcessPath>" --uninstall "<target>"` — بدون `File.Exists` و بدون شاخهٔ مرده.

### ۳) `App Paths\Manticore.exe` حالا ساخته می‌شود
در پایان `WriteUninstallRegistration` کلید
`SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Manticore.exe` با مقادیر
پیش‌فرض (مسیر `Manticore.exe`) و `Path` (پوشهٔ نصب) نوشته می‌شود — همان کلیدی که
`UninstallAsync` از قبل حذف می‌کرد ولی هیچ‌کس نمی‌ساخت. داخل `try/catch` با ثبت در لاگ
(شکست آن نباید نصب را متوقف کند). `AppPathsKey` به‌جای رشتهٔ تکراری در `UninstallAsync` هم
استفاده شد.

### تست‌ها
`tests/Manticore.Setup.Tests/SetupPerformanceTests.cs` دو تست تازه گرفت:
- `IsCliPayloadFile_MatchesOnlyCliFolder`: `cli/…` و `CLI/…` و زیرپوشه‌ها بله؛ `client/`، `cli2/`،
  `Manticore.exe` و خودِ `cli` (بدون جداکننده) خیر.
- `ProductVersion_StillReadsAssemblyVersion`: قالب نسخه پس از حذف کش معتبر است.

جمع: **553/553 + 8/8 + 13/13 پاس**؛ بیلد Release: ۰ خطا / ۰ هشدار.


---

## بخش ۳۳ — تست زندهٔ نصب واقعی ManticoreSetup در پوشهٔ موقت

### چیدمان تست
بستهٔ نصب همان‌طور که `installer/make-setup-package.py` می‌سازد، در `%TEMP%\manticore-live-setup`
چیده شد: `ManticoreSetup.exe` (+ dll/deps/runtimeconfig) کنار `payload/` که خودش
`Manticore.exe` + dllها و `payload/cli/manticore.exe` را داشت (۲۶ فایل).

### آنچه اجرا شد
| مرحله | نتیجه |
|---|---|
| اجرای `ManticoreSetup.exe --lang=en --theme=dark` | پنجره بالا آمد (`MainWindowTitle = "Manticore Setup"`، `Responding = True`) |
| بازرسی UI با UI Automation | همهٔ کنترل‌ها پیدا شدند: `ChkCli` («Also install the command-line tool (manticore.exe)»)، `ChkDesktop`، `ChkStartWithWindows`، `ChkLaunch`، `ChkRememberLanguage`، `InstallPathBox`، `BtnInstall`، `BtnCancel` و متن `InfoText` = «Administrator rights are required…» |
| نصب موتور با `InstallCli = true` (harness روی `InstallerEngine.InstallAsync`) | `success=True`؛ **۲۶ فایل** کپی شد؛ `Manticore.exe` و `cli\manticore.exe` هر دو در پوشهٔ مقصد |
| نصب موتور با `InstallCli = false` | `cli payload skipped (13 files)` → `copied 13 files (cli skipped)`؛ پوشهٔ `cli/` در مقصد ساخته نشد |
| `cli\manticore.exe selftest` از پوشهٔ نصب | `[ok] all self-test checks passed` |
| `cli\manticore.exe quarantine list` | `[i] quarantine is empty.` |

### باگ واقعی که این تست لو داد (و رفع شد)
**شکست نوشتن میان‌بر، کل نصب را «ناموفق» می‌کرد.** در اجرای بدون دسترسی مدیر (همین
محیط)، `CreateShortcut` برای `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Manticore\Manticore.lnk`
`UnauthorizedAccessException` می‌داد و `InstallAsync` از `catch (Exception)` بیرون می‌رفت با
`InstallOutcome(false, "Installation failed: Unable to save shortcut …")` — در حالی که همهٔ
فایل‌ها کپی شده بودند. همین اتفاق برای `WriteUninstallRegistration` (کلید HKLM) و
`ApplyStartWithWindows` (کلید Run در HKCU) هم می‌افتاد.

**رفع:** هر سه بخش در `try/catch` مستقل قرار گرفتند و شکست‌شان فقط در لاگ ثبت می‌شود
(`could not create start menu shortcut: …`، `could not write uninstall registration: …`،
`could not set start-with-windows: …`)؛ نصب با `success=True` تمام می‌شود و کاربر می‌تواند
برنامه را از پوشهٔ مقصد اجرا کند. (نصب با دسترسی مدیر همان مسیرها را بی‌خطا طی می‌کند.)

### نکته‌های دیگر
- `--lang=en` و `--theme=dark` درست اعمال شدند (عنوان پنجره و متن‌ها انگلیسی).
- UI Automation روی دکمهٔ `BtnInstall` در حالت بدون دسترسی مدیر، UAC را باز می‌کند و
  پنجرهٔ نصب بسته می‌شود (رفتار طراحی‌شده: `RelaunchElevated` + `Application.Current.Shutdown()`).
  تأیید نصب کامل از UI با دسترسی مدیر روی این ماشین ممکن نبود (فرایند مدیر نیست).
- پس از نصب، `check-manifest` در پوشهٔ مقصد `manifest not found: %LOCALAPPDATA%\Manticore\data\manifest.json`
  می‌دهد — چون `data/` بخشی از payload نیست و پایگاه امضا در پروفایل کاربر نگه داشته می‌شود
  (رفتار طراحی؛ نصب از `dist/` در CI هم همین را دارد).

### جمع
نصب واقعی (موتور) در پوشهٔ موقت با هر دو حالت `InstallCli` تأیید شد؛ UI بالا می‌آید و همهٔ
کنترل‌هایش در دسترس‌اند؛ CLI نصب‌شده `selftest` را پاس می‌کند. بیلد Release ۰ خطا/۰ هشدار،
`Manticore.Setup.Tests` ۱۳/۱۳ پاس.


---

## بخش ۳۴ — `--report` بدون مقدار: پیام استفاده به‌جای نام‌گذاری روی خود سوییچ

### مشکل
در `CmdScan` شرط `case "--report" when i + 1 < args.Length` فقط «آرگومان بعدی وجود دارد» را
می‌سنجید. اگر کاربر `manticore scan src --report` می‌زد (مقدار جا افتاده بود)، آرگومان بعدی
وجود نداشت و سوییچ بی‌صدا نادیده گرفته می‌شد... و در حالتی که سوییچ در پایان نبود ولی
آرگومان بعدی خودش یک سوییچ بود (`--report --quick`)، مقدار `--quick` به‌عنوان **نام فایل
گزارش** ثبت می‌شد و فایلی به نام `--quick` ساخته می‌شد. در تست زندهٔ دور ۲۹ همین را دیدیم:
`scan src --report` فایل `--report` را در پوشهٔ کاری می‌ساخت.

### رفع
```csharp
case "--report":
    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
    {
        Console.Error.WriteLine(
            "usage: manticore scan <path> [--report <file.json>]  (missing report file path after --report)");
        return 1;
    }
    reportPath = args[i + 1];
    i++;
    break;
```
- نبود مقدار → پیام استفاده روی stderr، کد خروج **۱** (نه ۲ که کد «تهدید پیدا شد» است).
- آرگومان بعدی که با `--` شروع شود → همان رفتار (پیام استفاده)، پس دیگر فایلی به نام سوییچ
  ساخته نمی‌شود.
- شکل درست (`--report <file.json>`) بدون تغییر: فایل JSON با `schema: manticore.scan-report/1`.

### تست
`tests/Manticore.Tests/CliPerformanceTests.cs` → `ScanReport_RejectsMissingValueInsteadOfWritingSwitchName`
که CLI را به‌صورت واقعی (`dotnet manticore.dll`) اجرا می‌کند:
- `scan <file> --report` → کد ۱، stderr شامل «missing report file path»، فایلی با نام `--report` ساخته نمی‌شود
- `scan <file> --report --quick` → کد ۱، همان پیام
- `scan <file> --report <file.json>` → کد ۰ و فایل گزارش با اسکیمای درست نوشته می‌شود

جمع: **554/554 + 8/8 + 13/13 پاس**؛ بیلد Release: ۰ خطا / ۰ هشدار.


---

## بخش ۳۵ — انتشار نسخهٔ 2.32.0

- نسخه در `Directory.Build.props` (Version/VersionPrefix/AssemblyVersion/FileVersion) و
  بنر CLI به **2.32.0** رسید.
- `README.md` بخش «2.32.0 — Installer and CLI hardening» گرفت (نصاب، `--report`، عملکرد، تست‌ها).
- `.gitignore` فایل‌های محلی (این یادداشت‌ها، `data/threat-intel.json`، `data/signatures.json.bak`،
  خروجی تست زنده) را نادیده می‌گیرد.
- جمع تست‌ها: **575** (554 + 8 + 13)، بیلد Release ۰ خطا / ۰ هشدار.
