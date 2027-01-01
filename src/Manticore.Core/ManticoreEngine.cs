using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Manticore.Core.Models;
using Manticore.Core.Signatures;

namespace Manticore.Core;

public sealed class ManticoreEngine
{
    public const int MaxFileBytes = 128 * 1024 * 1024;
    private SignatureDatabase _db;
    private Detection.ThreatIntelIndex _intel = Detection.ThreatIntelIndex.Empty;
    private Detection.KevCatalog _kev = Detection.KevCatalog.Empty;
    private Detection.MlModel _mlModel = Detection.MlModel.Empty;

    /// <summary>
    /// سهم پردازنده‌ای که اسکن اجازه دارد مصرف کند (۵..۹۰ درصد از کل هسته‌ها).
    /// پیش‌فرض محافظه‌کارانه است تا پنجره، نشانگر ماوس و برنامه‌های کاربر روان
    /// بمانند؛ مقدار را می‌توان از تنظیمات یا کد عوض کرد.
    /// </summary>
    public static int CpuBudgetPercent
    {
        get => Scheduling.ScanFairness.CpuBudgetPercent;
        set => Scheduling.ScanFairness.Reconfigure(value);
    }

    /// <summary>زمان‌بند انصاف مشترک برای کارهای پس‌زمینه.</summary>
    public Scheduling.ScanFairness Fairness => Scheduling.ScanFairness.Shared;
    public event Action<long, long>? Progress;
    public SignatureDatabase Database => Volatile.Read(ref _db);
    public int SignatureCount => Database.Count;

    /// <summary>تعداد قواعد YARA بارگذاری‌شده در پایگاه امضا (برای نمایش در UI).</summary>
    public int YaraRuleCount => Database.Rules.Count;
    public int ThreatIntelCount => Volatile.Read(ref _intel).Count;

    public ManticoreEngine(SignatureDatabase db)
    {
        db.RebuildIndex();
        _db = db;
    }

    /// <summary>Enable deep static + sandbox analysis for executables (Full protection).</summary>
    public bool DeepAnalysisEnabled { get; set; }

    /// <summary>
    /// شبیه‌ساز سندباکس داخل تجزیهٔ عمیق. اگر کاربر در تنظیمات
    /// «SandboxAnalysisEnabled» را خاموش کند، این پرچم هم خاموش می‌شود و
    /// StaticDeepAnalyzer.Run بدون شبیه‌سازی اجرا می‌شود (تجزیهٔ ایستا می‌ماند).
    /// </summary>
    public bool SandboxEmulationEnabled { get; set; } = true;

    /// <summary>
    /// مسیرهای مستثنی (پوشه یا فایل). در اسکن فایلی و اسکن درختی اعمال می‌شود
    /// تا کاربر بتواند یک پوشه را از اسکن و قرنطینه کنار بگذارد.
    /// </summary>
    /// <summary>
    /// اگر نخستین عامل هیوریستیکِ PE (مثل امضای مشکوک API) تشخیص داده شود،
    /// بقیهٔ لایه‌ها (اسکریپت، سند، کرم، فیشینگ، CVE، شبیه‌ساز) دیگر اجرا نمی‌شوند.
    /// برای بایت‌های غیرمتنی این لایه‌ها تقریباً همیشه بی‌نتیجه‌اند و فقط متن
    /// چندمگابایتی می‌ساختند؛ با این پرچم از آن هزینه صرف‌نظر می‌شود. پیش‌فرض
    /// خاموش است تا رفتار «همهٔ لایه‌ها» دست‌نخورده بماند.
    /// </summary>
    public bool FastPathForBinaryPe { get; set; }

    /// <summary>آیا محتوای غیرمتنی شبیه اسکریپت/سند است؟ (برای پرچم FastPathForBinaryPe)</summary>
    private static bool LooksTextual(ReadOnlySpan<byte> bytes)
    {
        var sample = Math.Min(bytes.Length, 4096);
        if (sample < 8) return false;
        var printable = 0;
        for (var i = 0; i < sample; i++)
        {
            var b = bytes[i];
            if (b is 0x09 or 0x0A or 0x0D or >= 0x20 and <= 0x7E or >= 0xC0) printable++;
        }
        return printable >= sample * 0.85;
    }

    public IReadOnlyList<string> Exclusions
    {
        get => _exclusions;
        set => Volatile.Write(ref _exclusions, value is null ? Array.Empty<string>() : value.ToArray());
    }
    private string[] _exclusions = Array.Empty<string>();

    /// <summary>آیا این مسیر (یا زیرمسیرهایش) مستثنی است؟</summary>
    public bool IsExcluded(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (IsSignatureDataFile(path)) return true;
        // نرمال‌سازی مسیر ورودی تا «c:\Windows\» و «C:/Windows» یکسان دیده شوند.
        path = path.Trim();
        var exclusions = Volatile.Read(ref _exclusions);
        if (exclusions.Length == 0) return false;
        // تطبیق با ExclusionPolicy انجام می‌شود: مسیر کامل/نرمال‌شده، بدون
        // جداکنندهٔ پایانی، و نام‌های کوتاه ۸.۳ در فهرست استثنا نادیده گرفته می‌شوند
        // تا مسیری مثل PROGRA~1 نتواند از مقایسهٔ رشته‌ای با پوشهٔ سیستمی فرار کند.
        return Manticore.Core.Settings.ExclusionPolicy.Matches(path, exclusions);
    }

    public void ReplaceDatabase(SignatureDatabase db)
    {
        db.RebuildIndex();
        var previous = Interlocked.Exchange(ref _db, db);
        // ایندکس‌های پایگاه قبلی (الگو، قاعده، هش) آزاد می‌شوند تا حافظهٔ هر دو
        // پایگاه هم‌زمان نگه داشته نشود؛ اگر دوباره لازم شد خودش بازسازی می‌کند.
        if (!ReferenceEquals(previous, db)) previous?.ReleaseIndexes();
    }

    /// <summary>
    /// «حافظه‌ی ایمنی»: امضای محلی ساخته‌شده از یک نمونه‌ی قرنطینه‌شده را به پایگاه
    /// جاری اضافه می‌کند (در حافظه). خروجی true یعنی ردیف تازه‌ای اضافه شد.
    /// </summary>
    public bool RememberQuarantined(string? sha256, string? sha1, string? md5, string threatName, string severity = "High")
    {
        var entry = Detection.QuarantineSignatureMemory.FromHashes(sha256, sha1, md5, threatName, severity);
        if (entry is null) return false;
        var current = Database;
        if (current.TryGetSha256(entry.Sha256!, out _)) return false;
        var merged = current.Merge(new[] { entry }, current.Version);
        ReplaceDatabase(merged);
        return merged.Count > current.Count;
    }

    /// <summary>Install a freshly loaded threat-intel index for the next scans.</summary>
    public void ReplaceIntel(Detection.ThreatIntelIndex intel) =>
        Interlocked.Exchange(ref _intel, intel ?? Detection.ThreatIntelIndex.Empty);

    /// <summary>فهرست KEV بارگذاری‌شده از فید (برای تطبیق CVE در محتوای فایل).</summary>
    public Detection.KevCatalog Kev => Volatile.Read(ref _kev);
    public int KevCount => Kev.Count;

    /// <summary>نصب فهرست KEV تازه (پس از به‌روزرسانی فیدها).</summary>
    public void ReplaceKev(Detection.KevCatalog kev) =>
        Interlocked.Exchange(ref _kev, kev ?? Detection.KevCatalog.Empty);

    /// <summary>مدل ML بارگذاری‌شده (اگر <c>data/ml-model.json</c> باشد).</summary>
    public Detection.MlModel MlModel => Volatile.Read(ref _mlModel);

    /// <summary>نصب مدل ML تازه (پس از به‌روزرسانی داده یا بارگذاری دستی).</summary>
    public void ReplaceMlModel(Detection.MlModel model) =>
        Interlocked.Exchange(ref _mlModel, model ?? Detection.MlModel.Empty);

    public static ManticoreEngine LoadDefault(string dataDir = "data")
    {
        // اگر پوشهٔ داده پایگاه فشرده (.mcd) دارد همان خوانده می‌شود، وگرنه
        // signatures.json. (پیش‌تر فقط signatures.json خوانده می‌شد و CLI با
        // پایگاه فشرده همیشه خطا می‌داد.)
        var compact = Path.Combine(dataDir, "signatures.mcd");
        var dbPath = File.Exists(compact) ? compact : Path.Combine(dataDir, "signatures.json");
        var engine = new ManticoreEngine(SignatureDatabase.LoadFromFile(dbPath));
        engine.ReplaceIntel(Detection.ThreatIntelIndex.Load(dataDir));
        engine.ReplaceKev(Detection.KevCatalog.Load(dataDir));
        engine.ReplaceMlModel(Detection.MlModel.ResolveModelFile(dataDir) is { } modelFile
            ? Detection.MlModel.LoadFromFile(modelFile)
            : Detection.MlModel.Empty);
        // پوشهٔ دادهٔ خودِ موتور (پایگاه امضا، امضای manifest، threat-intel و کلیدها)
        // هرگز نباید هدف اسکن شود: پایگاه امضا عیناً حاوی رشته‌های الگوهای بدافزار است
        // (مثلاً امضای sekurlsa::logonpasswords) و اسکن آن با هر اجرا چند «تهدید»
        // کاذب روی خود فایل signatures.json گزارش می‌کند. این استثنا به استثناهای
        // کاربر اضافه می‌شود، نه اینکه جای‌شان را بگیرد.
        // علاوه بر خودِ پوشه، هر «data» زیرپوشه‌ای که signatures.json دارد هم مستثنی
        // می‌شود تا نسخهٔ همراه بیلد/تست‌ها (bin/.../data) هم خود-اسکن نشود.
        try
        {
            var own = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dataDir));
            if (own.Length > 0)
            {
                var existing = engine.Exclusions;
                var merged = new List<string>(existing.Count + 1) { own };
                for (var i = 0; i < existing.Count; i++)
                    if (!string.Equals(existing[i], own, StringComparison.OrdinalIgnoreCase))
                        merged.Add(existing[i]);
                engine.Exclusions = merged;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            // مسیر نسبی/نامعتبر: استثنای پوشهٔ داده اعمال نمی‌شود ولی بارگذاری ادامه دارد.
            Manticore.Core.Diagnostics.AppLog.Swallow("ManticoreEngine.LoadDefault", ex);
        }
        return engine;
    }

    /// <summary>
    /// آیا این فایل خودِ پایگاه امضا/دادهٔ موتور است؟ فایل‌های <c>signatures.json</c>،
    /// <c>signatures.mcd</c>، <c>signatures.json.bak</c> و <c>threat-intel.json</c> در هر
    /// مسیری، چون محتوای‌شان عیناً رشته‌های الگوی بدافزار را دارد و اسکن‌شان همیشه
    /// «تهدید کاذب» می‌دهد. این تابع فقط برای مسیرهای خارج از پوشهٔ دادهٔ خود موتور است
    /// (پوشهٔ داده از طریق Exclusions پوشش داده می‌شود).
    /// </summary>
    private static bool IsSignatureDataFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var name = Path.GetFileName(path);
        return name.Equals("signatures.json", StringComparison.OrdinalIgnoreCase)
            || name.Equals("signatures.json.bak", StringComparison.OrdinalIgnoreCase)
            || name.Equals("signatures.mcd", StringComparison.OrdinalIgnoreCase)
            || name.Equals("threat-intel.json", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// اسکن یک بافر در حافظه با همان خط لولهٔ Detect (بدون I/O دیسک). برای
    /// تست‌ها و بنچمارک موتور تا اثر «خواندن فایل» از «تشخیص» جدا شود.
    /// </summary>
    internal FileScanResult ScanBuffer(byte[] bytes, string label, CancellationToken ct = default)
    {
        var clock = Stopwatch.StartNew();
        var budget = MaxFileBytes;
        var entries = 512;
        var threat = Detect(new ReadOnlyMemory<byte>(bytes), label, label, Database, 0, ref budget, ref entries, ct);
        return new FileScanResult
        {
            FilePath = label, Threat = threat, IsThreat = threat is not null,
            FileSize = bytes.Length, ScanDurationMs = clock.ElapsedMilliseconds
        };
    }

    public FileScanResult ScanFile(string path, CancellationToken ct = default)
    {
        var clock = Stopwatch.StartNew();
        try
        {
            path = Path.GetFullPath(path);
            // مسیرهای مستثنی «بررسی‌نشده» هستند، نه تهدید و نه پاک.
            if (IsExcluded(path))
                return new FileScanResult
                {
                    FilePath = path, Status = FileScanStatus.Skipped,
                    Error = "Path is excluded from scanning by user settings.",
                    ScanDurationMs = clock.ElapsedMilliseconds
                };
            // یک فایل آرشیو (zip/tar/gz) که از طریق لینک باز شده باید بررسی شود؛ فقط
            // پیمایش درختی روی reparse point را رد می‌کند (CollectFiles) تا حلقه ایجاد نشود.
            if (!File.Exists(path))
                throw new InvalidDataException("Path is not a regular file.");
            Scheduling.ScanFairness.Shared.Yield(ct);
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                bufferSize: 1 << 16, FileOptions.SequentialScan);
            if (stream.Length > MaxFileBytes)
            {
                // فایل‌های بزرگ‌تر از سقف دیگر «بررسی‌نشده» رها نمی‌شوند: ابتدا با
                // نگاشت حافظه و پنجرهٔ سرتاسری هش و امضاهای بایتی بررسی می‌شوند و
                // فقط اگر آن‌جا چیزی پیدا نشد با وضعیت Skipped و پیام صریح برمی‌گردند
                // تا کاربر بداند فایل کامل تحلیل نشده است.
                var partial = ScanLargeFile(path, stream.Length, ct);
                if (partial is not null)
                    return new FileScanResult
                    {
                        FilePath = path, Threat = partial, IsThreat = true,
                        FileSize = stream.Length, ScanDurationMs = clock.ElapsedMilliseconds
                    };
                throw new InvalidDataException("File exceeds the 128 MiB scan limit; not verified clean.");
            }
            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            // بافر خوانده شد؛ دستهٔ فایل دیگر لازم نیست و زودتر آزاد می‌شود (کاهش
            // فشار روی GC در اسکن انبوهِ هزاران فایل).
            stream.Dispose();
            ct.ThrowIfCancellationRequested();
            var budget = MaxFileBytes;
            var entries = 512;
            var threat = Detect(new ReadOnlyMemory<byte>(bytes), path, path, Database, 0, ref budget, ref entries, ct);
            return new FileScanResult
            {
                FilePath = path, Threat = threat, IsThreat = threat is not null,
                FileSize = bytes.Length, ScanDurationMs = clock.ElapsedMilliseconds
            };
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
                                       or ArgumentException or NotSupportedException or System.Security.SecurityException
                                       or IndexOutOfRangeException)
        {
            return new FileScanResult
            {
                FilePath = path, Status = FileScanStatus.Skipped,
                Error = ex.Message, ScanDurationMs = clock.ElapsedMilliseconds
            };
        }
    }

    /// <summary>
    /// اسکن فایل بزرگ‌تر از سقف بدون بار کردن کامل آن در حافظه: هش‌های شناخته‌شده
    /// روی کل فایل محاسبه و با پایگاه تطبیق داده می‌شوند و امضاهای بایتی روی
    /// پنجره‌های ۴ مگابایتیِ سرتاسری جست‌وجو می‌شوند. خروجی null یعنی «چیزی پیدا
    /// نشد» — نه «پاک»؛ فراخوان همان Skipped را برمی‌گرداند.
    /// </summary>
    private ThreatInfo? ScanLargeFile(string path, long length, CancellationToken ct)
    {
        const int window = 4 * 1024 * 1024;
        var db = Database;
        try
        {
            using var mapped = System.IO.MemoryMappedFiles.MemoryMappedFile.CreateFromFile(
                path, FileMode.Open, null, 0, System.IO.MemoryMappedFiles.MemoryMappedFileAccess.Read);
            using var view = mapped.CreateViewAccessor(0, 0, System.IO.MemoryMappedFiles.MemoryMappedFileAccess.Read);

            // ۱) هش‌ها: SHA-256 کل فایل روی نمای نگاشت‌شده (بدون کپی در heap).
            // قبلاً SHA-1 و MD5 بی‌قید و شرط روی کل فایل (تا ۱۲۸MB) محاسبه می‌شدند حتی
            // وقتی پایگاه هیچ مدخل sha1/md5 ندارد — سه عبور کامل روی دیسک. حالا هر کدام
            // فقط وقتی حساب می‌شود که ایندکس متناظر خالی نباشد.
            var sha256 = HashMapped(view, length, SHA256.Create());
            if (db.TryGetSha256(sha256, out var bySha) && bySha is not null)
                return ThreatFromEntry(bySha, path, length, "sha256");
            if (db.Sha1Index.Count > 0)
            {
                var sha1 = HashMapped(view, length, SHA1.Create());
                if (db.TryGetSha1(sha1, out var bySha1) && bySha1 is not null)
                    return ThreatFromEntry(bySha1, path, length, "sha1");
            }
            if (db.Md5Index.Count > 0)
            {
                var md5 = HashMapped(view, length, MD5.Create());
                if (db.TryGetMd5(md5, out var byMd5) && byMd5 is not null)
                    return ThreatFromEntry(byMd5, path, length, "md5");
            }

            // ۲) امضاهای بایتی و قواعد متنی روی پنجره‌های ۴ مگابایتی با هم‌پوشانی
            // (یک مگابایت) تا امضایی که روی مرز پنجره می‌افتد از دست نرود.
            var buffer = new byte[window + 1024 * 1024];
            long offset = 0;
            while (offset < length)
            {
                ct.ThrowIfCancellationRequested();
                var take = (int)Math.Min(buffer.Length, length - offset);
                view.ReadArray(offset, buffer, 0, take);
                // بدون کپی: پنجرهٔ نخست کل بافر را دارد و پنجرهٔ آخر فقط take بایت معتبر
                // دارد؛ ReadOnlyMemory بریده‌شده هیچ آرایهٔ تازه‌ای نمی‌سازد (قبلاً پنجرهٔ
                // آخر ToArray می‌شد و پنج مگابایت اضافه در هر پنجره کپی می‌شد).
                var slice = new ReadOnlyMemory<byte>(buffer, 0, take);
                var budget = MaxFileBytes;
                var entries = 512;
                // پنجرهٔ نخست ممکن است MZ/PE معتبری نداشته باشد؛ در پنجره‌های بعدی
                // فقط امضاهای بایتی و قواعد متنی معنا دارند.
                var threat = Detect(slice, path, path, db, 0, ref budget, ref entries, ct);
                if (threat is not null) return threat;
                if (take < buffer.Length) break;
                offset += window;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
                                       or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            return null;
        }
        return null;
    }

    private static string HashMapped(System.IO.MemoryMappedFiles.MemoryMappedViewAccessor view, long length, HashAlgorithm algorithm)
    {
        using (algorithm)
        {
            var buffer = new byte[1 << 20];
            long offset = 0;
            while (offset < length)
            {
                var take = (int)Math.Min(buffer.Length, length - offset);
                view.ReadArray(offset, buffer, 0, take);
                algorithm.TransformBlock(buffer, 0, take, null, 0);
                offset += take;
            }
            algorithm.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
            return Convert.ToHexString(algorithm.Hash!).ToLowerInvariant();
        }
    }

    private static ThreatInfo ThreatFromEntry(Signatures.SignatureEntry entry, string path, long length, string matchedBy)
    {
        var severity = Enum.TryParse<ThreatSeverity>(entry.Severity, true, out var sev) ? sev : ThreatSeverity.High;
        var caution = entry.Untrusted || entry.Confidence < UntrustedMinConfidence;
        if (caution) severity = DowngradeSeverity(severity);
        var details = string.IsNullOrWhiteSpace(entry.Description) ? "Matched signature" : entry.Description;
        if (caution)
        {
            var why = entry.Untrusted ? "public feed signature (unverified)" : $"low confidence {entry.Confidence}";
            details = Join(details, $"Caution: {why} — severity reduced");
        }
        return new ThreatInfo
        {
            FilePath = path,
            ThreatName = entry.Name,
            DetectionType = DetectionType.SignatureHash,
            Severity = severity,
            Details = details,
            FileSize = length,
            Evidence = $"large-file {matchedBy} match · {entry.Family ?? "unknown"}",
            Sha256 = entry.Sha256 ?? string.Empty,
            Source = "manticore"
        };
    }

    /// <summary>حداقل اطمینان یک امضای «تأییدنشده» برای آنکه با شدت اصلی خودش گزارش شود.</summary>
    internal const int UntrustedMinConfidence = 50;

    /// <summary>
    /// تبدیل یک تطبیق امضا به <see cref="ThreatInfo"/> با اعمال سیاست اطمینان:
    /// امضاهای واردشده از فیدهای عمومی (<c>Untrusted</c>) یا امضاهای کم‌اطمینان
    /// (<c>Confidence</c> کمتر از آستانه) شدتشان یک پله پایین می‌آید و در
    /// <c>Details</c> هم صریح ذکر می‌شود تا کاربر گزارش را با احتیاط بخواند.
    /// امضاهای پایگاه امضاشده و تست EICAR هرگز تغییر نمی‌کنند.
    /// </summary>
    private static ThreatInfo ThreatFromSignature(SignatureEntry match, string label, string outer,
        string sha, int fileSize, DetectionType kind, string evidence)
    {
        var severity = Enum.TryParse<ThreatSeverity>(match.Severity, true, out var parsed)
            ? parsed : ThreatSeverity.High;
        var isTestFile = IsEicarTestName(match.Name);
        var caution = !isTestFile && (match.Untrusted || match.Confidence < UntrustedMinConfidence);
        if (caution) severity = DowngradeSeverity(severity);
        var details = label == outer
            ? Join(match.Description, match.Family, evidence)
            : Join($"Inside archive: {label}", match.Description, evidence);
        if (caution)
        {
            var why = match.Untrusted
                ? "public feed signature (unverified)"
                : $"low confidence {match.Confidence}";
            details = Join(details, $"Caution: {why} — severity reduced");
        }
        return new ThreatInfo
        {
            FilePath = label,
            ThreatName = match.Name,
            DetectionType = isTestFile ? DetectionType.TestFile : kind,
            Severity = severity,
            Sha256 = outer == label ? sha : string.Empty,
            FileSize = fileSize,
            Evidence = evidence,
            Source = match.Vendor ?? "manticore",
            Details = details
        };
    }

    /// <summary>
    /// نام تشخیصی که به فایل آزمایشی EICAR اشاره می‌کند. پیش‌تر فقط نام دقیق
    /// «EICAR-Test-File» پذیرفته می‌شد؛ ولی پایگاه امضا چند قاعدهٔ YARA دیگر هم
    /// دارد که روی همین محتوا تطبیق می‌کنند (yara-rules-community.eicar،
    /// elastic-protections.Multi_EICAR، Neo23x0.SUSP_Just_EICAR و ...). چون
    /// Severity آن‌ها High است، MatchRules اول همان‌ها را برمی‌گرداند و نتیجه
    /// به‌جای DetectionType.TestFile با DetectionType.SignatureRule گزارش می‌شد.
    /// </summary>
    internal static bool IsEicarTestName(string? name) =>
        !string.IsNullOrEmpty(name) && name.Contains("EICAR", StringComparison.OrdinalIgnoreCase);

    internal static ThreatSeverity DowngradeSeverity(ThreatSeverity severity) => severity switch
    {
        ThreatSeverity.Critical => ThreatSeverity.High,
        ThreatSeverity.High => ThreatSeverity.Medium,
        ThreatSeverity.Medium => ThreatSeverity.Low,
        _ => ThreatSeverity.Low
    };

    private const int MaxCaseFoldBytes = 64 * 1024 * 1024;

    /// <summary>
    /// اسکن با تأیید چندموتوره: اگر موتور محلی تشخیص قطعی نداده باشد، هش فایل از
    /// موتورهای بیرونی (مثلاً VirusTotal با گزارش Bitdefender/Avast/Avira) پرسیده می‌شود
    /// و فقط با رسیدن به حد نصاب رأی، تهدید ثبت می‌شود. محتوای فایل ارسال نمی‌شود.
    /// </summary>
    public async Task<FileScanResult> ScanFileWithEnginesAsync(string path,
        Engines.MultiEngineConsensus consensus, CancellationToken ct = default)
    {
        if (consensus is null) throw new ArgumentNullException(nameof(consensus));
        var local = ScanFile(path, ct);
        if (local.Threat is { } existing
            && existing.DetectionType is not (DetectionType.Heuristic or DetectionType.TestFile))
            return local;

        var sha = await ComputeSha256Async(path, ct).ConfigureAwait(false);
        if (sha.Length == 0) return local;
        var identity = new Engines.FileIdentity(sha, local.FileSize, Path.GetFileName(path), path);
        var verdict = await consensus.EvaluateAsync(identity, ct).ConfigureAwait(false);
        if (!verdict.IsThreat) return local;

        var threat = new ThreatInfo
        {
            FilePath = path,
            ThreatName = verdict.ThreatName,
            DetectionType = DetectionType.MultiEngine,
            Severity = verdict.Severity,
            Sha256 = sha,
            FileSize = local.FileSize,
            Details = verdict.Details,
            Evidence = string.Join(", ", verdict.CorroboratingEngines),
            Source = "multi-engine",
            CorroboratingEngines = verdict.CorroboratingEngines
        };
        return local with
        {
            IsThreat = true,
            Threat = threat,
            Status = FileScanStatus.Completed
        };
    }

    private static async Task<string> ComputeSha256Async(string path, CancellationToken ct)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                64 * 1024, useAsync: true);
            using var sha = SHA256.Create();
            var hash = await sha.ComputeHashAsync(stream, ct).ConfigureAwait(false);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                       or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            return string.Empty;
        }
    }

    private ThreatInfo? Detect(ReadOnlyMemory<byte> memory, string outer, string label,
        SignatureDatabase db, int depth, ref int budget, ref int entries, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        // پنجرهٔ پنج‌مگابایتی فایل بزرگ فقط بایت‌های خودش را دارد؛ Detect نباید بایت‌های
        // کهنهٔ پنجرهٔ قبل را ببیند. AsSpan() روی Memory بریده‌شده هیچ کپی‌ای نمی‌سازد
        // (قبلاً هر پنجرهٔ آخر ToArray می‌شد) و هش‌ها مستقیم روی Span محاسبه می‌شوند؛
        // فقط لایه‌هایی که امضای byte[] می‌خواهند کپی می‌گیرند.
        var bytes = memory.Span;
        // کپی کامل بافر فقط برای ZipArchive/TarReader/GZipStream لازم است و تنبل ساخته
        // می‌شود: قبلاً برای هر فایل (حتی وقتی PE/امضا نتیجه را داده بود) یک ToArray()
        // کامل ساخته می‌شد.
        byte[]? bytesArray = null;
        // اگر ایندکس‌ها آزاد شده بودند، همین‌جا بازسازی می‌شوند (هزینه یک بار).
        db.EnsureIndexes();
        // انصاف: پیش از پردازش هر فایل، اگر این کارگر بیش از سهمش از زمان دیوار
        // مصرف کرده باشد یک نفس کوتاه می‌گیرد تا UI و ماوس روان بماند.
        Scheduling.ScanFairness.Shared.Yield(ct);
        var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        // MD5 فقط در صورت نیاز (وجود مدخل md5 در پایگاه) محاسبه می‌شود؛
        // پیش‌تر در هر اسکن یک عبور کامل MD5 روی همه‌ی بایت‌ها اجرا می‌شد.
        var md5 = db.Md5Index.Count > 0 ? Convert.ToHexString(MD5.HashData(bytes)).ToLowerInvariant() : string.Empty;
        SignatureEntry? match = null;
        var kind = DetectionType.SignatureHash;
        string evidence = string.Empty;

        // ترتیب: sha256 → sha1 → md5. هش‌های ۴۰ رقمی فقط وقتی محاسبه می‌شوند که
        // پایگاه واقعاً مدخل sha1 داشته باشد تا هزینه‌ی اضافه به هر اسکن تحمیل نشود.
        // MD5 هم فقط وقتی محاسبه می‌شود که پایگاه مدخل md5 داشته باشد (برای فایل‌های
        // ده‌ها مگابایتی این یک عبور کامل کمتر روی داده است).
        if (!db.TryGetSha256(sha, out match) || match is null)
        {
            match = null;
            if (db.Sha1Index.Count > 0)
            {
                var sha1 = Convert.ToHexString(SHA1.HashData(bytes)).ToLowerInvariant();
                if (db.TryGetSha1(sha1, out match)) evidence = $"sha1 {sha1}";
            }
            if (match is null && db.Md5Index.Count > 0 && db.TryGetMd5(md5, out match)) { }
        }

        var analysis = match is null ? PeAnalyzer.Analyze(bytes) : PeAnalysis.NotPe;
        if (match is null && analysis.Imphash is { } imphash && db.TryGetImphash(imphash, out var byImphash))
        {
            match = byImphash;
            kind = DetectionType.SignatureImphash;
            evidence = $"imphash {imphash}";
        }

        if (match is null && db.Rules.Count > 0)
        {
            var upper = db.NeedsCaseFold && bytes.Length <= MaxCaseFoldBytes ? ToUpperAscii(bytes) : Array.Empty<byte>();
            // ایندکس قاعده‌ها ممکن است هم‌زمان با جایگزینی پایگاه بازسازی شود؛ یک
            // ناسازگاری گذرا نباید کل اسکن فایل (و کل کارگر اسکن) را بیندازد.
            (YaraRule Rule, SignatureEntry Source, string? Identifier)? ruleMatch = null;
            try { ruleMatch = db.MatchRules(bytes, upper, ct); }
            catch (IndexOutOfRangeException) { db.RebuildIndex(); }
            if (ruleMatch is { } rm)
            {
                match = rm.Source;
                kind = DetectionType.SignatureRule;
                evidence = $"{rm.Rule.Name} ({rm.Identifier})";
            }
        }

        if (match is null && db.Patterns.Count > 0)
        {
            try { match = db.MatchPlainPatterns(bytes, ct); }
            catch (IndexOutOfRangeException) { db.RebuildIndex(); }
            if (match is not null) kind = DetectionType.SignaturePattern;
        }

        if (match is null && db.FuzzyEntries.Count > 0 && bytes.Length <= FuzzyHash.MaxAnalyzedBytes)
        {
            var sketch = FuzzyHash.Compute(bytes);
            if (sketch.Length > 0)
                foreach (var (stored, source) in db.FuzzyEntries)
                {
                    var similarity = FuzzyHash.Similarity(sketch, stored);
                    var threshold = Math.Clamp(source.FuzzyThreshold, 0.5, 1.0);
                    if (similarity < threshold) continue;
                    match = source;
                    kind = DetectionType.SignatureFuzzy;
                    evidence = $"fuzzy similarity {similarity:P0}";
                    break;
                }
        }

        if (match is null && db.SsdeepEntries.Count > 0 && bytes.Length <= Ssdeep.MaxAnalyzedBytes)
        {
            var ssdeep = Ssdeep.Compute(bytes);
            if (ssdeep.Length > 0)
            {
                var bestScore = -1;
                SignatureEntry? bestSource = null;
                foreach (var (stored, source) in db.SsdeepEntries)
                {
                    var score = Ssdeep.Compare(ssdeep, stored);
                    if (score < 0) continue;
                    var similarity = score / 100.0;
                    var threshold = Math.Clamp(source.FuzzyThreshold, 0.5, 1.0);
                    if (similarity < threshold) continue;
                    if (score > bestScore) { bestScore = score; bestSource = source; }
                }
                if (bestSource is not null)
                {
                    match = bestSource;
                    kind = DetectionType.SignatureFuzzy;
                    evidence = $"ssdeep similarity {bestScore / 100.0:P0}";
                }
            }
        }

        if (match is not null)
            return ThreatFromSignature(match, label, outer, sha, bytes.Length, kind, evidence);

        // UPX-packed PE: unpack statically and scan the hidden payload with the same pipeline
        if (analysis.IsPe && depth < 3 && UpxUnpacker.TryUnpack(bytes) is { } unpacked)
        {
            var inner = Detect(new ReadOnlyMemory<byte>(unpacked.Payload), outer, label + "::UPX", db, depth + 1, ref budget, ref entries, ct);
            if (inner is not null)
                return inner with
                {
                    Details = Join(
                        $"Inside UPX-packed payload ({unpacked.Method}, {unpacked.Format}, {unpacked.Payload.Length} bytes):",
                        inner.Details)
                };
        }

        // classic packer/loader pattern keeps its established name and severity;
        // the weighted classifier below covers everything else it flags
        if (analysis.IsPe && !analysis.HasAuthenticode && analysis.HasWritableExecutableSection
            && analysis.MaxSectionEntropy >= 7.4 && analysis.EntryPointOutsideSections)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = "Heuristic.PE.PackedUnsigned",
                DetectionType = DetectionType.Heuristic, Severity = ThreatSeverity.Medium,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = $"entropy {analysis.MaxSectionEntropy:F2}",
                Details = "Unsigned PE with writable+executable section, high entropy and entry point outside sections (packer/loader pattern)."
            };

        // مدل ML آموزش‌دیده (اگر data/ml-model.json بار شده باشد) پیش از طبقه‌بند
        // وزنی دستی اجرا می‌شود؛ اگر مدل نباشد، رفتار قبلی دست‌نخورده می‌ماند.
        var mlModel = Volatile.Read(ref _mlModel);
        if (analysis.IsPe && mlModel.IsLoaded)
        {
            var mlFeatures = Detection.HeuristicClassifier.Features(analysis);
            if (mlModel.IsMalicious(mlFeatures))
            {
                var p = mlModel.Score(mlFeatures);
                return new ThreatInfo
                {
                    FilePath = label, ThreatName = "Heuristic.PE.MlModel",
                    DetectionType = DetectionType.Heuristic, Severity = ThreatSeverity.High,
                    Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                    Evidence = $"ml probability {p:0.000} (model v{mlModel.Version})",
                    Details = $"Trained ML classifier (v{mlModel.Version}, {mlModel.TrainingSamples} samples, " +
                              $"accuracy {mlModel.Accuracy:P1}) scored this PE {p:0.000} >= threshold {mlModel.Threshold:0.00}."
                };
            }
        }

        // ML-style weighted verdict over the full feature set (defender-style inline model)
        var verdict = Detection.HeuristicClassifier.Score(analysis);
        if (analysis.IsPe && verdict.IsMalicious)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = "Heuristic.PE.MLClassifier",
                DetectionType = DetectionType.Heuristic, Severity = ThreatSeverity.High,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = $"score {verdict.Score:0.00}",
                Details = Join("Weighted feature classifier crossed the malicious threshold:",
                    string.Join(" | ", verdict.Findings))
            };

        if (analysis.IsPe && analysis.SuspiciousImports.Count > 0)
        {
            var threat = new ThreatInfo
            {
                FilePath = label, ThreatName = "Heuristic.PE.SuspiciousApiSet",
                DetectionType = DetectionType.Heuristic, Severity = ThreatSeverity.Medium,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = string.Join("; ", analysis.SuspiciousImports),
                Details = Join($"Static PE behaviour: {string.Join("; ", analysis.SuspiciousImports)}",
                    $"sections={analysis.SectionCount}, entropy={analysis.MaxSectionEntropy:F2}, signed={analysis.HasAuthenticode}")
            };
            // باینری PE با تشخیص قطعی هیوریستیک: لایه‌های متنی/سندی/شبیه‌ساز
            // دیگر فقط هزینه‌اند؛ در حالت سریع همین‌جا برمی‌گردیم.
            if (FastPathForBinaryPe && !LooksTextual(bytes)) return threat;
        }

        if (analysis.IsPe && verdict.IsSuspicious)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = "Heuristic.PE.SuspiciousFeatures",
                DetectionType = DetectionType.Heuristic, Severity = ThreatSeverity.Medium,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = $"score {verdict.Score:0.00}",
                Details = Join("Weighted feature classifier crossed the suspicion threshold:",
                    string.Join(" | ", verdict.Findings))
            };

        // keylogger / infostealer static import view (hook + exfiltration API sets)
        if (analysis.IsPe && PeKeylogger.Heuristic(bytes) is { Severity: var klSev, Evidence: var klEv })
            return new ThreatInfo
            {
                FilePath = label, ThreatName = "Heuristic.PE.KeyloggerTooling",
                DetectionType = DetectionType.Heuristic, Severity = klSev,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = klEv,
                Details = Join("Keyboard-hook/raw-input imports paired with network exfiltration APIs:", klEv)
            };

        // AMSI-style layered script inspection for text payloads
        if (match is null && Detection.ScriptDeobfuscator.LooksLikeScript(bytes))
        {
            var script = Detection.ScriptDeobfuscator.Inspect(bytes);
            if (script.IsMalicious)
                return new ThreatInfo
                {
                    FilePath = label, ThreatName = "Heuristic.Script.Obfuscated",
                    DetectionType = DetectionType.Heuristic, Severity = ThreatSeverity.High,
                    Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                    Evidence = $"{script.Findings.Count} behaviour marker(s), {script.LayersDecoded} layer(s) decoded",
                    Details = Join($"Deobfuscated layers: {script.LayersDecoded}",
                        string.Join(" | ", script.Findings.Select(f => $"L{f.Layer}: {f.Marker} — {f.Snippet}")))
                };
        }

        // worm / file-infector heuristics: self-replication, propagation, embedded PE overlay
        var worm = Detection.WormHeuristics.Analyze(label, bytes);
        if (worm.IsMalicious)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = worm.ThreatName,
                DetectionType = DetectionType.Heuristic, Severity = worm.Severity,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = $"worm score {worm.Score}",
                Details = Join(string.Join(" | ", worm.Findings))
            };

        // office macros, LNK/HTA/REG/URL document droppers (مسیر span: بدون کپی بافر)
        var document = Detection.DocumentAnalyzer.Analyze(label, bytes);
        if (document is { IsMalicious: true })
            return new ThreatInfo
            {
                FilePath = label, ThreatName = document.ThreatName,
                DetectionType = DetectionType.Heuristic, Severity = document.Severity,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = $"document score {document.Score}",
                Details = Join(string.Join(" | ", document.Findings))
            };

        // CVEهای فهرست CISA KEV: ارجاع صریح به CVE در محتوای فایل (اسکریپت اکسپلویت،
        // سند، ابزار) — بدون نیاز به قاعدهٔ جدید، با هر به‌روزرسانی فید پوشش می‌گیرد.
        if (Volatile.Read(ref _kev) is { HasAny: true } kev && kev.Match(bytes) is { } kevHit)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = $"Exploit.{kevHit.Cve}",
                DetectionType = DetectionType.Heuristic,
                Severity = kevHit.Ransomware ? ThreatSeverity.Critical : ThreatSeverity.High,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = $"{kevHit.Cve} in CISA KEV",
                Source = "manticore-kev",
                Details = Join($"{kevHit.Cve} — {kevHit.Name}",
                    kevHit.Ransomware ? "known ransomware campaign use" : "known exploited vulnerability")
            };

        // known-exploited-CVE payload artefacts (KEV-style catalog)
        if (Detection.CveExploitScanner.Analyze(bytes) is { } cveHit)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = $"Exploit.{cveHit.Cve}",
                DetectionType = DetectionType.Heuristic, Severity = cveHit.Severity,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = cveHit.Evidence, Source = "manticore-cve",
                Details = Join($"{cveHit.Cve} — {cveHit.Name}", cveHit.Description)
            };

        // phishing links/pages/shortcuts not covered by any feed yet
        var phishing = Detection.PhishingDetector.Analyze(label, bytes);
        if (phishing.IsPhishing)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = "Phishing.Heuristic",
                DetectionType = DetectionType.Heuristic, Severity = ThreatSeverity.Medium,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = $"phishing score {phishing.Score}",
                Details = Join(string.Join(" | ", phishing.Reasons))
            };

        // batch/cmd/script semantics (plain-ASCII droppers the deobfuscator does not decode)
        var labelExt = Path.GetExtension(label).ToLowerInvariant();
        if (labelExt is ".bat" or ".cmd" or ".ps1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".wsf" or ".hta"
            || Detection.StaticDeepAnalyzer.LooksLikeScriptContent(bytes))
        {
            var deep = Detection.StaticDeepAnalyzer.Analyze(label, bytes, runSandbox: false);
            if (deep.IsMalicious)
                return new ThreatInfo
                {
                    FilePath = label, ThreatName = "Heuristic.Script.DeepStatic",
                    DetectionType = DetectionType.Heuristic, Severity = deep.Severity,
                    Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                    Evidence = $"deep score {deep.Score}",
                    Details = Join(string.Join(" | ", deep.Findings))
                };
        }

        // deep static + sandbox emulation for executables (Full protection)
        if (DeepAnalysisEnabled && match is null && Detection.StaticDeepAnalyzer.HandlesContent(label, bytes))
        {
            var deep = Detection.StaticDeepAnalyzer.Analyze(label, bytes, runSandbox: SandboxEmulationEnabled);
            if (deep.IsMalicious)
                return new ThreatInfo
                {
                    FilePath = label, ThreatName = "Heuristic.PE.DeepAnalysis",
                    DetectionType = DetectionType.Heuristic, Severity = deep.Severity,
                    Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                    Evidence = $"deep score {deep.Score} ({deep.SandboxStopReason ?? "no sandbox"})",
                    Details = Join(string.Join(" | ", deep.Findings))
                };
        }

        // threat-intelligence matches from the automatically updated feeds
        var intel = Volatile.Read(ref _intel);
        if (intel.HasAny && intel.Match(bytes, sha) is { } hit)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = "ThreatIntel.KnownIndicator",
                DetectionType = DetectionType.Heuristic, Severity = ThreatSeverity.High,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Evidence = $"{hit.Kind}:{hit.Value}",
                Source = hit.Source,
                Details = Join($"Matched threat-intel {hit.Kind} indicator {hit.Value}",
                    $"threat={hit.Threat}", $"family={hit.Family}", $"source={hit.Source}")
            };

        if (HasZipMagic(bytes))
        {
            if (depth >= 3) throw new InvalidDataException("Nested archive depth limit reached.");
            ZipArchive archive;
            try
            {
                archive = new ZipArchive(new MemoryStream(bytesArray ??= bytes.ToArray(), false), ZipArchiveMode.Read);
            }
            catch (InvalidDataException)
            {
                // جادوبایت PK دارد ولی آرشیو معتبر نیست؛ تهدید قطعی هم پیدا نشده — ادامه با بقیه بررسی‌ها
                return null;
            }
            using (archive)
            foreach (var entry in archive.Entries)
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrEmpty(entry.Name)) continue;
                // نام مدخل آرشیو دادهٔ مهاجم است: «../..\Windows\...» نباید در برچسب
                // مسیر (label) و در نتیجه در گزارش/لاگ به شکل مسیر واقعی ظاهر شود.
                if (IsUnsafeEntryName(entry.FullName)) continue;
                if (--entries < 0 || entry.Length > 32 * 1024 * 1024 || entry.Length > budget)
                    throw new InvalidDataException("Archive entry or expanded-size budget exceeded.");
                using var content = entry.Open();
                using var output = new MemoryStream();
                var buffer = new byte[8192];
                int read;
                while ((read = content.Read(buffer)) != 0)
                {
                    ct.ThrowIfCancellationRequested();
                    if (output.Length + read > 32 * 1024 * 1024 || output.Length + read > budget)
                        throw new InvalidDataException("Archive expansion budget exceeded.");
                    budget -= read;
                    output.Write(buffer, 0, read);
                }
                var detection = Detect(new ReadOnlyMemory<byte>(output.GetBuffer(), 0, (int)output.Length), outer,
                    label + "::" + entry.FullName, db, depth + 1, ref budget, ref entries, ct);
                if (detection is not null) return detection;
            }
            return null;
        }

        if (HasTarMagic(bytes))
        {
            if (depth >= 3) throw new InvalidDataException("Nested archive depth limit reached.");
            using var tarStream = new MemoryStream(bytesArray ??= bytes.ToArray(), false);
            using var reader = new System.Formats.Tar.TarReader(tarStream);
            while (reader.GetNextEntry() is { } entry)
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrEmpty(entry.Name) || entry.DataStream is null) continue;
                if (IsUnsafeEntryName(entry.Name)) continue;
                if (entry.EntryType is not (System.Formats.Tar.TarEntryType.RegularFile
                    or System.Formats.Tar.TarEntryType.V7RegularFile
                    or System.Formats.Tar.TarEntryType.ContiguousFile)) continue;
                if (--entries < 0 || entry.Length > 32 * 1024 * 1024 || entry.Length > budget)
                    throw new InvalidDataException("Archive entry or expanded-size budget exceeded.");
                using var output = new MemoryStream();
                var buffer = new byte[8192];
                int read;
                while ((read = entry.DataStream.Read(buffer)) != 0)
                {
                    ct.ThrowIfCancellationRequested();
                    if (output.Length + read > 32 * 1024 * 1024 || output.Length + read > budget)
                        throw new InvalidDataException("Archive expansion budget exceeded.");
                    budget -= read;
                    output.Write(buffer, 0, read);
                }
                var detection = Detect(new ReadOnlyMemory<byte>(output.GetBuffer(), 0, (int)output.Length), outer,
                    label + "::" + entry.Name, db, depth + 1, ref budget, ref entries, ct);
                if (detection is not null) return detection;
            }
            return null;
        }

        if (HasGzipMagic(bytes))
        {
            if (depth >= 3) throw new InvalidDataException("Nested archive depth limit reached.");
            using var gzipInput = new MemoryStream(bytesArray ??= bytes.ToArray(), false);
            using var gzip = new GZipStream(gzipInput, CompressionMode.Decompress);
            using var output = new MemoryStream();
            var buffer = new byte[8192];
            int read;
            while ((read = gzip.Read(buffer, 0, buffer.Length)) != 0)
            {
                ct.ThrowIfCancellationRequested();
                if (output.Length + read > 32 * 1024 * 1024 || output.Length + read > budget)
                    throw new InvalidDataException("Archive expansion budget exceeded.");
                budget -= read;
                output.Write(buffer, 0, read);
            }
            return Detect(new ReadOnlyMemory<byte>(output.GetBuffer(), 0, (int)output.Length), outer,
                label + "::gunzip", db, depth + 1, ref budget, ref entries, ct);
        }
        return null;
    }

    /// <summary>
    /// نام مدخل آرشیو فقط برای برچسب‌گذاری و گزارش استفاده می‌شود؛ نام‌های
    /// شامل مسیر مطلق یا «..» را رد می‌کنیم تا هیچ‌جا به‌عنوان مسیر واقعی
    /// تفسیر نشوند (path traversal در متن گزارش/لاگ).
    /// </summary>
    private static bool IsUnsafeEntryName(string? name)
    {
        if (string.IsNullOrEmpty(name)) return true;
        if (name.Contains(':', StringComparison.Ordinal)) return true;
        if (name.StartsWith('/') || name.StartsWith('\\')) return true;
        if (name.Contains("..", StringComparison.Ordinal)) return true;
        return false;
    }

    private static bool HasZipMagic(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 4 || bytes[0] != 0x50 || bytes[1] != 0x4B) return false;
        return (bytes[2], bytes[3]) is (0x03, 0x04) or (0x05, 0x06) or (0x07, 0x08);
    }

    private static bool HasGzipMagic(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 4 && bytes[0] == 0x1F && bytes[1] == 0x8B && bytes[2] == 0x08;

    private static bool HasTarMagic(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 512) return false;
        if (bytes[257] != (byte)'u' || bytes[258] != (byte)'s' || bytes[259] != (byte)'t'
            || bytes[260] != (byte)'a' || bytes[261] != (byte)'r') return false;
        var stored = 0;
        var digits = 0;
        for (var i = 148; i < 156; i++)
        {
            var b = bytes[i];
            if (b is (byte)' ' or 0) { if (digits > 0) break; else continue; }
            if (b is < (byte)'0' or > (byte)'7') return false;
            stored = (stored << 3) | (b - (byte)'0');
            digits++;
        }
        if (digits == 0) return false;
        var sum = 0;
        for (var i = 0; i < 512; i++)
            sum += i is >= 148 and < 156 ? 32 : bytes[i];
        return sum == stored;
    }

    public async Task<ScanReport> ScanAsync(string path, ScanMode mode = ScanMode.Custom,
        ThreatAction action = ThreatAction.LogOnly, Quarantine.QuarantineManager? quarantine = null,
        CancellationToken ct = default)
    {
        if (action == ThreatAction.Quarantine && quarantine is null)
            throw new ArgumentException("Quarantine action requires a quarantine manager.");
        path = Path.GetFullPath(path);
        if (!File.Exists(path) && !Directory.Exists(path)) throw new FileNotFoundException("Scan path not found.", path);
        var report = new ScanReport { Mode = mode };
        var files = await Task.Run(() => CollectFiles(path, mode, quarantine?.RootPath, IsExcluded, ct), ct);
        long done = 0;
        // گزارش‌دهی بدون قفل مشترک: هر کارگر نتیجه را در کانال می‌ریزد و یک
        // مصرف‌کنندهٔ واحد همهٔ به‌روزرسانی‌های گزارش را انجام می‌دهد. قفل‌گرفتن
        // روی report در حلقهٔ موازی، فایل‌ها را عملاً سریال می‌کرد.
        var results = System.Threading.Channels.Channel.CreateUnbounded<(string File, FileScanResult Result)>(
            new System.Threading.Channels.UnboundedChannelOptions { SingleReader = true });
        // سقف موازی‌بودن بر اساس سهم پردازنده تعیین می‌شود تا اسکن پنجره و
        // ماوس را قفل نکند: با سهم ۴۰٪ روی ۸ هسته حداکثر ۳ کارگر، و هیچ‌وقت
        // بیشتر از هسته‌های موجود.
        var maxParallel = Math.Clamp(
            (int)Math.Ceiling(Environment.ProcessorCount * (Scheduling.ScanFairness.CpuBudgetPercent / 100.0)),
            1, Math.Max(1, Environment.ProcessorCount));
        var workerIndex = 0;
        var scanTask = Parallel.ForEachAsync(files, new ParallelOptions
        {
            CancellationToken = ct, MaxDegreeOfParallelism = maxParallel
        }, async (file, token) =>
        {
            // نوبت‌دهی: کارگرها با فاصلهٔ کوتاه شروع می‌کنند تا فشار هم‌زمان
            // روی دیسک/CPU پخش شود.
            Scheduling.ScanFairness.TakeTurn(Interlocked.Increment(ref workerIndex), maxParallel);
            var result = ScanFile(file, token);
            await results.Writer.WriteAsync((file, result), token).ConfigureAwait(false);
        });
        var drainTask = Task.Run(async () =>
        {
            await foreach (var (file, result) in results.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (result.Status == FileScanStatus.Completed)
                {
                    report.FilesScanned++;
                    report.BytesScanned += result.FileSize;
                }
                else
                {
                    report.FilesSkipped++;
                    report.Errors.Add($"{file}: {result.Error}");
                }
                if (result.Threat is { } threat)
                {
                    report.Threats.Add(threat);
                    report.ThreatsFound++;
                }
                if (result.Threat is { } detected && action == ThreatAction.Quarantine && !IsExcluded(detected.FilePath))
                {
                    try { quarantine!.Quarantine(detected); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                    {
                        report.Errors.Add($"Quarantine failed for {file}: {ex.Message}");
                    }
                }
                try { Progress?.Invoke(Interlocked.Increment(ref done), files.Count); }
                catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException
                    or System.ComponentModel.Win32Exception)
                {
                    /* a faulty progress subscriber must not abort the scan */
                    Manticore.Core.Diagnostics.AppLog.Swallow("ManticoreEngine.Progress", ex);
                }
            }
        });
        try
        {
            await scanTask.ConfigureAwait(false);
        }
        finally
        {
            results.Writer.TryComplete();
            await drainTask.ConfigureAwait(false);
        }
        report.FinishedAt = DateTime.UtcNow;
        return report;
    }

    /// <summary>
    /// چسباندن بخش‌های توضیح با « · » بدون LINQ: این متد در مسیر داغ تشخیص
    /// (به ازای هر تهدید یافت‌شده) صدا زده می‌شود و قبلاً هر بار یک iterator و
    /// یک آرایهٔ params می‌ساخت.
    /// </summary>
    private static string Join(params string?[] parts)
    {
        var count = 0;
        for (var i = 0; i < parts.Length; i++)
            if (!string.IsNullOrWhiteSpace(parts[i])) count++;
        if (count == 0) return string.Empty;
        if (count == 1)
        {
            for (var i = 0; i < parts.Length; i++)
                if (!string.IsNullOrWhiteSpace(parts[i])) return parts[i]!;
        }
        var builder = new StringBuilder(64);
        var written = 0;
        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (string.IsNullOrWhiteSpace(part)) continue;
            if (written++ > 0) builder.Append(" · ");
            builder.Append(part);
        }
        return builder.ToString();
    }

    private static byte[] ToUpperAscii(ReadOnlySpan<byte> source)
    {
        var upper = new byte[source.Length];
        for (var i = 0; i < source.Length; i++)
        {
            var b = source[i];
            upper[i] = b is >= (byte)'a' and <= (byte)'z' ? (byte)(b - 32) : b;
        }
        return upper;
    }

    private static List<string> CollectFiles(string path, ScanMode mode, string? excludedRoot,
        Func<string, bool>? isExcluded, CancellationToken ct)
    {
        // یک فایل تک هم باید درست از قواعد reparse عبور کند: قبلاً File.Exists
        // کوتاه‌میشد و یک junction/symlink مستقیم (مثلاً MFT که به \\.\C:\Windows
        // اشاره می‌کند) بدون بررسی اسکن می‌شد، در حالی که پیمایش پوشه reparse را رد می‌کند.
        // گارد ریشه: اگر خودِ هدف اسکن یک junction/symlink باشد، Directory.Exists آن را
        // «پوشه» می‌بیند و پیمایش از میان لینک وارد پوشهٔ دیگری می‌شود؛ پس ریشهٔ
        // reparse هم باید رد شود (نه فقط فایلِ تک).
        if (IsReparsePoint(path))
        {
            Diagnostics.AppLog.Warn("ManticoreEngine.CollectFiles",
                $"skipping reparse-point scan root: {path}");
            return new List<string>();
        }
        if (File.Exists(path))
        {
            if (isExcluded is not null && isExcluded(path)) return new List<string>();
            return [path];
        }
        var roots = mode == ScanMode.Quick ? QuickRoots(path) : FullRoots(path);
        var options = new EnumerationOptions
        {
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
            AttributesToSkip = FileAttributes.ReparsePoint,
            ReturnSpecialDirectories = false
        };
        var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string? excluded = null;
        if (!string.IsNullOrWhiteSpace(excludedRoot))
        {
            try { excluded = Path.TrimEndingDirectorySeparator(Path.GetFullPath(excludedRoot)); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { }
        }
        var files = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in roots)
        {
            if (!Directory.Exists(root)) continue;
            var pending = new Stack<string>();
            pending.Push(root);
            while (pending.Count > 0)
            {
                ct.ThrowIfCancellationRequested();
                var dir = pending.Pop();
                var normalizedDir = Path.TrimEndingDirectorySeparator(dir);
                if (excluded is not null && (string.Equals(normalizedDir, excluded, pathComparison)
                    || normalizedDir.StartsWith(excluded + Path.DirectorySeparatorChar, pathComparison)))
                    continue;
                if (isExcluded is not null && isExcluded(normalizedDir)) continue;
                if (!visited.Add(normalizedDir)) continue;
                try
                {
                    foreach (var file in Directory.EnumerateFiles(dir, "*", options))
                    {
                        ct.ThrowIfCancellationRequested();
                        if (files.Count >= 1_000_000) throw new IOException("File enumeration limit reached.");
                        if (isExcluded is not null && isExcluded(file)) continue;
                        if (seen.Add(file)) files.Add(file);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
                try
                {
                    foreach (var sub in Directory.EnumerateDirectories(dir, "*", options))
                    {
                        try
                        {
                            if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
                        pending.Push(sub);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
            }
        }
        return files;
    }

    /// <summary>آیا مسیر یک reparse point است (junction / symlink / mount point)؟</summary>
    private static bool IsReparsePoint(string path)
    {
        try
        {
            if (!File.Exists(path) && !Directory.Exists(path)) return false;
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            return false;
        }
    }

    private static IReadOnlyList<string> QuickRoots(string path)
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(profile)
            || !string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)),
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(profile)), StringComparison.OrdinalIgnoreCase))
            return new[] { path };

        var roots = new List<string>();
        void AddIfExists(string? dir)
        {
            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir)) roots.Add(dir);
        }
        AddIfExists(Path.Combine(profile, "Downloads"));
        AddIfExists(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        AddIfExists(Path.GetTempPath());
        if (roots.Count == 0) roots.Add(path);
        return roots;
    }

    private static IReadOnlyList<string> FullRoots(string path)
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(profile))
            return new[] { path };
        try
        {
            if (!string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)),
                    Path.TrimEndingDirectorySeparator(Path.GetFullPath(profile)), StringComparison.OrdinalIgnoreCase))
                return new[] { path };
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new[] { path };
        }
        try
        {
            // بدون LINQ: این مسیر در شروع اسکن کامل یک بار اجرا می‌شود و هر
            // درایو ثابت یک ردیف در فهرست نهایی دارد.
            var drives = new List<string>(4);
            var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var drive in DriveInfo.GetDrives())
            {
                if (!drive.IsReady || drive.DriveType != DriveType.Fixed) continue;
                var root = drive.RootDirectory.FullName;
                if (seenRoots.Add(root)) drives.Add(root);
            }
            if (drives.Count > 0) return drives;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return new[] { path };
    }
}
