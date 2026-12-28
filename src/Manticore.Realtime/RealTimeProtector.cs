using System.Collections.Concurrent;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.ThreatManagement;
using Manticore.Firewall;

namespace Manticore.Realtime;

public enum RealtimeState { Stopped, Running }

public sealed class RealTimeProtector : IDisposable
{
    private readonly Func<string, bool>? _isExcluded;
    private readonly ManticoreEngine _engine;
    private readonly QuarantineManager _quarantine;
    private readonly ThreatManager? _threatManager;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly BlockingCollection<string> _queue = new(new ConcurrentQueue<string>(), 10_000);
    // مسیر جبرانی صف پر: وقتی صف اصلی از سقف ۵۱۲ گذشت، مسیر به‌جای رها شدن
    // این‌جا می‌ماند تا کارگر پس از خالی شدن صف اصلی همان‌ها را اسکن کند.
    private readonly ConcurrentQueue<string> _overflow = new();
    private readonly ConcurrentDictionary<string, long> _overflowKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _worker;
    private readonly HashSet<string> _roots = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    private long _filesChecked;
    private long _threatsBlocked;
    private long _queueDropped;
    private long _overflowScanned;
    private long _overflowDropped;
    private long _recoverySweeps;
    private long _lastRecoverySweepTicks;
    private long _lastFileActivityTicks;
    private int _watchFailures;
    private int _restarts;

    /// <summary>زمان آخرین رخداد فایل‌سیستم (UTC ticks) — برای تشخیص «ساکت شدن» پایش.</summary>
    public DateTime LastFileActivityUtc => new(Interlocked.Read(ref _lastFileActivityTicks), DateTimeKind.Utc);
    public int WatcherCount { get { lock (_gate) return _watchers.Count; } }
    public int WatchFailures => Volatile.Read(ref _watchFailures);
    public int WatchRestarts => Volatile.Read(ref _restarts);

    /// <summary>فاصلهٔ کاوش پوشه‌ای برای جبران رخدادهای رهاشده (صف پر/سرریز).</summary>
    private static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(5);
    /// <summary>سقف زمانی هر کاوش تا یک پوشهٔ عظیم کارگر را معطل نکند.</summary>
    private static readonly TimeSpan SweepBudget = TimeSpan.FromSeconds(3);
    private const int SweepMaxFiles = 500;
    /// <summary>
    /// سقف اندازهٔ فرهنگ «آخرین بار دیده‌شده در کاوش». بدون این سقف هر مسیری که
    /// یک بار دیده شود تا ابد در حافظه می‌ماند و در فرایند همیشه‌روشن با
    /// میلیون‌ها فایل (یا پوشه‌های موقت با نام یکتا) حافظه بی‌مرز رشد می‌کند.
    /// </summary>
    internal const int MaxSweepSeenEntries = 50_000;
    private readonly Dictionary<string, long> _lastSweepSeen = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _sweepGate = new();
    private long _sweepSeenEvictions;
    /// <summary>تعداد ورودی‌هایی که از فرهنگ کاوش پاک شده‌اند (برای تست/عیب‌یابی).</summary>
    internal long SweepSeenEvictions => Interlocked.Read(ref _sweepSeenEvictions);
    /// <summary>اندازهٔ فعلی فرهنگ کاوش (برای تست).</summary>
    internal int SweepSeenCount { get { lock (_sweepGate) return _lastSweepSeen.Count; } }

    public RealtimeState State { get; private set; } = RealtimeState.Stopped;
    public long FilesChecked => Interlocked.Read(ref _filesChecked);
    public long ThreatsBlocked => Interlocked.Read(ref _threatsBlocked);
    /// <summary>
    /// تعداد مسیرهایی که چون صف اسکن بلادرنگ پر بود رها شدند. صفر یعنی هیچ
    /// رخدادی از دست نرفته؛ عدد بزرگ‌تر یعنی کارگر عقب مانده و باید صف/سرعت
    /// بررسی شود (به‌جای بلعیدن خاموش رخدادها).
    /// </summary>
    public long QueueDropped => Interlocked.Read(ref _queueDropped);

    /// <summary>
    /// تعداد مسیرهایی که به‌جای رها شدن در صف سرریز ماندند و بعداً اسکن شدند.
    /// </summary>
    public long OverflowScanned => Interlocked.Read(ref _overflowScanned);

    /// <summary>تعداد مسیرهایی که حتی صف سرریز هم نتوانست نگه دارد (سقف سخت).</summary>
    public long OverflowDropped => Interlocked.Read(ref _overflowDropped);

    /// <summary>تعداد چرخه‌های «کاوش پوشه‌ای» که کارگر پس از آرام شدن صف اجرا کرد.</summary>
    public long RecoverySweeps => Interlocked.Read(ref _recoverySweeps);

    /// <summary>تعداد مسیرهای در انتظار در صف سرریز.</summary>
    public int OverflowCount => _overflowKeys.Count;

    public RansomwareBehaviorGuard BehaviorGuard { get; }

    public event Action<ThreatInfo>? ThreatDetected;
    public event Action<AnomalyFinding>? AnomalyDetected;
    public event Action<string>? FileChecked;
    public event Action<string>? Error;

    public RealTimeProtector(ManticoreEngine engine, QuarantineManager? quarantine = null,
        ThreatManager? threatManager = null, RansomwareBehaviorGuard? behaviorGuard = null,
        Func<string, bool>? isExcluded = null)
    {
        _engine = engine;
        _quarantine = quarantine ?? new QuarantineManager();
        _threatManager = threatManager;
        BehaviorGuard = behaviorGuard ?? new RansomwareBehaviorGuard();
        _isExcluded = isExcluded;
        _worker = Task.Factory.StartNew(ProcessLoop, _cts.Token,
            TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();
    }

    public void Watch(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            if (!Directory.Exists(path)) return;
            var full = Path.GetFullPath(path);
            lock (_gate)
            {
                if (_roots.Contains(full)) return;
                _roots.Add(full);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException
            or IOException or UnauthorizedAccessException)
        {
            RaiseError($"Watch failed for {path}: {ex.Message}");
        }
    }

    /// <summary>
    /// یک پایشگر برای ریشهٔ داده‌شده می‌سازد، رخدادهایش را به صف/رفتار وصل
    /// می‌کند و به فهرست می‌افزاید. کد تکراری CommitWatchers و EnsureWatchersAlive
    /// این‌جا یکی شده تا رفتار هر دو مسیر یکی بماند (قبلاً دو نسخهٔ جدا با
    /// احتمال واگرایی بودند).
    /// </summary>
    private void AttachWatcher(string root)
    {
        FileSystemWatcher? watcher = null;
        try
        {
            watcher = new FileSystemWatcher(root)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = 64 * 1024
            };
            RansomwareCanary.Deploy(root);
            watcher.Created += (_, e) =>
            {
                Interlocked.Exchange(ref _lastFileActivityTicks, DateTime.UtcNow.Ticks);
                RecordFileBehavior(e.FullPath, BehavioralEventType.FileWrite);
                Enqueue(e.FullPath);
            };
            watcher.Changed += (_, e) =>
            {
                RecordFileBehavior(e.FullPath, BehavioralEventType.FileWrite);
                Enqueue(e.FullPath);
            };
            watcher.Deleted += (_, e) =>
            {
                RecordFileBehavior(e.FullPath, BehavioralEventType.FileDelete);
                if (RansomwareCanary.IsCanaryPath(e.FullPath)) Enqueue(e.FullPath);
            };
            watcher.Renamed += (_, e) =>
            {
                RecordFileBehavior(e.FullPath, BehavioralEventType.FileRename);
                if (RansomwareCanary.IsCanaryPath(e.OldFullPath)) Enqueue(e.OldFullPath);
                Enqueue(e.FullPath);
            };
            watcher.Error += (_, e) => OnWatcherError(root, e.GetException());
            watcher.EnableRaisingEvents = true;
            _watchers.Add(watcher);
            watcher = null;
        }
        finally
        {
            try { watcher?.Dispose(); } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
        }
    }

    /// <summary>آیا پایشگری برای این ریشه ثبت شده؟ (بدون LINQ؛ زیر _gate صدا زده می‌شود)</summary>
    private bool HasWatcherLocked(string root)
    {
        for (var i = 0; i < _watchers.Count; i++)
            if (string.Equals(_watchers[i].Path, root, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    public void CommitWatchers()
    {
        var failures = new List<string>();
        lock (_gate)
        {
            foreach (var root in _roots)
            {
                try
                {
                    if (HasWatcherLocked(root)) continue;
                    AttachWatcher(root);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                    or ArgumentException or NotSupportedException or PlatformNotSupportedException
                    or System.ComponentModel.Win32Exception)
                {
                    Interlocked.Increment(ref _watchFailures);
                    failures.Add($"{root}: {ex.Message}");
                    Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector.Watch", ex, root);
                }
            }
            State = RealtimeState.Running;
        }

        foreach (var failure in failures) RaiseError($"Could not watch {failure}");
    }

    /// <summary>
    /// ریکاوری پایش: FileSystemWatcher در بافر سرریز (رخداد ازدست‌رفته) یا
    /// خطای دسترسی خاموش می‌ماند و دیگر رخدادی نمی‌دهد. این متد پایشگرهای
    /// مرده را بازسازی می‌کند تا محافظت لحظه‌ای بدون دخالت کاربر خودش برگردد.
    /// </summary>
    public int EnsureWatchersAlive()
    {
        var repaired = 0;
        lock (_gate)
        {
            if (State != RealtimeState.Running) return 0;
            // بدون ToList و Any: فهرست ریشه‌ها پیمایش می‌شود و تطبیق پایشگر با
            // حلقه انجام می‌شود (این متد در تیک‌های پایش هم صدا زده می‌شود).
            foreach (var root in _roots)
            {
                if (HasWatcherLocked(root)) continue;
                try
                {
                    AttachWatcher(root);
                    repaired++;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                    or NotSupportedException or PlatformNotSupportedException)
                {
                    Interlocked.Increment(ref _watchFailures);
                    RaiseError($"Could not re-arm watcher for {root}: {ex.Message}");
                }
            }
        }
        if (repaired > 0)
        {
            Interlocked.Increment(ref _restarts);
            RaiseError($"Re-armed {repaired} file-system watcher(s) after a failure.");
        }
        return repaired;
    }

    /// <summary>برای تست: وضعیت را بدون بازسازی پایشگرها به Running برمی‌گرداند.</summary>
    internal void RestoreRunningForTests() => State = RealtimeState.Running;

    /// <summary>برای تست: کاوش جبرانی را همین حالا اجرا کن و تعداد فایل‌های صف‌شده را برگردان.</summary>
    internal int RunRecoverySweepForTests()
    {
        var found = SweepWatchedFolders();
        Interlocked.Increment(ref _recoverySweeps);
        return found;
    }

    /// <summary>برای تست: یک مسیر را مثل رخداد واقعی وارد صف کن.</summary>
    internal void EnqueueForTests(string path) => Enqueue(path);

    /// <summary>برای تست: مسیرهای صف سرریز را مستقیم خالی کن (بدون اسکن).</summary>
    internal int DrainOverflowForTests()
    {
        var n = 0;
        while (_overflow.TryDequeue(out var p))
        {
            _overflowKeys.TryRemove(p, out _);
            n++;
        }
        return n;
    }

    /// <summary>بافر سرریز یا خطای پایشگر: پایشگر را دور بینداز تا در تیک بعدی از نو ساخته شود.</summary>
    private void OnWatcherError(string root, Exception? error)
    {
        Interlocked.Increment(ref _watchFailures);
        RaiseError($"File-system watcher error for {root}: {error?.Message}");
        lock (_gate)
        {
            // جمع‌آوری بدون LINQ، سپس حذف و Dispose.
            var dead = new List<FileSystemWatcher>();
            foreach (var watcher in _watchers)
                if (string.Equals(watcher.Path, root, StringComparison.OrdinalIgnoreCase))
                    dead.Add(watcher);
            foreach (var watcher in dead)
            {
                _watchers.Remove(watcher);
                try { watcher.EnableRaisingEvents = false; } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
                try { watcher.Dispose(); } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
            }
        }
    }

    public void StartDefaultScope()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            Watch(Path.Combine(home, "Downloads"));
            Watch(Path.Combine(home, "Desktop"));
            Watch(Path.Combine(home, "Documents"));
        }
        // پوشهٔ Temp عمداً پایش نمی‌شود: مرورگرها، نصب‌کننده‌ها و کامپایلرها هزاران فایل
        // در آن می‌نویسند و اسکن لحظه‌ای آن‌ها CPU را به‌شدت بالا می‌برد.
        CommitWatchers();
    }

    public void Stop()
    {
        lock (_gate)
        {
            State = RealtimeState.Stopped;
            foreach (var w in _watchers)
            {
                try { w.EnableRaisingEvents = false; } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
                try { w.Dispose(); } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
            }
            _watchers.Clear();
        }
    }

    private void Enqueue(string path)
    {
        try
        {
            if (_queue.IsAddingCompleted) return;
            if (RansomwareCanary.IsCanaryPath(path)) { _queue.TryAdd(path); return; }
            if (_isExcluded is not null && _isExcluded(path)) return;
            var ext = Path.GetExtension(path);
            if (ext is ".tmp" or ".log" or ".manticore" or ".aqz" or ".part" or ".crdownload") return;
            // فقط فایل‌هایی که می‌توانند کد اجرا یا اسکریپت باشند در صف لحظه‌ای جا می‌گیرند؛
            // نوشتن صدها فایل داده/کش در Downloads و Temp هیچ ارزش امنیتی ندارد و CPU را می‌خورد.
            if (!IsScannableExtension(ext)) return;
            // سقف صف: اگر کارگر عقب افتاد، به‌جای انباشتن هزاران مسیر، اضافه‌ها رها
            // می‌شوند — ولی رها شدن باید شمرده و ثبت شود، نه خاموش: پیش‌تر این
            // مسیرها بی‌هیچ ردی از دست می‌رفتند (نقطهٔ کور برای بدافزار پرتولید).
            if (_queue.Count > 512)
            {
                // مسیر جبرانی: رها نمی‌کنیم؛ به صف سرریز (با کلید یکتا) می‌رود تا
                // کارگر پس از خالی شدن صف اصلی اسکنش کند. سقف سرریز ۲۰٬۴۸۰ مسیر
                // است؛ فقط اگر آن هم پر شود رهاسازی و شمرده می‌شود.
                if (_overflowKeys.TryAdd(path, 0) && _overflowKeys.Count <= 20_480)
                {
                    _overflow.Enqueue(path);
                    Interlocked.Increment(ref _queueDropped);
                    if ((Interlocked.Read(ref _queueDropped) & 0xFF) == 1)
                        Manticore.Core.Diagnostics.AppLog.Warn("RealTimeProtector.Queue",
                            $"queue full; deferring scan request to overflow ({QueueDropped} deferred so far): {path}");
                    return;
                }
                _overflowKeys.TryRemove(path, out _);
                Interlocked.Increment(ref _overflowDropped);
                if ((Interlocked.Read(ref _overflowDropped) & 0xFF) == 1)
                    Manticore.Core.Diagnostics.AppLog.Warn("RealTimeProtector.Overflow",
                        $"overflow full; dropping scan request ({OverflowDropped} dropped so far): {path}");
                return;
            }
            _queue.TryAdd(path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException or ArgumentException)
        {
            // خطای افزودن به صف نباید بی‌صدا گم شود؛ در لاگ عملیاتی ثبت می‌شود.
            Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector.Queue", ex, path);
        }
    }

    /// <summary>
    /// پسوندهای قابل‌اجرا/اسکریپت که ارزش اسکن لحظه‌ای دارند. فایل‌های داده، تصویر،
    /// ویدیو و کش دیگر در لحظه اسکن نمی‌شوند (سرعت و CPU به‌شدت بهتر می‌شود).
    /// </summary>
    private static readonly HashSet<string> ScannableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv", ".msi", ".msp", ".msu",
        ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
        ".jar", ".reg", ".lnk", ".sct", ".msc", ".inf", ".xll",
        ".zip", ".rar", ".7z", ".cab", ".iso", ".img", ".tar", ".gz", ".xz"
    };

    private static bool IsScannableExtension(string ext) => !string.IsNullOrEmpty(ext) && ScannableExtensions.Contains(ext);

    /// <summary>
    /// کاوش جبرانی: وقتی رخدادها به هر دلیلی (صف پر، سرریز، سرریز بافر پایشگر)
    /// از دست رفته‌اند، هیچ رخداد تازه‌ای هم نمی‌آید؛ پس دوره‌ای پوشه‌های پایش‌شده
    /// را می‌گردیم و فایل‌های قابل‌اسکنِ تغییریافته از آخرین کاوش را به صف
    /// می‌دهیم. سقف ۵۰۰ فایل و ۳ ثانیه در هر چرخه تا CPU/دیسک اسیر نشود.
    /// </summary>
    private int SweepWatchedFolders()
    {
        var scanned = 0;
        var deadline = DateTime.UtcNow + SweepBudget;
        var _sweepStamp = DateTime.UtcNow.Ticks;
        string[] roots;
        lock (_gate)
        {
            if (_roots.Count == 0) return 0;
            roots = new string[_roots.Count];
            _roots.CopyTo(roots);
        }
        foreach (var root in roots)
        {
            if (scanned >= SweepMaxFiles || DateTime.UtcNow >= deadline) break;
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(root, "*", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                    AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System,
                    MaxRecursionDepth = 8,
                });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                or NotSupportedException or System.Security.SecurityException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector.Sweep", ex, root);
                continue;
            }
            try
            {
                foreach (var file in files)
                {
                    if (scanned >= SweepMaxFiles || DateTime.UtcNow >= deadline) break;
                    if (RansomwareCanary.IsCanaryPath(file)) continue;
                    if (_isExcluded is not null && _isExcluded(file)) continue;
                    if (!IsScannableExtension(Path.GetExtension(file))) continue;
                    // یک مسیر در هر چرخه فقط یک بار به صف می‌رود: مهر زمانی
                    // کاوشِ قبلی نگه داشته می‌شود تا چرخهٔ بعدی همان فایل را
                    // دوباره نفرستد (وگرنه هر ۵ دقیقه کل پوشه دوباره اسکن می‌شد).
                    lock (_sweepGate)
                    {
                        if (_lastSweepSeen.TryGetValue(file, out var prev) && prev == _sweepStamp)
                            continue;
                        // پاک‌سازی: اگر فرهنگ به سقف رسید، ورودی‌های مربوط به چرخه‌های
                        // قدیمی‌تر حذف می‌شوند (نه چرخهٔ جاری) تا حافظه ثابت بماند و
                        // تصمیم «این فایل در این چرخه دیده شده» درست کار کند.
                        if (_lastSweepSeen.Count >= MaxSweepSeenEntries)
                            PruneSweepSeenLocked(_sweepStamp);
                        _lastSweepSeen[file] = _sweepStamp;
                    }
                    scanned++;
                    Enqueue(file);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector.Sweep", ex, root);
            }
        }
        return scanned;
    }

    /// <summary>
    /// ورودی‌های قدیمی فرهنگ کاوش را حذف می‌کند (باید داخل <c>_sweepGate</c> صدا زده شود).
    /// اگر باز هم جا نبود، همهٔ ورودی‌های به‌جز چرخهٔ جاری حذف می‌شوند.
    /// </summary>
    private void PruneSweepSeenLocked(long currentStamp)
    {
        var stale = new List<string>();
        foreach (var pair in _lastSweepSeen)
        {
            if (pair.Value != currentStamp) stale.Add(pair.Key);
        }
        foreach (var key in stale)
        {
            if (_lastSweepSeen.Remove(key)) _sweepSeenEvictions++;
        }
        if (_lastSweepSeen.Count >= MaxSweepSeenEntries)
        {
            // چرخهٔ جاری هم به سقف رسید (پوشه‌ای با فایل‌های بیشتر از سقف):
            // فرهنگ را خالی می‌کنیم؛ این فقط یعنی یک بار دیگر اسکن می‌شوند.
            _sweepSeenEvictions += _lastSweepSeen.Count;
            _lastSweepSeen.Clear();
        }
    }

    private async Task ProcessLoop()
    {
        try
        {
            foreach (var path in _queue.GetConsumingEnumerable(_cts.Token))
            {
                await ProcessOneAsync(path).ConfigureAwait(false);
                await DrainOverflowWhenIdleAsync().ConfigureAwait(false);
                MaybeRunRecoverySweep();
            }
            // پس از CompleteAdding (خاموش شدن): مسیرهای سرریز باقی‌مانده هم اسکن
            // می‌شوند تا در لحظهٔ خاموشی هیچ رخدادِ معلقی بی‌بررسی نماند.
            await DrainOverflowWhenIdleAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
    }

    /// <summary>
    /// هر <see cref="SweepInterval"/> (و فقط وقتی صف اصلی خالی است) یک کاوش
    /// پوشه‌ای اجرا می‌شود؛ اگر رخدادی از دست رفته باشد همین‌جا جبران می‌شود.
    /// </summary>
    private void MaybeRunRecoverySweep()
    {
        var now = DateTime.UtcNow.Ticks;
        var last = Interlocked.Read(ref _lastRecoverySweepTicks);
        if (last != 0 && now - last < SweepInterval.Ticks) return;
        // همین رشته کارگر (نه Task.Run جدید) کاوش را انجام می‌دهد تا این حلقه
        // در چند ثانیه چند کاوش موازی نسازد.
        Interlocked.Exchange(ref _lastRecoverySweepTicks, now);
        var found = SweepWatchedFolders();
        Interlocked.Increment(ref _recoverySweeps);
        if (found > 0)
            Manticore.Core.Diagnostics.AppLog.Warn("RealTimeProtector.Sweep",
                $"recovery sweep re-queued {found} file(s) from the watched folders");
    }

    /// <summary>
    /// وقتی صف اصلی خالی شد، مسیرهای صف سرریز (که به‌خاطر پر بودن صف اصلی
    /// رها نشده بودند) اسکن می‌شوند. هر بار یک دستهٔ کوچک تا صف اصلی دوباره
    /// اولویت داشته باشد.
    /// </summary>
    private async Task DrainOverflowWhenIdleAsync()
    {
        var batch = 0;
        while (batch < 64 && _overflow.TryDequeue(out var deferred))
        {
            batch++;
            _overflowKeys.TryRemove(deferred, out _);
            Interlocked.Increment(ref _overflowScanned);
            await ProcessOneAsync(deferred).ConfigureAwait(false);
        }
    }

    private async Task ProcessOneAsync(string path)
    {
        try
        {
            // انصاف: صف بلادرنگ می‌تواند پشت سر هم پر شود (کپی/استخراج آرشیو).
            // پیش از هر فایل یک نفس کوتاه می‌گیریم تا اسکن پس‌زمینه سهم
            // پردازنده را به پنجره و ماوس واگذار کند.
            Manticore.Core.Scheduling.ScanFairness.Shared.Yield(_cts.Token);
            // فایل تازه‌ساخته‌شده معمولاً هنوز در حال نوشته‌شدن است؛ یک تأخیر
            // کوتاه از اسکن ناقص/قفل‌شده جلوگیری می‌کند. اما اگر فایل همین
            // حالا تغییر نکرده (مثلاً رخداد دیر رسیده یا فایل از قبل قدیمی است)
            // این تأخیر صرفاً کارگر را عقب می‌اندازد، پس فقط وقتی لازم است
            // که فایل جوان باشد.
            if (IsYoungFile(path)) await Task.Delay(250, _cts.Token);

            // canary hit: raise the critical alert before anything else runs
            if (RansomwareCanary.IsCanaryPath(path))
            {
                // our own deploy writes fire Created/Changed — never alert on those
                if (!RansomwareCanary.IsSelfWrite(path, DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(250)))
                {
                    var ransom = RansomwareCanary.ThreatFor(path);
                    // مسیر مستثنا (allowlist) حتی برای canary هم قرنطینه نمی‌شود.
                    if (File.Exists(path) && !(_isExcluded is not null && _isExcluded(path)))
                    {
                        try { _quarantine.Quarantine(ransom); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                        { RaiseError($"Canary quarantine failed for {path}: {ex.Message}"); }
                    }
                    Interlocked.Increment(ref _threatsBlocked);
                    ReportFileThreat(ransom.FilePath, "Ransomware.Canary", ransom.Severity, ransom.Details);
                    RaiseThreat(ransom);
                }
                return;
            }

            if (!File.Exists(path)) return;
            // یک فایل در ثانیه‌های پیاپی چند رخداد (Created/Changed/Renamed) می‌دهد؛
            // اسکن تکراری همان مسیر در پنجرهٔ ۲ ثانیه‌ای فقط CPU می‌خورد.
            if (!MarkRecentScan(path)) return;
            Interlocked.Increment(ref _filesChecked);
            var result = await ScanWithRetryAsync(path).ConfigureAwait(false);
            RaiseFileChecked(path);
            if (result.IsThreat && result.Threat is { } threat)
            {
                // قرنطینه فقط برای تشخیص‌های قطعی (امضا/قاعده) یا هیوریستیک بحرانی؛
                // هیوریستیک «بالا» دیگر فایل برنامه‌های نصب‌شدهٔ کاربر را قرنطینه نمی‌کند
                // (علت انبوه‌شدن قرنطینه در نصب واقعی) — فقط گزارش می‌شود.
                if ((threat.DetectionType != DetectionType.Heuristic
                    || threat.Severity >= ThreatSeverity.Critical)
                    && !(_isExcluded is not null && _isExcluded(path)))
                {
                    try { _quarantine.Quarantine(threat); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                    {
                        RaiseError($"Quarantine failed for {path}: {ex.Message}");
                        return;
                    }
                    Interlocked.Increment(ref _threatsBlocked);
                }
                ReportFileThreat(threat.FilePath, threat.ThreatName, threat.Severity, threat.Details);
                RaiseThreat(threat);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (Exception ex)
        {
            // خطای یک مسیر نباید حلقهٔ کارگر را بکشد؛ به مصرف‌کننده و لاگ می‌رود.
            Manticore.Core.Diagnostics.AppLog.Error("RealTimeProtector.Worker", ex);
            RaiseError(ex.Message);
        }
    }

    /// <summary>
    /// فایلی که هنوز در حال کپی/نوشتن است (قفل یا ناقص) را رها نمی‌کنیم؛
    /// با تاخیر محدود دوباره تلاش می‌کنیم تا اسکن‌نشدن به معنای «پاک» تمام نشود.
    /// </summary>
    // دوپوشش پاک‌سازی: هر ۲۵۶ فراخوانی (نه هر بار) و فقط تا سقف ۱۰۲۴ ورودی.
    // پاک‌سازی قبلی در هر بار پر شدن ۱۰۲۴، یک List کامل از LINQ می‌ساخت.
    private readonly Dictionary<string, long> _recentScans = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _recentStamps = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _recentGate = new();
    private long _recentScanCalls;

    /// <summary>
    /// اثر انگشت سبک فایل (طول + زمان آخرین نوشتن). یک فایلِ در حال نوشتن که
    /// رخدادهای Created/Changed پشت‌سرهم می‌دهد، با تغییر اثر انگشت دوباره اسکن
    /// می‌شود؛ پیش‌تر پنجرهٔ ۲ ثانیه‌ای آن را «تکراری» می‌دید و نسخهٔ نهاییِ
    /// تهدیدآمیز را از دست می‌داد.
    /// </summary>
    private static string StampOf(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return string.Empty;
            return info.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + ":" + info.LastWriteTimeUtc.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            return string.Empty;
        }
    }

    /// <summary>ثبت زمان آخرین اسکن یک مسیر؛ اگر در ۲ ثانیهٔ گذشته و بی‌تغییر اسکن شده باشد false.</summary>
    private bool MarkRecentScan(string path)
    {
        var now = Environment.TickCount64;
        var stamp = StampOf(path);
        lock (_recentGate)
        {
            if (_recentScans.TryGetValue(path, out var last) && now - last < 2000)
            {
                // اگر فایل از آخرین اسکن تغییر نکرده، تکراری است؛ وگرنه باید دوباره اسکن شود.
                if (_recentStamps.TryGetValue(path, out var lastStamp)
                    && string.Equals(lastStamp, stamp, StringComparison.Ordinal))
                    return false;
            }
            _recentScans[path] = now;
            _recentStamps[path] = stamp;
            // پاک‌سازی دورهای (نه در هر درج): ورودی‌های کهنه‌تر از ۱۰ ثانیه.
            if ((++_recentScanCalls & 0xFF) == 0 || _recentScans.Count > 1024)
            {
                List<string>? stale = null;
                foreach (var kv in _recentScans)
                {
                    if (now - kv.Value <= 10_000) continue;
                    (stale ??= new List<string>()).Add(kv.Key);
                }
                if (stale is not null)
                    foreach (var key in stale)
                    {
                        _recentScans.Remove(key);
                        _recentStamps.Remove(key);
                    }
            }
            return true;
        }
    }

    /// <summary>
    /// آیا فایل در ۵ ثانیهٔ گذشته نوشته/تغییر کرده؟ (برای تصمیم به تأخیر کوتاه
    /// پیش از اسکن). خطای دسترسی → false تا اسکن بلافاصله انجام شود.
    /// </summary>
    private static bool IsYoungFile(string path)
    {
        try
        {
            var stamp = File.GetLastWriteTimeUtc(path);
            return (DateTime.UtcNow - stamp) < TimeSpan.FromSeconds(5);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    private async Task<FileScanResult> ScanWithRetryAsync(string path)
    {
        var attempts = 0;
        while (true)
        {
            // در پایش لحظه‌ای فایل‌های بزرگ (نصب‌کننده‌ها، آرشیوها) را کامل در حافظه نمی‌خوانیم؛
            // 20MB هم در هر نوشتن حافظه و CPU زیادی می‌گیرد. سقف لحظه‌ای 32MiB است و
            // بقیه را اسکن کامل می‌بیند.
            long len = 0;
            try { len = new FileInfo(path).Length; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or ArgumentException or NotSupportedException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector.FileLength", ex, path);
            }
            if (len > 32L * 1024 * 1024) return new FileScanResult { FilePath = path, Status = FileScanStatus.Skipped };
            var result = _engine.ScanFile(path, _cts.Token);
            if (result.Status == FileScanStatus.Completed || ++attempts >= 5) return result;
            // فایل هنوز کامل نوشته نشده (یا دستهٔ نویسنده آن را قفل کرده)؛
            // چند بار کوتاه صبر می‌کنیم و دوباره اسکن می‌کنیم.
            try { await Task.Delay(400, _cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return result; }
            if (!File.Exists(path)) return result;
        }
    }

    private void RecordFileBehavior(string path, BehavioralEventType type)
    {
        try
        {
            var now = DateTimeOffset.UtcNow;
            IReadOnlyList<AnomalyFinding> findings = type switch
            {
                BehavioralEventType.FileWrite => BehaviorGuard.RecordWrite(path, now),
                BehavioralEventType.FileRename => BehaviorGuard.RecordRename(path, now),
                BehavioralEventType.FileDelete => BehaviorGuard.RecordDelete(path, now),
                _ => Array.Empty<AnomalyFinding>()
            };
            foreach (var finding in findings)
            {
                ReportFinding(finding);
                try { AnomalyDetected?.Invoke(finding); } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
                RaiseThreat(new ThreatInfo
                {
                    FilePath = finding.FilePath.Length > 0 ? finding.FilePath : finding.ProcessName,
                    ThreatName = $"Behavior.{finding.Code}",
                    DetectionType = DetectionType.Heuristic,
                    Severity = finding.Severity,
                    Evidence = finding.Evidence,
                    Details = $"{finding.Title} ({finding.MitreTechnique}) — {finding.Evidence}",
                });
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
        {
            RaiseError($"Behavioural analysis failed: {ex.Message}");
        }
    }

    private void ReportFileThreat(string filePath, string threatName, ThreatSeverity severity, string details)
    {
        if (_threatManager is null || string.IsNullOrWhiteSpace(filePath)) return;
        try
        {
            _threatManager.Report(new ThreatInfo
            {
                FilePath = filePath,
                ThreatName = threatName,
                DetectionType = DetectionType.Heuristic,
                Severity = severity,
                Details = details,
            });
        }
        catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
    }

    private void ReportFinding(AnomalyFinding finding)
    {
        if (_threatManager is null) return;
        try { _threatManager.Report(finding); } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
    }

    private void RaiseThreat(ThreatInfo threat)
    {
        try { ThreatDetected?.Invoke(threat); } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
    }

    private void RaiseFileChecked(string path)
    {
        try { FileChecked?.Invoke(path); } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
    }

    private void RaiseError(string message)
    {
        try { Error?.Invoke(message); } catch (Exception logEx) { Manticore.Core.Diagnostics.AppLog.Swallow("RealTimeProtector", logEx); }
    }

    public void Dispose()
    {
        Stop();
        try { _queue.CompleteAdding(); } catch (ObjectDisposedException) { }
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        try { _worker.Wait(TimeSpan.FromSeconds(2)); } catch (Exception ex) when (ex is AggregateException or ObjectDisposedException) { }
        _cts.Dispose();
    }
}
