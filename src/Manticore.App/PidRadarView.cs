using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using Manticore.Core.Detection;
using Path = System.Windows.Shapes.Path;
using Manticore.Core.Diagnostics;
using System.IO;

namespace Manticore.App;

/// <summary>
/// Live radar of every Windows process, fed by real System.Diagnostics
/// snapshots once per second: a green ripple marks a new PID spawning,
/// an amber fade marks it exiting, violet marks it burning CPU this tick.
/// </summary>
public partial class PidRadarView : UserControl
{
    private sealed record ProcInfo(int Pid, string Name, int Threads, long Mem, TimeSpan Cpu,
        int ParentPid = 0, string Path = "", bool Excluded = false, bool Quarantined = false);

    private const int BusyDeltaMs = 80; // ≈8% of one core between 1s ticks
    private const int MaxTickerLines = 7;
    /// <summary>حداقل امتیاز برای اینکه فرآیندی «مشکوک» شمرده شود.</summary>
    private const int SuspiciousThreshold = 30;

    private static readonly Color SpawnColor = Color.FromRgb(0x3D, 0xDC, 0x97);
    private static readonly Color IdleColor = Color.FromRgb(0x4D, 0x8B, 0xFF);
    private static readonly Color BusyColor = Color.FromRgb(0xA7, 0x8B, 0xFA);
    private static readonly Color ExitColor = Color.FromRgb(0xF5, 0xA6, 0x23);
    private static readonly Color DimColor = Color.FromRgb(0x8D, 0x99, 0xAB);

    // قلم‌موهای ثابت: هر تیک رادار برای ~۲۰۰ فرآیند یک SolidColorBrush تازه می‌ساخت
    // و ویندوز مجبور بود هر نقطه را دوباره رسم کند؛ با کش کردن، تیک رادار تقریباً رایگان است.
    private static SolidColorBrush Frozen(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }

    private static readonly SolidColorBrush BrushIdle = Frozen(IdleColor);
    private static readonly SolidColorBrush BrushBusy = Frozen(BusyColor);
    private static readonly SolidColorBrush BrushDim = Frozen(DimColor);
    private static readonly SolidColorBrush BrushSpawn = Frozen(SpawnColor);
    private static readonly SolidColorBrush BrushExit = Frozen(ExitColor);
    private static readonly SolidColorBrush BrushWarn = Frozen(Color.FromRgb(0xF5, 0xA6, 0x23));
    private static readonly SolidColorBrush BrushDanger = Frozen(Color.FromRgb(0xF8, 0x71, 0x71));
    private static readonly SolidColorBrush BrushViolet = Frozen(Color.FromRgb(0xA7, 0x8B, 0xFA));

    private static SolidColorBrush BrushForScore(int score) =>
        score >= 70 ? BrushDanger : score >= 45 ? BrushWarn : BrushViolet;

    private static FontFamily UiFont =>
        Application.Current?.TryFindResource("UiFont") as FontFamily
        ?? new FontFamily(new Uri("pack://application:,,,/"), "./fonts/#Vazirmatn");

    private const double DialSize = 180;
    private const double DialCenter = DialSize / 2;
    private readonly Canvas _radar = new() { Width = DialSize, Height = DialSize };
    private readonly Dictionary<int, Ellipse> _dots = new();
    private readonly Dictionary<int, ProcInfo> _prev = new();
    private readonly StackPanel _ticker = new();
    private readonly TextBlock _statActive = StatValue(SpawnColor);
    private readonly TextBlock _statSpawned = StatValue(IdleColor);
    private readonly TextBlock _statExited = StatValue(ExitColor);
    private readonly TextBlock _statBusiest = new()
    {
        FontSize = 11,
        FontFamily = UiFont,
        Margin = new Thickness(2, 0, 0, 6),
        Foreground = new SolidColorBrush(BusyColor)
    };
    private readonly List<(DateTime Time, string Name, int Pid, bool Spawned, string? Note)> _tickerItems = new();
    /// <summary>آخرین فرآیندهای مشکوک که رادار دیده (برای بخش «نقاط ضعف» UI).</summary>
    private readonly List<(string Name, int Pid, int Score, string Reason)> _recentSuspicious = new();
    private TextBlock _lblActive = new();
    private TextBlock _lblSpawned = new();
    private TextBlock _lblExited = new();
    private TextBlock _lblSuspicious = new();
    private string? _busiestName;
    private double _busiestPercent;
    private int _spawned;
    private int _exited;
    private int _suspiciousCount;
    private readonly HashSet<int> _warned = new();
    /// <summary>هر بار فرآیند مشکوک جدیدی روی رادار علامت خورد.</summary>
    public event Action<string, int, string>? SuspiciousObserved;
    private readonly TextBlock _statSuspicious = StatValue(ExitColor);
    private bool _started;

    /// <summary>مسیرهایی که کاربر مستثنا کرده (نه اسکن، نه قرنطینه) — از موتور به رادار تزریق می‌شود.</summary>
    private volatile string[] _exclusions = Array.Empty<string>();

    /// <summary>آیا مسیر داده‌شده مستثناست؟ (همان منطق موتور، تا رادار با اسکن هم‌قانون باشد.)</summary>
    public void SetExclusions(IEnumerable<string>? exclusions)
    {
        // بدون LINQ: این فهرست هنگام تغییر تنظیمات پرشده می‌شود ولی در هر تیک
        // رادار (چند بار در ثانیه) خوانده می‌شود؛ پاک‌سازی با حلقه تخصیص اضافه ندارد.
        if (exclusions is null) { _exclusions = Array.Empty<string>(); return; }
        var list = new List<string>();
        foreach (var raw in exclusions)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            list.Add(raw.Trim());
        }
        _exclusions = list.Count == 0 ? Array.Empty<string>() : list.ToArray();
    }

    private bool IsExcludedPath(string? path)
    {
        var list = _exclusions;
        if (list.Length == 0 || string.IsNullOrWhiteSpace(path)) return false;
        var excludedFull = _exclusionFull;
        if (!ReferenceEquals(excludedFull, list))
        {
            excludedFull = NormalizeExclusions(list);
            _exclusionFull = excludedFull;
        }
        if (excludedFull.Length == 0) return false;
        // همان منطق موتور (ExclusionPolicy) تا رادار و اسکن هم‌قانون بمانند.
        return Manticore.Core.Settings.ExclusionPolicy.Matches(path, excludedFull);
    }

    /// <summary>
    /// مسیرهای مستثنا یک بار (هنگام تغییر فهرست) به مسیر کامل و بدون جداکنندهٔ پایانی
    /// تبدیل می‌شوند. قبلاً برای هر فرآیند در هر تیک، GetFullPath/TrimEndingDirectorySeparator
    /// روی همهٔ ورودی‌ها دوباره اجرا می‌شد.
    /// </summary>
    private static string[] NormalizeExclusions(string[] list)
    {
        var result = new List<string>(list.Length);
        foreach (var raw in list)
        {
            try
            {
                var full = System.IO.Path.GetFullPath(raw);
                if (full.Length > 0) result.Add(System.IO.Path.TrimEndingDirectorySeparator(full));
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or System.IO.PathTooLongException) { }
        }
        return result.Count == 0 ? Array.Empty<string>() : result.ToArray();
    }

    private volatile string[] _exclusionFull = Array.Empty<string>();

    /// <summary>
    /// مسیرهای قرنطینه‌شده که آخرین بار خوانده شدند. خواندنشان از دیسک (ساختن یک
    /// QuarantineManager و پارس index.json) برای هر فرآیند در هر تیک رادار انجام
    /// می‌شد و روی UI ترد یخ می‌زد؛ حالا یک بار در ثانیه و بیرون از ترد UI گرفته
    /// می‌شود و Render فقط همین آرایه را می‌خواند.
    /// </summary>
    private volatile string[] _quarantinedPaths = Array.Empty<string>();

    /// <summary>فهرست مسیرهای اصلی موارد قرنطینه‌شده را از دیسک می‌خواند (برای ترد پس‌زمینه).</summary>
    private static string[] LoadQuarantinedPaths()
    {
        try
        {
            // نتیجه برای یک ثانیه کش می‌شود: هر تیک رادار یک QuarantineManager تازه
            // می‌ساخت و index.json را از نو می‌خواند؛ با صدها رکورد این یعنی خواندن
            // و تجزیهٔ مکرر همان فایل در حافظه.
            var now = DateTime.UtcNow;
            lock (_quarantineCacheGate)
            {
                if (now - _quarantineCacheAt < TimeSpan.FromSeconds(1) && _quarantineCache is not null)
                    return _quarantineCache;
            }
            var manager = new Manticore.Core.Quarantine.QuarantineManager();
            // بدون LINQ: فهرست مسیرهای قرنطینه با حلقه ساخته می‌شود (این تابع هر
            // ثانیه از ترد پس‌زمینه صدا زده می‌شود).
            var paths = new List<string>(manager.Records.Count);
            foreach (var record in manager.Records)
            {
                var original = record.OriginalPath;
                if (string.IsNullOrWhiteSpace(original)) continue;
                paths.Add(original);
            }
            var fresh = paths.Count == 0 ? Array.Empty<string>() : paths.ToArray();
            lock (_quarantineCacheGate)
            {
                _quarantineCache = fresh;
                _quarantineCacheAt = now;
            }
            return fresh;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or InvalidOperationException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("PidRadarView.LoadQuarantinePaths", ex);
            return Array.Empty<string>();
        }
    }

    private static string[]? _quarantineCache;
    private static DateTime _quarantineCacheAt = DateTime.MinValue;
    // کش ایستا بین چند نمونه/تیک به‌اشتراک گذاشته می‌شود؛ بدون قفل، نوشتن
    // آرایه و زمان به‌صورت جفت اتمی نبود و ممکن بود خواننده زمان تازه را با
    // آرایهٔ کهنه ببیند.
    private static readonly object _quarantineCacheGate = new();

    /// <summary>آیا مسیر این فرآیند در قرنطینه است؟ (پس از قرنطینه، فایل اصلی از سر جایش برداشته
    /// می‌شود، ولی اگر نسخه‌ای در همان مسیر دوباره ظاهر شود باید علامت بخورد.)</summary>
    private bool IsQuarantinedPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var list = _quarantinedPaths;
        if (list.Length == 0) return false;
        foreach (var record in list)
        {
            if (Manticore.Core.Quarantine.QuarantineManager.IsUnderFolder(path, record))
                return true;
        }
        return false;
    }

    /// <summary>رنگ‌های رادار را با تم فعلی (روشن/تیره) هم‌راستا می‌کند.</summary>

    public PidRadarView()
    {
        Content = BuildLayout();
        RefreshLanguage();
        Loaded += (_, _) => { if (!_started) { _started = true; _ = RunAsync(); } };
    }

    /// <summary>فرآیندهای مشکوکی که رادار تا حالا دیده (جدیدترین اول) — برای نمایش در داشبورد.</summary>
    public IReadOnlyList<(string Name, int Pid, int Score, string Reason)> RecentSuspicious => _recentSuspicious;

    public void RefreshLanguage()
    {
        _lblActive.Text = Loc.T("فرآیند فعال", "Active processes");
        _lblSpawned.Text = Loc.T("فرآیند جدید", "New processes");
        _lblExited.Text = Loc.T("بسته‌شده", "Exited");
        _lblSuspicious.Text = Loc.T("مشکوک", "Suspicious");
        UpdateBusiestText();
        _ticker.Children.Clear();
        foreach (var item in _tickerItems)
            _ticker.Children.Add(TickerLine(item.Time, item.Name, item.Pid, item.Spawned, item.Note));
    }

    private void UpdateBusiestText()
    {
        if (_busiestName is null)
        {
            _statBusiest.Text = Loc.T("در حال محاسبه…", "Calculating…");
            return;
        }
        var pct = Loc.Num(_busiestPercent, "0");
        _statBusiest.Text = Loc.T(
            $"پرمصرف‌ترین: {_busiestName} · {pct}٪ از یک هسته",
            $"Busiest: {_busiestName} · {pct}% of one core");
    }

    private async Task RunAsync()
    {
        while (!Dispatcher.HasShutdownStarted && !Dispatcher.HasShutdownFinished)
        {
            try
            {
                if (_suspended)
                {
                    // صفحهٔ داشبورد دیده نمی‌شود: رادار خاموش است و هیچ نمونه‌گیری‌ای
                    // (Process.GetProcesses + خواندن ماژول‌ها) انجام نمی‌شود.
                    await Task.Delay(4000);
                    continue;
                }
                var snapshot = await Task.Run(() =>
                {
                    // فهرست قرنطینه یک بار در هر تیک و بیرون از ترد UI خوانده می‌شود.
                    _quarantinedPaths = LoadQuarantinedPaths();
                    var snap = TakeSnapshot();
                    PrunePathCache(snap);
                    return snap;
                });
                if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) break;
                Render(snapshot);
                // اگر ETW رویداد spawn/exit گزارش کند، تیک بعدی را طولانی‌تر از ۲۵۰ms منتظر نمی‌مانیم.
                var waited = 0;
                while (waited < 4000)
                {
                    await Task.Delay(250);
                    waited += 250;
                    if (Volatile.Read(ref _etwHintPending))
                    {
                        Volatile.Write(ref _etwHintPending, false);
                        break;
                    }
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) when (ex is TaskCanceledException or InvalidOperationException) { break; }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
                or UnauthorizedAccessException or IOException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("PidRadarView.RefreshLoop", ex);
                try { await Task.Delay(2000); }
                catch (Exception delayEx) when (delayEx is OperationCanceledException or ObjectDisposedException)
                {
                    break;
                }
            }
        }
    }

    private static List<ProcInfo> TakeSnapshot()
    {
        var list = new List<ProcInfo>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                list.Add(new ProcInfo(p.Id, p.ProcessName, p.Threads.Count, p.WorkingSet64, p.TotalProcessorTime,
                    ParentPid(p), CachedPath(p)));
            }
            // INTENTIONAL-CATCH: پروسه در حین خواندن بسته شده؛ نوع استثنا (Win32Exception،
            // InvalidOperationException، AccessViolation) مهم نیست و باید رد شود.
            catch
            {
                // the process exited while we were reading it — skip it
            }
            finally
            {
                p.Dispose();
            }
        }
        return list;
    }

    /// <summary>
    /// مسیر ایمیج پروسه را برمی‌گرداند (اگر دسترسی باشد) تا بتوان فرآیندهای
    /// اجراشده از پوشه‌های مشکوک را روی رادار علامت‌گذاری کرد.
    /// </summary>
    /// <summary>
    /// مسیر ایمیج هر PID یک بار خوانده و کش می‌شود؛ خواندن MainModule برای هر فرآیند
    /// در هر تیک ۲٫۵ ثانیه‌ای یک عملیات هسته‌ای گران بود. کش تا ۵ دقیقه معتبر است و
    /// هر بار پیمایش، ورودی‌های PIDهای از بین رفته پاک می‌شوند.
    /// </summary>
    private static readonly Dictionary<int, (string Path, DateTime At)> _pathCache = new();
    private static readonly object _pathCacheGate = new();

    private static string CachedPath(Process p)
    {
        var now = DateTime.UtcNow;
        lock (_pathCacheGate)
        {
            if (_pathCache.TryGetValue(p.Id, out var hit) && now - hit.At < TimeSpan.FromMinutes(5))
                return hit.Path;
        }
        var path = SafePath(p);
        if (!string.IsNullOrEmpty(path))
        {
            lock (_pathCacheGate) _pathCache[p.Id] = (path, now);
        }
        return path;
    }

    /// <summary>سقف کش مسیر/والد رادار؛ از سقف طبیعی تعداد فرآیندها بزرگ‌تر است ولی بی‌نهایت نیست.</summary>
    private const int PathCacheLimit = 1024;

    private static void PrunePathCache(IEnumerable<ProcInfo> snapshot)
    {
        var alive = _aliveScratch ??= new HashSet<int>();
        alive.Clear();
        foreach (var s in snapshot) alive.Add(s.Pid);
        lock (_pathCacheGate)
        {
            PruneDeadKeys(_pathCache, alive);
            if (_pathCache.Count > PathCacheLimit) _pathCache.Clear();
            lock (_parentCacheGate)
            {
                PruneDeadKeys(_parentCache, alive);
                if (_parentCache.Count > PathCacheLimit) _parentCache.Clear();
            }
        }
        alive.Clear();
    }

    [ThreadStatic]
    private static HashSet<int>? _aliveScratch;

    private static void PruneDeadKeys<TValue>(Dictionary<int, TValue> map, HashSet<int> alive)
    {
        if (map.Count == 0) return;
        List<int>? dead = null;
        foreach (var key in map.Keys)
        {
            if (alive.Contains(key)) continue;
            (dead ??= new List<int>()).Add(key);
        }
        if (dead is null) return;
        foreach (var key in dead) map.Remove(key);
    }

    private static string SafePath(Process p)
    {
        try { return p.MainModule?.FileName ?? string.Empty; }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
                                       or NotSupportedException or UnauthorizedAccessException)
        {
            return string.Empty;
        }
    }

    private static readonly Dictionary<int, int> _parentCache = new();
    private static readonly object _parentCacheGate = new();

    private static int ParentPid(Process p)
    {
        lock (_parentCacheGate)
        {
            if (_parentCache.TryGetValue(p.Id, out var cached)) return cached;
        }
        int parent = 0;
        try { parent = NativeProcess.GetParentPid(p.Id); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
            or UnauthorizedAccessException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("PidRadarView.GetParentPid", ex);
            parent = 0;
        }
        lock (_parentCacheGate)
        {
            if (_parentCache.Count > 4096) _parentCache.Clear();
            _parentCache[p.Id] = parent;
        }
        return parent;
    }

    // بافرهای بازاستفاده‌شده در Render (فقط روی نخ UI استفاده می‌شوند).
    private readonly Dictionary<int, ProcInfo> _nowScratch = new();
    private readonly List<ProcInfo> _uniqueScratch = new();
    private readonly HashSet<int> _freshScratch = new();

    private void Render(List<ProcInfo> snapshot)
    {
        bool baseline = _prev.Count == 0 && _dots.Count == 0;
        // دیکشنری‌ها و مجموعه‌ها یک بار ساخته و در هر تیک پاک می‌شوند؛ هر تیک رادار
        // چند دیکشنری/هش‌ست تازه می‌ساخت و فشار GC را بالا می‌برد.
        var now = _nowScratch;
        now.Clear();
        foreach (var s in snapshot)
        {
            // هماهنگی با قرنطینه/استثنا: مسیر مستثنا نه مشکوک حساب می‌شود و نه هشدار می‌دهد،
            // و فرآیندی که مسیرش در قرنطینه است با پرچم مشخص دیده می‌شود.
            var excluded = IsExcludedPath(s.Path);
            var quarantined = !excluded && IsQuarantinedPath(s.Path);
            now[s.Pid] = (excluded || quarantined) ? s with { Excluded = excluded, Quarantined = quarantined } : s;
        }
        var unique = _uniqueScratch;
        unique.Clear();
        foreach (var s in snapshot) if (now.ContainsKey(s.Pid)) unique.Add(now[s.Pid]);
        var fresh = _freshScratch;
        fresh.Clear();

        foreach (var s in unique)
        {
            if (_dots.ContainsKey(s.Pid)) continue;
            _dots[s.Pid] = AddDot(s);
            fresh.Add(s.Pid);
            if (!baseline)
            {
                _spawned++;
                AddTicker(s.Name, s.Pid, spawned: true);
                Ripple(s.Pid);
            }
        }

        foreach (var (pid, prevInfo) in _prev)
        {
            if (now.ContainsKey(pid)) continue;
            _exited++;
            if (!baseline) AddTicker(prevInfo.Name, pid, spawned: false);
            FadeOut(pid);
        }

        ProcInfo? busiest = null;
        var busiestDelta = TimeSpan.Zero;
        foreach (var s in unique)
        {
            if (!_dots.TryGetValue(s.Pid, out var dot) || fresh.Contains(s.Pid)) continue;
            var delta = _prev.TryGetValue(s.Pid, out var p) ? s.Cpu - p.Cpu : TimeSpan.Zero;
            if (delta > busiestDelta) { busiestDelta = delta; busiest = s; }
            // نقطهٔ فرآیند مستثنا آبی کم‌رنگ/خاکستری می‌ماند تا در یک نگاه از بقیه جدا شود.
            dot.Fill = s.Excluded ? BrushDim
                : delta.TotalMilliseconds > BusyDeltaMs ? BrushBusy : BrushIdle;
            dot.ToolTip = DotTooltip(s);
        }
        // freshly spawned dots keep their birth flash; still describe them
        foreach (var s in unique)
        {
            if (!fresh.Contains(s.Pid)) continue;
            if (_dots.TryGetValue(s.Pid, out var dot))
            {
                dot.ToolTip = DotTooltip(s);
                if (s.Excluded) dot.Fill = BrushDim;
            }
        }

        _statActive.Text = Loc.Num(unique.Count);
        _statSpawned.Text = Loc.Num(_spawned);
        _statExited.Text = Loc.Num(_exited);
        _busiestName = busiest?.Name;
        _busiestPercent = busiestDelta.TotalMilliseconds / 1000.0;
        UpdateBusiestText();

        // ---- امتیاز مشکوک‌بودن هر فرآیند روی رادار ----
        // مسیر غیرمعمول (TEMP/AppData/Downloads)، فرآیند بدون امضا با مصرف CPU،
        // یا فرآیندی که نامش شبیه فرآیندهای سیستمی است ولی از پوشه‌ی کاربر اجرا شده.
        var suspicious = new List<(ProcInfo Proc, string Reason, int Score)>();
        foreach (var s in unique)
        {
            if (!_dots.TryGetValue(s.Pid, out var dot)) continue;
            // مسیر مستثنا (allowlist) عمداً از امتیازدهی کنار گذاشته می‌شود تا با قرنطینه و اسکن هم‌قانون بماند.
            if (s.Excluded)
            {
                dot.ToolTip = DotTooltip(s) + "\n" + Loc.T("مستثنا — نه اسکن، نه قرنطینه", "Excluded — no scan, no quarantine");
                continue;
            }
            var delta = _prev.TryGetValue(s.Pid, out var prev) ? s.Cpu - prev.Cpu : TimeSpan.Zero;
            var (score, reason) = ProcessSuspicion.Score(s.Name, s.Path, delta, s.ParentPid);
            // آستانهٔ «مشکوک»: امتیازهای خیلی کم (مثل اجرا از پوشهٔ کاربر به‌تنهایی)
            // فقط نشانه‌اند و نباید فرآیند سالم را در فهرست مشکوک‌ها بگذارند.
            if (score < SuspiciousThreshold) continue;
            dot.Fill = BrushForScore(score);
            dot.ToolTip = DotTooltip(s) + "\n" + reason
                + (s.Quarantined ? "\n" + Loc.T("این مسیر در قرنطینه است", "This path is quarantined") : string.Empty);
            suspicious.Add((s, reason, score));
        }
        _suspiciousCount = suspicious.Count;
        _statSuspicious.Text = Loc.Num(_suspiciousCount);
        if (suspicious.Count == 0)
        {
            _statSuspicious.ToolTip = Loc.T("هیچ فرآیند مشکوکی دیده نشد.", "No suspicious process seen.");
        }
        else
        {
            var tip = new System.Text.StringBuilder();
            var shown = 0;
            foreach (var (proc, reason, _) in suspicious)
            {
                if (shown == 5) break;
                if (shown > 0) tip.Append('\n');
                tip.Append(proc.Name).Append(" — ").Append(reason);
                shown++;
            }
            _statSuspicious.ToolTip = tip.ToString();
        }
        _statSuspicious.Foreground = _suspiciousCount > 0 ? BrushWarn : BrushDim;
        var warned = 0;
        foreach (var (proc, reason, score) in suspicious)
        {
            if (warned == 3) break;
            warned++;
            if (_warned.Add(proc.Pid))
            {
                _recentSuspicious.Insert(0, (proc.Name, proc.Pid, score, reason));
                try { SuspiciousObserved?.Invoke(proc.Name, proc.Pid, reason); } catch (Exception ex) { AppLog.Swallow("PidRadarView", ex); }
                while (_recentSuspicious.Count > 20) _recentSuspicious.RemoveAt(_recentSuspicious.Count - 1);
                AddTicker(proc.Name, proc.Pid, spawned: true, note: reason);
            }
        }

        _prev.Clear();
        foreach (var s in unique) _prev[s.Pid] = s;
        // مجموعهٔ «قبلاً هشدار داده‌شده» هم باید با فرآیندهای زنده هم‌گام شود؛ وگرنه
        // PIDهای مرده تا پایان عمر برنامه در حافظه می‌مانند.
        if (_warned.Count > 2048)
            _warned.RemoveWhere(pid => !_prev.ContainsKey(pid));
    }

    private static Color ThreatSeverityColor(int score) =>
        score >= 70 ? Color.FromRgb(0xF8, 0x71, 0x71)
        : score >= 45 ? Color.FromRgb(0xF5, 0xA6, 0x23)
        : Color.FromRgb(0xA7, 0x8B, 0xFA);

    private static string DotTooltip(ProcInfo s)
    {
        var threads = Loc.T($"{Loc.Num(s.Threads)} رشته", $"{Loc.Num(s.Threads)} {Loc.Plural(s.Threads, "thread", "threads")}");
        return $"{s.Name} · PID {Loc.Num(s.Pid)}\n{threads} · {Loc.Num(s.Mem / (1024 * 1024))} MB";
    }

    private Ellipse AddDot(ProcInfo s)
    {
        var size = Math.Clamp(3.5 + s.Threads / 12.0, 3.5, 8);
        var dot = new Ellipse
        {
            Width = size,
            Height = size,
            Opacity = 0.9,
            Fill = BrushSpawn
        };
        (double cx, double cy) = DotCenter(s.Pid);
        Canvas.SetLeft(dot, cx - size / 2);
        Canvas.SetTop(dot, cy - size / 2);
        ToolTipService.SetToolTip(dot, $"{s.Name} · PID {Loc.Num(s.Pid)}");
        _radar.Children.Add(dot);

        // green birth flash, then settle to the idle blue
        var settle = new ColorAnimation(SpawnColor, IdleColor, TimeSpan.FromSeconds(1.5));
        settle.Completed += (_, _) => dot.Fill = BrushIdle;
        dot.Fill.BeginAnimation(SolidColorBrush.ColorProperty, settle);
        return dot;
    }

    private void Ripple(int pid)
    {
        double size = 10;
        var (cx, cy) = DotCenter(pid);
        var ripple = new Ellipse
        {
            Width = size,
            Height = size,
            Stroke = BrushSpawn,
            StrokeThickness = 2,
            Opacity = 0.9
        };
        Canvas.SetLeft(ripple, cx - size / 2);
        Canvas.SetTop(ripple, cy - size / 2);
        _radar.Children.Add(ripple);

        // grow in place: width 10→34 while left/top slide back half the growth
        var grow = new DoubleAnimation(10, 34, TimeSpan.FromMilliseconds(700));
        var fade = new DoubleAnimation(0.9, 0, TimeSpan.FromMilliseconds(700));
        var slideX = new DoubleAnimation(cx - size / 2, cx - 17, TimeSpan.FromMilliseconds(700));
        var slideY = new DoubleAnimation(cy - size / 2, cy - 17, TimeSpan.FromMilliseconds(700));
        fade.Completed += (_, _) => _radar.Children.Remove(ripple);
        ripple.BeginAnimation(WidthProperty, grow);
        ripple.BeginAnimation(HeightProperty, grow);
        ripple.BeginAnimation(Canvas.LeftProperty, slideX);
        ripple.BeginAnimation(Canvas.TopProperty, slideY);
        ripple.BeginAnimation(OpacityProperty, fade);
    }

    private void FadeOut(int pid)
    {
        if (!_dots.Remove(pid, out var dot)) return;
        dot.Fill = BrushExit;
        var fade = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(900));
        fade.Completed += (_, _) => _radar.Children.Remove(dot);
        dot.BeginAnimation(OpacityProperty, fade);
    }

    // deterministic position per PID: golden-angle spread over the dial
    private static (double X, double Y) DotCenter(int pid)
    {
        double angle = pid * 137.508 % 360 * Math.PI / 180;
        double radius = 26 + (pid * 2654435761L % 100) / 100.0 * 62;
        return (90 + Math.Cos(angle) * radius, 90 + Math.Sin(angle) * radius);
    }

    /// <summary>تعداد فرآیندهای فعلی روی رادار (برای تست و نمایش).</summary>
    public int LiveProcessCount => _dots.Count;

    private void AddTicker(string name, int pid, bool spawned, string? note = null)
    {
        var item = (DateTime.Now, name, pid, spawned, note);
        _tickerItems.Insert(0, item);
        while (_tickerItems.Count > MaxTickerLines)
            _tickerItems.RemoveAt(_tickerItems.Count - 1);
        _ticker.Children.Insert(0, TickerLine(item.Item1, name, pid, spawned, note));
        while (_ticker.Children.Count > MaxTickerLines)
            _ticker.Children.RemoveAt(_ticker.Children.Count - 1);
    }

    private static TextBlock TickerLine(DateTime time, string name, int pid, bool spawned, string? note = null)
    {
        var clock = time.ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        var action = spawned ? Loc.T("ایجاد شد", "started") : Loc.T("بسته شد", "exited");
        var brush = note is null ? (spawned ? BrushSpawn : BrushExit) : BrushDanger;
        return new TextBlock
        {
            Text = note is null
                ? $"{clock} · {name} (PID {Loc.Num(pid)}) {action}"
                : $"{clock} · {name} (PID {Loc.Num(pid)}) — {note}",
            FontFamily = UiFont,
            FontSize = 11,
            FlowDirection = FlowDirection.LeftToRight,
            Foreground = brush,
            TextTrimming = TextTrimming.CharacterEllipsis,
            ToolTip = note
        };
    }
}
