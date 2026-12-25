using System.Diagnostics;

namespace Manticore.Core.Scheduling;

/// <summary>
/// زمان‌بند «انصاف» برای کارهای سنگین پس‌زمینه (اسکن، پایش فرآیندها، به‌روزرسانی).
///
/// هدف: برنامه هرگز پردازنده یا دیسک را اشباع نکند تا نشانگر ماوس، پنجره‌ها و
/// برنامه‌های کاربر روان بمانند. هر کارگر پس از هر واحد کوچک کار، سهمیهٔ
/// «بدهی زمانی» خود را اندازه می‌گیرد؛ اگر بیش از سهمش از زمان دیوار مصرف کرده
/// باشد، خودش را برای مدت کوتاهی کنار می‌کشد (Yield). وقتی سیستم بیکار است
/// این کنار کشیدن‌ها تقریباً صفر است، پس سرعت اسکن حفظ می‌شود.
/// </summary>
public sealed class ScanFairness
{
    /// <summary>سقف پیش‌فرض سهم پردازنده برای کار پس‌زمینه (درصد از کل هسته‌ها).</summary>
    public const int DefaultCpuPercent = 40;

    /// <summary>کمترین و بیشترین مقدار مجاز سهم پردازنده.</summary>
    public const int MinCpuPercent = 5;
    public const int MaxAllowedCpuPercent = 90;

    /// <summary>حداکثر زمان خواب یک کارگر در هر بار کنار کشیدن.</summary>
    public const int MaxSleepMs = 24;

    private readonly int _maxCpuPercent;
    private readonly long _sliceMs;
    private readonly long _budgetMs;
    private readonly long _startedAt;

    private static long _systemCpuPercent;
    private static long _lastSystemSampleTicks;
    private static readonly object Gate = new();

    /// <summary>
    /// سهم پردازنده برای کارهای پس‌زمینه (۵..۹۰ درصد از کل هسته‌ها). مقدار پیش‌فرض
    /// محافظه‌کارانه است تا پنجره‌ها و نشانگر ماوس همیشه روان بمانند.
    /// </summary>
    public static int CpuBudgetPercent
    {
        get => (int)Interlocked.Read(ref _systemCpuPercent) == 0
            ? DefaultCpuPercent
            : (int)Interlocked.Read(ref _systemCpuPercent);
        set => Interlocked.Exchange(ref _systemCpuPercent, Math.Clamp(value, MinCpuPercent, MaxAllowedCpuPercent));
    }

    /// <summary>آخرین نمونهٔ مصرف CPU کل سیستم (۰..۱۰۰) — برای نمایش و تصمیم‌گیری.</summary>
    public static double LastSystemCpuPercent => Volatile.Read(ref _lastSystemSample);

    private static double _lastSystemSample;

    /// <summary>زمان‌بند مشترک برنامه با سهم پیش‌فرض.</summary>
    public static ScanFairness Shared => _shared ??= new ScanFairness(CpuBudgetPercent);
    private static ScanFairness? _shared;

    /// <summary>یک زمان‌بند تازه با سهم مشخص (برای تست‌ها و کارهای ویژه).</summary>
    public ScanFairness(int maxCpuPercent = DefaultCpuPercent, long sliceMs = 8, long budgetMs = 4)
    {
        _maxCpuPercent = Math.Clamp(maxCpuPercent, MinCpuPercent, MaxAllowedCpuPercent);
        _sliceMs = Math.Max(1, sliceMs);
        _budgetMs = Math.Max(1, budgetMs);
        _startedAt = Stopwatch.GetTimestamp();
    }

    /// <summary>سهم پردازنده‌ای که این زمان‌بند اجازه می‌دهد.</summary>
    public int CpuPercent => _maxCpuPercent;

    /// <summary>زمان سپری‌شده از شروع کار (برای تست و گزارش).</summary>
    public long ElapsedMs => (long)((Stopwatch.GetTimestamp() - _startedAt) * 1000.0 / Stopwatch.Frequency);

    /// <summary>
    /// در نقطه‌های امن کار صدا زده می‌شود. اگر این کارگر بیش از سهمش از زمان
    /// دیوار مصرف کرده باشد، به‌اندازهٔ لازم (حداکثر <see cref="MaxSleepMs"/>)
    /// می‌خوابد تا بقیهٔ سیستم نفس بکشد. خروجی true یعنی واقعاً خوابید.
    /// </summary>
    public bool Yield(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var elapsed = (Stopwatch.GetTimestamp() - _startedAt) * 1000.0 / Stopwatch.Frequency;
        // چند درصد از زمان دیوار برای این کارگر مجاز است؟
        var allowed = elapsed * _maxCpuPercent / 100.0;
        var over = elapsed - allowed;
        if (over <= _budgetMs) return false;

        // اگر سیستم همین حالا هم اشباع است، کمی بیشتر صبر می‌کنیم تا فشار برداشته شود.
        var system = SampleSystemCpu();
        var sleep = (int)Math.Min(MaxSleepMs, Math.Ceiling(over));
        if (system >= 85) sleep = Math.Min(MaxSleepMs, sleep + 6);
        else if (system >= 65) sleep = Math.Min(MaxSleepMs, sleep + 2);
        if (sleep <= 0) return false;

        // Thread.Sleep(0) فقط وقتی سیستم بیکار است استفاده می‌شود تا زمان‌بند OS
        // نخ دیگری را نوبت بدهد؛ در غیر این صورت خواب کوتاه واقعی.
        if (sleep <= 1 && system < 40)
        {
            Thread.Sleep(0);
            return true;
        }
        Thread.Sleep(sleep);
        return true;
    }

    /// <summary>
    /// «نوبت‌دهی» بین کارگرها: هر کارگر پیش از شروع کارش یک نوبت کوتاه می‌گیرد تا
    /// هیچ‌کدام دیگری را گرسنه نگذارد. خروجی: مدت انتظار (ms).
    /// </summary>
    public static int TakeTurn(int workerIndex, int workerCount)
    {
        if (workerCount <= 1) return 0;
        var wait = workerIndex % workerCount;
        if (wait <= 0) return 0;
        var ms = Math.Min(2, wait);
        Thread.Sleep(ms);
        return ms;
    }

    /// <summary>ثبت زمان‌بند مشترک با سهم تازه (وقتی کاربر «مصرف کم» را عوض می‌کند).</summary>
    public static void Reconfigure(int maxCpuPercent)
    {
        CpuBudgetPercent = maxCpuPercent;
        lock (Gate) _shared = new ScanFairness(CpuBudgetPercent);
    }

    /// <summary>نمونه‌گیری مصرف CPU کل سیستم با GetSystemTimes (بدون PerformanceCounter).</summary>
    public static double SampleSystemCpu()
    {
        var now = Stopwatch.GetTimestamp();
        // حداکثر هر ۲۵۰ms یک نمونه؛ فراخوانی مکرر در حلقه‌های داغ لازم نیست.
        var last = Interlocked.Read(ref _lastSystemSampleTicks);
        if (last != 0 && (now - last) * 1000.0 / Stopwatch.Frequency < 250)
            return Volatile.Read(ref _lastSystemSample);
        Interlocked.Exchange(ref _lastSystemSampleTicks, now);

        try
        {
            if (!OperatingSystem.IsWindows()) return Volatile.Read(ref _lastSystemSample);
            if (!GetSystemTimes(out var idle, out var kernel, out var user)) return Volatile.Read(ref _lastSystemSample);
            var idleNow = ToUlong(idle);
            var kernelNow = ToUlong(kernel);
            var userNow = ToUlong(user);
            lock (Gate)
            {
                if (_hasSystemSample)
                {
                    var idleDelta = idleNow - _lastIdle;
                    var kernelDelta = kernelNow - _lastKernel;
                    var userDelta = userNow - _lastUser;
                    var total = kernelDelta + userDelta;
                    if (total > 0)
                    {
                        var busy = total - Math.Min(idleDelta, total);
                        var pct = Math.Clamp(busy / (double)total * 100.0, 0, 100);
                        Volatile.Write(ref _lastSystemSample, pct);
                    }
                }
                _lastIdle = idleNow;
                _lastKernel = kernelNow;
                _lastUser = userNow;
                _hasSystemSample = true;
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
            or InvalidOperationException or UnauthorizedAccessException
            or DllNotFoundException or EntryPointNotFoundException)
        {
            // نمونه‌گیری هرگز نباید مسیر اسکن را بشکند.
            Manticore.Core.Diagnostics.AppLog.Swallow("ScanFairness.SampleCpu", ex);
        }
        return Volatile.Read(ref _lastSystemSample);
    }

    private static ulong _lastIdle, _lastKernel, _lastUser;
    private static bool _hasSystemSample;

    private static ulong ToUlong(FileTime t) => ((ulong)t.High << 32) | t.Low;

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);

    /// <summary>
    /// برای تست: یک زمان‌بند با سهم بسیار کم تا رفتار Yield قطعی و قابل‌اندازه‌گیری باشد.
    /// </summary>
    public static ScanFairness ForTests(int maxCpuPercent, long sliceMs = 1, long budgetMs = 1) =>
        new(maxCpuPercent, sliceMs, budgetMs);
}
