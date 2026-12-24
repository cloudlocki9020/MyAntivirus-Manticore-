using Manticore.Core.ThreatManagement;

namespace Manticore.Realtime;

/// <summary>
/// Real-time behavioural guard for the file watcher. It converts file-system
/// notifications into telemetry for the behavioural anomaly engine, samples
/// file entropy for bounded local reads and suppresses duplicate watcher
/// events on the same path. Encryption bursts, mass renames and encrypted
/// extension floods are surfaced as explainable findings for containment.
/// </summary>
public sealed class RansomwareBehaviorGuard
{
    private readonly BehavioralAnomalyEngine _engine;
    private readonly object _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _lastPathEvent = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxEntropySampleBytes = 64 * 1024;

    public RansomwareBehaviorGuard(BehavioralAnomalyEngine? engine = null)
    {
        _engine = engine ?? new BehavioralAnomalyEngine();
    }

    public BehavioralAnomalyEngine Engine => _engine;

    public async Task<IReadOnlyList<AnomalyFinding>> RecordWriteAsync(string path, DateTimeOffset timestamp)
    {
        if (!ShouldProcess(path, timestamp)) return Array.Empty<AnomalyFinding>();
        var entropy = await Task.Run(() => TryComputeFileEntropy(path)).ConfigureAwait(false);
        return _engine.Record(new BehavioralEvent
        {
            Timestamp = timestamp,
            Type = BehavioralEventType.FileWrite,
            FilePath = path,
            ProcessName = "filesystem-watcher",
            Entropy = entropy,
            IsSigned = true,
        });
    }

    public IReadOnlyList<AnomalyFinding> RecordWrite(string path, DateTimeOffset timestamp, double? entropy = null)
    {
        if (!ShouldProcess(path, timestamp)) return Array.Empty<AnomalyFinding>();
        // آنتروپی فقط برای فایل‌های با پسوند قابل‌اجرا/اسکریپت یا بدون پسوند محاسبه می‌شود؛
        // نوشتن فایل‌های داده/کش در Downloads و Desktop صدها بار باز کردن فایل و خواندن
        // ۶۴ کیلوبایت از هر کدام بود و CPU را بی‌دلیل می‌خورد.
        var sample = entropy ?? (IsWorthEntropySample(path) ? TryComputeFileEntropy(path) : (double?)null);
        return _engine.Record(new BehavioralEvent
        {
            Timestamp = timestamp,
            Type = BehavioralEventType.FileWrite,
            FilePath = path,
            ProcessName = "filesystem-watcher",
            Entropy = sample,
            IsSigned = true,
        });
    }

    public IReadOnlyList<AnomalyFinding> RecordRename(string newPath, DateTimeOffset timestamp)
    {
        if (!ShouldProcess("rename:" + newPath, timestamp)) return Array.Empty<AnomalyFinding>();
        return _engine.Record(new BehavioralEvent
        {
            Timestamp = timestamp,
            Type = BehavioralEventType.FileRename,
            FilePath = newPath,
            ProcessName = "filesystem-watcher",
            IsSigned = true,
        });
    }

    public IReadOnlyList<AnomalyFinding> RecordDelete(string path, DateTimeOffset timestamp)
    {
        if (!ShouldProcess("delete:" + path, timestamp)) return Array.Empty<AnomalyFinding>();
        return _engine.Record(new BehavioralEvent
        {
            Timestamp = timestamp,
            Type = BehavioralEventType.FileDelete,
            FilePath = path,
            ProcessName = "filesystem-watcher",
            IsSigned = true,
        });
    }

    public IReadOnlyList<AnomalyFinding> Record(BehavioralEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);
        return _engine.Record(evt);
    }

    public void Reset()
    {
        lock (_gate) _lastPathEvent.Clear();
        _engine.Reset();
    }

    public static double TryComputeFileEntropy(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return 0;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
            if (stream.Length < 32) return 0;
            var buffer = new byte[(int)Math.Min(MaxEntropySampleBytes, stream.Length)];
            var read = 0;
            while (read < buffer.Length)
            {
                var n = stream.Read(buffer, read, buffer.Length - read);
                if (n <= 0) break;
                read += n;
            }
            if (read < 32) return 0;
            var counts = new long[256];
            for (var i = 0; i < read; i++) counts[buffer[i]]++;
            double entropy = 0;
            for (var i = 0; i < 256; i++)
            {
                if (counts[i] == 0) continue;
                var p = (double)counts[i] / read;
                entropy -= p * Math.Log2(p);
            }
            return entropy;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
            or NotSupportedException or System.Security.SecurityException)
        {
            return 0;
        }
    }

    /// <summary>
    /// آیا ارزش دارد آنتروپی این مسیر نمونه‌برداری شود؟ فقط فایل‌های اجرایی/اسکریپت
    /// یا بدون پسوند (که ممکن است فایل رمزشده باشند).
    /// </summary>
    private static bool IsWorthEntropySample(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var ext = Path.GetExtension(path);
        if (string.IsNullOrEmpty(ext)) return true;
        foreach (var candidate in ScannableExtensions)
            if (string.Equals(ext, candidate, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static readonly string[] ScannableExtensions =
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv", ".msi", ".msp", ".msu",
        ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
        ".jar", ".reg", ".lnk", ".sct", ".msc", ".inf", ".xll",
        ".zip", ".rar", ".7z", ".cab", ".iso", ".img", ".tar", ".gz", ".xz"
    };

    private bool ShouldProcess(string key, DateTimeOffset timestamp)
    {
        lock (_gate)
        {
            if (_lastPathEvent.TryGetValue(key, out var last) && timestamp >= last && timestamp - last < TimeSpan.FromMilliseconds(250))
                return false;
            _lastPathEvent[key] = timestamp;
            if (_lastPathEvent.Count > 4096) _lastPathEvent.Clear();
            return true;
        }
    }
}
