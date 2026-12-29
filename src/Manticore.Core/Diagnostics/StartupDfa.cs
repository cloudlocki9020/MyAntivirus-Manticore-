namespace Manticore.Core.Diagnostics;

public enum StartupStage
{
    NotLoaded,
    HostLoaded,
    ManagedStarted,
    BuildingWindow,
    WindowReady,
    Running,
    Degraded,
    Failed,
}

public enum StartupEvent
{
    ModuleLoaded,
    ProcessStarted,
    CreatingWindow,
    WindowShown,
    StartupComplete,
    TrayFailed,
    /// <summary>نمونهٔ دوم: درخواست «پنجره را نشان بده» فرستاد و خارج شد (نه شکست).</summary>
    InstanceHandoff,
    Fatal,
}

public sealed record StartupDiagnosis(
    StartupStage Stage,
    StartupEvent? LastEvent,
    StartupEvent? ExpectedNext,
    bool Healthy,
    bool Running,
    string Summary,
    /// <summary>
    /// این اجرا از یک فرایند میزبان (testhost/dotnet) آمده، نه از Manticore.exe:
    /// Application.OnStartup هرگز اجرا نمی‌شود چون WPF فقط در ورودی واقعی برنامه
    /// راه‌اندازی می‌شود. «شکست WPF» در چنین لاگی نتیجه‌گیری غلط است.
    /// </summary>
    bool ForeignHost = false);

/// <summary>
/// Deterministic finite automaton over the start-up heartbeat log. Every
/// accepted transition moves one step closer to a running window; an
/// unexpected or failed transition pinpoints the exact stage that broke.
/// </summary>
public static class StartupDfa
{
    public static StartupDiagnosis Analyze(string? logContent)
    {
        if (string.IsNullOrWhiteSpace(logContent))
            return Diagnosis(StartupStage.NotLoaded, null, StartupEvent.ModuleLoaded,
                "Host never loaded managed code (startup.log is missing or empty). " +
                "Check Manticore.deps.json, Mark-of-the-Web, or a Defender quarantine.");

        var events = ParseEvents(logContent).ToList();
        if (events.Count == 0)
            return Diagnosis(StartupStage.NotLoaded, null, StartupEvent.ModuleLoaded,
                "startup.log has no recognized start-up heartbeats; the app never reached managed code.");

        // startup.log is append-only across launches: analyze only the newest run.
        // نمونهٔ دوم (InstanceHandoff) یک اجرای واقعی نیست؛ به اجرای قبلی برگرد.
        var start = events.LastIndexOf(StartupEvent.ModuleLoaded);
        while (start > 0 && events.Skip(start).Contains(StartupEvent.InstanceHandoff)
               && !events.Skip(start).Contains(StartupEvent.CreatingWindow))
        {
            var previous = events.LastIndexOf(StartupEvent.ModuleLoaded, start - 1);
            if (previous < 0) break;
            start = previous;
        }
        if (start > 0) events = events.GetRange(start, events.Count - start);
        // هر ModuleLoaded تازه یعنی یک اجرای جدید شروع شده. اگر آن اجرا به
        // CreatingWindow نرسید (نمونهٔ دوم یا خروج زودهنگام) باید از گزارش
        // حذف شود، وگرنه «Invalid event ModuleLoaded in stage Running» می‌دهد.
        // فقط آخرین اجرای «واقعی» (که پنجره ساخت) را نگه می‌داریم؛ اگر هیچ
        // اجرای واقعی نبود، آخرین اجرا را دست‌نخورده گزارش می‌کنیم.
        var runs = new List<List<StartupEvent>>();
        foreach (var ev in events)
        {
            if (ev == StartupEvent.ModuleLoaded || runs.Count == 0) runs.Add(new List<StartupEvent>());
            runs[^1].Add(ev);
        }
        var realRuns = runs.Where(r =>
            r.Contains(StartupEvent.CreatingWindow) || r.Contains(StartupEvent.StartupComplete)).ToList();
        if (realRuns.Count > 0)
            events = realRuns[^1].Where(e => e != StartupEvent.InstanceHandoff).ToList();
        else
            events = runs[^1];

        var diagnosis = Run(events);
        var foreign = IsForeignHost(logContent, events);
        if (!foreign) return diagnosis;

        // میزبان بیگانه (testhost/dotnet): مرحلهٔ HostLoaded یعنی «OnStartup اجرا
        // نشد چون اینجا WPF بالا نمی‌آید»، نه «XAML شکست خورد». نتیجه را صادقانه
        // بازنویسی می‌کنیم تا کاربر دنبال مشکل نصب نگردد.
        var host = ForeignHostName(logContent);
        var summary = diagnosis.Stage == StartupStage.HostLoaded
            ? $"Managed host loaded from a foreign host process ({host}), not Manticore.exe — " +
              "Application.OnStartup is never reached in this kind of session, so this is not a WPF/XAML " +
              "failure. Run diagnose-startup after launching Manticore.exe itself."
            : diagnosis.Summary + $" (log written by a foreign host process: {host})";
        return diagnosis with { Summary = summary, ForeignHost = true };
    }

    /// <summary>نام میزبان بیگانه از خط «exe …» لاگ، یا "(unknown)".</summary>
    private static string ForeignHostName(string? logContent)
    {
        if (string.IsNullOrWhiteSpace(logContent)) return "(unknown)";
        foreach (var line in logContent.Split('\n').Reverse())
        {
            var marker = line.IndexOf("exe ", StringComparison.OrdinalIgnoreCase);
            if (marker < 0) continue;
            var exe = line[(marker + 4)..].Trim().TrimEnd(')').Trim();
            if (exe.Length == 0) continue;
            try
            {
                // Path.GetFileName روی لینوکس «\» را جداکننده نمی‌داند و کل مسیر
                // ویندوزی را برمی‌گرداند؛ آن‌وقت تشخیص میزبان بیگانه در CI لینوکس
                // شکست می‌خورد. نام فایل را با هر دو جداکننده در می‌آوریم.
                var name = Path.GetFileName(exe.Replace('\\', '/'));
                if (name.Length > 0) return name;
            }
            catch (ArgumentException) { }
            return exe;
        }
        return "(unknown)";
    }

    /// <summary>
    /// آیا آخرین اجرای لاگ از فرایندی غیر از Manticore.exe آمده؟ testhost.exe و
    /// dotnet.exe هر دو میزبان تست/ابزارند و WPF را بالا نمی‌آورند.
    /// </summary>
    private static bool IsForeignHost(string? logContent, IReadOnlyList<StartupEvent> events)
    {
        if (string.IsNullOrWhiteSpace(logContent) || events.Count == 0) return false;
        // فقط آخرین اجرا مهم است: آخرین خط «module loaded» را پیدا کن.
        var lines = logContent.Split('\n');
        for (var i = lines.Length - 1; i >= 0; i--)
        {
            if (!lines[i].Contains("module loaded", StringComparison.OrdinalIgnoreCase)) continue;
            var name = ForeignHostName(lines[i]).ToLowerInvariant();
            return name is "testhost.exe" or "testhost" or "dotnet.exe" or "dotnet"
                or "vstest.console.exe" or "xunit.console.exe";
        }
        return false;
    }

    public static StartupDiagnosis Run(IEnumerable<StartupEvent> events)
    {
        var stage = StartupStage.NotLoaded;
        StartupEvent? last = null;

        foreach (var ev in events)
        {
            if (stage == StartupStage.Failed) break;

            if (ev == StartupEvent.Fatal)
            {
                var reached = stage == StartupStage.NotLoaded
                    ? "before the managed host loaded"
                    : $"at stage {stage}";
                last = ev;
                stage = StartupStage.Failed;
                return Diagnosis(stage, last, null, $"Fatal error reported {reached}.");
            }

            var next = Transition(stage, ev);
            if (next is null)
            {
                var expected = ExpectedNext(stage);
                return Diagnosis(StartupStage.Failed, last, null,
                    $"Invalid event {ev} in stage {stage}" +
                    (expected is null ? "." : $"; expected {expected}."));
            }

            stage = next.Value;
            last = ev;
        }

        return Describe(stage, last);
    }

    public static IEnumerable<StartupEvent> ParseEvents(string? logContent)
    {
        if (string.IsNullOrWhiteSpace(logContent)) yield break;

        using var reader = new StringReader(logContent);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var ev = MapLine(line);
            if (ev is not null) yield return ev.Value;
        }
    }

    public static StartupEvent? MapLine(string line)
    {
        var lower = line.ToLowerInvariant();
        if (lower.Contains("unhandled before wpf startup") ||
            lower.Contains("manticore could not start") ||
            lower.Contains("unhandled exception"))
            return StartupEvent.Fatal;
        if (lower.Contains("tray creation failed")) return StartupEvent.TrayFailed;
        // نمونهٔ دوم که فقط پیام «پنجره را نشان بده» می‌فرستد و خارج می‌شود هرگز
        // پنجره نمی‌سازد؛ اگر آن را «شکست راه‌اندازی» بشماریم، diagnose-startup
        // همیشه FAIL می‌دهد و پیام واقعی (نمونهٔ اصلی سالم است) را پنهان می‌کند.
        if (lower.Contains("another instance is already running")) return StartupEvent.InstanceHandoff;
        if (lower.Contains("module loaded")) return StartupEvent.ModuleLoaded;
        if (lower.Contains("process started")) return StartupEvent.ProcessStarted;
        if (lower.Contains("creating main window")) return StartupEvent.CreatingWindow;
        if (lower.Contains("main window shown")) return StartupEvent.WindowShown;
        if (lower.Contains("startup complete")) return StartupEvent.StartupComplete;
        return null;
    }

    private static StartupStage? Transition(StartupStage stage, StartupEvent ev) => stage switch
    {
        StartupStage.NotLoaded => ev == StartupEvent.ModuleLoaded ? StartupStage.HostLoaded : null,
        StartupStage.HostLoaded => ev == StartupEvent.ProcessStarted ? StartupStage.ManagedStarted : null,
        StartupStage.ManagedStarted => ev == StartupEvent.CreatingWindow ? StartupStage.BuildingWindow : null,
        StartupStage.BuildingWindow => ev switch
        {
            StartupEvent.WindowShown => StartupStage.WindowReady,
            StartupEvent.StartupComplete => StartupStage.Running,
            StartupEvent.TrayFailed => StartupStage.Degraded,
            _ => null,
        },
        StartupStage.WindowReady => ev switch
        {
            StartupEvent.StartupComplete => StartupStage.Running,
            StartupEvent.TrayFailed => StartupStage.Degraded,
            _ => null,
        },
        _ => null,
    };

    private static StartupEvent? ExpectedNext(StartupStage stage) => stage switch
    {
        StartupStage.NotLoaded => StartupEvent.ModuleLoaded,
        StartupStage.HostLoaded => StartupEvent.ProcessStarted,
        StartupStage.ManagedStarted => StartupEvent.CreatingWindow,
        StartupStage.BuildingWindow => StartupEvent.WindowShown,
        StartupStage.WindowReady => StartupEvent.StartupComplete,
        _ => null,
    };

    private static StartupDiagnosis Diagnosis(StartupStage stage, StartupEvent? last,
        StartupEvent? expected, string summary) =>
        new(stage, last, expected, Healthy: stage == StartupStage.Running,
            Running: stage is StartupStage.Running or StartupStage.Degraded, summary);

    private static StartupDiagnosis Describe(StartupStage stage, StartupEvent? last)
    {
        var expected = ExpectedNext(stage);
        var summary = stage switch
        {
            StartupStage.NotLoaded =>
                "Host never loaded managed code. Check Manticore.deps.json, Mark-of-the-Web, or a Defender quarantine.",
            StartupStage.HostLoaded =>
                "Managed host loaded, but Application.OnStartup was not reached — WPF/XAML initialization failed. Expected next: ProcessStarted.",
            StartupStage.ManagedStarted =>
                "Process started, but the main window was not constructed. Expected next: CreatingWindow.",
            StartupStage.BuildingWindow =>
                "Main window construction started but Show() did not complete. Expected next: WindowShown.",
            StartupStage.WindowReady =>
                "Main window is shown; tray/notification startup did not finish. Expected next: StartupComplete.",
            StartupStage.Running =>
                "Startup completed: window and tray are running.",
            StartupStage.Degraded =>
                "Window is running, but tray creation failed; the app is up without a tray icon.",
            _ => "Startup failed.",
        };
        return new StartupDiagnosis(
            stage,
            last,
            expected,
            Healthy: stage == StartupStage.Running,
            Running: stage is StartupStage.Running or StartupStage.Degraded,
            summary);
    }
}
