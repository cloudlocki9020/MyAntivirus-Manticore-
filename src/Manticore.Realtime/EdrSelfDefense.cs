using System.Diagnostics;
using Manticore.Core.Detection;
using Manticore.Core.Models;
using Manticore.Core.Settings;
using Manticore.Core.ThreatManagement;

namespace Manticore.Realtime;

/// <summary>A detection raised by an EDR sensor, before response.</summary>
public sealed record EdrDetection(
    string Sensor,
    string Name,
    string Target,
    int? ProcessId,
    ThreatSeverity Severity,
    string Evidence);

/// <summary>
/// EDR-style self-defence loop for the Full protection level: sensors feed
/// findings in, and on High/Critical alert the defender acts on its own —
/// the offending process is terminated, its file quarantined and a network
/// indicator blocked, all through the verified
/// <see cref="ThreatResponseExecutor"/> primitives (fail-closed, re-scan
/// before quarantine, protected-process allow-list). Every action is
/// recorded in an audit trail the UI and CLI surface.
/// </summary>
public sealed class EdrSelfDefense
{
    private readonly ThreatResponseExecutor? _responder;
    private readonly Func<bool> _autoResponseEnabled;
    private readonly ProtectionLevelGate _gate;
    private readonly Func<Process, byte[]?>? _memoryReader;
    private readonly object _gateLock = new();
    private readonly List<EdrDetection> _audit = new();

    /// <summary>Raised for every detection, whether or not a response ran.</summary>
    public event Action<EdrDetection>? DetectionObserved;
    /// <summary>Raised after the self-response ran for a detection.</summary>
    public event Action<EdrDetection, IReadOnlyList<ResponseOutcome>>? Responded;

    public EdrSelfDefense(ProtectionLevelGate gate, ThreatResponseExecutor? responder = null,
        Func<bool>? autoResponseEnabled = null, Func<Process, byte[]?>? memoryReader = null)
    {
        _gate = gate;
        _responder = responder;
        _autoResponseEnabled = autoResponseEnabled ?? (() => true);
        _memoryReader = memoryReader;
    }

    /// <summary>
    /// آیا حسگر حافظه (تحلیل memory dump) فعال است؟ هم به سطح حفاظت و هم
    /// به تنظیم MemoryAnalysisEnabled وابسته است؛ بدون این بررسی، تنظیم
    /// «تحلیل حافظه» در تنظیمات هیچ اثری نداشت.
    /// </summary>
    public bool MemorySensorEnabled => _gate.MemoryAnalysis && _memoryReader is not null;

    public IReadOnlyList<EdrDetection> Audit { get { lock (_gateLock) return _audit.ToList(); } }

    /// <summary>Entry point for every sensor finding. Returns the actions taken.</summary>
    public IReadOnlyList<ResponseOutcome> Report(EdrDetection detection)
    {
        ArgumentNullException.ThrowIfNull(detection);
        lock (_gateLock) _audit.Add(detection);
        DetectionObserved?.Invoke(detection);

        if (detection.Severity < ThreatSeverity.High) return Array.Empty<ResponseOutcome>();
        if (!_gate.EdrAutoResponse) return Array.Empty<ResponseOutcome>();
        // کاربر می‌تواند پاسخ خودکار EDR را در تنظیمات خاموش کند؛ سطح حفاظت به‌تنهایی کافی نیست.
        if (!_autoResponseEnabled()) return Array.Empty<ResponseOutcome>();
        if (_responder is null) return Array.Empty<ResponseOutcome>();

        var outcomes = new List<ResponseOutcome>();
        if (detection.ProcessId is int pid && !ThreatResponseExecutor.IsProtectedProcess(detection.Target))
        {
            outcomes.AddRange(_responder.Handle(new ThreatResponseRequest(
                ThreatResponseAction.BlockProcess,
                detection.Target,
                detection.Severity,
                IncidentId: $"edr-{detection.Sensor}-{detection.Name}",
                Reason: $"{detection.Sensor}:{detection.Name}",
                ProcessId: pid)));
        }
        if (detection.Target is { Length: > 3 } && File.Exists(detection.Target))
        {
            outcomes.AddRange(_responder.Handle(new ThreatResponseRequest(
                ThreatResponseAction.QuarantineFile,
                detection.Target,
                detection.Severity,
                IncidentId: $"edr-{detection.Sensor}-{detection.Name}",
                Reason: $"{detection.Sensor}:{detection.Name}")));
        }
        Responded?.Invoke(detection, outcomes);
        return outcomes;
    }

    /// <summary>Convenience sensor: inspect a live process for keylogger behaviour and act on High+ findings.</summary>
    public IReadOnlyList<ResponseOutcome> ObserveProcess(Process process)
    {
        ArgumentNullException.ThrowIfNull(process);
        var findings = KeyloggerDetector.InspectProcess(process);
        var taken = new List<ResponseOutcome>();
        foreach (var f in findings)
        {
            taken.AddRange(Report(new EdrDetection("keylogger", "Behavior.Keylogger.Hooks",
                process.ProcessName, SafeId(process), f.Severity, f.Evidence)));
        }
        return taken;
    }

    /// <summary>
    /// حسگر حافظه برای یک پروسهٔ زنده: از memoryReader بایت‌های حافظه را
    /// می‌گیرد و همان MemoryAnalyzer را روی آن اجرا می‌کند. اگر حسگر فعال
    /// نباشد یا خواندن حافظه ممکن نباشد، بی‌صدا هیچ برنمی‌گرداند.
    /// </summary>
    public IReadOnlyList<ResponseOutcome> ObserveLiveProcess(Process process)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (!MemorySensorEnabled) return Array.Empty<ResponseOutcome>();
        byte[]? dump;
        try { dump = _memoryReader!(process); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
            or System.IO.IOException or NotSupportedException or UnauthorizedAccessException) { return Array.Empty<ResponseOutcome>(); }
        if (dump is null || dump.Length == 0) return Array.Empty<ResponseOutcome>();
        return ObserveMemory(dump, process.ProcessName, SafeId(process));
    }

    /// <summary>Convenience sensor: analyse a memory dump and act on High+ findings.</summary>
    public IReadOnlyList<ResponseOutcome> ObserveMemory(byte[] dump, string processName, int? processId = null)
    {
        var report = MemoryAnalyzer.Analyze(dump, processName);
        var taken = new List<ResponseOutcome>();
        foreach (var anomaly in report.Anomalies)
        {
            taken.AddRange(Report(new EdrDetection("memory", anomaly.Name, processName, processId,
                anomaly.Severity, anomaly.Evidence)));
        }
        return taken;
    }

    private static int? SafeId(Process process)
    {
        try { return process.Id; }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return null; }
    }
}
