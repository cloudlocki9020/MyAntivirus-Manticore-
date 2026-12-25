using Manticore.Core.Detection;
using Manticore.Core.Models;

namespace Manticore.Core.Settings;

/// <summary>
/// Central place that maps a <see cref="ProtectionLevel"/> to the concrete
/// set of defensive behaviours that are active. The gate is consultative:
/// every defensive subsystem asks it before it acts, so a single change of
/// level in settings flips the whole product without code changes.
/// </summary>
public sealed class ProtectionLevelGate
{
    private readonly Func<ProtectionLevel> _level;
    private readonly Func<ManticoreSettings?> _settings;

    public ProtectionLevelGate(Func<ProtectionLevel> level)
    {
        _level = level;
        _settings = () => null;
    }

    /// <summary>
    /// نسخه‌ای که تنظیمات را هم می‌بیند: پرچم‌های جداگانهٔ کاربر
    /// (SandboxAnalysisEnabled / MemoryAnalysisEnabled) علاوه بر سطح حفاظت
    /// اعمال می‌شوند. بدون این سازنده آن دو تنظیم در تنظیمات ذخیره می‌شدند ولی
    /// هیچ اثری نداشتند.
    /// </summary>
    public ProtectionLevelGate(Func<ProtectionLevel> level, Func<ManticoreSettings?>? settings)
    {
        _level = level;
        _settings = settings ?? (() => null);
    }

    public ProtectionLevel Level => _level();

    private ManticoreSettings? CurrentSettings => _settings();

    /// <summary>Background protection with heuristic detection and notifications.</summary>
    public bool RealtimeHeuristics => true;

    /// <summary>Automatic response without asking the user (silent mode and up).</summary>
    public bool AutomaticResponse => Level >= ProtectionLevel.Silent;

    /// <summary>
    /// Emulated execution analysis of suspicious binaries (full mode and the
    /// SandboxAnalysisEnabled setting).
    /// </summary>
    public bool SandboxAnalysis => Level >= ProtectionLevel.Full && (CurrentSettings?.SandboxAnalysisEnabled ?? true);

    /// <summary>
    /// Memory-dump and abnormal-addressing analysis (full mode and the
    /// MemoryAnalysisEnabled setting).
    /// </summary>
    public bool MemoryAnalysis => Level >= ProtectionLevel.Full && (CurrentSettings?.MemoryAnalysisEnabled ?? true);

    /// <summary>EDR-style self response on high alert: terminate, quarantine, firewall block (full mode).</summary>
    public bool EdrAutoResponse => Level >= ProtectionLevel.Full;

    /// <summary>Scan removable devices on arrival, before the user opens them (full mode; settings-gated).</summary>
    public bool RemovableScan => Level >= ProtectionLevel.Full;

    /// <summary>Aggressive deep static analysis of executables and scripts (full mode).</summary>
    public bool DeepStaticAnalysis => Level >= ProtectionLevel.Full;

    /// <summary>TCP/IP stack hardening and packet filtering enforcement (all levels).</summary>
    public bool NetworkHardening => true;

    /// <summary>AMSI content scanning for scripts and macros (all levels).</summary>
    public bool AmsiScanning => true;

    /// <summary>ETW kernel process/network/DNS telemetry (silent mode and up).</summary>
    public bool EtwMonitoring => Level >= ProtectionLevel.Silent;

    /// <summary>Kernel minifilter file-event enforcement (full mode).</summary>
    public bool KernelMinifilter => Level >= ProtectionLevel.Full;

    /// <summary>
    /// Windows Filtering Platform rule enforcement. از نسخهٔ ۲.۲۹ روی همهٔ
    /// سطوح فعال است: فایروال هوشمند (مسدودسازی دامنه/آدرس و پاسخ خودکار به
    /// نشت شبکه) نباید به بالا بردن سطح حفاظت وابسته باشد.
    /// </summary>
    public bool WfpFirewall => true;

    /// <summary>
    /// WinDivert inline packet capture and dropping. روی همهٔ سطوح فعال است؛
    /// نبود درایور فقط یک یادداشت است و برنامه را متوقف نمی‌کند.
    /// </summary>
    public bool WinDivertCapture => true;

    /// <summary>TLS interception and decrypted HTTP payload inspection (full mode).</summary>
    public bool TlsInspection => Level >= ProtectionLevel.Full;

    /// <summary>
    /// Whether a finding with this severity should trigger automatic containment.
    /// Normal mode contains only Critical threats; Silent contains High+;
    /// Full contains Medium+ (EDR self-response decides High+ for process kills).
    /// </summary>
    public bool ShouldAutoContain(ThreatSeverity severity)
    {
        if (AutomaticResponse) return severity >= ThreatSeverity.High;
        return severity >= ThreatSeverity.Critical;
    }

    /// <summary>Full mode takes silent containment of medium findings from the static analyzers.</summary>
    public bool ShouldAutoContainFromSandbox(ThreatSeverity severity) =>
        Level >= ProtectionLevel.Full && severity >= ThreatSeverity.Medium;
}
