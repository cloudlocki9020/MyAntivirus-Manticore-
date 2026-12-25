using System.Diagnostics;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.ThreatManagement;
using Manticore.Firewall;
using Manticore.Core.Diagnostics;

namespace Manticore.Realtime;

public sealed record ResponseOutcome(ThreatResponseAction Action, string Target, bool Executed, string Detail);

/// <summary>
/// Executes high-confidence containment requests emitted by ThreatManager.
/// Actions are fail-closed and re-verified: files are rescanned before
/// quarantine, only medium/high-confidence non-system processes are terminated
/// and only syntactically valid IP/CIDR addresses are added to the firewall.
/// Host-wide network isolation is never automatic because of availability risk.
/// </summary>
public sealed class ThreatResponseExecutor
{
    private static readonly HashSet<string> ProtectedProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso",
        "svchost", "dwm", "fontdrvhost", "sihost", "taskhostw", "explorer", "winlogon", "memory compression",
        "registry", "secure system", "spoolsv", "audiodg", "conhost", "runtimebroker", "shellexperiencehost",
        "startmenuexperiencehost", "searchhost", "textinputhost", "lockapp", "dllhost"
    };

    private readonly ManticoreEngine _engine;
    private readonly QuarantineManager _quarantine;
    private readonly SmartFirewall _firewall;
    private readonly Func<string, (bool Ok, string Detail)>? _networkEnforcer;
    private readonly bool _allowProcessTermination;
    private readonly object _gate = new();
    private readonly HashSet<ResponseKey> _completed = new();

    /// <summary>کلید یکتای درخواست بدون تخصیص رشته.</summary>
    private readonly record struct ResponseKey(ThreatResponseAction Action, string Target, int ProcessId);
    private readonly List<ResponseOutcome> _history = new();

    public event Action<ResponseOutcome>? Completed;
    public IReadOnlyList<ResponseOutcome> History { get { lock (_gate) return _history.ToList(); } }

    public ThreatResponseExecutor(ManticoreEngine engine, QuarantineManager? quarantine = null,
        SmartFirewall? firewall = null, bool allowProcessTermination = true,
        Func<string, (bool Ok, string Detail)>? networkEnforcer = null)
    {
        _engine = engine;
        _quarantine = quarantine ?? new QuarantineManager();
        _firewall = firewall ?? new SmartFirewall();
        _allowProcessTermination = allowProcessTermination;
        _networkEnforcer = networkEnforcer;
    }

    /// <summary>نام پروسه را به شکل مقایسه‌پذیر (بدون مسیر و بدون پسوند .exe) برمی‌گرداند.</summary>
    private static string CleanProcessName(string value)
    {
        var name = value.Trim();
        // فقط وقتی مسیر است Path.GetFileName لازم است؛ برای نام ساده مسیر
        // جداکننده‌ای نیست و این فراخوانی روی هر مقایسه تخصیص/کار اضافه داشت.
        if (name.IndexOfAny(PathSeparators) >= 0)
        {
            try { name = Path.GetFileName(name); } catch (ArgumentException) { }
        }
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name[..^4];
        return name;
    }

    private static readonly char[] PathSeparators = { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar };

    public static bool IsProtectedProcess(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return true;
        return ProtectedProcesses.Contains(CleanProcessName(processName));
    }

    public static bool MatchesTargetProcess(string? actualName, string? target)
    {
        if (string.IsNullOrWhiteSpace(actualName) || string.IsNullOrWhiteSpace(target)) return false;
        return string.Equals(CleanProcessName(actualName), CleanProcessName(target), StringComparison.OrdinalIgnoreCase);
    }

    public IReadOnlyList<ResponseOutcome> Handle(ThreatResponseRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Action is ThreatResponseAction.None or ThreatResponseAction.Alert or ThreatResponseAction.RemediatePosture)
            return Array.Empty<ResponseOutcome>();
        if (request.Severity < ThreatSeverity.High)
            return Record(new ResponseOutcome(request.Action, request.Target, false,
                "Automatic containment requires High or Critical severity."));

        // کلید به‌صورت مقدار (struct) در HashSet: قبلاً برای هر درخواست یک رشتهٔ
        // درون‌یابی‌شده ساخته می‌شد (و در سقف هیچ پاک‌سازی‌ای هم نداشت).
        var key = new ResponseKey(request.Action, request.Target, request.ProcessId);
        lock (_gate)
        {
            if (!_completed.Add(key))
                return Array.Empty<ResponseOutcome>();
            if (_completed.Count > 4096) _completed.Clear();
        }

        return request.Action switch
        {
            ThreatResponseAction.QuarantineFile => Record(QuarantineVerified(request)),
            ThreatResponseAction.BlockProcess => Record(TerminateVerified(request)),
            ThreatResponseAction.BlockNetworkAddress => Record(BlockAddress(request)),
            ThreatResponseAction.IsolateHost => Record(new ResponseOutcome(request.Action, request.Target, false,
                "Full host isolation requires operator confirmation; the offending process/address is contained separately.")),
            _ => Array.Empty<ResponseOutcome>()
        };
    }

    private ResponseOutcome QuarantineVerified(ThreatResponseRequest request)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(request.Target) || !File.Exists(request.Target))
                return new ResponseOutcome(request.Action, request.Target, false, "File no longer exists.");
            // مسیر مستثنا هرگز قرنطینه نمی‌شود (هم‌قانون با اسکن و محافظ لحظه‌ای).
            if (_engine.IsExcluded(request.Target))
                return new ResponseOutcome(request.Action, request.Target, false,
                    "Path is excluded from scanning by user settings; not quarantined.");
            var scan = _engine.ScanFile(request.Target, CancellationToken.None);
            if (!scan.IsThreat || scan.Threat is null)
                return new ResponseOutcome(request.Action, request.Target, false, "Rescan no longer detects a threat; not quarantined.");
            _quarantine.Quarantine(scan.Threat);
            return new ResponseOutcome(request.Action, request.Target, true, $"Quarantined as {scan.Threat.ThreatName}.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            return new ResponseOutcome(request.Action, request.Target, false, ex.Message);
        }
    }

    private ResponseOutcome TerminateVerified(ThreatResponseRequest request)
    {
        if (!_allowProcessTermination)
            return new ResponseOutcome(request.Action, request.Target, false, "Process termination is disabled by policy.");
        if (request.ProcessId <= 4)
            return new ResponseOutcome(request.Action, request.Target, false, "Invalid or system process id.");
        try
        {
            using var process = Process.GetProcessById(request.ProcessId);
            var name = process.ProcessName;
            if (IsProtectedProcess(name))
                return new ResponseOutcome(request.Action, request.Target, false, $"Refused to terminate protected process {name}.");
            if (!MatchesTargetProcess(name, request.Target))
                return new ResponseOutcome(request.Action, request.Target, false, $"PID {request.ProcessId} is {name}, not {request.Target}.");
            // مقایسه‌ی نام به‌تنهایی کافی نیست: دو پروسه می‌توانند نام یکسان داشته باشند.
            // اگر مسیر واقعی پروسه با نام هدف هم‌خوان نباشد، کشتن آن می‌تواند پروسه‌ی بی‌گناه را از بین ببرد.
            if (!MatchesProcessPath(process, name))
                return new ResponseOutcome(request.Action, request.Target, false,
                    $"PID {request.ProcessId} runs from a different image than {request.Target}.");
            process.Kill(entireProcessTree: true);
            process.WaitForExit(2000);
            return new ResponseOutcome(request.Action, request.Target, true, $"Terminated {name} (pid {request.ProcessId}).");
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            return new ResponseOutcome(request.Action, request.Target, false, ex.Message);
        }
    }

    /// <summary>
    /// Checks that the executable of a running process really is the image named by the
    /// detection, so a same-named innocent process is never terminated. When the path
    /// cannot be read (e.g. protected process or access denied) the check fails closed.
    /// </summary>
    private static bool MatchesProcessPath(Process process, string expectedName)
    {
        string? path;
        try { path = process.MainModule?.FileName; }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
                                       or NotSupportedException or UnauthorizedAccessException)
        {
            return false;
        }
        if (string.IsNullOrWhiteSpace(path)) return false;
        string fileName;
        try { fileName = Path.GetFileNameWithoutExtension(path); }
        catch (ArgumentException) { return false; }
        return string.Equals(fileName, expectedName, StringComparison.OrdinalIgnoreCase);
    }

    private ResponseOutcome BlockAddress(ThreatResponseRequest request)
    {
        if (!SmartFirewall.ValidateAddressList(request.Target) || request.Target.Contains(','))
            return new ResponseOutcome(request.Action, request.Target, false, "Target is not a single valid IP address or CIDR range.");
        if (!OperatingSystem.IsWindows())
            return new ResponseOutcome(request.Action, request.Target, false, "Windows Firewall address blocking is Windows-only.");

        // 1) لایه‌های درون‌پروسه‌ای (WFP kernel rules + WinDivert in-place drop) اول
        //    امتحان می‌شوند: بی‌نیاز از PowerShell، آنی و بدون پنجرهٔ UAC.
        var detail = string.Empty;
        if (_networkEnforcer is not null)
        {
            try
            {
                var (enforced, enforceDetail) = _networkEnforcer(request.Target);
                detail = enforceDetail;
                if (enforced)
                    return new ResponseOutcome(request.Action, request.Target, true, enforceDetail);
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException)
            {
                detail = ex.Message;
            }
        }

        // 2) در نبود لایهٔ درون‌پروسه‌ای، فایروال ویندوز (SmartFirewall) با اسکریپت PowerShell.
        var ok = _firewall.AddAddressBlock(request.Target);
        if (ok) return new ResponseOutcome(request.Action, request.Target, true, "Blocked inbound and outbound traffic for the address.");
        return new ResponseOutcome(request.Action, request.Target, false,
            detail.Length > 0 ? "Network block failed: " + detail : "Windows Firewall rule creation failed.");
    }

    private IReadOnlyList<ResponseOutcome> Record(ResponseOutcome outcome)
    {
        lock (_gate)
        {
            _history.Add(outcome);
            if (_history.Count > 500) _history.RemoveRange(0, _history.Count - 500);
        }
        try { Completed?.Invoke(outcome); } catch (Exception innerEx) { AppLog.Swallow("ThreatResponseExecutor", innerEx); }
        return new[] { outcome };
    }
}
