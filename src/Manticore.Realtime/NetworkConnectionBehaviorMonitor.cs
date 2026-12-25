using Manticore.Core.Models;
using Manticore.Core.ThreatManagement;
using Manticore.Firewall;
using Manticore.Core.Diagnostics;

namespace Manticore.Realtime;

/// <summary>
/// Polls active TCP connections with owning PIDs (Windows) and feeds only new
/// outbound-established flows into the behavioural engine. Repeated beacons to
/// the same host and C2-style ports surface as anomalies through ThreatManager.
/// On non-Windows platforms polling is a safe no-op.
/// </summary>
public sealed class NetworkConnectionBehaviorMonitor : IDisposable
{
    private readonly ThreatManager _threatManager;
    private readonly TimeSpan _interval;
    private readonly object _gate = new();
    private Timer? _timer;
    private HashSet<string> _activeKeys = new(StringComparer.Ordinal);
    private bool _polling;

    public event Action<IReadOnlyList<AnomalyFinding>>? Findings;
    public event Action<string>? Error;

    public NetworkConnectionBehaviorMonitor(ThreatManager threatManager, TimeSpan? interval = null)
    {
        _threatManager = threatManager ?? throw new ArgumentNullException(nameof(threatManager));
        // پیمایش اتصالات TCP کل سیستم هر ۵ ثانیه گران است؛ ۱۵ ثانیه برای تشخیص
        // رفتار beacon/تکرارشونده کافی است.
        _interval = interval ?? TimeSpan.FromSeconds(15);
    }

    public bool IsRunning { get { lock (_gate) return _timer is not null; } }

    public void Start()
    {
        lock (_gate)
        {
            if (_timer is not null) return;
            _timer = new Timer(_ => PollOnce(), null, _interval, _interval);
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            _timer?.Dispose();
            _timer = null;
        }
    }

    public IReadOnlyList<AnomalyFinding> PollOnce()
    {
        lock (_gate)
        {
            if (_polling) return Array.Empty<AnomalyFinding>();
            _polling = true;
        }
        try
        {
            if (!OperatingSystem.IsWindows()) return Array.Empty<AnomalyFinding>();
            var connections = WindowsNetworkConnectionMonitor.GetConnections();
            var currentKeys = new HashSet<string>(StringComparer.Ordinal);
            var newFindings = new List<AnomalyFinding>();
            // یک برچسب زمانی برای کل پیمایش: قبلاً برای هر اتصال تازه یک
            // DateTimeOffset.UtcNow جداگانه صدا زده می‌شد.
            var now = DateTimeOffset.UtcNow;
            foreach (var connection in connections)
            {
                if (connection.State != "Established") continue;
                if (IsLoopback(connection.RemoteAddress) || connection.RemoteAddress is "0.0.0.0" or "::") continue;
                var key = string.Concat(
                    connection.ProcessId.ToString(), "|", connection.ProcessName, "|",
                    connection.RemoteAddress, ":", connection.RemotePort.ToString());
                currentKeys.Add(key);
                if (_activeKeys.Contains(key)) continue;
                var findings = _threatManager.Ingest(new BehavioralEvent
                {
                    Timestamp = now,
                    Type = BehavioralEventType.NetworkConnect,
                    ProcessName = connection.ProcessName,
                    ProcessId = connection.ProcessId,
                    RemoteHost = connection.RemoteAddress,
                    RemotePort = connection.RemotePort,
                    Protocol = "TCP",
                    IsSigned = true,
                });
                if (findings.Count > 0) newFindings.AddRange(findings);
            }
            // فهرست اتصالات فعال هر پیمایش با فهرست واقعی سیستم عوض می‌شود؛ اگر
            // پیمایش چیزی ندید (یا فقط اتصالات loopback بودند) فهرست را پاک کن، وگرنه
            // مجموعه‌ای از کلیدهای قدیمی بی‌صاحب در حافظه می‌ماند.
            if (currentKeys.Count == 0 && _activeKeys.Count > 0) _activeKeys.Clear();
            else _activeKeys = currentKeys;
            if (newFindings.Count > 0)
            {
                try { Findings?.Invoke(newFindings); } catch (Exception innerEx) { AppLog.Swallow("NetworkConnectionBehaviorMonitor", innerEx); }
            }
            return newFindings;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            try { Error?.Invoke($"Connection monitor error: {ex.Message}"); } catch (Exception innerEx) { AppLog.Swallow("NetworkConnectionBehaviorMonitor", innerEx); }
            return Array.Empty<AnomalyFinding>();
        }
        finally
        {
            lock (_gate) _polling = false;
        }
    }

    private static bool IsLoopback(string address) => address is "127.0.0.1" or "::1" || address.StartsWith("127.", StringComparison.Ordinal);

    public void Dispose()
    {
        Stop();
        GC.SuppressFinalize(this);
    }
}
