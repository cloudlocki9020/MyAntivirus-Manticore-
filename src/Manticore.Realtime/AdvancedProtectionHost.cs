using Manticore.Core.Settings;
using Manticore.Firewall;
using Manticore.Firewall.Tls;
using Manticore.Firewall.Wfp;
using Manticore.Firewall.WinDivert;
using Manticore.Realtime.Amsi;
using Manticore.Realtime.Etw;
using Manticore.Realtime.Kernel;

namespace Manticore.Realtime;

public sealed record AdvancedProtectionStatus(
    bool AmsiAvailable,
    bool AmsiNative,
    bool EtwActive,
    bool MinifilterConnected,
    bool WfpOpen,
    bool WinDivertActive,
    bool TlsProxyActive,
    int TlsProxyPort,
    IReadOnlyList<string> Notes);

/// <summary>
/// Starts and stops the six advanced protection layers (AMSI, ETW, kernel
/// minifilter client, WFP, WinDivert, TLS inspection proxy) according to the
/// current protection level and settings. Every layer fails soft: a missing
/// driver, DLL or privilege is recorded in Notes and never stops the app.
/// </summary>
public sealed class AdvancedProtectionHost : IDisposable
{
    private readonly ProtectionLevelGate _gate;
    private readonly ManticoreSettings _settings;
    private readonly Action<string>? _log;
    private readonly IReadOnlyList<WfpRule>? _initialWfpRules;
    private readonly List<string> _notes = new();
    private readonly object _gateLock = new();

    private AmsiScanner? _amsi;
    private EtwSession? _etw;
    private MinifilterClient? _minifilter;
    private CancellationTokenSource? _minifilterCts;
    private Task? _minifilterPump;
    private WfpFirewall? _wfp;
    private WinDivertSensor? _winDivert;
    private TlsInspectionProxy? _tlsProxy;
    private bool _running;
    private bool _disposed;

    public AdvancedProtectionHost(
        ProtectionLevelGate gate,
        ManticoreSettings settings,
        Action<string>? log = null,
        IReadOnlyList<WfpRule>? initialWfpRules = null)
    {
        _gate = gate ?? throw new ArgumentNullException(nameof(gate));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _log = log;
        _initialWfpRules = initialWfpRules;
    }

    public event Action<EtwEvent>? EtwEventReceived;
    public event Action<TlsInspectionRecord>? TlsRequestInspected;
    public event Action<TlsBlockedRecord>? TlsConnectionBlocked;

    public bool IsRunning
    {
        get { lock (_gateLock) return _running; }
    }

    public AdvancedProtectionStatus Start()
    {
        lock (_gateLock)
        {
            if (_disposed || _running) return BuildStatus();
            _notes.Clear();

            if (_settings.AmsiScanningEnabled && _gate.AmsiScanning)
            {
                _amsi = new AmsiScanner("Manticore");
            }

            if (_settings.EtwMonitoringEnabled && _gate.EtwMonitoring)
            {
                var session = new EtwSession();
                session.Error += Note;
                session.EventReceived += evt =>
                {
                    try { EtwEventReceived?.Invoke(evt); } catch (Exception) { }
                };
                if (session.Start(out var etwError))
                {
                    _etw = session;
                }
                else
                {
                    session.Dispose();
                    Note("ETW: " + etwError);
                }
            }

            if (_settings.KernelMinifilterEnabled && _gate.KernelMinifilter)
            {
                var client = new MinifilterClient();
                if (client.TryConnect(out var filterError))
                {
                    _minifilter = client;
                    _minifilterCts = new CancellationTokenSource();
                    var token = _minifilterCts.Token;
                    _minifilterPump = Task.Run(() => MinifilterLoop(client, token));
                }
                else
                {
                    client.Dispose();
                    Note("Minifilter: " + filterError);
                }
            }

            if (_settings.WfpFirewallEnabled && _gate.WfpFirewall)
            {
                var wfp = new WfpFirewall();
                if (wfp.TryOpen(out var wfpError))
                {
                    if (_initialWfpRules is { Count: > 0 } && !wfp.TryInstallRules(_initialWfpRules, out var ruleError))
                        Note("WFP rules: " + ruleError);
                    _wfp = wfp;
                }
                else
                {
                    wfp.Dispose();
                    Note("WFP: " + wfpError);
                }
            }

            if (_settings.WinDivertCaptureEnabled && _gate.WinDivertCapture)
            {
                try
                {
                    var sensor = new WinDivertSensor(
                        WinDivertFilterBuilder.BuildTlsInspectFilter(),
                        new StatefulPacketFilter());
                    sensor.Error += Note;
                    if (sensor.Start(out var divertError))
                    {
                        _winDivert = sensor;
                    }
                    else
                    {
                        sensor.Dispose();
                        Note("WinDivert: " + divertError);
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
                {
                    Note("WinDivert: " + ex.Message);
                }
            }

            if (_settings.TlsInspectionEnabled && _gate.TlsInspection)
            {
                try
                {
                    var proxy = new TlsInspectionProxy(new TlsInspectorOptions
                    {
                        BlockedDomains = new StatefulPacketFilter().Policy.BlockedDomains,
                        ListenPort = 0
                    });
                    proxy.Inspected += record =>
                    {
                        try { TlsRequestInspected?.Invoke(record); } catch (Exception) { }
                    };
                    proxy.Blocked += blocked =>
                    {
                        Note($"TLS blocked {blocked.Sni ?? "(no SNI)"}: {blocked.Reason}");
                        try { TlsConnectionBlocked?.Invoke(blocked); } catch (Exception) { }
                    };
                    proxy.Start();
                    _tlsProxy = proxy;
                }
                catch (Exception ex) when (ex is System.Net.Sockets.SocketException or InvalidOperationException or ObjectDisposedException)
                {
                    Note("TLS proxy: " + ex.Message);
                }
            }

            _running = true;
            return BuildStatus();
        }
    }

    private void MinifilterLoop(MinifilterClient client, CancellationToken token)
    {
        var blockedExtensions = new[] { ".locked", ".manticore" };
        while (!token.IsCancellationRequested && client.IsConnected)
        {
            if (!client.TryReadMessage(out var message, out var messageId, out var error))
            {
                if (!token.IsCancellationRequested) Note("Minifilter: " + error);
                break;
            }
            if (message is null) continue;
            var decision = MinifilterProtocol.Evaluate(message, blockedExtensions);
            if (!client.TryReply(messageId, decision, out var replyError))
            {
                Note("Minifilter reply: " + replyError);
                break;
            }
        }
    }

    public AdvancedProtectionStatus Status
    {
        get { lock (_gateLock) return BuildStatus(); }
    }

    private AdvancedProtectionStatus BuildStatus()
    {
        return new AdvancedProtectionStatus(
            AmsiAvailable: _amsi is not null,
            AmsiNative: _amsi?.NativeInitialized == true,
            EtwActive: _etw?.IsRunning == true,
            MinifilterConnected: _minifilter?.IsConnected == true,
            WfpOpen: _wfp?.IsOpen == true,
            WinDivertActive: _winDivert?.IsRunning == true,
            TlsProxyActive: _tlsProxy?.IsRunning == true,
            TlsProxyPort: _tlsProxy?.LocalPort ?? 0,
            Notes: _notes.ToList());
    }

    private void Note(string message)
    {
        lock (_gateLock)
        {
            if (_notes.Count < 12 && !_notes.Contains(message, StringComparer.Ordinal)) _notes.Add(message);
        }
        try { _log?.Invoke(message); } catch (Exception) { }
    }

    public void Dispose()
    {
        lock (_gateLock)
        {
            if (_disposed) return;
            _disposed = true;
            _running = false;
            try { _minifilterCts?.Cancel(); } catch (ObjectDisposedException) { }
            try { _minifilter?.Dispose(); } catch (Exception) { }
            _minifilter = null;
            _minifilterCts?.Dispose();
            _minifilterCts = null;
            try { _etw?.Dispose(); } catch (Exception) { }
            _etw = null;
            try { _winDivert?.Dispose(); } catch (Exception) { }
            _winDivert = null;
            try { _wfp?.Dispose(); } catch (Exception) { }
            _wfp = null;
            try { _tlsProxy?.Dispose(); } catch (Exception) { }
            _tlsProxy = null;
            try { _amsi?.Dispose(); } catch (Exception) { }
            _amsi = null;
        }
    }
}
