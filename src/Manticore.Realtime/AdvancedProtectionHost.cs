using Manticore.Core.Settings;
using Manticore.Firewall;
using Manticore.Firewall.Tls;
using Manticore.Firewall.Wfp;
using Manticore.Firewall.WinDivert;
using Manticore.Realtime.Amsi;
using Manticore.Realtime.Etw;
using Manticore.Realtime.Kernel;
using Manticore.Core.Diagnostics;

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
    private StatefulPacketFilter? _divertFilter;
    private TlsInspectionProxy? _tlsProxy;
    private SystemProxySnapshot _systemProxySnapshot = SystemProxySnapshot.Empty;
    private bool _running;
    private bool _disposed;
    private string[] _intelDomains = Array.Empty<string>();
    private readonly object _intelLock = new();
    private readonly List<Action<IReadOnlyCollection<string>>> _domainSinks = new();
    private readonly object _warnedLock = new();
    private readonly HashSet<string> _warned = new(StringComparer.Ordinal);

    public AdvancedProtectionHost(
        ProtectionLevelGate gate,
        ManticoreSettings settings,
        Action<string>? log = null,
        IReadOnlyList<WfpRule>? initialWfpRules = null,
        IReadOnlyList<string>? intelBlockedDomains = null)
    {
        _gate = gate ?? throw new ArgumentNullException(nameof(gate));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _log = log;
        _initialWfpRules = initialWfpRules;
        _intelDomains = (intelBlockedDomains ?? Array.Empty<string>()).ToArray();
    }

    /// <summary>
    /// دامنه‌هایی که خوراک‌های تهدید به‌عنوان مخرب/فیشینگ معرفی کرده‌اند. اگر
    /// داده شوند، فیلتر بسته‌ها و پراکسی TLS همان لحظه این‌ها را مسدود می‌کنند
    /// (به‌جای فهرست خالی که هیچ دامنه‌ای را نمی‌بست). بعد از Start هم می‌توان
    /// این‌ها را عوض کرد؛ لایه‌های فعال همان لحظه به‌روز می‌شوند.
    /// </summary>
    public IReadOnlyList<string> IntelBlockedDomains
    {
        get { lock (_intelLock) return _intelDomains; }
        set
        {
            string[] copy;
            lock (_intelLock)
            {
                _intelDomains = (value ?? Array.Empty<string>()).ToArray();
                copy = _intelDomains;
            }
            PushDomains(copy);
        }
    }

    public event Action<EtwEvent>? EtwEventReceived;
    public event Action<TlsInspectionRecord>? TlsRequestInspected;
    public event Action<TlsBlockedRecord>? TlsConnectionBlocked;

    /// <summary>
    /// هشدار سطح لایه: وقتی WinDivert یا پراکسی TLS بالا نیامد یا هنگام کار
    /// خطا داد. جدا از <see cref="_log"/> است تا UI بتواند آن را به هشدار
    /// فعالیت‌ها و بالن نوار اعلان برساند (نه فقط یک یادداشت در تنظیمات).
    /// </summary>
    public event Action<string>? LayerWarning;

    /// <summary>گواهی ریشهٔ محلی بازرسی TLS (پس از راه‌اندازی پراکسی).</summary>
    public System.Security.Cryptography.X509Certificates.X509Certificate2? RootCertificate => _tlsProxy?.RootCertificate;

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
            lock (_warnedLock) _warned.Clear();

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
                    try { EtwEventReceived?.Invoke(evt); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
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
                // کوکی اتصال باید پیش از TryConnect آماده باشد: درایور اتصال بدون
                // کوکی درست را رد می‌کند. پوشهٔ داده با DataFolderAcl محافظت شده
                // تا فقط SYSTEM/Administrators/کاربر جاری کوکی را بخوانند.
                Manticore.Realtime.Kernel.MinifilterClient.LoadConnectCookie();
                var client = new MinifilterClient();
                if (client.TryConnect(out var filterError))
                {
                    _minifilter = client;
                    _minifilterCts = new CancellationTokenSource();
                    var token = _minifilterCts.Token;
                    _minifilterPump = Task.Run(() => MinifilterLoop(client, token));
                    if (!client.IsAuthenticated)
                        Note("Minifilter: connected without a connection cookie; blocking decisions are disabled by the driver.");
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
                    var packetFilter = BuildPacketFilter();
                    var sensor = new WinDivertSensor(
                        WinDivertFilterBuilder.BuildTlsInspectFilter(),
                        packetFilter);
                    RegisterDomainSink(domains => packetFilter.Policy.AddBlockedDomains(domains));
                    sensor.Error += message =>
                    {
                        Note(message);
                        WarnLayer("WinDivert: " + message);
                    };
                    if (sensor.Start(out var divertError))
                    {
                        _winDivert = sensor;
                        _divertFilter = packetFilter;
                    }
                    else
                    {
                        sensor.Dispose();
                        Note("WinDivert: " + divertError);
                        WarnLayer("WinDivert: " + divertError);
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
                {
                    Note("WinDivert: " + ex.Message);
                    WarnLayer("WinDivert: " + ex.Message);
                }
            }

            if (_settings.TlsInspectionEnabled && _gate.TlsInspection)
            {
                try
                {
                    var tlsDomains = new System.Collections.Concurrent.ConcurrentDictionary<string, byte>(
                        StringComparer.OrdinalIgnoreCase);
                    foreach (var d in BuildBlockedDomains()) tlsDomains[d] = 0;
                    var proxy = new TlsInspectionProxy(new TlsInspectorOptions
                    {
                        BlockedDomains = tlsDomains.Keys.ToList(),
                        ListenPort = 0
                    });
                    RegisterDomainSink(domains =>
                    {
                        foreach (var d in domains) tlsDomains[d] = 0;
                    });
                    proxy.Inspected += record =>
                    {
                        try { TlsRequestInspected?.Invoke(record); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
                    };
                    proxy.Blocked += blocked =>
                    {
                        Note($"TLS blocked {blocked.Sni ?? "(no SNI)"}: {blocked.Reason}");
                        try { TlsConnectionBlocked?.Invoke(blocked); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
                    };
                    proxy.Start();
                    _tlsProxy = proxy;
                    // پراکسی فقط روی loopback گوش می‌دهد و تا وقتی در تنظیمات
                    // پروکسی ویندوز ثبت نشود هیچ ترافیکی از آن عبور نمی‌کند؛
                    // مقدار قبلی نگه داشته می‌شود تا هنگام خاموش‌شدن برگردد.
                    if (TlsSystemProxy.TryApply(proxy.LocalPort, out var proxySnapshot, out var proxyError))
                    {
                        _systemProxySnapshot = proxySnapshot;
                        Note($"TLS system proxy set to 127.0.0.1:{proxy.LocalPort}");
                    }
                    else
                    {
                        Note("TLS system proxy not set: " + proxyError);
                        WarnLayer("TLS system proxy not set: " + proxyError);
                    }
                    if (!proxy.TryTrustRootCertificate(out var trustError))
                    {
                        Note("TLS root certificate not trusted: " + trustError);
                        WarnLayer("TLS root certificate not trusted: " + trustError);
                    }
                }
                catch (Exception ex) when (ex is System.Net.Sockets.SocketException or InvalidOperationException or ObjectDisposedException)
                {
                    Note("TLS proxy: " + ex.Message);
                    WarnLayer("TLS proxy: " + ex.Message);
                }
            }

            _running = true;
            return BuildStatus();
        }
    }

    /// <summary>
    /// فهرست دامنه‌های مسدود مشترک: دامنه‌های خوراک تهدید + سیاست پیش‌فرض
    /// فیلتر بسته‌ها. این فهرست هم به WinDivert (فیلتر بسته‌ها) و هم به پراکسی
    /// TLS داده می‌شود تا تشخیص و مسدودسازی دامنه واقعاً کار کند.
    /// </summary>
    private IReadOnlyCollection<string> BuildBlockedDomains()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedDomains(IntelBlockedDomains);
        return policy.BlockedDomainSet;
    }

    private StatefulPacketFilter BuildPacketFilter()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedDomains(IntelBlockedDomains);
        return new StatefulPacketFilter(policy);
    }

    private void RegisterDomainSink(Action<IReadOnlyCollection<string>> sink)
    {
        IReadOnlyList<string> current;
        lock (_intelLock)
        {
            _domainSinks.Add(sink);
            current = _intelDomains;
        }
        if (current.Count > 0) sink(current);
    }

    private void PushDomains(IReadOnlyCollection<string> domains)
    {
        Action<IReadOnlyCollection<string>>[] sinks;
        lock (_intelLock) sinks = _domainSinks.ToArray();
        foreach (var sink in sinks)
        {
            try { sink(domains); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
        }
    }

    /// <summary>
    /// تجزیه‌ی امن متن فرمان فرآیند (ETW Kernel-Process) برای استخراج نام فایل
    /// اجرایی از خط فرمان: مسیرهای نقل‌قول‌دار و آرگومان‌ها. خروجی فقط نام
    /// فایل است (بدون مسیر) و هرگز به‌عنوان مسیر اجرا استفاده نمی‌شود.
    /// </summary>
    public static string? ExtractImageNameFromCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        var text = commandLine.Trim();
        string candidate;
        if (text.StartsWith('"'))
        {
            var end = text.IndexOf('"', 1);
            candidate = end > 1 ? text[1..end] : text.Trim('"');
        }
        else
        {
            var space = text.IndexOf(' ');
            candidate = space > 0 ? text[..space] : text;
        }
        candidate = candidate.Trim().Trim('"');
        if (candidate.Length == 0) return null;
        var slash = candidate.LastIndexOfAny(new[] { '\\', '/' });
        return slash >= 0 ? candidate[(slash + 1)..] : candidate;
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

    /// <summary>
    /// یادداشت + هشدار UI برای خطاهای لایه (WinDivert/TLS). فقط یک‌بار برای هر
    /// متن در یک راه‌اندازی فرستاده می‌شود تا بالن نوار اعلان تکرار نشود.
    /// </summary>
    private void WarnLayer(string message)
    {
        lock (_warnedLock)
        {
            if (!_warned.Add(message)) return;
        }
        try { LayerWarning?.Invoke(message); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
    }

    private void Note(string message)
    {
        lock (_gateLock)
        {
            if (_notes.Count < 12 && !_notes.Contains(message, StringComparer.Ordinal)) _notes.Add(message);
        }
        try { _log?.Invoke(message); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
    }

    /// <summary>
    /// مسدودسازی یک آدرس/بازهٔ شبکه در لایه‌های فعال: قاعدهٔ WFP در هسته نصب
    /// می‌شود (اگر موتور باز باشد) و آدرس در سیاست فیلتر بسته‌ها هم می‌نشیند تا
    /// WinDivert بسته‌های همان مقصد را درجا بیندازد. خروجی می‌گوید کدام لایه
    /// واقعاً اعمال شد.
    /// </summary>
    public bool BlockAddress(string addressOrCidr, out string detail)
    {
        detail = string.Empty;
        if (string.IsNullOrWhiteSpace(addressOrCidr))
        {
            detail = "Address is empty.";
            return false;
        }
        var applied = new List<string>();

        if (_wfp is { IsOpen: true })
        {
            try
            {
                var rules = new[]
                {
                    WfpRuleBuilder.BlockRemoteAddress(addressOrCidr, outbound: true),
                    WfpRuleBuilder.BlockRemoteAddress(addressOrCidr, outbound: false)
                };
                if (_wfp.TryInstallRules(rules, out var wfpError)) applied.Add("WFP");
                else if (!string.IsNullOrEmpty(wfpError)) detail = wfpError;
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException)
            {
                detail = ex.Message;
            }
        }

        var filter = _divertFilter;
        if (filter is not null)
        {
            try
            {
                filter.Policy.AddBlockedAddress(addressOrCidr);
                applied.Add("WinDivert");
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException)
            {
                if (detail.Length == 0) detail = ex.Message;
            }
        }

        if (applied.Count == 0)
        {
            if (detail.Length == 0) detail = "No network enforcement layer is active.";
            return false;
        }
        detail = "Blocked " + addressOrCidr + " via " + string.Join(" + ", applied) + ".";
        return true;
    }

    public void Dispose()
    {
        lock (_gateLock)
        {
            if (_disposed) return;
            _disposed = true;
            _running = false;
            try { _minifilterCts?.Cancel(); } catch (ObjectDisposedException) { }
            try { _minifilter?.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
            _minifilter = null;
            _minifilterCts?.Dispose();
            _minifilterCts = null;
            try { _etw?.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
            _etw = null;
            try { _winDivert?.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
            _winDivert = null;
            _divertFilter = null;
            try { _wfp?.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
            _wfp = null;
            try { _tlsProxy?.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
            _tlsProxy = null;
            if (_systemProxySnapshot.Applied)
            {
                if (!TlsSystemProxy.Restore(_systemProxySnapshot, out var restoreError))
                    AppLog.Warn("AdvancedProtectionHost", "TLS system proxy restore: " + restoreError);
                _systemProxySnapshot = SystemProxySnapshot.Empty;
            }
            try { _amsi?.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("AdvancedProtectionHost", innerEx); }
            _amsi = null;
        }
    }
}
