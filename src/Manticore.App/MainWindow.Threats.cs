using System.Globalization;
using System.Text;
using System.Windows;
using Manticore.Core.Models;
using Manticore.Core.ThreatManagement;
using Manticore.Firewall;
using Manticore.Firewall.Packets;
using Manticore.Realtime;
using Manticore.Core.Diagnostics;
using System.IO;

namespace Manticore.App;

public partial class MainWindow
{
    private readonly ThreatManager _threatManager = new();
    private ThreatResponseExecutor? _threatExecutor;
    private NetworkConnectionBehaviorMonitor? _connectionMonitor;
    private LivePacketSensor? _packetSensor;
    private PostureReport? _postureReport;
    private bool _postureBusy;
    private bool _threatCenterWired;
    private long _packetBlockedCount;
    private long _packetInspectedCount;

    public sealed class ThreatIncidentRow
    {
        public required string Title { get; init; }
        public required string Summary { get; init; }
        public required string SeverityText { get; init; }
        public required string StatusText { get; init; }
        public required string RiskText { get; init; }
    }

    private void InitializeThreatCenter()
    {
        if (_threatCenterWired) return;
        _threatCenterWired = true;

        // پاسخ خودکار فقط وقتی فعال است که کاربر EdrAutoResponseEnabled را روشن کرده باشد؛
        // در غیر این صورت فقط اعلان/ثبت رخداد انجام می‌شود.
        _threatExecutor = new ThreatResponseExecutor(_engine, _quarantine,
            allowProcessTermination: _settings.EdrAutoResponseEnabled,
            networkEnforcer: EnforceNetworkBlock);
        _threatExecutor.Completed += OnThreatResponseCompleted;
        _threatManager.ResponseRequested += req => _threatExecutor?.Handle(req);

        _connectionMonitor = new NetworkConnectionBehaviorMonitor(_threatManager);
        _connectionMonitor.Findings += OnNetworkFindings;
        _connectionMonitor.Error += msg => AddActivity("warn", Loc.T($"خطای پایش اتصالات: {msg}", $"Connection monitor error: {msg}"));
        _connectionMonitor.Start();

        _packetSensor = new LivePacketSensor();
        _packetSensor.PacketInspected += OnPacketInspected;
        _packetSensor.ThreatDetected += OnPacketThreatDetected;
        _packetSensor.Error += msg => AddActivity("warn", Loc.T($"خطای حسگر بسته‌ها: {msg}", $"Packet sensor error: {msg}"));
        if (_packetSensor.TryStart(out var sensorError))
        {
            NetworkSensorStatusText.Text = Loc.T(
                $"حسگر بسته‌ها فعال است — {_packetSensor.LocalAddress}",
                $"Packet sensor active — {_packetSensor.LocalAddress}");
        }
        else
        {
            NetworkSensorStatusText.Text = Loc.T($"حسگر بسته‌ها غیرفعال است: {sensorError}", $"Packet sensor inactive: {sensorError}");
        }

        _ = AssessPostureAsync(announce: false);
    }

    private void OnNetworkFindings(IReadOnlyList<AnomalyFinding> findings)
    {
        foreach (var finding in findings)
        {
            OnUi(() =>
            {
                AddActivity(finding.Severity >= ThreatSeverity.High ? "bad" : "warn",
                    Loc.T($"ناهنجاری شبکه: {finding.Title} — {finding.Evidence}", $"Network anomaly: {finding.Title} — {finding.Evidence}"));
            });
        }
    }

    private void OnPacketInspected(DecodedPacket packet, FilterDecision decision, PacketDirection direction)
    {
        Interlocked.Increment(ref _packetInspectedCount);
        if (decision.IsBlocked) Interlocked.Increment(ref _packetBlockedCount);
    }

    /// <summary>
    /// حسگر بسته‌ها (سوکت خام، همهٔ ترافیک IPv4) گران‌ترین بخش پس‌زمینه است: برای
    /// هر بسته یک تجزیه و تصمیم. وقتی پنجره پنهان/کوچک است و کاربر چیزی نمی‌بیند،
    /// متوقفش می‌کنیم و با برگشتن پنجره دوباره روشن می‌شود.
    /// </summary>
    private void SetPacketSensorActive(bool active)
    {
        try
        {
            if (_packetSensor is null) return;
            if (active)
            {
                if (!_packetSensor.IsRunning) _packetSensor.TryStart(out _);
            }
            else if (_packetSensor.IsRunning)
            {
                _packetSensor.Stop();
            }
        }
        catch (Exception ex) { AppLog.Swallow("MainWindow.Threats", ex); }
    }

    private void OnPacketThreatDetected(FilterDecision decision, DecodedPacket packet)
    {
        if (decision.Findings.Count == 0) return;
        var remote = packet.SourceAddress == _packetSensor?.LocalAddress ? packet.DestinationAddress : packet.SourceAddress;
        var remotePort = packet.SourceAddress == _packetSensor?.LocalAddress ? packet.DestinationPort : packet.SourcePort;
        foreach (var dpi in decision.Findings)
        {
            var finding = new AnomalyFinding
            {
                Code = dpi.Code,
                Title = dpi.Title,
                Severity = dpi.Severity,
                Score = dpi.Severity >= ThreatSeverity.Critical ? 95 : dpi.Severity >= ThreatSeverity.High ? 75 : 40,
                Evidence = $"{dpi.Details} [{packet.SourceAddress}:{packet.SourcePort} -> {packet.DestinationAddress}:{packet.DestinationPort}]",
                RemoteHost = remote,
                MitreTechnique = "T1071",
                RecommendedAction = dpi.Severity >= ThreatSeverity.High
                    ? ThreatResponseAction.BlockNetworkAddress
                    : ThreatResponseAction.Alert,
                IsZeroDayHeuristic = true,
            };
            _threatManager.Report(finding);
            OnUi(() => AddActivity(dpi.Severity >= ThreatSeverity.High ? "bad" : "warn",
                Loc.T($"بازرسی بسته: {dpi.Title} — {remote}:{remotePort}",
                    $"Packet inspection: {dpi.Title} — {remote}:{remotePort}")));
        }
    }

    /// <summary>
    /// مسدودسازی آدرس در لایه‌های شبکهٔ درون‌پروسه‌ای (WFP + WinDivert) که روی
    /// همهٔ سطوح حفاظت فعال‌اند؛ اگر هیچ‌کدام بالا نبود SmartFirewall می‌ماند.
    /// </summary>
    private (bool Ok, string Detail) EnforceNetworkBlock(string target)
    {
        var host = _advancedProtection;
        var hostApplied = host is not null && host.BlockAddress(target, out var hostDetail);
        var layers = new List<string>();
        if (hostApplied) layers.Add("WFP/WinDivert");

        // حسگر بستهٔ سوکت خام هم سیاست خودش را دارد؛ آدرس مسدود باید در آن هم
        // بنشیند تا بسته‌های بعدی همان مقصد درجا کنار گذاشته شوند.
        var sensorApplied = false;
        try
        {
            if (_packetSensor is not null)
            {
                _packetSensor.Policy.AddBlockedAddress(target);
                sensorApplied = true;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException)
        {
            AppLog.Swallow("MainWindow.Threats", ex);
        }
        if (sensorApplied) layers.Add("packet sensor");

        if (layers.Count == 0) return (false, "No network enforcement layer is active.");
        return (true, "Blocked " + target + " via " + string.Join(" + ", layers) + ".");
    }

    private void OnThreatResponseCompleted(ResponseOutcome outcome)
    {
        OnUi(() => AddActivity(outcome.Executed ? "ok" : "warn",
            Loc.T($"پاسخ خودکار {outcome.Action}: {outcome.Target} — {outcome.Detail}",
                $"Automated response {outcome.Action}: {outcome.Target} — {outcome.Detail}")));
    }

    private string _threatListSignature = string.Empty;

    private void RefreshThreatCenter()
    {
        if (!_threatCenterWired || ThreatSummaryText is null) return;
        var summary = _threatManager.Summary();
        ThreatSummaryText.Text = Loc.T(
            $"رخدادهای باز: {summary.OpenIncidents} · بحرانی: {summary.CriticalIncidents} · سطح ریسک: {summary.RiskLevel}",
            $"Open incidents: {summary.OpenIncidents} · Critical: {summary.CriticalIncidents} · Risk level: {summary.RiskLevel}");
        ThreatRiskText.Text = Loc.T($"امتیاز ریسک: {summary.RiskScore:0}/100 · بسته‌های بازرسی‌شده: {_packetInspectedCount} · مسدودشده: {_packetBlockedCount}",
            $"Risk score: {summary.RiskScore:0}/100 · Packets inspected: {_packetInspectedCount} · Blocked: {_packetBlockedCount}");

        // هر ۵ ثانیه (UpdatePerf → RefreshThreatCenter) یک List تازه به
        // ItemsSource داده می‌شد؛ WPF کل ListView را بازسازی می‌کرد و اگر
        // کاربر روی ردیفی کلیک/اسکرول کرده بود، انتخاب و اسکرول می‌پرید.
        // اکنون فقط وقتی چیزی عوض شده باشد فهرست جایگزین می‌شود.
        var incidents = _threatManager.GetIncidents(limit: 8);
        // بدون LINQ: امضای فهرست با StringBuilder و ردیف‌ها با حلقه ساخته می‌شوند
        // (این متد هر ۵ ثانیه از UpdatePerf صدا زده می‌شود).
        var signatureBuilder = new StringBuilder();
        for (var i = 0; i < incidents.Count; i++)
        {
            var incident = incidents[i];
            if (i > 0) signatureBuilder.Append('|');
            signatureBuilder.Append(incident.Id).Append(':')
                .Append(incident.Status).Append(':')
                .Append(incident.Severity).Append(':')
                .Append(incident.RiskScore.ToString("0", CultureInfo.InvariantCulture)).Append(':')
                .Append(incident.UpdatedAt.Ticks).Append(':')
                .Append(incident.Title);
        }
        var signature = signatureBuilder.ToString();
        if (signature == _threatListSignature) return;
        _threatListSignature = signature;
        var rows = new List<ThreatIncidentRow>(incidents.Count);
        for (var i = 0; i < incidents.Count; i++)
        {
            var incident = incidents[i];
            rows.Add(new ThreatIncidentRow
            {
                Title = incident.Title,
                Summary = string.IsNullOrWhiteSpace(incident.Summary) ? incident.PrimaryAsset : incident.Summary,
                SeverityText = incident.Severity.ToString(),
                StatusText = incident.Status.ToString(),
                RiskText = $"Risk {incident.RiskScore:0} · {incident.RecommendedAction}",
            });
        }
        ThreatIncidentList.ItemsSource = rows;
    }

    private async Task AssessPostureAsync(bool announce)
    {
        if (_postureBusy) return;
        _postureBusy = true;
        try
        {
            PostureSummaryText.Text = Loc.T("در حال ارزیابی وضعیت امنیتی…", "Assessing security posture…");
            var report = await Task.Run(() =>
            {
                if (!OperatingSystem.IsWindows())
                {
                    var snapshot = new SecurityPostureSnapshot { CollectionError = "Windows-only posture collection." };
                    return new VulnerabilityPostureAnalyzer().Analyze(snapshot);
                }
                return new VulnerabilityPostureAnalyzer().Analyze(WindowsPostureCollector.Collect(), _engine.Kev);
            });
            _postureReport = report;
            OnUi(() =>
            {
                PostureSummaryText.Text = Loc.T(
                    $"امتیاز امنیتی: {report.Score:0}/100 (درجه {report.Grade}) · کنترل‌های قبول‌شده {report.PassedControls}/{report.EvaluatedControls} · یافته‌های بالا/بحرانی: {report.CriticalOrHigh.Count}",
                    $"Security score: {report.Score:0}/100 (grade {report.Grade}) · Controls passed {report.PassedControls}/{report.EvaluatedControls} · High/critical findings: {report.CriticalOrHigh.Count}");
                if (announce)
                {
                    AddActivity("info", Loc.T($"ارزیابی امنیتی کامل شد — امتیاز {report.Score:0}", $"Posture assessment complete — score {report.Score:0}"));
                    foreach (var f in report.CriticalOrHigh.Take(3))
                        AddActivity("warn", Loc.T($"{f.Title} — {f.Evidence}", $"{f.Title} — {f.Evidence}"));
                }
                RefreshThreatCenter();
            });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or IOException or UnauthorizedAccessException or System.Text.Json.JsonException
            or TimeoutException)
        {
            AppLog.Swallow("MainWindow.Posture", ex);
            OnUi(() =>
            {
                PostureSummaryText.Text = Loc.T($"ارزیابی ناموفق بود: {ex.Message}", $"Assessment failed: {ex.Message}");
            });
        }
        finally
        {
            _postureBusy = false;
        }
    }

    private void BtnAssessPosture_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnAssessPosture_Click), () => AssessPostureAsync(announce: true));

    private void BtnHardenSystem_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnHardenSystem_Click), async () =>
    {
        if (_postureBusy) return;
        _postureBusy = true;
        try
        {
            AddActivity("info", Loc.T("در حال اعمال سخت‌سازی امنیتی ویندوز…", "Applying Windows security hardening…"));
            // بدون LINQ: فهرست شناسه‌های قابل‌اصلاح با حلقه جمع می‌شود.
            var postureFindings = _postureReport?.Findings;
            string[] ids;
            if (postureFindings is null || postureFindings.Count == 0)
            {
                ids = Array.Empty<string>();
            }
            else
            {
                var idList = new List<string>(postureFindings.Count);
                for (var i = 0; i < postureFindings.Count; i++)
                    if (postureFindings[i].AutoRemediable) idList.Add(postureFindings[i].Id);
                ids = idList.ToArray();
            }
            var result = await Task.Run(() => new WindowsHardeningService().Apply(ids));
            OnUi(() =>
            {
                AddActivity(result.Success ? "ok" : "warn", result.Success
                    ? Loc.T("سخت‌سازی امنیتی اعمال شد", "Security hardening applied")
                    : Loc.T($"سخت‌سازی ناموفق بود: {result.Error}", $"Hardening failed: {result.Error}"));
            });
            _postureBusy = false;
            await AssessPostureAsync(announce: true);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or IOException or UnauthorizedAccessException or System.Security.SecurityException
            or UnauthorizedAccessException or TimeoutException)
        {
            AppLog.Swallow("MainWindow.Harden", ex);
            OnUi(() => AddActivity("warn", Loc.T($"سخت‌سازی ناموفق بود: {ex.Message}", $"Hardening failed: {ex.Message}")));
        }
        finally
        {
            _postureBusy = false;
        }
    });

    private void StopThreatCenter()
    {
        try { _connectionMonitor?.Dispose(); } catch (Exception ex) { AppLog.Swallow("MainWindow.Threats", ex); }
        try { _packetSensor?.Dispose(); } catch (Exception ex) { AppLog.Swallow("MainWindow.Threats", ex); }
        _connectionMonitor = null;
        _packetSensor = null;
    }
}
