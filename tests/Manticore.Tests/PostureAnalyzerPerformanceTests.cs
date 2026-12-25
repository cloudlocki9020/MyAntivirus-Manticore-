using System.Diagnostics;
using Manticore.Core.Models;
using Manticore.Core.ThreatManagement;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های VulnerabilityPostureAnalyzer: پیمایش واحد شنوندگان، AllTrue
/// بدون آرایه، شمارش در حلقهٔ امتیاز و تشخیص loopback بدون تجزیهٔ IP.
/// </summary>
public class PostureAnalyzerPerformanceTests
{
    private readonly ITestOutputHelper _output;
    public PostureAnalyzerPerformanceTests(ITestOutputHelper output) => _output = output;

    private static SecurityPostureSnapshot InsecureSnapshot() => new()
    {
        FirewallDomainEnabled = false,
        FirewallPrivateEnabled = true,
        FirewallPublicEnabled = false,
        FirewallDefaultInboundBlock = false,
        FirewallDefaultOutboundBlock = false,
        FirewallLoggingEnabled = false,
        DefenderRealtimeEnabled = false,
        DefenderPuaEnabled = false,
        DefenderCloudEnabled = false,
        DefenderTamperProtectionEnabled = false,
        DefenderNetworkProtectionEnabled = false,
        DefenderAsrRulesEnabled = 2,
        DefenderExclusionsCount = 12,
        Smb1Enabled = true,
        SmbSigningRequired = false,
        LlmnrEnabled = true,
        WpadEnabled = true,
        NetBiosOverTcpIpEnabled = true,
        RdpEnabled = true,
        RdpNlaRequired = false,
        UacEnabled = false,
        UacSecureDesktop = false,
        SecureBootEnabled = false,
        BitLockerSystemDriveEnabled = false,
        SmartScreenEnabled = false,
        CredentialGuardEnabled = false,
        LsaProtectionEnabled = false,
        Tls10Enabled = true,
        Tls11Enabled = true,
        Tls12Enabled = false,
        LmHashStorageEnabled = true,
        WDigestCredentialCachingEnabled = true,
        AutoRunEnabled = true,
        PowerShellScriptBlockLoggingEnabled = false,
        GuestAccountEnabled = true,
        WindowsUpdateDaysBehind = 120,
        Listeners = new[]
        {
            new NetworkListenerInfo("TCP", "0.0.0.0", 23),
            new NetworkListenerInfo("TCP", "0.0.0.0", 3389),
            new NetworkListenerInfo("TCP", "127.0.0.1", 445),
            new NetworkListenerInfo("TCP", "::", 445),
            new NetworkListenerInfo("TCP", "192.168.1.5", 3389),
            new NetworkListenerInfo("UDP", "0.0.0.0", 69),
        }
    };

    [Fact]
    public void Analyze_InsecureSnapshot_FindsCriticalAndHighAndScoresLow()
    {
        var report = new VulnerabilityPostureAnalyzer().Analyze(InsecureSnapshot());
        _output.WriteLine($"score={report.Score} grade={report.Grade} evaluated={report.EvaluatedControls} passed={report.PassedControls}");
        Assert.True(report.Score < 40, $"score={report.Score}");
        Assert.Equal("F", report.Grade);
        Assert.Contains(report.Findings, f => f.Id == "firewall.profiles");
        Assert.Contains(report.Findings, f => f.Id == "smb1");
        Assert.Contains(report.Findings, f => f.Id == "listener.23");
        // شنوندهٔ loopback و UDP نباید گزارش شوند
        Assert.DoesNotContain(report.Findings, f => f.Id == "listener.445" && f.Evidence.Contains("127.0.0.1"));
        Assert.DoesNotContain(report.Findings, f => f.Id == "listener.69");
        // یک یافته برای هر پورت (نه یکی برای هر شنونده)
        Assert.Single(report.Findings, f => f.Id == "listener.3389");
        Assert.NotEmpty(report.CriticalOrHigh);
        Assert.All(report.CriticalOrHigh, f => Assert.True(f.Severity is ThreatSeverity.Critical or ThreatSeverity.High));
    }

    [Fact]
    public void Analyze_HealthySnapshot_HasHighScoreAndNoFindings()
    {
        var snapshot = new SecurityPostureSnapshot
        {
            FirewallDomainEnabled = true, FirewallPrivateEnabled = true, FirewallPublicEnabled = true,
            FirewallDefaultInboundBlock = true, FirewallDefaultOutboundBlock = true, FirewallLoggingEnabled = true,
            DefenderRealtimeEnabled = true, DefenderBehaviorMonitorEnabled = true, DefenderPuaEnabled = true,
            DefenderCloudEnabled = true, DefenderTamperProtectionEnabled = true, DefenderNetworkProtectionEnabled = true,
            DefenderAsrRulesEnabled = 8, DefenderExclusionsCount = 0,
            Smb1Enabled = false, SmbSigningRequired = true, LlmnrEnabled = false, WpadEnabled = false,
            NetBiosOverTcpIpEnabled = false, RdpEnabled = false, UacEnabled = true, UacSecureDesktop = true,
            SecureBootEnabled = true, BitLockerSystemDriveEnabled = true, SmartScreenEnabled = true,
            CredentialGuardEnabled = true, LsaProtectionEnabled = true, Tls10Enabled = false, Tls11Enabled = false,
            Tls12Enabled = true, LmHashStorageEnabled = false, WDigestCredentialCachingEnabled = false,
            AutoRunEnabled = false, PowerShellScriptBlockLoggingEnabled = true, GuestAccountEnabled = false,
            WindowsUpdateDaysBehind = 3,
            Listeners = new[] { new NetworkListenerInfo("TCP", "127.0.0.1", 445) },
        };
        var report = new VulnerabilityPostureAnalyzer().Analyze(snapshot);
        _output.WriteLine($"score={report.Score} grade={report.Grade} findings={report.Findings.Count}");
        Assert.Empty(report.Findings);
        Assert.Equal(100, report.Score);
        Assert.Equal("A", report.Grade);
        // همهٔ کنترل‌های ارزیابی‌شده پاس شده‌اند جز کنترل شنوندگان (که همیشه
        // ارزیابی می‌شود و «پاس» شمرده نمی‌شود).
        Assert.True(report.PassedControls >= report.EvaluatedControls - 1,
            $"passed={report.PassedControls} evaluated={report.EvaluatedControls}");
    }

    [Fact]
    public void Analyze_EmptySnapshot_IsSafeAndScoresFull()
    {
        var report = new VulnerabilityPostureAnalyzer().Analyze(new SecurityPostureSnapshot());
        // هیچ کنترلی داده نشده: هیچ یافته‌ای نیست، امتیاز کامل، و خلاصه بی‌خطاست.
        Assert.Empty(report.Findings);
        Assert.Equal(100, report.Score);
        Assert.False(string.IsNullOrWhiteSpace(report.Summary));
        Assert.Equal(report.EvaluatedControls, report.PassedControls);
    }

    [Fact]
    public void Analyze_ManyListeners_IsFast()
    {
        var listeners = new List<NetworkListenerInfo>();
        for (var i = 0; i < 2000; i++)
            listeners.Add(new NetworkListenerInfo("TCP", i % 3 == 0 ? "127.0.0.1" : "10.0.0.1", 4000 + (i % 50)));
        var snapshot = new SecurityPostureSnapshot { Listeners = listeners };
        var analyzer = new VulnerabilityPostureAnalyzer();
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 200; i++) analyzer.Analyze(snapshot);
        sw.Stop();
        _output.WriteLine($"200 analyses with 2000 listeners: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 10000, $"took {sw.ElapsedMilliseconds} ms");
    }
}
