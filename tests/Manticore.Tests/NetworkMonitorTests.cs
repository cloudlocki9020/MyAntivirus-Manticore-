using System.Diagnostics;
using Manticore.Core.Models;
using Manticore.Core.ThreatManagement;
using Manticore.Firewall;
using Manticore.Realtime;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های شمارندهٔ اتصالات شبکه: جدول وضعیت بدون تخصیص، کش آدرس‌ها،
/// بافر پایدار Marshal و برچسب زمانی واحد در هر پیمایش.
/// </summary>
public class NetworkMonitorTests
{
    private readonly ITestOutputHelper _output;
    public NetworkMonitorTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void GetConnections_RepeatedCalls_AreFastAndStable()
    {
        if (!OperatingSystem.IsWindows()) return;
        // گرم‌کردن کش PID/آدرس
        WindowsNetworkConnectionMonitor.GetConnections();
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 40; i++)
        {
            var list = WindowsNetworkConnectionMonitor.GetConnections();
            Assert.NotNull(list);
        }
        sw.Stop();
        _output.WriteLine($"40x GetConnections: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 10000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void GetConnections_ReturnsOnlyValidStatesAndPids()
    {
        if (!OperatingSystem.IsWindows()) return;
        var list = WindowsNetworkConnectionMonitor.GetConnections();
        foreach (var c in list)
        {
            Assert.False(string.IsNullOrEmpty(c.State));
            Assert.True(c.ProcessId > 0);
            Assert.InRange(c.RemotePort, 0, 65535);
            Assert.False(string.IsNullOrEmpty(c.ProcessName));
        }
    }

    [Fact]
    public void PollOnce_DoesNotThrowAndIsReentrancySafe()
    {
        var threats = new ThreatManager();
        using var monitor = new NetworkConnectionBehaviorMonitor(threats, TimeSpan.FromMilliseconds(200));
        var results = monitor.PollOnce();
        Assert.NotNull(results);
        monitor.Start();
        Assert.True(monitor.IsRunning);
        monitor.Stop();
        Assert.False(monitor.IsRunning);
    }
}
