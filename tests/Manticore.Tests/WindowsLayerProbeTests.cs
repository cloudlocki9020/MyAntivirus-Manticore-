using System.Runtime.InteropServices;
using Manticore.Firewall.Wfp;
using Manticore.Realtime.Amsi;
using Manticore.Realtime.Etw;
using Manticore.Realtime.Kernel;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست‌های لایه‌های ویندوزی (AMSI/ETW/WFP/مینی‌فیلتر). روی ویندوز واقعاً تلاش
/// می‌کنند و روی لینوکس باید شکست نرم و پیام روشن بدهند — همان رفتار «fail soft»
/// که AdvancedProtectionHost انتظار دارد.
/// </summary>
public class WindowsLayerProbeTests
{
    private const string Eicar =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    [Fact]
    public void AmsiProbe_ReportsConsistentState()
    {
        var probe = AmsiScanner.ProbeNative();
        if (!OperatingSystem.IsWindows())
        {
            Assert.False(probe.Available);
            Assert.False(probe.Initialized);
            Assert.Contains("Windows", probe.Detail, StringComparison.OrdinalIgnoreCase);
            return;
        }

        // روی ویندوز amsi.dll باید بارگذاری شود؛ ساخته‌شدن context به provider
        // بستگی دارد، پس هر دو حالت مجاز است ولی باید گزارش درست بدهد.
        Assert.True(probe.Available, probe.Detail);
        if (probe.Initialized) Assert.Equal(0, probe.InitializeHResult);
        else Assert.NotEqual(0, probe.InitializeHResult);
    }

    [Fact]
    public void AmsiScanner_ManagedFallback_FlagsEicarAndBypass()
    {
        using var scanner = new AmsiScanner("Manticore-Test");
        var clean = scanner.ScanString("Write-Host 'hello world'");
        var eicar = scanner.ScanString(Eicar);
        var bypass = scanner.ScanString("amsiInitFailed = $true");

        Assert.False(clean.IsMalicious);
        Assert.True(eicar.IsMalicious);
        Assert.True(bypass.IsMalicious);
    }

    [Fact]
    public void EtwSession_FailsSoftOffWindows()
    {
        if (OperatingSystem.IsWindows()) return;
        using var session = new EtwSession("Manticore-Test-Session");
        Assert.False(session.Start(out var error));
        Assert.Contains("Windows", error, StringComparison.OrdinalIgnoreCase);
        Assert.False(session.IsRunning);
    }

    [Fact]
    public void WfpFirewall_FailsSoftOffWindows()
    {
        if (OperatingSystem.IsWindows()) return;
        using var firewall = new WfpFirewall();
        Assert.False(firewall.TryOpen(out var error));
        Assert.Contains("Windows", error, StringComparison.OrdinalIgnoreCase);
        Assert.False(firewall.IsOpen);
    }

    [Fact]
    public void MinifilterClient_FailsSoftOffWindows()
    {
        if (OperatingSystem.IsWindows()) return;
        using var client = new MinifilterClient();
        Assert.False(client.TryConnect(out var error));
        Assert.Contains("Windows", error, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public void WfpRuleBuilder_BuildsNarrowTestRule()
    {
        var rule = WfpRuleBuilder.BlockRemoteAddress("203.0.113.7", outbound: true);
        Assert.Equal(WfpRuleKind.RemoteAddress, rule.Kind);
        Assert.True(rule.Block);
        Assert.True(rule.Outbound);
        Assert.Equal("203.0.113.7", rule.Value);
        Assert.NotEqual(Guid.Empty, WfpRuleBuilder.LayerForKey(true, System.Net.IPAddress.Parse("203.0.113.7")));
    }

    [Fact]
    public void EtwEventDecoder_StillDecodesProcessStart()
    {
        var image = System.Text.Encoding.Unicode.GetBytes("C:\\Windows\\System32\\probe.exe\0");
        var buffer = new byte[12 + image.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0), 4321);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(4), 1000);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(8), 1);
        image.CopyTo(buffer, 12);
        var decoded = EtwEventDecoder.Decode(EtwProviders.KernelProcess, EtwEventIds.ProcessStart, buffer, 0, 1234);
        Assert.NotNull(decoded);
        Assert.Equal(EtwEventKind.ProcessCreate, decoded!.Kind);
        Assert.Equal(4321, decoded.ProcessId);
        Assert.Equal("probe.exe", decoded.ProcessName);
    }
}
