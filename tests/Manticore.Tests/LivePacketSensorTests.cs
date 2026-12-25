using System.Diagnostics;
using System.Reflection;
using Manticore.Firewall;
using Manticore.Firewall.Packets;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های LivePacketSensor: کش آدرس محلی (بدون ToString در هر بسته)،
/// آرایه‌های ثابت IOControl و مسیر تصمیم‌گیری قابل‌تست بدون سوکت خام.
/// </summary>
public class LivePacketSensorTests
{
    private readonly ITestOutputHelper _output;
    public LivePacketSensorTests(ITestOutputHelper output) => _output = output;

    private static DecodedPacket Packet(string src, string dst = "93.184.216.34") => new()
    {
        IpVersion = 4,
        SourceAddress = src,
        DestinationAddress = dst,
        Protocol = PacketProtocol.Tcp,
        IpProtocolNumber = 6,
        Ttl = 64,
        TotalLength = 40,
        SourcePort = 50000,
        DestinationPort = 443,
        TcpFlags = TcpFlags.Syn,
        Payload = Array.Empty<byte>()
    };

    [Fact]
    public void ResolveDirection_LocalSource_IsOutbound()
    {
        Assert.Equal(PacketDirection.Outbound,
            LivePacketSensor.ResolveDirection(Packet("192.168.1.5"), "192.168.1.5"));
        Assert.Equal(PacketDirection.Inbound,
            LivePacketSensor.ResolveDirection(Packet("93.184.216.34"), "192.168.1.5"));
    }

    [Fact]
    public void ResolveDirection_UnknownLocalAddress_IsInbound()
    {
        Assert.Equal(PacketDirection.Inbound, LivePacketSensor.ResolveDirection(Packet("192.168.1.5"), ""));
    }

    [Fact]
    public void LocalAddress_IsEmptyBeforeStart_AndNoThrowOnStop()
    {
        using var sensor = new LivePacketSensor();
        Assert.Equal(string.Empty, sensor.LocalAddress);
        Assert.False(sensor.IsRunning);
        sensor.Stop();
        sensor.Stop();
        Assert.Equal(string.Empty, sensor.LocalAddress);
    }

    [Fact]
    public void TryStart_NonWindowsOrNoPrivilege_FailsGracefully()
    {
        using var sensor = new LivePacketSensor();
        if (!OperatingSystem.IsWindows()) return;   // روی ویندوز رفتار واقعی سوکت آزمایش می‌شود
        // بدون دسترسی مدیر، TryStart باید false برگرداند و پیام خطا بدهد، نه استثنا.
        var started = sensor.TryStart(out var error);
        if (!started)
        {
            Assert.False(string.IsNullOrWhiteSpace(error));
            Assert.False(sensor.IsRunning);
        }
        else
        {
            sensor.Stop();
            Assert.False(sensor.IsRunning);
        }
    }

    [Fact]
    public void ResolveDirection_ManyPackets_IsFast()
    {
        var packets = new List<DecodedPacket>();
        for (var i = 0; i < 100; i++)
            packets.Add(Packet($"192.168.1.{(i % 250) + 1}"));
        var sw = Stopwatch.StartNew();
        var outbound = 0;
        for (var round = 0; round < 500; round++)
            foreach (var p in packets)
                if (LivePacketSensor.ResolveDirection(p, "192.168.1.1") == PacketDirection.Outbound) outbound++;
        sw.Stop();
        _output.WriteLine($"50000 direction checks: {sw.ElapsedMilliseconds} ms (outbound={outbound})");
        Assert.Equal(500, outbound);
        Assert.True(sw.ElapsedMilliseconds < 3000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void EnableDisableValues_AreStaticSharedArrays()
    {
        // آرایه‌های IOControl باید ثابت و مشترک باشند تا در هر شروع/توقف تخصیص نگیرند.
        var t = typeof(LivePacketSensor);
        var flags = BindingFlags.NonPublic | BindingFlags.Static;
        var enable = t.GetField("EnableValue", flags)?.GetValue(null) as byte[];
        var disable = t.GetField("DisableValue", flags)?.GetValue(null) as byte[];
        Assert.NotNull(enable);
        Assert.NotNull(disable);
        Assert.Equal(BitConverter.GetBytes(1), enable);
        Assert.Equal(BitConverter.GetBytes(0), disable);
    }
}
