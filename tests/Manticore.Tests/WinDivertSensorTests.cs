using System.Diagnostics;
using System.IO;
using System.Net;
using Manticore.Firewall;
using Manticore.Firewall.Packets;
using Manticore.Firewall.WinDivert;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های WinDivertSensor: هندل کش‌شده در حلقهٔ دریافت، مسیر تصمیم‌گیری
/// قابل‌تست بدون درایور (InspectCaptured/DecodeDirection)، و محدودسازی نرخ رویداد UI.
/// </summary>
public class WinDivertSensorTests
{
    private readonly ITestOutputHelper _output;
    public WinDivertSensorTests(ITestOutputHelper output) => _output = output;

    private static byte[] BuildIpv4Udp(byte[] src, byte[] dst, int sport, int dport, byte[] payload)
    {
        var total = 20 + 8 + payload.Length;
        var frame = new byte[total];
        frame[0] = 0x45;
        frame[2] = (byte)(total >> 8); frame[3] = (byte)total;
        frame[8] = 64;    // ttl
        frame[9] = 17;    // UDP
        Array.Copy(src, 0, frame, 12, 4);
        Array.Copy(dst, 0, frame, 16, 4);
        int sum = 0;
        for (var i = 0; i < 20; i += 2) sum += (frame[i] << 8) | frame[i + 1];
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        var cs = (ushort)~sum;
        frame[10] = (byte)(cs >> 8); frame[11] = (byte)cs;
        var udp = 20;
        frame[udp] = (byte)(sport >> 8); frame[udp + 1] = (byte)sport;
        frame[udp + 2] = (byte)(dport >> 8); frame[udp + 3] = (byte)dport;
        frame[udp + 4] = (byte)((8 + payload.Length) >> 8); frame[udp + 5] = (byte)(8 + payload.Length);
        Array.Copy(payload, 0, frame, udp + 8, payload.Length);
        return frame;
    }

    [Fact]
    public void DecodeDirection_OutboundBit_IsBit24()
    {
        var address = new byte[64];
        Assert.Equal(PacketDirection.Inbound, WinDivertSensor.DecodeDirection(address));
        address[11] = 0x01;
        Assert.Equal(PacketDirection.Outbound, WinDivertSensor.DecodeDirection(address));
        address[11] = 0xFE;
        Assert.Equal(PacketDirection.Inbound, WinDivertSensor.DecodeDirection(address));
    }

    [Fact]
    public void InspectCaptured_BlockedSource_IsDropped()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedAddress("203.0.113.9");
        var sensor = new WinDivertSensor("inbound and ip", new StatefulPacketFilter(policy), dropBlocked: true);
        var frame = BuildIpv4Udp(IPAddress.Parse("203.0.113.9").GetAddressBytes(),
            IPAddress.Parse("192.168.1.5").GetAddressBytes(), 5353, 53, new byte[] { 1, 2, 3 });
        var address = new byte[64];

        var drop = sensor.InspectCaptured(frame, address, out var decision, out var direction);
        Assert.True(drop);
        Assert.NotNull(decision);
        Assert.True(decision!.IsBlocked);
        Assert.Equal(PacketDirection.Inbound, direction);
    }

    [Fact]
    public void InspectCaptured_AllowedSource_IsNotDropped()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedAddress("203.0.113.9");
        // سیاست پیش‌فرض ورودی Block است؛ برای بستهٔ مجاز یک قاعدهٔ Allow صریح می‌گذاریم.
        // RemotePort پورت مبدأ بستهٔ ورودی (5353) است، نه پورت مقصد؛ LocalPort = 53.
        policy.AddRule(new FirewallRule("allow-dns", PacketDirection.Inbound, FilterVerdict.Allow,
            PacketProtocol.Udp, null, null, 53));
        var sensor = new WinDivertSensor("inbound and ip", new StatefulPacketFilter(policy), dropBlocked: true);
        var frame = BuildIpv4Udp(IPAddress.Parse("198.51.100.7").GetAddressBytes(),
            IPAddress.Parse("192.168.1.5").GetAddressBytes(), 5353, 53, new byte[] { 4 });
        var address = new byte[64];

        var drop = sensor.InspectCaptured(frame, address, out var decision, out _);
        Assert.False(drop);
        Assert.NotNull(decision);
        Assert.False(decision!.IsBlocked);
    }

    [Fact]
    public void InspectCaptured_DropDisabled_NeverDrops()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedAddress("203.0.113.9");
        var sensor = new WinDivertSensor("inbound and ip", new StatefulPacketFilter(policy), dropBlocked: false);
        var frame = BuildIpv4Udp(IPAddress.Parse("203.0.113.9").GetAddressBytes(),
            IPAddress.Parse("192.168.1.5").GetAddressBytes(), 5353, 53, new byte[] { 1 });

        var drop = sensor.InspectCaptured(frame, new byte[64], out var decision, out _);
        Assert.False(drop);
        Assert.True(decision!.IsBlocked);
    }

    [Fact]
    public void InspectCaptured_MalformedFrame_ReturnsFalseWithoutDecision()
    {
        var sensor = new WinDivertSensor("inbound and ip", new StatefulPacketFilter());
        var drop = sensor.InspectCaptured(new byte[] { 0x45, 0x00 }, new byte[64], out var decision, out _);
        Assert.False(drop);
        Assert.Null(decision);
    }

    [Fact]
    public void InspectCaptured_ManyFrames_IsFast()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedAddress("203.0.113.9");
        policy.AddRule(new FirewallRule("allow-dns", PacketDirection.Inbound, FilterVerdict.Allow,
            PacketProtocol.Udp, null, null, 53));
        var sensor = new WinDivertSensor("inbound and ip", new StatefulPacketFilter(policy));
        var frames = new List<byte[]>();
        for (var i = 0; i < 100; i++)
            frames.Add(BuildIpv4Udp(IPAddress.Parse($"198.51.100.{i % 250 + 1}").GetAddressBytes(),
                IPAddress.Parse("192.168.1.5").GetAddressBytes(), 40000 + i, 53, new byte[16]));
        var address = new byte[64];
        var sw = Stopwatch.StartNew();
        var inspected = 0;
        for (var round = 0; round < 200; round++)
            foreach (var f in frames)
                if (!sensor.InspectCaptured(f, address, out var d, out _) && d is not null) inspected++;
        sw.Stop();
        _output.WriteLine($"20000 inspections: {sw.ElapsedMilliseconds} ms (inspected={inspected})");
        Assert.Equal(20_000, inspected);
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ShouldRaiseInspected_ThrottlesToTenPerSecond()
    {
        var sensor = new WinDivertSensor("inbound and ip", new StatefulPacketFilter());
        Assert.True(sensor.ShouldRaiseInspected(1000));
        sensor.MarkInspected(1000);
        Assert.False(sensor.ShouldRaiseInspected(1050));
        Assert.False(sensor.ShouldRaiseInspected(1099));
        Assert.True(sensor.ShouldRaiseInspected(1100));
    }

    [Fact]
    public void NativeBinaries_AreStagedNextToTheApp()
    {
        // WinDivert.dll/WinDivert64.sys از third_party/windivert با
        // CopyToOutputDirectory کپی می‌شوند؛ اگر این تست شکست بخورد، لایهٔ
        // فیلتر بسته‌ای در بستهٔ انتشار هم غایب است و WinDivertOpen با
        // «WinDivert.dll/WinDivert64.sys installed?» خاموش می‌شود.
        var dir = AppContext.BaseDirectory;
        foreach (var name in new[] { "WinDivert.dll", "WinDivert64.sys" })
        {
            var path = Path.Combine(dir, name);
            Assert.True(File.Exists(path), $"{name} should be copied next to the test/app output: {path}");
            Assert.True(new FileInfo(path).Length > 4096, $"{name} looks truncated: {path}");
        }
    }

    [Fact]
    public void Start_WithoutDriver_FailsWithMessage()
    {
        if (!OperatingSystem.IsWindows()) return;
        var sensor = new WinDivertSensor("inbound and ip", new StatefulPacketFilter());
        if (!sensor.Start(out var error))
        {
            Assert.Contains("WinDivert", error);
            Assert.False(sensor.IsRunning);
        }
        else
        {
            sensor.Dispose();
            Assert.False(sensor.IsRunning);
        }
        // Dispose دوباره نباید استثنا بدهد.
        sensor.Dispose();
    }

    [Fact]
    public void Constructor_RejectsUnsafeFilter()
    {
        Assert.Throws<ArgumentException>(() => new WinDivertSensor("inbound and ip; rm -rf", new StatefulPacketFilter()));
        Assert.Throws<ArgumentException>(() => new WinDivertSensor("", new StatefulPacketFilter()));
    }
}
