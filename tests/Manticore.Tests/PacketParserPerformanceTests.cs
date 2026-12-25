using System.Diagnostics;
using System.Net;
using Manticore.Firewall.Packets;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های PacketParser: قالب‌بندی IPv4 بدون IPAddress، خواندن فیلدهای
/// هدر با ایندکس به‌جای Slice، و اعتبارسنجی checksum با جمع مستقیم بایت‌ها.
/// </summary>
public class PacketParserPerformanceTests
{
    private readonly ITestOutputHelper _output;
    public PacketParserPerformanceTests(ITestOutputHelper output) => _output = output;

    private static byte[] BuildIpv4Tcp(byte[] src, byte[] dst, int sport, int dport, TcpFlags flags, byte[] payload, bool badChecksum = false)
    {
        var total = 20 + 20 + payload.Length;
        var frame = new byte[14 + total];
        // Ethernet: dst mac, src mac, ethertype 0x0800
        frame[12] = 0x08; frame[13] = 0x00;
        var ip = 14;
        frame[ip] = 0x45;
        frame[ip + 2] = (byte)(total >> 8); frame[ip + 3] = (byte)total;
        frame[ip + 4] = 0x00; frame[ip + 5] = 0x01;   // id
        frame[ip + 6] = 0x40; frame[ip + 7] = 0x00;   // DF
        frame[ip + 8] = 64;                            // ttl
        frame[ip + 9] = 6;                             // TCP
        Array.Copy(src, 0, frame, ip + 12, 4);
        Array.Copy(dst, 0, frame, ip + 16, 4);
        // checksum: جمع یک‌تکملهٔ ۱۶بیتی (sum در int نگه داشته می‌شود تا سرریز نشود)
        int sum = 0;
        for (var i = 0; i < 20; i += 2) sum += (frame[ip + i] << 8) | frame[ip + i + 1];
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        var checksum = (ushort)~sum;
        if (badChecksum) checksum = (ushort)(checksum ^ 0xFFFF);
        frame[ip + 10] = (byte)(checksum >> 8); frame[ip + 11] = (byte)checksum;

        var tcp = ip + 20;
        frame[tcp] = (byte)(sport >> 8); frame[tcp + 1] = (byte)sport;
        frame[tcp + 2] = (byte)(dport >> 8); frame[tcp + 3] = (byte)dport;
        frame[tcp + 12] = 0x50;      // data offset 5
        frame[tcp + 13] = (byte)flags;
        frame[tcp + 14] = 0x20; frame[tcp + 15] = 0x00; // window
        Array.Copy(payload, 0, frame, tcp + 20, payload.Length);
        return frame;
    }

    [Fact]
    public void TryParse_Ipv4Tcp_FormatsAddressesAndFields()
    {
        var frame = BuildIpv4Tcp(new byte[] { 192, 168, 1, 5 }, new byte[] { 93, 184, 216, 34 },
            50000, 443, TcpFlags.Syn, new byte[] { 1, 2, 3 });
        Assert.True(PacketParser.TryParse(frame, out var packet, out var error), error);
        Assert.NotNull(packet);
        Assert.Equal("192.168.1.5", packet!.SourceAddress);
        Assert.Equal("93.184.216.34", packet.DestinationAddress);
        Assert.Equal(50000, packet.SourcePort);
        Assert.Equal(443, packet.DestinationPort);
        Assert.Equal(PacketProtocol.Tcp, packet.Protocol);
        Assert.True(packet.IsSyn);
        Assert.Equal(new byte[] { 1, 2, 3 }, packet.Payload);
    }

    [Fact]
    public void TryParse_Ipv4EdgeAddresses_FormatCorrectly()
    {
        // آدرس‌های با بایت‌های 0/9/10/99/100/255 همه شاخه‌های FormatIpv4 را پوشش می‌دهند.
        var cases = new (byte[] Src, byte[] Dst, string SrcText, string DstText)[]
        {
            (new byte[] { 0, 0, 0, 0 }, new byte[] { 255, 255, 255, 255 }, "0.0.0.0", "255.255.255.255"),
            (new byte[] { 9, 10, 99, 100 }, new byte[] { 1, 2, 3, 4 }, "9.10.99.100", "1.2.3.4"),
            (new byte[] { 127, 0, 0, 1 }, new byte[] { 10, 0, 0, 1 }, "127.0.0.1", "10.0.0.1"),
        };
        foreach (var c in cases)
        {
            var frame = BuildIpv4Tcp(c.Src, c.Dst, 1234, 80, TcpFlags.Ack, Array.Empty<byte>());
            Assert.True(PacketParser.TryParse(frame, out var packet, out var error), error);
            Assert.Equal(c.SrcText, packet!.SourceAddress);
            Assert.Equal(c.DstText, packet.DestinationAddress);
        }
    }

    [Fact]
    public void TryParse_InvalidChecksumAndTruncated_AreRejected()
    {
        var bad = BuildIpv4Tcp(new byte[] { 10, 0, 0, 1 }, new byte[] { 10, 0, 0, 2 }, 1234, 80, TcpFlags.Syn,
            Array.Empty<byte>(), badChecksum: true);
        Assert.False(PacketParser.TryParse(bad, out _, out var error));
        Assert.Contains("checksum", error);

        Assert.False(PacketParser.TryParse(new byte[10], out _, out _));
        Assert.False(PacketParser.TryParse(Array.Empty<byte>(), out _, out _, linkLayer: false));

        // UDP با طول ناسازگار
        var udp = new byte[14 + 20 + 8];
        udp[12] = 0x08; udp[13] = 0x00;
        udp[14] = 0x45; udp[14 + 2] = 0; udp[14 + 3] = 28; udp[14 + 9] = 17;
        udp[14 + 20] = 0x04; udp[14 + 21] = 0xD2;      // sport
        udp[14 + 22] = 0x00; udp[14 + 23] = 0x35;      // dport
        udp[14 + 24] = 0x00; udp[14 + 25] = 0x20;      // udp length 32 > 8 available
        // checksum
        int sum = 0;
        for (var i = 0; i < 20; i += 2) sum += (udp[14 + i] << 8) | udp[14 + i + 1];
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        var cs = (ushort)~sum;
        udp[14 + 10] = (byte)(cs >> 8); udp[14 + 11] = (byte)cs;
        Assert.False(PacketParser.TryParse(udp, out _, out var udpError));
        Assert.Contains("UDP length", udpError);
    }

    [Fact]
    public void TryParse_VlanTagged_IsParsed()
    {
        var inner = BuildIpv4Tcp(new byte[] { 10, 0, 0, 1 }, new byte[] { 10, 0, 0, 2 }, 1234, 80, TcpFlags.Syn, Array.Empty<byte>());
        // remove the 14-byte Ethernet header, add a VLAN-tagged one
        var vlan = new byte[18 + (inner.Length - 14)];
        vlan[12] = 0x81; vlan[13] = 0x00;   // 802.1Q
        vlan[14] = 0x00; vlan[15] = 0x64;   // VLAN id 100
        vlan[16] = 0x08; vlan[17] = 0x00;   // inner ethertype IPv4
        Array.Copy(inner, 14, vlan, 18, inner.Length - 14);
        Assert.True(PacketParser.TryParse(vlan, out var packet, out var error), error);
        Assert.Equal("10.0.0.1", packet!.SourceAddress);
    }

    [Fact]
    public void TryParse_Ipv6Tcp_FormatsAddresses()
    {
        var payload = new byte[] { 1, 2, 3, 4 };
        var frame = new byte[40 + 20 + payload.Length];
        frame[0] = 0x60;
        frame[4] = 0; frame[5] = (byte)(20 + payload.Length);
        frame[6] = 6;    // next header TCP
        frame[7] = 64;   // hop limit
        // src 2001:db8::1
        frame[8] = 0x20; frame[9] = 0x01; frame[10] = 0x0d; frame[11] = 0xb8;
        frame[8 + 15] = 0x01;
        // dst 2001:db8::2
        frame[24] = 0x20; frame[25] = 0x01; frame[26] = 0x0d; frame[27] = 0xb8;
        frame[24 + 15] = 0x02;
        var tcp = 40;
        frame[tcp] = 0x1F; frame[tcp + 1] = 0x90;    // 8080
        frame[tcp + 2] = 0x01; frame[tcp + 3] = 0xBB; // 443
        frame[tcp + 12] = 0x50;
        frame[tcp + 13] = (byte)TcpFlags.Syn;
        Array.Copy(payload, 0, frame, tcp + 20, payload.Length);

        Assert.True(PacketParser.TryParse(frame, out var packet, out var error, linkLayer: false), error);
        Assert.Equal(6, packet!.IpVersion);
        Assert.Equal("2001:db8::1", packet.SourceAddress);
        Assert.Equal("2001:db8::2", packet.DestinationAddress);
        Assert.Equal(8080, packet.SourcePort);
        Assert.Equal(443, packet.DestinationPort);
        Assert.Equal(payload, packet.Payload);
    }

    [Fact]
    public void TryParse_ManyFrames_IsFast()
    {
        var frames = new List<byte[]>();
        for (var i = 0; i < 100; i++)
            frames.Add(BuildIpv4Tcp(new byte[] { 192, 168, 1, (byte)(i + 1) }, new byte[] { 93, 184, 216, 34 },
                40000 + i, 443, TcpFlags.Syn, new byte[20]));
        var sw = Stopwatch.StartNew();
        var ok = 0;
        for (var round = 0; round < 500; round++)
            foreach (var f in frames)
                if (PacketParser.TryParse(f, out _, out _)) ok++;
        sw.Stop();
        _output.WriteLine($"50000 parses: {sw.ElapsedMilliseconds} ms (ok={ok})");
        Assert.Equal(50_000, ok);
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }
}
