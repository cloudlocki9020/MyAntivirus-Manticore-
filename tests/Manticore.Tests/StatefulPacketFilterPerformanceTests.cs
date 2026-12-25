using System.Diagnostics;
using System.Net;
using Manticore.Core.Models;
using Manticore.Firewall;
using Manticore.Firewall.Packets;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های StatefulPacketFilter و DeepPacketInspector: کلید اتصال بدون
/// تخصیص رشته، کش CIDR، پاک‌سازی بدون LINQ، و ShannonEntropy بدون Dictionary.
/// </summary>
public class StatefulPacketFilterPerformanceTests
{
    private readonly ITestOutputHelper _output;
    public StatefulPacketFilterPerformanceTests(ITestOutputHelper output) => _output = output;

    private static DecodedPacket Tcp(string src, int sport, string dst, int dport, bool syn, bool ack = false,
        bool fin = false, bool rst = false, byte[]? payload = null)
    {
        var flags = TcpFlags.None;
        if (syn) flags |= TcpFlags.Syn;
        if (ack) flags |= TcpFlags.Ack;
        if (fin) flags |= TcpFlags.Fin;
        if (rst) flags |= TcpFlags.Rst;
        return new DecodedPacket
        {
            Protocol = PacketProtocol.Tcp,
            SourceAddress = src, SourcePort = sport,
            DestinationAddress = dst, DestinationPort = dport,
            TcpFlags = flags,
            Payload = payload ?? Array.Empty<byte>(),
        };
    }

    [Fact]
    public void Evaluate_TcpHandshake_TracksConnection()
    {
        var filter = new StatefulPacketFilter();
        var now = DateTimeOffset.UtcNow;
        // خروجی SYN → مجاز و ثبت اتصال
        var syn = filter.Evaluate(Tcp("10.0.0.5", 50000, "93.184.216.34", 443, syn: true), PacketDirection.Outbound, now);
        Assert.True(syn.IsAllowed, syn.Reason);
        Assert.Equal(1, filter.ActiveConnectionCount);
        // SYN-ACK ورودی → Established
        var synAck = filter.Evaluate(Tcp("93.184.216.34", 443, "10.0.0.5", 50000, syn: true, ack: true), PacketDirection.Inbound, now);
        Assert.True(synAck.IsAllowed, synAck.Reason);
        Assert.Equal(ConnectionState.Established, synAck.State);
        // بستهٔ بدون اتصال → Block (RequireTrackedTcpState)
        var stray = filter.Evaluate(Tcp("93.184.216.34", 443, "10.0.0.5", 49999, syn: false, ack: true), PacketDirection.Inbound, now);
        Assert.True(stray.IsBlocked);
        Assert.Equal("State.UntrackedTcp", stray.Reason);
        // RST → Closed و حذف اتصال
        var rst = filter.Evaluate(Tcp("10.0.0.5", 50000, "93.184.216.34", 443, syn: false, rst: true), PacketDirection.Outbound, now);
        Assert.True(rst.IsAllowed, rst.Reason);
        Assert.Equal(0, filter.ActiveConnectionCount);
    }

    [Fact]
    public void Evaluate_BlockedAddressAndDomain_AreBlocked()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedAddress("203.0.113.0/24");
        policy.AddBlockedDomain("evil.example");
        var filter = new StatefulPacketFilter(policy);
        var now = DateTimeOffset.UtcNow;
        var blocked = filter.Evaluate(Tcp("203.0.113.9", 1234, "10.0.0.5", 80, syn: true), PacketDirection.Inbound, now);
        Assert.True(blocked.IsBlocked);
        Assert.Equal("Blocklist.Source", blocked.Reason);

        // DNS پرس‌وجوی دامنهٔ مسدود در payload UDP → یافتهٔ Dpi.BlockedDomain
        var dns = BuildDnsQuery("evil.example");
        var packet = new DecodedPacket
        {
            Protocol = PacketProtocol.Udp, SourceAddress = "10.0.0.5", SourcePort = 5353,
            DestinationAddress = "8.8.8.8", DestinationPort = 53, Payload = dns,
        };
        var decision = filter.Evaluate(packet, PacketDirection.Outbound, now);
        Assert.Contains(decision.Findings, f => f.Code == "Dpi.BlockedDomain");
        Assert.True(decision.IsBlocked);
    }

    private static byte[] BuildDnsQuery(string name)
    {
        var bytes = new List<byte> { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }
        bytes.Add(0);
        bytes.AddRange(new byte[] { 0, 1, 0, 1 });
        return bytes.ToArray();
    }

    [Fact]
    public void Evaluate_SynFlood_AutoBlocksSource()
    {
        var policy = new FirewallPolicy { MaxSynPerSecondPerSource = 5, MaxUniquePortsPerSource = 0 };
        var filter = new StatefulPacketFilter(policy);
        var now = DateTimeOffset.UtcNow;
        var reasons = new List<string>();
        for (var i = 0; i < 10; i++)
        {
            var decision = filter.Evaluate(Tcp("198.51.100.7", 40000 + i, "10.0.0.5", 80, syn: true), PacketDirection.Inbound, now);
            Assert.True(decision.IsBlocked);
            reasons.Add(decision.Reason);
        }
        // بستهٔ عبورکننده از آستانه RateLimit.SynFlood می‌گیرد و بسته‌های بعدی AutoBlock.Source
        Assert.Contains("RateLimit.SynFlood", reasons);
        Assert.Equal("AutoBlock.Source", reasons[^1]);
        Assert.Contains("198.51.100.7", filter.AutoBlockedAddresses);
    }

    [Fact]
    public void Evaluate_ManyPackets_IsFast()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedAddress("203.0.113.0/24");
        policy.AddBlockedAddress("198.51.100.0/24");
        policy.AddRule(new FirewallRule("allow-https", PacketDirection.Outbound, FilterVerdict.Allow,
            PacketProtocol.Tcp, "0.0.0.0/0", 443));
        var filter = new StatefulPacketFilter(policy);
        var now = DateTimeOffset.UtcNow;
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 20_000; i++)
        {
            var srcPort = 40000 + (i % 500);
            filter.Evaluate(Tcp("10.0.0.5", srcPort, "93.184.216.34", 443, syn: true), PacketDirection.Outbound, now);
            filter.Evaluate(Tcp("93.184.216.34", 443, "10.0.0.5", srcPort, syn: false, ack: true), PacketDirection.Inbound, now);
        }
        sw.Stop();
        _output.WriteLine($"40000 packets: {sw.ElapsedMilliseconds} ms, connections={filter.ActiveConnectionCount}");
        Assert.True(sw.ElapsedMilliseconds < 15000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void DeepPacketInspector_HttpPayload_IsDetected()
    {
        var packet = new DecodedPacket
        {
            Protocol = PacketProtocol.Tcp, SourceAddress = "10.0.0.5", SourcePort = 50000,
            DestinationAddress = "93.184.216.34", DestinationPort = 80,
            Payload = System.Text.Encoding.ASCII.GetBytes(
                "GET /index.php?id=1' or '1'='1 HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Basic abc\r\n\r\n"),
        };
        var result = DeepPacketInspector.Inspect(packet, new HashSet<string>(StringComparer.Ordinal) { "evil.example" });
        Assert.Contains(result.Findings, f => f.Code == "Dpi.HttpSqlInjection");
        Assert.Contains(result.Findings, f => f.Code == "Dpi.BlockedDomain");
        Assert.Contains(result.Findings, f => f.Code == "Dpi.CleartextCredentials");
        Assert.Equal("evil.example", result.HttpHost);
        Assert.True(result.HasBlockingFinding);
    }

    [Fact]
    public void DeepPacketInspector_DnsTunnelingAndDga_AreDetected()
    {
        var tunnelingName = string.Join(".", Enumerable.Repeat("a1b2c3d4e5f6g7h8i9j0", 6)) + ".tunnel.example";
        var tunneling = new DecodedPacket
        {
            Protocol = PacketProtocol.Udp, SourceAddress = "10.0.0.5", SourcePort = 5353,
            DestinationAddress = "8.8.8.8", DestinationPort = 53,
            Payload = BuildDnsQuery(tunnelingName),
        };
        var result = DeepPacketInspector.Inspect(tunneling);
        Assert.Contains(result.Findings, f => f.Code == "Dpi.DnsTunneling");

        // TLS ClientHello با SNI با الگوی DGA
        var hello = BuildClientHello("a.xqkjvbzrtnmpwldsfg.com");
        var tls = new DecodedPacket
        {
            Protocol = PacketProtocol.Tcp, SourceAddress = "10.0.0.5", SourcePort = 50000,
            DestinationAddress = "93.184.216.34", DestinationPort = 443, Payload = hello,
        };
        var tlsResult = DeepPacketInspector.Inspect(tls);
        Assert.Equal("a.xqkjvbzrtnmpwldsfg.com", tlsResult.TlsSni);
        Assert.Contains(tlsResult.Findings, f => f.Code == "Dpi.SuspiciousSni");
    }

    private static byte[] BuildClientHello(string sni)
    {
        var nameBytes = System.Text.Encoding.ASCII.GetBytes(sni);
        var ext = new List<byte>();
        ext.AddRange(new byte[] { 0, 0 });                                  // server_name
        ext.AddRange(new byte[] { (byte)((nameBytes.Length + 5) >> 8), (byte)(nameBytes.Length + 5) });
        ext.AddRange(new byte[] { (byte)((nameBytes.Length + 3) >> 8), (byte)(nameBytes.Length + 3) });
        ext.Add(0);                                                          // host_name
        ext.AddRange(new byte[] { (byte)(nameBytes.Length >> 8), (byte)nameBytes.Length });
        ext.AddRange(nameBytes);

        var hello = new List<byte> { 0x03, 0x03 };
        hello.AddRange(new byte[32]);                                        // random
        hello.Add(0);                                                        // session id len
        hello.AddRange(new byte[] { 0, 2, 0x13, 0x01 });                     // cipher suites
        hello.Add(1); hello.Add(0);                                          // compression
        hello.AddRange(new byte[] { (byte)(ext.Count >> 8), (byte)ext.Count });
        hello.AddRange(ext);

        var handshake = new List<byte> { 1 };
        handshake.Add((byte)(hello.Count >> 16));
        handshake.Add((byte)(hello.Count >> 8));
        handshake.Add((byte)hello.Count);
        handshake.AddRange(hello);

        var record = new List<byte> { 0x16, 0x03, 0x01 };
        record.Add((byte)(handshake.Count >> 8));
        record.Add((byte)handshake.Count);
        record.AddRange(handshake);
        return record.ToArray();
    }
}
