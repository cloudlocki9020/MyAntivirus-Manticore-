using Manticore.Core.Detection;
using Manticore.Firewall;
using Manticore.Firewall.Packets;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// دامنه‌های خوراک تهدید باید واقعاً به سیاست فیلتر بسته‌ها برسند؛ قبلاً
/// AdvancedProtectionHost یک سیاست خالی می‌ساخت و هیچ دامنه‌ای مسدود نمی‌شد.
/// </summary>
public class BlockedDomainFeedTests
{
    [Fact]
    public void Policy_AcceptsBulkDomains_WithValidationAndCap()
    {
        var policy = new FirewallPolicy();
        var added = policy.AddBlockedDomains(new[]
        {
            "Bad.Example.COM",
            ".trailing.example.",
            "bad.example.com",
            "not a domain",
            "",
            "ok.example.org"
        });
        Assert.Equal(3, added);
        Assert.Contains("bad.example.com", policy.BlockedDomains);
        Assert.Contains("trailing.example", policy.BlockedDomains);
        Assert.Contains("ok.example.org", policy.BlockedDomains);
        Assert.DoesNotContain("not a domain", policy.BlockedDomains);
    }

    [Fact]
    public void Policy_BulkDomains_RespectCap()
    {
        var policy = new FirewallPolicy();
        var domains = Enumerable.Range(0, 100).Select(i => $"host{i}.example.net");
        Assert.Equal(10, policy.AddBlockedDomains(domains, max: 10));
        Assert.Equal(10, policy.BlockedDomains.Count);
    }

    [Fact]
    public void BlockedDomain_FromFeed_BlocksDnsQuery()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedDomains(new[] { "c2.bad.example" });
        var filter = new StatefulPacketFilter(policy);

        var query = BuildDnsQuery("c2.bad.example");
        var packet = new DecodedPacket
        {
            Protocol = PacketProtocol.Udp,
            SourceAddress = "10.0.0.5",
            SourcePort = 53000,
            DestinationAddress = "8.8.8.8",
            DestinationPort = 53,
            Payload = query
        };

        var decision = filter.Evaluate(packet, PacketDirection.Outbound);
        Assert.True(decision.IsBlocked);
        Assert.Contains(decision.Findings, f => f.Code == "Dpi.BlockedDomain");
    }

    [Fact]
    public void BlockedDomain_FromFeed_AllowsUnrelatedDomain()
    {
        var policy = new FirewallPolicy();
        policy.AddBlockedDomains(new[] { "c2.bad.example" });
        var filter = new StatefulPacketFilter(policy);

        var packet = new DecodedPacket
        {
            Protocol = PacketProtocol.Udp,
            SourceAddress = "10.0.0.5",
            SourcePort = 53001,
            DestinationAddress = "8.8.8.8",
            DestinationPort = 53,
            Payload = BuildDnsQuery("www.example.com")
        };

        var decision = filter.Evaluate(packet, PacketDirection.Outbound);
        Assert.True(decision.IsAllowed);
        Assert.DoesNotContain(decision.Findings, f => f.Code == "Dpi.BlockedDomain");
    }

    private static byte[] BuildDnsQuery(string name)
    {
        var bytes = new List<byte> { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }
        bytes.Add(0);
        bytes.AddRange(new byte[] { 0x00, 0x01, 0x00, 0x01 });
        return bytes.ToArray();
    }
}

/// <summary>
/// رگرسیون‌های تست زنده: فیدهای تهدید دامنه‌های مشروع را مسدود می‌کردند و
/// استخراج متن UTF-16 دامنه‌ها را آلوده می‌کرد.
/// </summary>
public class LiveScanFalsePositiveTests
{
    [Fact]
    public void ThreatIntel_DoesNotBlockTrustedVendorDomains()
    {
        var json = """
        { "Network": [
          { "Value": "microsoft.design", "Kind": "domain", "Threat": "malicious", "Source": "feed" },
          { "Value": "www.microsoft.com", "Kind": "domain", "Threat": "malicious", "Source": "feed" },
          { "Value": "api.github.com", "Kind": "domain", "Threat": "malicious", "Source": "feed" },
          { "Value": "real-bad.example", "Kind": "domain", "Threat": "malicious", "Source": "feed" }
        ] }
        """;
        var idx = ThreatIntelIndex.FromJson(json);
        Assert.Null(idx.Match(System.Text.Encoding.ASCII.GetBytes("see www.microsoft.com and api.github.com"), ""));
        Assert.Null(idx.Match(System.Text.Encoding.ASCII.GetBytes("http://microsoft.design/xaml"), ""));
        Assert.Null(idx.Match(System.Text.Encoding.ASCII.GetBytes("https://api.github.com/repos"), ""));
        Assert.NotNull(idx.Match(System.Text.Encoding.ASCII.GetBytes("connect real-bad.example"), ""));
        Assert.DoesNotContain("microsoft.design", idx.BlockedDomains);
    }

    [Fact]
    public void PhishingDetector_IgnoresDigitPollutedHostFromUtf16Extraction()
    {
        var html = "<html><body><a href=\"https://www.microsoft.com0/x\">x</a></body></html>";
        var verdict = PhishingDetector.Analyze("page.html", System.Text.Encoding.ASCII.GetBytes(html));
        Assert.False(verdict.IsPhishing);
    }

    [Fact]
    public void ThreatIntel_MatchesUtf16Indicator()
    {
        var json = """
        { "Network": [ { "Value": "wide-bad.example", "Kind": "domain", "Threat": "malicious", "Source": "feed" } ] }
        """;
        var idx = ThreatIntelIndex.FromJson(json);
        var text = "connect to wide-bad.example now and keep this connection open for a while";
        var wide = System.Text.Encoding.Unicode.GetBytes(text);
        Assert.NotNull(idx.Match(wide, ""));
    }
}
