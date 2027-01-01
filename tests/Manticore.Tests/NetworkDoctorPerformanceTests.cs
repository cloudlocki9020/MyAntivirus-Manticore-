using System.Diagnostics;
using Manticore.Core.ThreatManagement;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های NetworkDoctorService: الگوهای Regex کامپایل‌شده، پارس hosts
/// بدون Split، و پیمایش‌های بدون LINQ.
/// </summary>
[Collection("NetworkDoctor")]
public class NetworkDoctorPerformanceTests
{
    private readonly ITestOutputHelper _output;
    public NetworkDoctorPerformanceTests(ITestOutputHelper output) => _output = output;

    private const string DnsOutput = """
        Configuration for interface "Ethernet"
            DNS servers configured through DHCP:  192.168.1.1
            Register with which suffix:           Primary only

        Configuration for interface "Loopback Pseudo-Interface 1"
            Statically Configured DNS Servers:   None

        Configuration for interface "Wi-Fi"
            Statically Configured DNS Servers:   127.0.0.1
            Register with which suffix:           Primary only
        """;

    [Fact]
    public void ParseDnsServers_ExtractsAdaptersAndServers()
    {
        var parsed = NetworkDoctorService.ParseDnsServers(DnsOutput);
        Assert.Equal(3, parsed.Count);
        Assert.Equal("Ethernet", parsed[0].Name);
        Assert.Equal(new[] { "192.168.1.1" }, parsed[0].Servers);
        Assert.Equal("Wi-Fi", parsed[2].Name);
        Assert.Contains("127.0.0.1", parsed[2].Servers);
    }

    [Fact]
    public void DiagnoseCore_HostsHijack_IsReported()
    {
        var hosts = "# comment\r\n127.0.0.1 localhost\r\n203.0.113.9 www.bank.example # injected\r\n";
        // hosts مستقیم از فایل خوانده می‌شود (نه با cmd)، پس محتوا از قلاب می‌آید.
        var previous = NetworkDoctorService.HostsReadOverride;
        NetworkDoctorService.HostsReadOverride = () => (0, hosts, "");
        try
        {
            var findings = NetworkDoctorService.DiagnoseCore((file, args) =>
            {
                if (file == "netsh" && args.Contains("dnsservers"))
                    return (0, "Configuration for interface \"Ethernet\"\n    DNS servers configured through DHCP:  192.168.1.1\n", "");
                if (file == "netsh" && args.Contains("allprofiles"))
                    return (0, "Firewall Policy   AllowInbound,AllowOutbound\n", "");
                if (file == "netsh" && args.Contains("route"))
                    return (0, "None\n    0.0.0.0/0   0.0.0.0   192.168.1.1   25\n", "");
                if (file == "reg")
                    return (0, "    ProxyEnable    REG_DWORD    0x0\n", "");
                if (file == "ping")
                    return (0, "Reply from 1.1.1.1: bytes=32 time=9ms TTL=57", "");
                return (0, "", "");
            });
            var finding = Assert.Single(findings, f => f.Id == "hosts.hijack");
            Assert.Contains("www.bank.example → 203.0.113.9", finding.Detail);
            Assert.DoesNotContain("localhost", finding.Detail);
        }
        finally { NetworkDoctorService.HostsReadOverride = previous; }
    }

    [Fact]
    public void ParseOutboundBlockedProfiles_OnlyBlockedProfiles()
    {
        var output = """
            Domain Profile Settings:
            ----------------------------------------------------------------------
            State                                 ON
            Firewall Policy                       BlockInbound,BlockOutbound

            Private Profile Settings:
            ----------------------------------------------------------------------
            State                                 ON
            Firewall Policy                       BlockInbound,AllowOutbound

            Public Profile Settings:
            ----------------------------------------------------------------------
            State                                 ON
            Firewall Policy                       BlockInbound,BlockOutbound
            """;
        Assert.Equal(new[] { "Domain", "Public" }, NetworkDoctorService.ParseOutboundBlockedProfiles(output));
    }

    [Fact]
    public void ParseDnsServers_ManyCalls_IsFast()
    {
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 2000; i++)
            NetworkDoctorService.ParseDnsServers(DnsOutput);
        sw.Stop();
        _output.WriteLine($"2000 ParseDnsServers: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }
}
