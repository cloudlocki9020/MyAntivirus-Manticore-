using Manticore.Core.ThreatManagement;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// «دکتر وب»: تشخیص DNS/پروکسی/Kill Switch/hosts و اجرای گام‌های ترمیم.
/// اجراکنندهٔ فرمان تزریق می‌شود تا تست‌ها بدون ویندوز و بدون تغییر واقعی شبکه اجرا شوند.
/// </summary>
[Collection("NetworkDoctor")]
public class NetworkDoctorTests : IDisposable
{
    /// <summary>
    /// قلاب خواندن hosts یک فیلد استاتیک است؛ تست‌های این مجموعه یکی‌یکی اجرا
    /// می‌شوند و بعد از هر تست قلاب به حالت اولیه برمی‌گردد تا مقدار یک تست به
    /// تست دیگر نشت نکند.
    /// </summary>
    public void Dispose() => NetworkDoctorService.HostsReadOverride = null;

    private const string DnsHealthy =
        "Configuration for interface \"Ethernet\"\r\n" +
        "    DNS servers configured through DHCP:  192.168.1.1\r\n" +
        "                                          1.1.1.1\r\n" +
        "    Register with which suffix:           Primary only\r\n" +
        "\r\n" +
        "Configuration for interface \"Loopback Pseudo-Interface 1\"\r\n" +
        "    Statically Configured DNS Servers:    None\r\n";

    private const string DnsHijacked =
        "Configuration for interface \"Wi-Fi\"\r\n" +
        "    Statically Configured DNS Servers:    127.0.0.1\r\n" +
        "                                          169.254.1.2\r\n" +
        "    Register with which suffix:           Primary only\r\n";

    private const string DnsEmpty =
        "Configuration for interface \"Ethernet\"\r\n" +
        "    Statically Configured DNS Servers:    None\r\n";

    private const string FirewallAllow =
        "\r\nDomain Profile Settings: \r\n" +
        "----------------------------------------------------------------------\r\n" +
        "State                                 ON\r\n" +
        "Firewall Policy                       BlockInbound,AllowOutbound\r\n" +
        "\r\nPrivate Profile Settings: \r\n" +
        "Firewall Policy                       BlockInbound,AllowOutbound\r\n" +
        "\r\nPublic Profile Settings: \r\n" +
        "Firewall Policy                       BlockInbound,AllowOutbound\r\n";

    private const string FirewallBlocked =
        "\r\nDomain Profile Settings: \r\n" +
        "State                                 ON\r\n" +
        "Firewall Policy                       BlockInbound,BlockOutbound\r\n" +
        "\r\nPrivate Profile Settings: \r\n" +
        "Firewall Policy                       BlockInbound,AllowOutbound\r\n" +
        "\r\nPublic Profile Settings: \r\n" +
        "Firewall Policy                       BlockInbound,BlockOutbound\r\n";

    private const string RouteDefault =
        "Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name\r\n" +
        "-------  --------  ---  ------------------------  ---  ------------------------\r\n" +
        "No       Manual    0    0.0.0.0/0                   6  192.168.70.1\r\n" +
        "No       System    256  127.0.0.0/8                 1  Loopback Pseudo-Interface 1\r\n";

    private const string RouteNoDefault =
        "Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name\r\n" +
        "-------  --------  ---  ------------------------  ---  ------------------------\r\n" +
        "No       System    256  127.0.0.0/8                 1  Loopback Pseudo-Interface 1\r\n";

    private const string ProxyOff =
        "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n" +
        "    ProxyEnable    REG_DWORD    0x0\r\n";

    private const string ProxyOn =
        "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n" +
        "    ProxyEnable    REG_DWORD    0x1\r\n" +
        "    ProxyServer    REG_SZ    127.0.0.1:10809\r\n" +
        "    AutoConfigURL    REG_SZ    http://localhost/proxy.pac\r\n";

    private const string HostsClean = "127.0.0.1       localhost\r\n::1             localhost\r\n";
    private const string HostsHijacked = "127.0.0.1       localhost\r\n127.0.0.1       www.microsoft.com\r\n0.0.0.0         update.google.com\r\n";

    /// <summary>
    /// یک ویندوز سالم را شبیه‌سازی می‌کند. فایل hosts دیگر با `cmd /c type`
    /// خوانده نمی‌شود، پس محتوای آن از قلاب HostsReadOverride می‌آید؛ اگر تستی
    /// قلاب خودش را ست کرده باشد همان می‌ماند و بعد از تست بازگردانده می‌شود.
    /// </summary>
    private static Func<string, string[], (int, string, string)> Healthy(string dns = DnsHealthy,
        string firewall = FirewallAllow, string route = RouteDefault, string proxy = ProxyOff,
        string hosts = HostsClean, bool internet = true)
    {
        NetworkDoctorService.HostsReadOverride = () => (0, hosts, "");
        return (file, args) =>
        {
            var cmd = file + " " + string.Join(" ", args);
            if (cmd.StartsWith("netsh interface ipv4 show dnsservers")) return (0, dns, "");
            if (cmd.StartsWith("netsh advfirewall show allprofiles state")) return (0, firewall, "");
            if (cmd.StartsWith("netsh interface ipv4 show route")) return (0, route, "");
            if (cmd.StartsWith("reg query")) return (0, proxy, "");
            if (cmd.StartsWith("ping")) return internet ? (0, "Reply from 1.1.1.1: bytes=32 time=55ms TTL=55", "") : (1, "Request timed out.", "");
            return (0, "", "");
        };
    }

    // ---------------- تشخیص ----------------

    [Fact]
    public void Diagnose_HealthyNetwork_HasNoFindings()
    {
        Assert.Empty(NetworkDoctorService.DiagnoseCore(Healthy()));
    }

    [Fact]
    public void Diagnose_HijackedDns_IsReported()
    {
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(dns: DnsHijacked));
        var dns = Assert.Single(findings);
        Assert.Equal("dns.Wi-Fi", dns.Id);
        Assert.True(dns.Fixable);
        Assert.Contains("127.0.0.1", dns.Detail);
    }

    [Fact]
    public void Diagnose_EmptyDns_IsReported()
    {
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(dns: DnsEmpty));
        Assert.Contains(findings, f => f.Id == "dns.Ethernet");
    }

    [Fact]
    public void Diagnose_LoopbackAdapter_IsNeverReported()
    {
        // Loopback هیچ‌وقت DNS ندارد و این طبیعی است.
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(dns: DnsHealthy));
        Assert.DoesNotContain(findings, f => f.Id.Contains("Loopback", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Diagnose_SystemProxyAndPac_AreReported()
    {
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(proxy: ProxyOn));
        Assert.Contains(findings, f => f.Id == "proxy.enabled");
        Assert.Contains(findings, f => f.Id == "proxy.pac");
    }

    [Fact]
    public void Diagnose_KillSwitch_IsReported()
    {
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(firewall: FirewallBlocked));
        var ks = Assert.Single(findings);
        Assert.Equal("firewall.killswitch", ks.Id);
        Assert.Contains("Domain", ks.Detail);
        Assert.Contains("Public", ks.Detail);
    }

    [Fact]
    public void Diagnose_MissingDefaultRoute_IsReported()
    {
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(route: RouteNoDefault));
        Assert.Contains(findings, f => f.Id == "route.default");
    }

    [Fact]
    public void Diagnose_HostsHijack_IsReported()
    {
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(hosts: HostsHijacked));
        var h = Assert.Single(findings);
        Assert.Equal("hosts.hijack", h.Id);
        Assert.Contains("www.microsoft.com", h.Detail);
    }

    [Fact]
    public void Diagnose_HostsLineWithSeveralNames_ReportsEveryName()
    {
        // یک خط hosts می‌تواند چند نام داشته باشد؛ نام‌های بعدی هم باید دیده شوند
        // (پیش‌تر فقط نام اول بررسی می‌شد).
        const string hosts =
            "127.0.0.1       localhost\r\n" +
            "127.0.0.1       www.microsoft.com update.google.com\r\n";
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(hosts: hosts));
        var h = Assert.Single(findings);
        Assert.Equal("hosts.hijack", h.Id);
        Assert.Contains("www.microsoft.com", h.Detail);
        Assert.Contains("update.google.com", h.Detail);
    }

    /// <summary>
    /// hosts مستقیم از فایل خوانده می‌شود، نه با `cmd /c type`: نه فرایند فرزند
    /// لازم است و نه الگوی «پوستهٔ فرمان» که ابزارهای امنیتی روی آن حساس‌اند.
    /// </summary>
    [Fact]
    public void Diagnose_NeverShellsOutForHosts()
    {
        var issued = new List<string>();
        var previous = NetworkDoctorService.HostsReadOverride;
        NetworkDoctorService.HostsReadOverride = () => (0, HostsHijacked, "");
        try
        {
            var findings = NetworkDoctorService.DiagnoseCore((file, args) =>
            {
                issued.Add(file + " " + string.Join(" ", args));
                return (0, "", "");
            });
            Assert.Contains(findings, f => f.Id == "hosts.hijack");
            Assert.DoesNotContain(issued, c => c.StartsWith("cmd", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(issued, c => c.Contains(" type ", StringComparison.OrdinalIgnoreCase));
        }
        finally { NetworkDoctorService.HostsReadOverride = previous; }
    }

    [Fact]
    public void Diagnose_NoInternet_IsReported()
    {
        var findings = NetworkDoctorService.DiagnoseCore(Healthy(internet: false));
        var down = Assert.Single(findings);
        Assert.Equal("internet.down", down.Id);
        Assert.False(down.Fixable);
    }

    [Theory]
    [InlineData("0.0.0.0", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("169.254.1.2", true)]
    [InlineData("192.168.1.1", false)]
    [InlineData("10.0.0.1", false)]
    [InlineData("1.1.1.1", false)]
    [InlineData("", false)]
    public void IsSuspiciousDns_FlagsOnlyLoopbackAndLinkLocal(string server, bool expected)
    {
        Assert.Equal(expected, NetworkDoctorService.IsSuspiciousDns(server));
    }

    // ---------------- پارس خروجی netsh ----------------

    [Fact]
    public void ParseDnsServers_ReadsAdapterNamesAndServers()
    {
        var parsed = NetworkDoctorService.ParseDnsServers(DnsHealthy);
        Assert.Equal(2, parsed.Count);
        Assert.Equal("Ethernet", parsed[0].Name);
        Assert.Equal(new[] { "192.168.1.1", "1.1.1.1" }, parsed[0].Servers);
        Assert.Equal("Loopback Pseudo-Interface 1", parsed[1].Name);
        Assert.Empty(parsed[1].Servers);
    }

    [Fact]
    public void ParseOutboundBlockedProfiles_ReadsPerProfilePolicy()
    {
        Assert.Empty(NetworkDoctorService.ParseOutboundBlockedProfiles(FirewallAllow));
        Assert.Equal(new[] { "Domain", "Public" }, NetworkDoctorService.ParseOutboundBlockedProfiles(FirewallBlocked));
    }

    [Fact]
    public void HasDefaultRoute_DetectsGatewayRow()
    {
        Assert.True(NetworkDoctorService.HasDefaultRoute(RouteDefault));
        Assert.False(NetworkDoctorService.HasDefaultRoute(RouteNoDefault));
    }

    // ---------------- ترمیم ----------------

    [Fact]
    public void RepairAll_RunsEveryStepAndReportsEach()
    {
        var issued = new List<string>();
        var previous = NetworkDoctorService.HostsResetOverride;
        NetworkDoctorService.HostsResetOverride = () => (0, "", "");
        try
        {
        var results = NetworkDoctorService.RepairCore((file, args) =>
        {
            var cmd = file + " " + string.Join(" ", args);
            issued.Add(cmd);
            if (cmd.StartsWith("netsh interface ipv4 show dnsservers")) return (0, DnsHealthy, "");
            if (cmd.StartsWith("netsh interface ipv4 show route")) return (0, RouteDefault, "");
            return (0, "", "");
        });

        Assert.All(results, r => Assert.True(r.Success));
        Assert.Contains(results, r => r.Id == "dns.reset.Ethernet");
        Assert.Contains(results, r => r.Id == "proxy.reset");
        Assert.Contains(results, r => r.Id == "firewall.outbound");
        Assert.Contains(results, r => r.Id == "winsock.reset");
        Assert.Contains(results, r => r.Id == "hosts.reset");
        Assert.Contains(results, r => r.Id == "dns.flush");
        Assert.Contains(issued, c => c.Contains("set dnsservers Ethernet source=dhcp"));
        Assert.Contains(issued, c => c.Contains("advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"));
        Assert.Contains(issued, c => c.Contains("winsock reset"));
        Assert.Contains(issued, c => c.Contains("int ip reset"));
        Assert.Contains(issued, c => c.Contains("flushdns"));
        }
        finally { NetworkDoctorService.HostsResetOverride = previous; }
    }

    /// <summary>
    /// «بازگرداندن hosts» دیگر PowerShell اجرا نمی‌کند و فایل را مستقیم می‌نویسد؛
    /// این تست با قلاب HostsResetOverride جلوی نوشتن روی فایل hosts واقعی را می‌گیرد.
    /// </summary>
    [Fact]
    public void RepairAll_ResetsHostsWithoutSpawningPowerShell()
    {
        var issued = new List<string>();
        var previous = NetworkDoctorService.HostsResetOverride;
        NetworkDoctorService.HostsResetOverride = () => (0, "", "");
        try
        {
            var results = NetworkDoctorService.RepairCore((file, args) =>
            {
                var cmd = file + " " + string.Join(" ", args);
                issued.Add(cmd);
                if (cmd.StartsWith("netsh interface ipv4 show dnsservers")) return (0, DnsHealthy, "");
                if (cmd.StartsWith("netsh interface ipv4 show route")) return (0, RouteDefault, "");
                return (0, "", "");
            });

            Assert.Contains(results, r => r.Id == "hosts.reset" && r.Success);
            Assert.DoesNotContain(issued, c => c.Contains("powershell", StringComparison.OrdinalIgnoreCase));
        }
        finally { NetworkDoctorService.HostsResetOverride = previous; }
    }

    [Fact]
    public void RepairAll_MissingDefaultRoute_TriggersDhcpRenew()
    {
        var issued = new List<string>();
        var previous = NetworkDoctorService.HostsResetOverride;
        NetworkDoctorService.HostsResetOverride = () => (0, "", "");
        try
        {
            var results = NetworkDoctorService.RepairCore((file, args) =>
            {
                var cmd = file + " " + string.Join(" ", args);
                issued.Add(cmd);
                if (cmd.StartsWith("netsh interface ipv4 show dnsservers")) return (0, DnsHealthy, "");
                if (cmd.StartsWith("netsh interface ipv4 show route")) return (0, RouteNoDefault, "");
                return (0, "", "");
            });

            Assert.Contains(issued, c => c.Contains("ipconfig /renew"));
            Assert.Contains(results, r => r.Id == "route.default" && r.Success);
        }
        finally { NetworkDoctorService.HostsResetOverride = previous; }
    }

    [Fact]
    public void RepairAll_OneFailingStep_DoesNotStopOthers()
    {
        var n = 0;
        var previous = NetworkDoctorService.HostsResetOverride;
        NetworkDoctorService.HostsResetOverride = () => (0, "", "");
        try
        {
            var results = NetworkDoctorService.RepairCore((file, args) =>
            {
                var cmd = file + " " + string.Join(" ", args);
                if (cmd.StartsWith("netsh interface ipv4 show dnsservers")) return (0, DnsHealthy, "");
                if (cmd.StartsWith("netsh interface ipv4 show route")) return (0, RouteDefault, "");
                n++;
                return n == 2 ? (-1, "", "denied") : (0, "", "");
            });

            Assert.Contains(results, r => !r.Success);
            Assert.Contains(results, r => r.Id == "dns.flush" && r.Success);
        }
        finally { NetworkDoctorService.HostsResetOverride = previous; }
    }
}
