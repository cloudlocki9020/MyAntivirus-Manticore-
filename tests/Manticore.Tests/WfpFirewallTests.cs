using System.Diagnostics;
using Manticore.Firewall.Wfp;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های Wfp: ساخت قاعده‌های WFP بدون تخصیص‌های تکراری، تجزیهٔ CIDR
/// بدون نرمال‌سازی دوگانه، و مدیریت درست تراکنش/خطا در TryInstallRules.
/// </summary>
public class WfpFirewallTests
{
    private readonly ITestOutputHelper _output;
    public WfpFirewallTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void NormalizeAddressOrCidr_MasksHostBits()
    {
        Assert.Equal("10.1.2.0/24", WfpRuleBuilder.NormalizeAddressOrCidr("10.1.2.77/24"));
        Assert.Equal("192.168.0.0/16", WfpRuleBuilder.NormalizeAddressOrCidr("192.168.5.9/16"));
        Assert.Equal("10.0.0.0/8", WfpRuleBuilder.NormalizeAddressOrCidr("10.255.255.255/8"));
        Assert.Equal("0.0.0.0/0", WfpRuleBuilder.NormalizeAddressOrCidr("1.2.3.4/0"));
        Assert.Equal("255.255.255.255/32", WfpRuleBuilder.NormalizeAddressOrCidr("255.255.255.255/32"));
        Assert.Equal("2001:db8::/32", WfpRuleBuilder.NormalizeAddressOrCidr("2001:db8:1234::1/32"));
        Assert.Equal("1.2.3.4", WfpRuleBuilder.NormalizeAddressOrCidr("1.2.3.4"));
        Assert.Equal("2001:db8::1", WfpRuleBuilder.NormalizeAddressOrCidr("2001:0db8::1"));
    }

    [Fact]
    public void NormalizeAddressOrCidr_RejectsBadInput()
    {
        Assert.Throws<ArgumentException>(() => WfpRuleBuilder.NormalizeAddressOrCidr(""));
        Assert.Throws<ArgumentException>(() => WfpRuleBuilder.NormalizeAddressOrCidr("not-an-ip"));
        Assert.Throws<ArgumentException>(() => WfpRuleBuilder.NormalizeAddressOrCidr("10.0.0.1/x"));
        Assert.Throws<ArgumentOutOfRangeException>(() => WfpRuleBuilder.NormalizeAddressOrCidr("10.0.0.1/33"));
        Assert.Throws<ArgumentOutOfRangeException>(() => WfpRuleBuilder.NormalizeAddressOrCidr("2001:db8::1/129"));
    }

    [Fact]
    public void ParseBaseAddress_AcceptsCidrAndRejectsInvalid()
    {
        Assert.Equal("10.1.2.77", WfpRuleBuilder.ParseBaseAddress("10.1.2.77/24")!.ToString());
        Assert.Equal("2001:db8::1", WfpRuleBuilder.ParseBaseAddress("2001:db8::1/64")!.ToString());
        Assert.Null(WfpRuleBuilder.ParseBaseAddress("10.0.0.1/33"));
        Assert.Null(WfpRuleBuilder.ParseBaseAddress("10.0.0.1/x"));
        Assert.Null(WfpRuleBuilder.ParseBaseAddress(""));
        Assert.Null(WfpRuleBuilder.ParseBaseAddress("garbage"));
    }

    [Fact]
    public void BlockApplication_RejectsControlCharacters()
    {
        Assert.Throws<ArgumentException>(() => WfpRuleBuilder.BlockApplication("C:\\a\r\nb.exe"));
        Assert.Throws<ArgumentException>(() => WfpRuleBuilder.BlockApplication("C:\\a\0b.exe"));
        Assert.Throws<ArgumentException>(() => WfpRuleBuilder.BlockApplication("   "));
        var rule = WfpRuleBuilder.BlockApplication("  C:\\Tools\\miner.exe  ");
        Assert.Equal(@"C:\Tools\miner.exe", rule.Value);
        Assert.Equal("Manticore Block App miner.exe", rule.Name);
    }

    [Fact]
    public void BlockApplication_ExtractsFileNameFromBothSeparators()
    {
        // روی لینوکس Path.GetFileName فقط '/' را جداکننده می‌داند و مسیر ویندوزی را کامل برمی‌گرداند.
        Assert.Equal("Manticore Block App miner.exe", WfpRuleBuilder.BlockApplication(@"C:\Tools\miner.exe").Name);
        Assert.Equal("Manticore Block App miner.exe", WfpRuleBuilder.BlockApplication("C:/Tools/miner.exe").Name);
        Assert.Equal("Manticore Block App miner.exe", WfpRuleBuilder.BlockApplication(@"/usr/local/bin/miner.exe").Name);
        Assert.Equal("Manticore Block App miner.exe", WfpRuleBuilder.BlockApplication("miner.exe").Name);
    }

    [Fact]
    public void NormalizeAddressOrCidr_ManyCalls_IsFast()
    {
        var inputs = new[] { "10.1.2.77/24", "192.168.5.9/16", "1.2.3.4", "2001:db8:1234::1/32", "172.16.9.200/12" };
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 4000; i++)
            foreach (var input in inputs)
                WfpRuleBuilder.NormalizeAddressOrCidr(input);
        sw.Stop();
        _output.WriteLine($"20000 normalizations: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 4000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ParseBaseAddress_ManyCalls_IsFast()
    {
        var sw = Stopwatch.StartNew();
        var hits = 0;
        for (var i = 0; i < 20000; i++)
            if (WfpRuleBuilder.ParseBaseAddress("10.1.2.77/24") is not null) hits++;
        sw.Stop();
        _output.WriteLine($"20000 ParseBaseAddress: {sw.ElapsedMilliseconds} ms (hits={hits})");
        Assert.Equal(20_000, hits);
        Assert.True(sw.ElapsedMilliseconds < 4000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void TryInstallRules_EmptyList_FailsWithMessage()
    {
        using var fw = new WfpFirewall();
        Assert.False(fw.TryInstallRules(Array.Empty<WfpRule>(), out var error));
        Assert.Contains("No WFP rules", error);
        Assert.False(fw.TryInstallRules(null!, out var nullError));
        Assert.Contains("No WFP rules", nullError);
    }

    [Fact]
    public void TryRemoveSublayer_WhenClosed_Fails()
    {
        using var fw = new WfpFirewall();
        Assert.False(fw.IsOpen);
        Assert.False(fw.TryRemoveSublayer(out var error));
        Assert.Contains("not open", error);
    }

    [Fact]
    public void Dispose_IsIdempotent()
    {
        var fw = new WfpFirewall();
        fw.Dispose();
        fw.Dispose();
        Assert.False(fw.IsOpen);
        var opened = fw.TryOpen(out var error);
        Assert.False(opened);
        if (!OperatingSystem.IsWindows()) Assert.Contains("only available on Windows", error);
        Assert.False(fw.TryInstallRules(new[] { WfpRuleBuilder.BlockRemoteAddress("10.0.0.1") }, out var installError));
        Assert.Contains("disposed", installError);
    }
}
