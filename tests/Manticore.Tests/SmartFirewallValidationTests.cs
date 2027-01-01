using System.Diagnostics;
using System.Linq;
using Manticore.Firewall;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های SmartFirewall: اعتبارسنجی بدون Split/برش رشته، EscapePs با
/// مسیر سریع، کش IsElevated، و اعتبارسنجی نام در RemoveRule.
/// </summary>
[Collection("SmartFirewall")]
public class SmartFirewallValidationTests : IDisposable
{
    private readonly ITestOutputHelper _output;
    private readonly Func<string, bool, bool, SmartFirewall.PowerShellResult?>? _previous;
    private readonly bool? _prevWindows;

    public SmartFirewallValidationTests(ITestOutputHelper output)
    {
        _output = output;
        _previous = SmartFirewall.PowerShellRunner;
        _prevWindows = SmartFirewall.ForceWindowsForTests;
        SmartFirewall.ForceWindowsForTests = true;
        SmartFirewall.ComEnabledForTests = false;
    }

    public void Dispose()
    {
        SmartFirewall.PowerShellRunner = _previous;
        SmartFirewall.ForceWindowsForTests = _prevWindows;
        SmartFirewall.ComEnabledForTests = null;
    }

    [Theory]
    [InlineData("203.0.113.7", true)]
    [InlineData("203.0.113.7, 198.51.100.0/24", true)]
    [InlineData(" 10.0.0.1 , ::1 ", true)]
    [InlineData("2001:db8::/129", false)]
    [InlineData("10.0.0.0/33", false)]
    [InlineData("not-an-ip", false)]
    [InlineData("", false)]
    [InlineData("  ", false)]
    [InlineData("1.2.3.4; Remove-Item C:\\", false)]
    [InlineData("1.2.3.4%", false)]
    public void ValidateAddressList_MatchesExpected(string value, bool expected) =>
        Assert.Equal(expected, SmartFirewall.ValidateAddressList(value));

    [Fact]
    public void ValidateAddressList_RejectsTooManyEntries()
    {
        var many = string.Join(",", Enumerable.Repeat("10.0.0.1", 300));
        Assert.False(SmartFirewall.ValidateAddressList(many));
        var ok = string.Join(",", Enumerable.Repeat("10.0.0.1", 256));
        Assert.True(SmartFirewall.ValidateAddressList(ok));
    }

    [Theory]
    [InlineData("443", true)]
    [InlineData("80,443", true)]
    [InlineData("8000-8080", true)]
    [InlineData("1-65535", true)]
    [InlineData("0", false)]
    [InlineData("65536", false)]
    [InlineData("8080-8000", false)]
    [InlineData("80,", false)]
    [InlineData("", false)]
    [InlineData("80; 90", false)]
    public void ValidatePortList_MatchesExpected(string value, bool expected) =>
        Assert.Equal(expected, SmartFirewall.ValidatePortList(value));

    [Fact]
    public void EscapePs_IsAppliedInGeneratedScripts()
    {
        var script = SmartFirewall.BuildBlockScript("it's a rule\nnew line", @"C:\Windows\System32\cmd.exe");
        // تک‌کوت CITATION باید دوتایی شود و خط جدید در نام نمایشی نباشد
        Assert.Contains("it''s a rule new line", script);
        Assert.DoesNotContain("\nnew line", script);
        Assert.Contains(@"C:\Windows\System32\cmd.exe", script);
    }

    [Fact]
    public void BuildAddressBlockScript_EmbedsAddressAndBothDirections()
    {
        var script = SmartFirewall.BuildAddressBlockScript("198.51.100.0/24");
        Assert.Contains("198.51.100.0/24", script);
        Assert.Contains("'Inbound'", script);
        Assert.Contains("'Outbound'", script);
        Assert.Contains("(Out)", script);
        Assert.Throws<ArgumentException>(() => SmartFirewall.BuildAddressBlockScript("bogus"));
    }

    [Fact]
    public void RemoveRule_RejectsUnsafeNames()
    {
        SmartFirewall.PowerShellRunner = (_, _, _) => new SmartFirewall.PowerShellResult(0, "", "");
        var fw = new SmartFirewall();
        Assert.False(fw.RemoveRule(""));
        Assert.False(fw.RemoveRule("a\nb"));
        Assert.False(fw.RemoveRule(new string('x', 201)));
        Assert.True(fw.RemoveRule("Manticore - Block cmd.exe"));
    }

    /// <summary>
    /// SmartFirewall نباید PowerShell را با <c>-EncodedCommand</c> اجرا کند: همان
    /// الگویی است که ScriptDeobfuscator/StaticDeepAnalyzer به‌عنوان «اجرای مخفی
    /// پاورشل» علامت می‌زنند و EDR سازمانی روی آن هشدار می‌دهد. اسکریپت باید از
    /// فایل موقت با <c>-File</c> اجرا شود.
    /// </summary>
    [Fact]
    public void SmartFirewallSource_NeverUsesEncodedCommand()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Manticore.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var source = File.ReadAllText(Path.Combine(dir!.FullName, "src", "Manticore.Firewall", "SmartFirewall.cs"));
        // فقط خطوط کد (کامنت‌ها می‌توانند الگو را توضیح دهند).
        var code = string.Join('\n', source.Split('\n').Where(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal)));
        Assert.DoesNotContain("-EncodedCommand", code, StringComparison.Ordinal);
        Assert.Contains("-File", code, StringComparison.Ordinal);
    }

    [Fact]
    public void ValidateAddressList_IsFast()
    {
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 20_000; i++)
        {
            SmartFirewall.ValidateAddressList("203.0.113.7, 198.51.100.0/24, 10.0.0.1");
            SmartFirewall.ValidatePortList("80,443,8000-8080");
        }
        sw.Stop();
        _output.WriteLine($"20000 validations: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }
}
