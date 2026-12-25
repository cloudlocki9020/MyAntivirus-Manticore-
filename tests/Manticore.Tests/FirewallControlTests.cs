using Manticore.Firewall;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// فایروال باید «واقعاً» کنترل کند: هر عمل باید کد خروج PowerShell را بررسی کند و
/// نتیجه‌ی درست را برگرداند. این تست‌ها بدون ویندوز، با جایگزین‌کردن اجراکننده‌ی
/// PowerShell، مسیر موفق/ناموفق/نیازمند دسترسی مدیر را بررسی می‌کنند.
/// </summary>
[Collection("SmartFirewall")]
public class FirewallControlTests : IDisposable
{
    private static readonly object Gate = new();
    private readonly Func<string, bool, bool, SmartFirewall.PowerShellResult?>? _previous;

    public FirewallControlTests()
    {
        lock (Gate)
        {
            _previous = SmartFirewall.PowerShellRunner;
            SmartFirewall.ForceWindowsForTests = true;
        }
    }

    public void Dispose()
    {
        lock (Gate)
        {
            SmartFirewall.PowerShellRunner = _previous;
            SmartFirewall.ForceWindowsForTests = null;
        }
    }

    [Fact]
    public void SetEnabled_ReturnsTrueOnlyOnSuccessfulExitCode()
    {
        var seen = new List<string>();
        SmartFirewall.PowerShellRunner = (script, elevation, _) =>
        {
            seen.Add(script);
            if (script.Contains("Get-NetFirewallProfile"))
                return new SmartFirewall.PowerShellResult(0, EnabledProfilesJson(true), "");
            return new SmartFirewall.PowerShellResult(elevation ? 0 : 5, "", "");
        };
        var fw = new SmartFirewall();
        Assert.True(fw.SetEnabled(true));
        Assert.Contains(seen, s => s.Contains("Set-NetFirewallProfile") && s.Contains("$true"));
        Assert.True(seen.All(s => !s.Contains("$false")));
    }

    /// <summary>
    /// PowerShell می‌تواند «موفق» برگردد ولی سیاست گروهی پروفایل را عوض نکند؛
    /// SetEnabled حالا وضعیت واقعی را دوباره می‌خواند و باید false بدهد.
    /// </summary>
    [Fact]
    public void SetEnabled_ReturnsFalseWhenPolicyKeepsProfilesDisabled()
    {
        SmartFirewall.PowerShellRunner = (script, _, _) => script.Contains("Get-NetFirewallProfile")
            ? new SmartFirewall.PowerShellResult(0, EnabledProfilesJson(false), "")
            : new SmartFirewall.PowerShellResult(0, "", "");
        Assert.False(new SmartFirewall().SetEnabled(true));
    }

    private static string EnabledProfilesJson(bool enabled) => enabled
        ? """{"Profiles":[{"Profile":"Domain","Enabled":true,"Inbound":"Block","Outbound":"Allow"},{"Profile":"Private","Enabled":true,"Inbound":"Block","Outbound":"Allow"},{"Profile":"Public","Enabled":true,"Inbound":"Block","Outbound":"Allow"}],"Rules":[]}"""
        : """{"Profiles":[{"Profile":"Domain","Enabled":false,"Inbound":"Block","Outbound":"Allow"},{"Profile":"Public","Enabled":false,"Inbound":"Block","Outbound":"Allow"}],"Rules":[]}""";

    [Fact]
    public void SetEnabled_ReportsFailureWhenPowerShellFails()
    {
        SmartFirewall.PowerShellRunner = (_, _, _) => new SmartFirewall.PowerShellResult(1, "", "Access denied");
        var fw = new SmartFirewall();
        Assert.False(fw.SetEnabled(true));
        Assert.False(fw.SetEnabled(false));
    }

    [Fact]
    public void SetEnabled_ReturnsFalseWhenRunnerThrows()
    {
        SmartFirewall.PowerShellRunner = (_, _, _) => throw new System.ComponentModel.Win32Exception("no powershell");
        Assert.False(new SmartFirewall().SetEnabled(true));
    }

    [Fact]
    public void GetStatus_ParsesProfilesAndRules()
    {
        const string json = """
            {"Profiles":[{"Profile":"Domain","Enabled":true,"Inbound":"Block","Outbound":"Allow"},
                         {"Profile":"Public","Enabled":false,"Inbound":"Block","Outbound":"Block"}],
             "Rules":["Manticore - Block cmd.exe","Manticore - Block cmd.exe (Out)"]}
            """;
        SmartFirewall.PowerShellRunner = (script, _, _) => script.Contains("Get-NetFirewallProfile")
            ? new SmartFirewall.PowerShellResult(0, json, "")
            : new SmartFirewall.PowerShellResult(0, "", "");
        var status = new SmartFirewall().GetStatus();
        Assert.True(status.Supported);
        Assert.Equal(2, status.Profiles.Count);
        Assert.False(status.Profiles[1].Enabled);
        Assert.Equal("Block", status.Profiles[0].InboundPolicy);
        Assert.Equal(2, status.Rules.Count);
    }

    [Fact]
    public void BlockApplication_BuildsRuleForResolvedPathAndUnblockRemovesIt()
    {
        var scripts = new List<string>();
        SmartFirewall.PowerShellRunner = (script, _, _) => { scripts.Add(script); return new SmartFirewall.PowerShellResult(0, "", ""); };
        var exe = Path.Combine(Path.GetTempPath(), "manticore-fw-" + Guid.NewGuid().ToString("N") + ".exe");
        File.WriteAllBytes(exe, new byte[] { 0x4D, 0x5A });
        try
        {
            var fw = new SmartFirewall();
            Assert.True(fw.BlockApplication(exe));
            Assert.Contains(scripts, s => s.Contains("New-NetFirewallRule") && s.Contains("Block"));
            Assert.True(fw.UnblockApplication(exe));
            Assert.Contains(scripts, s => s.Contains("Remove-NetFirewallRule"));
        }
        finally { try { File.Delete(exe); } catch (IOException) { } }
    }

    [Fact]
    public void BlockApplication_FailsWhenPowerShellRejectsRule()
    {
        SmartFirewall.PowerShellRunner = (_, _, _) => new SmartFirewall.PowerShellResult(1, "", "denied");
        var exe = Path.Combine(Path.GetTempPath(), "manticore-fw-" + Guid.NewGuid().ToString("N") + ".exe");
        File.WriteAllBytes(exe, new byte[] { 0x4D, 0x5A });
        try { Assert.False(new SmartFirewall().BlockApplication(exe)); }
        finally { try { File.Delete(exe); } catch (IOException) { } }
    }

    [Fact]
    public void AddAddressBlock_ValidatesInputAndAppliesRule()
    {
        var scripts = new List<string>();
        SmartFirewall.PowerShellRunner = (script, _, _) => { scripts.Add(script); return new SmartFirewall.PowerShellResult(0, "", ""); };
        var fw = new SmartFirewall();
        Assert.True(fw.AddAddressBlock("203.0.113.7"));
        Assert.Contains(scripts, s => s.Contains("203.0.113.7") && s.Contains("Block"));
        Assert.False(fw.AddAddressBlock("not-an-ip"));
        Assert.False(fw.AddAddressBlock("203.0.113.7; Remove-Item C:\\"));
    }

    [Fact]
    public void ApplySecureDefaults_ReturnsFalseWhenHardeningFails()
    {
        SmartFirewall.PowerShellRunner = (_, _, _) => new SmartFirewall.PowerShellResult(1, "", "failed");
        Assert.False(new SmartFirewall().ApplySecureDefaults());
    }
}
