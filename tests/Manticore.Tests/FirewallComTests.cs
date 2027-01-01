using Manticore.Firewall;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// مسیر COM فایروال: ثابت‌های NET_FW_* باید همان مقادیر رسمی مایکروسافت باشند،
/// چون اشتباه در آن‌ها یعنی «قاعده ساخته شد ولی بی‌اثر است» (مثلاً جهت برعکس یا
/// اکشن Allow به‌جای Block). این تست بدون ویندوز هم اجرا می‌شود.
/// </summary>
[Collection("SmartFirewall")]
public class FirewallComTests : IDisposable
{
    private readonly bool? _prevWindows;
    private readonly bool? _prevCom;

    public FirewallComTests()
    {
        _prevWindows = SmartFirewall.ForceWindowsForTests;
        _prevCom = SmartFirewall.ComEnabledForTests;
    }

    public void Dispose()
    {
        SmartFirewall.ForceWindowsForTests = _prevWindows;
        SmartFirewall.ComEnabledForTests = _prevCom;
    }

    [Fact]
    public void NetFwConstants_MatchTheWindowsSdkValues()
    {
        // netfw.h: NET_FW_PROFILE2_DOMAIN=1, PRIVATE=2, PUBLIC=4
        Assert.Equal(1, WindowsFirewallCom.ProfileDomain);
        Assert.Equal(2, WindowsFirewallCom.ProfilePrivate);
        Assert.Equal(4, WindowsFirewallCom.ProfilePublic);
        Assert.Equal(7, WindowsFirewallCom.ProfileAll);
        // NET_FW_RULE_DIRECTION_IN=1, OUT=2
        Assert.Equal(1, WindowsFirewallCom.DirectionIn);
        Assert.Equal(2, WindowsFirewallCom.DirectionOut);
        // NET_FW_ACTION_BLOCK=0, ALLOW=1
        Assert.Equal(0, WindowsFirewallCom.ActionBlock);
        Assert.Equal(1, WindowsFirewallCom.ActionAllow);
        // NET_FW_IP_PROTOCOL_TCP=6, UDP=17, ANY=256
        Assert.Equal(6, WindowsFirewallCom.ProtocolTcp);
        Assert.Equal(17, WindowsFirewallCom.ProtocolUdp);
        Assert.Equal(256, WindowsFirewallCom.ProtocolAny);
    }

    [Fact]
    public void ComIsUnavailableOffWindows_AndMethodsFallBackQuietly()
    {
        SmartFirewall.ForceWindowsForTests = false;
        Assert.Null(WindowsFirewallCom.ReadProfiles());
        Assert.Null(WindowsFirewallCom.SetEnabled(true));
        Assert.Null(WindowsFirewallCom.ListRules());
        Assert.Null(WindowsFirewallCom.RemoveRulesByName("Manticore - Block x"));
        Assert.Null(WindowsFirewallCom.AddRule("x", WindowsFirewallCom.DirectionIn,
            WindowsFirewallCom.ActionBlock, null, null, null, WindowsFirewallCom.ProtocolAny, null));
    }

    [Fact]
    public void GetStatus_WithComDisabled_StillReportsSupportedOnWindows()
    {
        // وقتی COM خاموش است مسیر PowerShell پشتیبان باید برگردد، نه «پشتیبانی‌نشده».
        SmartFirewall.ForceWindowsForTests = true;
        SmartFirewall.ComEnabledForTests = false;
        SmartFirewall.PowerShellRunner = (_, _, _) => new SmartFirewall.PowerShellResult(0,
            """{"Profiles":[{"Profile":"Domain","Enabled":true,"Inbound":"Block","Outbound":"Allow"}],"Rules":[]}""", "");
        try
        {
            var status = new SmartFirewall().GetStatus();
            Assert.True(status.Supported);
            Assert.Single(status.Profiles);
            Assert.True(status.Profiles[0].Enabled);
        }
        finally { SmartFirewall.PowerShellRunner = null; }
    }
}
