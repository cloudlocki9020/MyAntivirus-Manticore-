using System.Windows;
using Manticore.Firewall;

namespace Manticore.App;

public partial class MainWindow : Window
{
    private readonly SmartFirewall _firewall = new();

    private void BtnFirewallStatus(object sender, RoutedEventArgs e)
    {
        var st = _firewall.GetStatus();
        FirewallStatus.Text = st.Supported
            ? string.Join("\n", st.Profiles.Select(p => $"{p.Profile}: {(p.Enabled ? "ON" : "OFF")} in={p.InboundPolicy} out={p.OutboundPolicy}"))
            : "Windows Firewall management is only available on Windows.";
    }

    private void BtnFirewallOn(object sender, RoutedEventArgs e) =>
        FirewallStatus.Text = _firewall.SetEnabled(true) ? "Firewall ON (all profiles)." : "Failed (run as admin on Windows).";

    private void BtnFirewallOff(object sender, RoutedEventArgs e) =>
        FirewallStatus.Text = _firewall.SetEnabled(false) ? "Firewall OFF." : "Failed (run as admin on Windows).";

    private void BtnFirewallSecure(object sender, RoutedEventArgs e) =>
        FirewallStatus.Text = _firewall.ApplySecureDefaults()
            ? "Secure defaults applied (block inbound, allow outbound, ON)."
            : "Failed (run as admin on Windows).";
}
