using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.Settings;
using Manticore.Core.Signatures;
using Manticore.Firewall;
using Manticore.Realtime;
using Manticore.Realtime.Etw;
using Manticore.Update;
using IOPath = System.IO.Path;
using Manticore.Core.Diagnostics;

namespace Manticore.App;

public partial class MainWindow
{
    // ---------------- firewall ----------------

    private async Task RefreshFirewallAsync()
    {
        FirewallStatusText.Text = Loc.T("در حال بررسی وضعیت فایروال…", "Checking firewall status…");
        try
        {
            var status = await Task.Run(() => _firewall.GetStatus());
            _firewallSupported = status.Supported;
            if (!status.Supported)
            {
                _firewallOn = null;
                FirewallStatusText.Text = Loc.T("مدیریت فایروال ویندوز در این سیستم در دسترس نیست.", "Windows Firewall management is not available on this system.");
            }
            else if (status.Profiles.Count == 0)
            {
                _firewallOn = null;
                FirewallStatusText.Text = Loc.T("وضعیت پروفایل‌های فایروال خوانده نشد.", "Could not read firewall profile status.");
            }
            else
            {
                _firewallOn = status.Profiles.All(p => p.Enabled);
                FirewallStatusText.Text = _firewallOn == true
                    ? Loc.T($"فایروال روشن است — {Fa(status.Profiles.Count)} پروفایل فعال، {Fa(status.Rules.Count)} قاعده.",
                        $"Firewall is on — {Fa(status.Profiles.Count)} active {Loc.Plural(status.Profiles.Count, "profile", "profiles")}, {Fa(status.Rules.Count)} {Loc.Plural(status.Rules.Count, "rule", "rules")}.")
                    : Loc.T("فایروال در برخی پروفایل‌ها خاموش است.", "Firewall is off in some profiles.");

                if (status.Supported && status.Profiles.Any(p => !p.Enabled) && !_autoFirewallAttempted)
                {
                    _autoFirewallAttempted = true;
                    var enabled = await Task.Run(() => _firewall.SetEnabled(true));
                    if (enabled)
                    {
                        AddActivity("info", Loc.T("فایروال به‌صورت خودکار روشن شد", "Firewall enabled automatically"));
                        var refreshed = await Task.Run(() => _firewall.GetStatus());
                        if (refreshed.Supported && refreshed.Profiles.Count > 0) status = refreshed;
                        _firewallOn = status.Profiles.All(p => p.Enabled);
                        FirewallStatusText.Text = _firewallOn == true
                            ? Loc.T($"فایروال روشن است — {Fa(status.Profiles.Count)} پروفایل فعال، {Fa(status.Rules.Count)} قاعده.",
                                $"Firewall is on — {Fa(status.Profiles.Count)} active {Loc.Plural(status.Profiles.Count, "profile", "profiles")}, {Fa(status.Rules.Count)} {Loc.Plural(status.Rules.Count, "rule", "rules")}.")
                            : Loc.T("فایروال در برخی پروفایل‌ها خاموش است؛ برای روشن کردن به دسترسی مدیر نیاز است.",
                                "Firewall is off in some profiles; administrator rights are required to enable it.");
                    }
                    else
                    {
                        AddActivity("warn", Loc.T("روشن کردن خودکار فایروال ناموفق بود؛ به دسترسی مدیر نیاز است.",
                            "Automatic firewall enable failed; administrator rights are required."));
                    }
                }
            }

            FirewallProfiles.Children.Clear();
            foreach (var p in status.Profiles)
            {
                var card = new Border
                {
                    Background = B("#10151D"),
                    BorderBrush = B("#1C2532"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(12),
                    Padding = new Thickness(14, 10, 14, 10),
                    Margin = new Thickness(0, 0, 0, 8)
                };
                var grid = new Grid();
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var info = new StackPanel();
                info.Children.Add(new TextBlock { Text = ProfileFa(p.Profile), FontSize = 12.5, FontWeight = FontWeights.SemiBold });
                info.Children.Add(new TextBlock
                {
                    Text = Loc.T($"ورودی: {PolicyFa(p.InboundPolicy)} · خروجی: {PolicyFa(p.OutboundPolicy)}",
                        $"Inbound: {PolicyFa(p.InboundPolicy)} · Outbound: {PolicyFa(p.OutboundPolicy)}"),
                    FontSize = 10.5,
                    Foreground = B("#8D99AB"),
                    Margin = new Thickness(0, 3, 0, 0)
                });
                var state = new Border
                {
                    CornerRadius = new CornerRadius(9),
                    Background = B(p.Enabled ? "#16281F" : "#2A1D14"),
                    Padding = new Thickness(10, 3, 10, 3),
                    VerticalAlignment = VerticalAlignment.Center
                };
                state.Child = new TextBlock
                {
                    Text = p.Enabled ? Loc.T("روشن", "On") : Loc.T("خاموش", "Off"),
                    FontSize = 10.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = B(p.Enabled ? "#3DDC97" : "#F5A623")
                };
                Grid.SetColumn(state, 1);
                grid.Children.Add(info);
                grid.Children.Add(state);
                card.Child = grid;
                FirewallProfiles.Children.Add(card);
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or IOException or UnauthorizedAccessException or System.Text.Json.JsonException
            or TimeoutException)
        {
            _firewallOn = null;
            AppLog.Swallow("MainWindow.Firewall.Refresh", ex);
            FirewallStatusText.Text = Loc.T($"خطا در خواندن وضعیت فایروال: {ex.Message}", $"Failed to read firewall status: {ex.Message}");
        }
        RefreshDashboard();
    }

    private void BtnFirewallRefresh_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnFirewallRefresh_Click), () => RefreshFirewallAsync());

    private void BtnFirewallOn_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnFirewallOn_Click), () =>
            FirewallActionAsync(Loc.T("روشن کردن فایروال", "Turn on firewall"), () => _firewall.SetEnabled(true)));

    private void BtnFirewallOff_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnFirewallOff_Click), () =>
            FirewallActionAsync(Loc.T("خاموش کردن فایروال", "Turn off firewall"), () => _firewall.SetEnabled(false)));

    private void BtnFirewallSecure_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnFirewallSecure_Click), () =>
            FirewallActionAsync(Loc.T("اعمال تنظیمات امن", "Apply secure settings"), () => _firewall.ApplySecureDefaults()));

    private void BtnFirewallBlockApp_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnFirewallBlockApp_Click), async () =>
    {
        var dialog = new OpenFileDialog
        {
            Filter = Loc.T("برنامه‌های اجرایی (*.exe)|*.exe", "Programs (*.exe)|*.exe"),
            Title = Loc.T("انتخاب برنامه برای مسدودسازی", "Choose an application to block")
        };
        if (dialog.ShowDialog() != true) return;
        var path = dialog.FileName;
        var name = IOPath.GetFileName(path);
        await FirewallActionAsync(Loc.T($"مسدود کردن {name}", $"Block {name}"), () => _firewall.BlockApplication(path));
    });

    private void BtnFirewallUnblockApp_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnFirewallUnblockApp_Click), async () =>
    {
        var dialog = new OpenFileDialog
        {
            Filter = Loc.T("برنامه‌های اجرایی (*.exe)|*.exe", "Programs (*.exe)|*.exe"),
            Title = Loc.T("انتخاب برنامه برای رفع مسدودی", "Choose an application to unblock")
        };
        if (dialog.ShowDialog() != true) return;
        var path = dialog.FileName;
        var name = IOPath.GetFileName(path);
        await FirewallActionAsync(Loc.T($"رفع مسدودی {name}", $"Unblock {name}"), () => _firewall.UnblockApplication(path));
    });

    private async Task FirewallActionAsync(string label, Func<bool> action)
    {
        BtnFirewallOn.IsEnabled = BtnFirewallOff.IsEnabled = BtnFirewallSecure.IsEnabled = BtnFirewallBlockApp.IsEnabled = BtnFirewallUnblockApp.IsEnabled = false;
        FirewallResultText.Text = Loc.T($"{label} در حال اجرا…", $"{label} running…");
        try
        {
            bool ok = await Task.Run(action);
            FirewallResultText.Text = ok
                ? Loc.T($"{label}: انجام شد.", $"{label}: done.")
                : Loc.T($"{label}: ناموفق بود — احتمالاً به دسترسی مدیر نیاز دارد.", $"{label}: failed — administrator rights may be required.");
            AddActivity(ok ? "ok" : "warn", Loc.T($"{label}: {(ok ? "انجام شد" : "ناموفق")}", $"{label}: {(ok ? "done" : "failed")}"));
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or IOException or UnauthorizedAccessException or TimeoutException)
        {
            AppLog.Swallow("MainWindow.Firewall.Action", ex, label);
            FirewallResultText.Text = Loc.T($"{label}: خطا — {ex.Message}", $"{label}: error — {ex.Message}");
            AddActivity("bad", Loc.T($"{label}: خطا — {ex.Message}", $"{label}: error — {ex.Message}"));
        }
        finally
        {
            BtnFirewallOn.IsEnabled = BtnFirewallOff.IsEnabled = BtnFirewallSecure.IsEnabled = BtnFirewallBlockApp.IsEnabled = BtnFirewallUnblockApp.IsEnabled = true;
        }
        await RefreshFirewallAsync();
    }

    private static string ProfileFa(string profile) => profile.ToLowerInvariant() switch
    {
        "domainprofile" => Loc.T("پروفایل دامنه", "Domain profile"),
        "privateprofile" => Loc.T("پروفایل شبکه خصوصی", "Private network profile"),
        "publicprofile" => Loc.T("پروفایل شبکه عمومی", "Public network profile"),
        _ => profile
    };

    private static string PolicyFa(string policy) => policy.ToLowerInvariant() switch
    {
        "blockinbound" or "blockinboundalways" => Loc.T("مسدود", "Block"),
        "allowinbound" => Loc.T("مجاز", "Allow"),
        "allowoutbound" => Loc.T("مجاز", "Allow"),
        "blockoutbound" => Loc.T("مسدود", "Block"),
        _ => string.IsNullOrWhiteSpace(policy) ? Loc.T("نامشخص", "Unknown") : policy
    };
}
