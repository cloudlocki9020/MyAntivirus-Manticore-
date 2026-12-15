using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Manticore.Firewall;

public sealed record FirewallProfileStatus(string Profile, bool Enabled, string InboundPolicy, string OutboundPolicy);

public sealed record FirewallStatus(bool Supported, IReadOnlyList<FirewallProfileStatus> Profiles, IReadOnlyList<string> Rules);

public sealed class SmartFirewall
{
    private static bool IsWindows => RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

    public FirewallStatus GetStatus()
    {
        if (!IsWindows) return new FirewallStatus(false, Array.Empty<FirewallProfileStatus>(), Array.Empty<string>());
        var output = RunNetsh("advfirewall show allprofiles");
        var profiles = new List<FirewallProfileStatus>();
        if (!string.IsNullOrEmpty(output))
        {
            var blocks = Regex.Split(output, @"Profile Settings for ([A-Za-z]+Profile)");
            for (int i = 1; i + 1 < blocks.Length; i += 2)
            {
                var body = blocks[i + 1];
                bool enabled = Regex.IsMatch(body, @"State\s+ON", RegexOptions.IgnoreCase);
                var inbound = Regex.Match(body, @"FirewallPolicy\s+Inbound:\s*(\w+)", RegexOptions.IgnoreCase).Groups[1].Value;
                var outbound = Regex.Match(body, @"Outbound:\s*(\w+)", RegexOptions.IgnoreCase).Groups[1].Value;
                profiles.Add(new FirewallProfileStatus(blocks[i], enabled, inbound, outbound));
            }
        }
        var rules = ListRules().ToList();
        return new FirewallStatus(true, profiles, rules);
    }

    public bool SetEnabled(bool enabled)
    {
        if (!IsWindows) return false;
        return RunNetsh($"advfirewall set allprofiles state {(enabled ? "on" : "off")}") is not null;
    }

    public bool ApplySecureDefaults()
    {
        if (!IsWindows) return false;
        return RunNetsh("advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound") is not null
            && RunNetsh("advfirewall set allprofiles state on") is not null;
    }

    public bool BlockApplication(string exePath)
    {
        if (!IsWindows || !File.Exists(exePath)) return false;
        var full = Path.GetFullPath(exePath);
        var name = $"Manticore - Block {Path.GetFileName(full)}";
        return AddRule(name, "in", "block", full, null, null)
            && AddRule(name + " (Out)", "out", "block", full, null, null);
    }

    public bool AddRule(string name, string dir, string action, string? program, string? ports, string? proto)
    {
        if (!IsWindows) return false;
        if (dir is not ("in" or "out") || action is not ("allow" or "block")) return false;
        var args = $"advfirewall firewall add rule name=\"{Escape(name)}\" dir={dir} action={action}";
        if (program is not null)
        {
            var full = Path.GetFullPath(program);
            if (!File.Exists(full)) return false;
            args += $" program=\"{Escape(full)}\"";
        }
        if (ports is not null) args += $" localport={Escape(ports)}";
        args += proto is not null ? $" protocol={Escape(proto)}" : " protocol=any";
        return RunNetsh(args) is not null;
    }

    public bool RemoveRule(string name) =>
        !IsWindows || RunNetsh($"advfirewall firewall delete rule name=\"{Escape(name)}\"") is not null;

    public IEnumerable<string> ListRules()
    {
        if (!IsWindows) yield break;
        var outp = RunNetsh("advfirewall firewall show rule name=all") ?? string.Empty;
        foreach (var line in outp.Split('\n'))
        {
            var m = Regex.Match(line, @"Rule Name:\s*(.+)");
            if (m.Success) yield return m.Groups[1].Value.Trim();
        }
    }

    private static string Escape(string s) => s.Replace("\"", "").Replace('\0', ' ');

    private static string? RunNetsh(string args)
    {
        try
        {
            var psi = new ProcessStartInfo("netsh", args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p is null) return null;
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(10_000);
            return p.ExitCode == 0 ? output : null;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            return null;
        }
    }
}
