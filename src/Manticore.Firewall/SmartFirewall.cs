using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Manticore.Core.Diagnostics;

namespace Manticore.Firewall;

public sealed record FirewallProfileStatus(string Profile, bool Enabled, string InboundPolicy, string OutboundPolicy);

public sealed record FirewallStatus(bool Supported, IReadOnlyList<FirewallProfileStatus> Profiles, IReadOnlyList<string> Rules);

public sealed class SmartFirewall
{
    internal static bool IsWindows => ForceWindowsForTests ?? RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

    /// <summary>
    /// مرز اجرای اسکریپت‌های PowerShell (سیاست‌های فایروال، قواعد مسدودسازی).
    /// فراخوانی‌های واقعی این متد را در تست‌ها جایگزین می‌کنند تا رفتار «تغییرات
    /// واقعاً اعمال شد یا نه» بدون ویندوز هم قابل بررسی باشد.
    /// </summary>
    internal static Func<string, bool, bool, PowerShellResult?>? PowerShellRunner { get; set; }
    /// <summary>تست‌ها می‌توانند «ویندوز بودن» را شبیه‌سازی کنند.</summary>
    internal static bool? ForceWindowsForTests { get; set; }

    /// <summary>
    /// تست‌ها می‌توانند COM را خاموش کنند تا مسیر PowerShell بررسی شود. به‌صورت
    /// پیش‌فرض COM (<c>INetFwPolicy2</c>) اول امتحان می‌شود و اگر در دسترس نبود
    /// یا خطا داد، همان مسیر PowerShell قبلی اجرا می‌شود.
    /// </summary>
    internal static bool? ComEnabledForTests { get; set; }

    private static bool ComEnabled => ComEnabledForTests ?? true;

    public FirewallStatus GetStatus()
    {
        if (!IsWindows) return new FirewallStatus(false, Array.Empty<FirewallProfileStatus>(), Array.Empty<string>());
        // مسیر اول: COM (بدون فرایند فرزند). مسیر دوم: PowerShell (پشتیبان).
        if (ComEnabled)
        {
            var comProfiles = WindowsFirewallCom.ReadProfiles();
            if (comProfiles is { Count: > 0 })
            {
                var comRules = WindowsFirewallCom.ListRules() ?? new List<string>();
                return new FirewallStatus(true, comProfiles, comRules);
            }
        }
        const string script = """
            $ErrorActionPreference = 'Stop'
            $profiles = @(Get-NetFirewallProfile | ForEach-Object {
                [pscustomobject]@{
                    Profile = [string]$_.Name
                    Enabled = [bool]$_.Enabled
                    Inbound = [string]$_.DefaultInboundAction
                    Outbound = [string]$_.DefaultOutboundAction
                }
            })
            $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.DisplayName })
            ConvertTo-Json -InputObject ([pscustomobject]@{ Profiles = $profiles; Rules = $rules }) -Depth 4 -Compress
            """;
        var result = RunPowerShell(script, requireElevation: false, fallbackElevation: true);
        var profiles = new List<FirewallProfileStatus>();
        var rules = new List<string>();
        if (result is { ExitCode: 0, StdOut: var json } && !string.IsNullOrWhiteSpace(json))
        {
            try { ParseStatusJson(json, profiles, rules); }
            catch (JsonException) { }
        }
        return new FirewallStatus(true, profiles, rules);
    }

    private static void ParseStatusJson(string json, List<FirewallProfileStatus> profiles, List<string> rules)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        var root = doc.RootElement;
        if (root.TryGetProperty("Profiles", out var profileElements))
        {
            if (profileElements.ValueKind == JsonValueKind.Array)
                foreach (var element in profileElements.EnumerateArray()) AddProfile(element);
            else if (profileElements.ValueKind == JsonValueKind.Object)
                AddProfile(profileElements);
        }
        if (root.TryGetProperty("Rules", out var ruleElements))
        {
            if (ruleElements.ValueKind == JsonValueKind.Array)
            {
                foreach (var element in ruleElements.EnumerateArray())
                {
                    var name = element.GetString();
                    if (!string.IsNullOrWhiteSpace(name)) rules.Add(name);
                }
            }
            else if (ruleElements.ValueKind == JsonValueKind.String)
            {
                var name = ruleElements.GetString();
                if (!string.IsNullOrWhiteSpace(name)) rules.Add(name);
            }
        }

        void AddProfile(JsonElement element)
        {
            if (element.ValueKind != JsonValueKind.Object) return;
            var profile = element.TryGetProperty("Profile", out var p) ? p.GetString() ?? "" : "";
            var enabled = element.TryGetProperty("Enabled", out var e)
                && (e.ValueKind == JsonValueKind.True
                    || (e.ValueKind == JsonValueKind.String && bool.TryParse(e.GetString(), out var parsed) && parsed));
            var inbound = element.TryGetProperty("Inbound", out var i) ? i.GetString() ?? "" : "";
            var outbound = element.TryGetProperty("Outbound", out var o) ? o.GetString() ?? "" : "";
            profiles.Add(new FirewallProfileStatus(profile, enabled, inbound, outbound));
        }
    }

    public bool SetEnabled(bool enabled)
    {
        if (!IsWindows) return false;
        if (ComEnabled && WindowsFirewallCom.SetEnabled(enabled) == true)
        {
            // مثل مسیر PowerShell: نتیجه را واقعاً می‌خوانیم تا UI دروغ نگوید.
            var comStatus = GetStatus();
            if (comStatus.Supported && comStatus.Profiles.Count > 0)
                return comStatus.Profiles.All(p => p.Enabled == enabled);
            return false;
        }
        var state = enabled ? "$true" : "$false";
        var script = $"$ErrorActionPreference = 'Stop'\nSet-NetFirewallProfile -Profile Domain,Private,Public -Enabled {state}";
        // PowerShell می‌تواند «موفق» برگردد بدون اینکه چیزی عوض شده باشد (مثلاً policy
        // گروهی پروفایل را قفل کرده). بنابراین بعد از اعمال، وضعیت را واقعاً می‌خوانیم:
        // اگر همهٔ پروفایل‌ها به مقدار خواسته‌شده نرسیدند، نتیجه false است تا UI دروغ نگوید.
        if (RunPowerShell(script, requireElevation: true) is not { ExitCode: 0 }) return false;
        var status = GetStatus();
        if (!status.Supported || status.Profiles.Count == 0) return false;
        return status.Profiles.All(p => p.Enabled == enabled);
    }

    public bool ApplySecureDefaults()
    {
        if (!IsWindows) return false;
        return TcpIpHardeningService.Apply(strictOutbound: false);
    }

    public static string BuildAddressBlockScript(string addressOrCidr)
    {
        if (!ValidateAddressList(addressOrCidr))
            throw new ArgumentException("Remote address must be a comma-separated list of IP addresses or CIDR ranges.", nameof(addressOrCidr));
        var trimmed = addressOrCidr.Trim();
        var name = $"Manticore - Block {trimmed}";
        var sb = new StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        foreach (var rule in new[] { name, name + " (Out)" })
        {
            sb.AppendLine($"$pattern = [System.Management.Automation.WildcardPattern]::Escape('{EscapePs(rule)}')");
            sb.AppendLine("Get-NetFirewallRule -DisplayName $pattern -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue");
        }
        foreach (var (direction, displayName) in new[] { ("Inbound", name), ("Outbound", name + " (Out)") })
        {
            sb.AppendLine("$params = @{");
            sb.AppendLine($"    DisplayName = '{EscapePs(displayName)}'");
            sb.AppendLine($"    Direction = '{direction}'");
            sb.AppendLine("    Action = 'Block'");
            sb.AppendLine("    Profile = 'Any'");
            sb.AppendLine("    Enabled = 'True'");
            sb.AppendLine($"    RemoteAddress = '{EscapePs(trimmed)}'");
            sb.AppendLine("}");
            sb.AppendLine("New-NetFirewallRule @params | Out-Null");
        }
        return sb.ToString();
    }

    public bool AddAddressBlock(string addressOrCidr)
    {
        if (!IsWindows) return false;
        if (!ValidateAddressList(addressOrCidr)) return false;
        var trimmed = addressOrCidr.Trim();
        var name = $"Manticore - Block {trimmed}";
        if (ComEnabled && ApplyAddressBlockCom(name, trimmed)) return true;
        return RunPowerShell(BuildAddressBlockScript(addressOrCidr), requireElevation: true) is { ExitCode: 0 };
    }

    /// <summary>
    /// قاعدهٔ مسدودسازی آدرس را با COM اعمال می‌کند: هر دو جهت (Inbound و Outbound)،
    /// مثل مسیر PowerShell که دو قاعده می‌سازد.
    /// </summary>
    private static bool ApplyAddressBlockCom(string name, string addresses)
    {
        if (WindowsFirewallCom.RemoveRulesByName(name) is null) return false;
        if (WindowsFirewallCom.RemoveRulesByName(name + " (Out)") is null) return false;
        var inbound = WindowsFirewallCom.AddRule(name, WindowsFirewallCom.DirectionIn,
            WindowsFirewallCom.ActionBlock, program: null, localPorts: null, remotePorts: null,
            WindowsFirewallCom.ProtocolAny, remoteAddresses: addresses);
        if (inbound is not true) return false;
        var outbound = WindowsFirewallCom.AddRule(name + " (Out)", WindowsFirewallCom.DirectionOut,
            WindowsFirewallCom.ActionBlock, program: null, localPorts: null, remotePorts: null,
            WindowsFirewallCom.ProtocolAny, remoteAddresses: addresses);
        return outbound is true;
    }

    public static bool ValidateAddressList(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        // یک پیمایش روی span با شمارش دستی: قبلاً Split(',') آرایه می‌ساخت و
        // برای هر آدرس هم برش رشته (part[..slash]) و هم IPAddress.TryParse داشت.
        var span = value.AsSpan();
        var count = 0;
        var start = 0;
        while (true)
        {
            var comma = span[start..].IndexOf(',');
            var part = (comma < 0 ? span[start..] : span.Slice(start, comma)).Trim();
            if (++count > 256) return false;
            if (!ValidateAddressPart(part)) return false;
            if (comma < 0) break;
            start += comma + 1;
        }
        return count > 0;
    }

    private static bool ValidateAddressPart(ReadOnlySpan<char> part)
    {
        if (part.Length == 0 || part.Length > 64) return false;
        if (part.IndexOf('%') >= 0) return false;
        var slash = part.IndexOf('/');
        var addressPart = slash >= 0 ? part[..slash] : part;
        if (!IPAddress.TryParse(addressPart, out var address)) return false;
        if (slash < 0) return true;
        var max = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        return int.TryParse(part[(slash + 1)..], out var prefix) && prefix >= 0 && prefix <= max;
    }

    public static bool ValidatePortList(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        if (value.Length > 256) return false;
        var span = value.AsSpan();
        var start = 0;
        while (true)
        {
            var comma = span[start..].IndexOf(',');
            var part = (comma < 0 ? span[start..] : span.Slice(start, comma)).Trim();
            if (!ValidatePortPart(part)) return false;
            if (comma < 0) break;
            start += comma + 1;
        }
        return true;
    }

    private static bool ValidatePortPart(ReadOnlySpan<char> part)
    {
        if (part.Length == 0) return false;
        var dash = part.IndexOf('-');
        if (dash >= 0)
        {
            return int.TryParse(part[..dash], out var start)
                && int.TryParse(part[(dash + 1)..], out var end)
                && start >= 1 && end <= 65535 && start <= end;
        }
        return int.TryParse(part, out var port) && port >= 1 && port <= 65535;
    }

    public bool BlockApplication(string exePath)
    {
        if (!IsWindows) return false;
        var full = ResolveExe(exePath);
        if (full is null || !File.Exists(full)) return false;
        var name = $"Manticore - Block {Path.GetFileName(full)}";
        if (ComEnabled && BlockApplicationCom(name, full)) return true;
        return RunPowerShell(BuildBlockScript(name, full), requireElevation: true) is { ExitCode: 0 };
    }

    private static bool BlockApplicationCom(string name, string fullPath)
    {
        if (WindowsFirewallCom.RemoveRulesByName(name) is null) return false;
        if (WindowsFirewallCom.RemoveRulesByName(name + " (Out)") is null) return false;
        var inbound = WindowsFirewallCom.AddRule(name, WindowsFirewallCom.DirectionIn,
            WindowsFirewallCom.ActionBlock, program: fullPath, localPorts: null, remotePorts: null,
            WindowsFirewallCom.ProtocolAny, remoteAddresses: null);
        if (inbound is not true) return false;
        var outbound = WindowsFirewallCom.AddRule(name + " (Out)", WindowsFirewallCom.DirectionOut,
            WindowsFirewallCom.ActionBlock, program: fullPath, localPorts: null, remotePorts: null,
            WindowsFirewallCom.ProtocolAny, remoteAddresses: null);
        return outbound is true;
    }

    public bool UnblockApplication(string exePath)
    {
        if (!IsWindows) return false;
        var full = ResolveExe(exePath);
        if (full is null) return false;
        var name = $"Manticore - Block {Path.GetFileName(full)}";
        if (ComEnabled && WindowsFirewallCom.RemoveRulesByName(name) is true
            && WindowsFirewallCom.RemoveRulesByName(name + " (Out)") is true) return true;
        return RunPowerShell(BuildUnblockScript(name), requireElevation: true) is { ExitCode: 0 };
    }

    private static string? ResolveExe(string path)
    {
        try
        {
            var expanded = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
            if (string.IsNullOrWhiteSpace(expanded)) return null;
            return Path.GetFullPath(expanded);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException
                                       or System.Security.SecurityException)
        {
            return null;
        }
    }

    public static string BuildBlockScript(string name, string fullPath)
    {
        var sb = new StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        foreach (var rule in new[] { name, name + " (Out)" })
        {
            sb.AppendLine($"$pattern = [System.Management.Automation.WildcardPattern]::Escape('{EscapePs(rule)}')");
            sb.AppendLine("Get-NetFirewallRule -DisplayName $pattern -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue");
        }
        AppendRuleCreation(sb, "Inbound", fullPath, name);
        AppendRuleCreation(sb, "Outbound", fullPath, name + " (Out)");
        return sb.ToString();
    }

    public static string BuildUnblockScript(string name)
    {
        var sb = new StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        foreach (var rule in new[] { name, name + " (Out)" })
        {
            sb.AppendLine($"$pattern = [System.Management.Automation.WildcardPattern]::Escape('{EscapePs(rule)}')");
            sb.AppendLine("Get-NetFirewallRule -DisplayName $pattern -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue");
        }
        return sb.ToString();
    }

    private static void AppendRuleCreation(StringBuilder sb, string direction, string program, string displayName)
    {
        sb.AppendLine("$params = @{");
        sb.AppendLine($"    DisplayName = '{EscapePs(displayName)}'");
        sb.AppendLine($"    Direction = '{direction}'");
        sb.AppendLine("    Action = 'Block'");
        sb.AppendLine("    Profile = 'Any'");
        sb.AppendLine("    Enabled = 'True'");
        sb.AppendLine($"    Program = '{EscapePs(program)}'");
        sb.AppendLine("}");
        sb.AppendLine("New-NetFirewallRule @params | Out-Null");
    }

    public bool AddRule(string name, string dir, string action, string? program, string? ports, string? proto, string? remoteAddress = null)
    {
        if (!IsWindows) return false;
        if (string.IsNullOrWhiteSpace(name) || name.Length > 200 || name.Any(char.IsControl)) return false;
        if (dir is not ("in" or "out") || action is not ("allow" or "block")) return false;
        if (!string.IsNullOrWhiteSpace(ports) && !ValidatePortList(ports)) return false;
        if (remoteAddress is not null && !ValidateAddressList(remoteAddress)) return false;
        var normalizedProto = string.IsNullOrWhiteSpace(proto) ? null : proto.Trim();
        if (normalizedProto is not null && normalizedProto.ToLowerInvariant() is not ("tcp" or "udp" or "icmpv4" or "icmpv6" or "any")) return false;
        var direction = dir == "in" ? "Inbound" : "Outbound";
        var ruleAction = action == "allow" ? "Allow" : "Block";

        // مسیر اول: COM. اگر COM در دسترس باشد کار تمام است؛ وگرنه اسکریپت PowerShell.
        string? fullProgram = null;
        if (program is not null)
        {
            try { fullProgram = Path.GetFullPath(program); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
            { return false; }
            if (!File.Exists(fullProgram)) return false;
        }
        if (ComEnabled)
        {
            var comProtocol = normalizedProto?.ToLowerInvariant() switch
            {
                "tcp" => WindowsFirewallCom.ProtocolTcp,
                "udp" => WindowsFirewallCom.ProtocolUdp,
                "icmpv4" or "icmpv6" => WindowsFirewallCom.ProtocolAny,
                _ => WindowsFirewallCom.ProtocolAny
            };
            var portsSpecified = !string.IsNullOrWhiteSpace(ports);
            if (portsSpecified && comProtocol == WindowsFirewallCom.ProtocolAny)
                comProtocol = WindowsFirewallCom.ProtocolTcp; // مثل مسیر PowerShell
            var comAdded = WindowsFirewallCom.RemoveRulesByName(name) is not null
                           && WindowsFirewallCom.AddRule(
                               name,
                               dir == "in" ? WindowsFirewallCom.DirectionIn : WindowsFirewallCom.DirectionOut,
                               action == "allow" ? WindowsFirewallCom.ActionAllow : WindowsFirewallCom.ActionBlock,
                               fullProgram,
                               direction == "Inbound" ? ports : null,
                               direction == "Outbound" ? ports : null,
                               comProtocol,
                               remoteAddress) is true;
            if (comAdded) return true;
        }
        var sb = new StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine($"$name = '{EscapePs(name)}'");
        sb.AppendLine("$pattern = [System.Management.Automation.WildcardPattern]::Escape($name)");
        sb.AppendLine("Get-NetFirewallRule -DisplayName $pattern -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue");
        sb.AppendLine("$params = @{");
        sb.AppendLine("    DisplayName = $name");
        sb.AppendLine($"    Direction = '{direction}'");
        sb.AppendLine($"    Action = '{ruleAction}'");
        sb.AppendLine("    Profile = 'Any'");
        sb.AppendLine("    Enabled = 'True'");
        if (fullProgram is not null)
            sb.AppendLine($"    Program = '{EscapePs(fullProgram)}'");
        if (!string.IsNullOrWhiteSpace(ports))
        {
            if (direction == "Inbound")
                sb.AppendLine($"    LocalPort = '{EscapePs(ports)}'");
            else
                sb.AppendLine($"    RemotePort = '{EscapePs(ports)}'");
            normalizedProto ??= "TCP";
        }
        if (normalizedProto is not null)
            sb.AppendLine($"    Protocol = '{EscapePs(normalizedProto)}'");
        if (remoteAddress is not null)
            sb.AppendLine($"    RemoteAddress = '{EscapePs(remoteAddress.Trim())}'");
        sb.AppendLine("}");
        sb.AppendLine("New-NetFirewallRule @params | Out-Null");
        return RunPowerShell(sb.ToString(), requireElevation: true) is { ExitCode: 0 };
    }

    public bool RemoveRule(string name)
    {
        if (!IsWindows) return false;
        if (string.IsNullOrWhiteSpace(name) || name.Length > 200 || name.Any(char.IsControl)) return false;
        if (ComEnabled && WindowsFirewallCom.RemoveRulesByName(name) is true) return true;
        var script = $"$ErrorActionPreference = 'Stop'\n$pattern = [System.Management.Automation.WildcardPattern]::Escape('{EscapePs(name)}')\nGet-NetFirewallRule -DisplayName $pattern -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue";
        return RunPowerShell(script, requireElevation: true) is { ExitCode: 0 };
    }

    public IEnumerable<string> ListRules()
    {
        if (!IsWindows) yield break;
        if (ComEnabled)
        {
            var comRules = WindowsFirewallCom.ListRules();
            if (comRules is not null)
            {
                foreach (var rule in comRules) yield return rule;
                yield break;
            }
        }
        const string script = "$ErrorActionPreference = 'SilentlyContinue'\nGet-NetFirewallRule | ForEach-Object { [string]$_.DisplayName }";
        var result = RunPowerShell(script, requireElevation: false, fallbackElevation: true);
        if (result is not { ExitCode: 0 }) yield break;
        foreach (var line in result.StdOut.Split('\n'))
        {
            var name = line.Trim();
            if (name.Length > 0) yield return name;
        }
    }

    internal static bool RunScriptElevated(string script)
    {
        if (!IsWindows) return false;
        return RunPowerShell(script, requireElevation: true) is { ExitCode: 0 };
    }

    private static string EscapePs(string s)
    {
        // مسیر «تمیز» (اکثریت مطلق): بدون چهار Replace و تخصیص اضافه.
        var needsEscape = false;
        foreach (var ch in s)
            if (ch is '\'' or '\0' or '\r' or '\n') { needsEscape = true; break; }
        if (!needsEscape) return s;
        return s.Replace("'", "''").Replace('\0', ' ').Replace('\r', ' ').Replace('\n', ' ');
    }

    internal sealed record PowerShellResult(int ExitCode, string StdOut, string StdErr);

    private static PowerShellResult? RunPowerShell(string script, bool requireElevation, bool fallbackElevation = false)
    {
        if (!IsWindows) return null;
        if (PowerShellRunner is { } runner)
        {
            try { return runner(script, requireElevation, fallbackElevation); }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }
        try
        {
            if (requireElevation && !IsElevated()) return RunElevated(script);
            var direct = RunDirect(script);
            if (direct is { ExitCode: 0 } || !fallbackElevation || IsElevated()) return direct;
            return RunElevated(script) ?? direct;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static int _elevatedState = -1; // -1 = هنوز پرسیده نشده، 0 = خیر، 1 = بله

    private static bool IsElevated()
    {
        // یک‌بار در طول عمر فرایند پرسیده می‌شود: WindowsIdentity.GetCurrent و
        // WindowsPrincipal.IsInRole برای هر فراخوانی PowerShell هزینهٔ سیستمی دارند.
        var cached = Volatile.Read(ref _elevatedState);
        if (cached >= 0) return cached == 1;
        var elevated = ProbeElevated();
        Volatile.Write(ref _elevatedState, elevated ? 1 : 0);
        return elevated;
    }

    private static bool ProbeElevated()
    {
        try
        {
            if (!OperatingSystem.IsWindows()) return false;
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return false;
        }
    }

    private static PowerShellResult RunDirect(string script)
    {
        var wrapped = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n" + script;
        // سیاست اجرای میزبان رعایت می‌شود؛ دور زدن آن با Bypass هم شبیه
        // رفتار بدافزار است و هم کنترل سازمانی را نقض می‌کند.
        //
        // اسکریپت به‌جای `-EncodedCommand` در یک فایل موقت با ACL محدود نوشته و با
        // `-File` اجرا می‌شود: `powershell -EncodedCommand <base64>` خودش یکی از
        // نشانه‌های «اجرای مخفی پاورشل» است که همین محصول در ScriptDeobfuscator و
        // StaticDeepAnalyzer می‌گیرد، و ابزارهای EDR/AV سازمانی هم روی آن هشدار
        // می‌دهند؛ برای یک محصول امنیتی نباید الگوی بدافزار باشد.
        var dir = Path.Combine(Path.GetTempPath(), "manticore-fw-" + Guid.NewGuid().ToString("N"));
        var scriptPath = Path.Combine(dir, "run.ps1");
        try
        {
            Directory.CreateDirectory(dir);
            TryRestrictDirectory(dir);
            File.WriteAllText(scriptPath, wrapped, new UTF8Encoding(true));
            // اجرا و مهلت/خواندن لوله‌ها در ChildProcess: خواندن هم‌زمان stdout و
            // stderr (بدون deadlock) و کشتن درخت فرایند در مهلت.
            var result = ChildProcess.Run(
                "powershell.exe",
                new[] { "-NoProfile", "-NonInteractive", "-File", scriptPath },
                TimeSpan.FromSeconds(30));
            if (result.TimedOut) return new PowerShellResult(-1, "", "PowerShell timed out.");
            return new PowerShellResult(result.ExitCode, result.StdOut, result.StdErr);
        }
        finally
        {
            try
            {
                if (File.Exists(scriptPath)) File.Delete(scriptPath);
                if (Directory.Exists(dir)) Directory.Delete(dir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static PowerShellResult? RunElevated(string script)
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-fw-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        // اسکریپت در حال اجرا با دسترسی SYSTEM نوشته می‌شود؛ در %TEMP% معمولاً
        // هر کاربر دیگری هم اجازهٔ نوشتن دارد و می‌تواند run.ps1 را پیش از اجرا
        // عوض کند (تزریق). ACL را به کاربر فعلی + SYSTEM محدود می‌کنیم.
        TryRestrictDirectory(dir);
        var scriptPath = Path.Combine(dir, "run.ps1");
        var outPath = Path.Combine(dir, "out.txt");
        var errPath = Path.Combine(dir, "err.txt");
        try
        {
            var wrapper = new StringBuilder();
            wrapper.AppendLine("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8");
            wrapper.AppendLine("$ErrorActionPreference = 'Stop'");
            wrapper.AppendLine("try {");
            wrapper.AppendLine("    $result = & {");
            foreach (var line in script.Split('\n')) wrapper.AppendLine("        " + line.TrimEnd('\r'));
            wrapper.AppendLine("    } | Out-String");
            wrapper.AppendLine($"    [System.IO.File]::WriteAllText('{EscapePs(outPath)}', $result, [System.Text.UTF8Encoding]::new($false))");
            wrapper.AppendLine("    exit 0");
            wrapper.AppendLine("} catch {");
            wrapper.AppendLine($"    [System.IO.File]::WriteAllText('{EscapePs(errPath)}', $_.Exception.Message, [System.Text.UTF8Encoding]::new($false))");
            wrapper.AppendLine("    exit 1");
            wrapper.AppendLine("}");
            File.WriteAllText(scriptPath, wrapper.ToString(), new UTF8Encoding(true));

            // مسیر مطلق؛ وگرنه «powershell.exe» در Runas از PATH کاربر (که می‌تواند
            // یک پوشهٔ قابل‌نوشتن کاربر باشد) پیدا می‌شود و کد دلخواه با دسترسی مدیر
            // اجرا می‌شود (privilege escalation با ساختار مسیر).
            var powershell = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                @"WindowsPowerShell\v1.0\powershell.exe");
            var psi = new ProcessStartInfo(File.Exists(powershell) ? powershell : "powershell.exe")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
                CreateNoWindow = true,
            };
            // رشتهٔ Arguments با کوتیشن کامل ساخته می‌شود: با UseShellExecute=true
            // (که برای runas لازم است) ArgumentList روی .NET پشتیبانی نمی‌شود و
            // ArgumentException می‌دهد. مسیر اسکریپت خودمان در %TEMP% ساخته
            // می‌شود (manticore-fw-<guid>\run.ps1) و هیچ کاراکتر تزریقی ندارد؛
            // با این حال کوتیشن‌گذاری کامل انجام می‌شود.
            psi.Arguments = $"-NoProfile -NonInteractive -File \"{scriptPath}\"";
            using var process = Process.Start(psi);
            if (process is null) return null;
            if (!process.WaitForExit(60_000))
            {
                try { process.Kill(entireProcessTree: true); } catch (Exception innerEx) { AppLog.Swallow("SmartFirewall", innerEx); }
                return new PowerShellResult(-1, "", "Elevated PowerShell timed out.");
            }
            var stdout = File.Exists(outPath) ? File.ReadAllText(outPath) : "";
            var stderr = File.Exists(errPath) ? File.ReadAllText(errPath) : "";
            return new PowerShellResult(process.ExitCode, stdout, stderr);
        }
        finally
        {
            try
            {
                if (File.Exists(scriptPath)) File.Delete(scriptPath);
                if (File.Exists(outPath)) File.Delete(outPath);
                if (File.Exists(errPath)) File.Delete(errPath);
                if (Directory.Exists(dir)) Directory.Delete(dir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    /// <summary>
    /// ACL پوشهٔ موقت اسکریپت ارتقایافته را به کاربر جاری و SYSTEM محدود می‌کند
    /// تا کاربر دیگری در همان ماشین نتواند run.ps1 را قبل از اجرا بازنویسی کند.
    /// </summary>
    internal static void TryRestrictDirectory(string dir)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var identity = System.Security.Principal.WindowsIdentity.GetCurrent().User;
            if (identity is null) return;
            var security = new System.Security.AccessControl.DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                identity, System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit
                    | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None,
                System.Security.AccessControl.AccessControlType.Allow));
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                new System.Security.Principal.SecurityIdentifier(
                    System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit
                    | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None,
                System.Security.AccessControl.AccessControlType.Allow));
            System.IO.FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(dir), security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException
            or System.Security.Principal.IdentityNotMappedException or IOException
            or System.Security.SecurityException)
        {
            AppLog.Swallow("SmartFirewall.RestrictTempDir", ex, dir);
        }
    }
}
