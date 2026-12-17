using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Manticore.Firewall;

public sealed record FirewallProfileStatus(string Profile, bool Enabled, string InboundPolicy, string OutboundPolicy);

public sealed record FirewallStatus(bool Supported, IReadOnlyList<FirewallProfileStatus> Profiles, IReadOnlyList<string> Rules);

public sealed class SmartFirewall
{
    private static bool IsWindows => RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

    public FirewallStatus GetStatus()
    {
        if (!IsWindows) return new FirewallStatus(false, Array.Empty<FirewallProfileStatus>(), Array.Empty<string>());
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
        using var doc = JsonDocument.Parse(json);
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
        var state = enabled ? "$true" : "$false";
        var script = $"$ErrorActionPreference = 'Stop'\nSet-NetFirewallProfile -Profile Domain,Private,Public -Enabled {state}";
        return RunPowerShell(script, requireElevation: true) is { ExitCode: 0 };
    }

    public bool ApplySecureDefaults()
    {
        if (!IsWindows) return false;
        const string script = """
            $ErrorActionPreference = 'Stop'
            Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled $true -DefaultInboundAction Block -DefaultOutboundAction Allow
            """;
        return RunPowerShell(script, requireElevation: true) is { ExitCode: 0 };
    }

    public bool BlockApplication(string exePath)
    {
        if (!IsWindows) return false;
        var full = ResolveExe(exePath);
        if (full is null || !File.Exists(full)) return false;
        var name = $"Manticore - Block {Path.GetFileName(full)}";
        return RunPowerShell(BuildBlockScript(name, full), requireElevation: true) is { ExitCode: 0 };
    }

    public bool UnblockApplication(string exePath)
    {
        if (!IsWindows) return false;
        var full = ResolveExe(exePath);
        if (full is null) return false;
        var name = $"Manticore - Block {Path.GetFileName(full)}";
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

    public bool AddRule(string name, string dir, string action, string? program, string? ports, string? proto)
    {
        if (!IsWindows) return false;
        if (dir is not ("in" or "out") || action is not ("allow" or "block")) return false;
        var direction = dir == "in" ? "Inbound" : "Outbound";
        var ruleAction = action == "allow" ? "Allow" : "Block";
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
        if (program is not null)
        {
            var full = Path.GetFullPath(program);
            if (!File.Exists(full)) return false;
            sb.AppendLine($"    Program = '{EscapePs(full)}'");
        }
        if (!string.IsNullOrWhiteSpace(ports))
        {
            sb.AppendLine($"    LocalPort = '{EscapePs(ports)}'");
            if (string.IsNullOrWhiteSpace(proto)) proto = "TCP";
        }
        if (!string.IsNullOrWhiteSpace(proto))
            sb.AppendLine($"    Protocol = '{EscapePs(proto)}'");
        sb.AppendLine("}");
        sb.AppendLine("New-NetFirewallRule @params | Out-Null");
        return RunPowerShell(sb.ToString(), requireElevation: true) is { ExitCode: 0 };
    }

    public bool RemoveRule(string name)
    {
        if (!IsWindows) return false;
        var script = $"$ErrorActionPreference = 'Stop'\n$pattern = [System.Management.Automation.WildcardPattern]::Escape('{EscapePs(name)}')\nGet-NetFirewallRule -DisplayName $pattern -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue";
        return RunPowerShell(script, requireElevation: true) is { ExitCode: 0 };
    }

    public IEnumerable<string> ListRules()
    {
        if (!IsWindows) yield break;
        const string script = "$ErrorActionPreference = 'SilentlyContinue'\nGet-NetFirewallRule | ForEach-Object { [string]$_.DisplayName }";
        var result = RunPowerShell(script, requireElevation: false, fallbackElevation: true);
        if (result is not { ExitCode: 0 }) yield break;
        foreach (var line in result.StdOut.Split('\n'))
        {
            var name = line.Trim();
            if (name.Length > 0) yield return name;
        }
    }

    private static string EscapePs(string s) =>
        s.Replace("'", "''").Replace('\0', ' ').Replace('\r', ' ').Replace('\n', ' ');

    private sealed record PowerShellResult(int ExitCode, string StdOut, string StdErr);

    private static PowerShellResult? RunPowerShell(string script, bool requireElevation, bool fallbackElevation = false)
    {
        if (!IsWindows) return null;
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

    private static bool IsElevated()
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
        var psi = new ProcessStartInfo("powershell.exe")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-EncodedCommand");
        psi.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(wrapped)));
        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Could not start PowerShell.");
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(30_000))
        {
            try { process.Kill(entireProcessTree: true); } catch (Exception) { }
            return new PowerShellResult(-1, "", "PowerShell timed out.");
        }
        return new PowerShellResult(process.ExitCode, stdoutTask.GetAwaiter().GetResult(), stderrTask.GetAwaiter().GetResult());
    }

    private static PowerShellResult? RunElevated(string script)
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-fw-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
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

            var psi = new ProcessStartInfo("powershell.exe")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
                CreateNoWindow = true,
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{scriptPath}\""
            };
            using var process = Process.Start(psi);
            if (process is null) return null;
            if (!process.WaitForExit(60_000))
            {
                try { process.Kill(entireProcessTree: true); } catch (Exception) { }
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
}
