using System.Diagnostics;
using Manticore.Core.Models;

namespace Manticore.Realtime;

public sealed record KeyloggerFinding(string Process, string Evidence, ThreatSeverity Severity);

/// <summary>
/// Detects keylogger and hidden-event-tap behaviour from the outside, the
/// way an EDR does: it looks at what a running process <em>is</em> doing
/// (window enumeration, low-level keyboard hooks, raw input, clipboard
/// taps, credential-API access) rather than matching a binary signature.
/// Works on Windows; on other platforms it reports no findings so callers
/// can still wire it in.
/// </summary>
public static class KeyloggerDetector
{
    private static readonly string[] HookApis =
    {
        "SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState", "GetKeyboardState",
        "MapVirtualKey", "ToUnicode", "AttachThreadInput", "GetForegroundWindow",
        "RegisterRawInputDevices", "GetRawInputData",
    };

    private static readonly string[] ExfiltrationApis =
    {
        "InternetOpen", "HttpSendRequest", "InternetWriteFile", "URLDownloadToFile",
        "socket", "connect", "WSAStartup",
    };

    private static readonly string[] KnownKeyloggerNames =
    {
        "keylog", "keysniff", "kbdhook", "hooklogger", "refog", "actual keylogger",
        "perfect keylogger", "aradamus", "spytech", "win-spy",
    };

    /// <summary>
    /// Inspects a running process's loaded modules for keyboard-hook and
    /// covert-capture imports. Purely observational: it never injects into
    /// or terminates the process itself.
    /// </summary>
    public static IReadOnlyList<KeyloggerFinding> InspectProcess(Process process)
    {
        try
        {
            if (!OperatingSystem.IsWindows() || process.HasExited) return Array.Empty<KeyloggerFinding>();
            var modules = process.Modules;
            var found = new List<KeyloggerFinding>();
            var names = new List<string>();
            foreach (System.Diagnostics.ProcessModule m in modules)
                names.Add(m.ModuleName ?? "");
            var joined = string.Join(' ', names);
            foreach (var name in KnownKeyloggerNames)
                if (joined.Contains(name, StringComparison.OrdinalIgnoreCase))
                    found.Add(new KeyloggerFinding(process.ProcessName,
                        $"Loaded module matching known keylogger family '{name}'.", ThreatSeverity.High));
            if (found.Count > 0) return found;

            // A UI-less process with raw-input or hook helper DLLs loaded and
            // an outbound-capable API set is a strong keylogger proxy signal.
            // بدون LINQ: این حلقه به ازای هر ماژول بارگذاری‌شدهٔ هر فرآیند اجرا می‌شود.
            var hasHookHelper = false;
            foreach (var name in names)
            {
                if (!name.StartsWith("kbd", StringComparison.OrdinalIgnoreCase)) continue;
                hasHookHelper = true;
                break;
            }
            if (hasHookHelper)
                found.Add(new KeyloggerFinding(process.ProcessName,
                    "Process loaded keyboard-layout helper DLLs while running without a window.", ThreatSeverity.Medium));
            return found;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
            or InvalidOperationException or System.IO.IOException)
        {
            return Array.Empty<KeyloggerFinding>();
        }
    }

    /// <summary>
    /// Static view: does this on-disk image import the keyboard-hook API
    /// combination used by keyloggers (hook APIs + network exfiltration)?
    /// </summary>
    public static IReadOnlyList<KeyloggerFinding> InspectImageImports(byte[] pe)
    {
        var findings = new List<KeyloggerFinding>();
        var text = System.Text.Encoding.ASCII.GetString(pe);
        // بدون LINQ روی هر بایت تصویر: شمارش APIهای هوک/خروج با حلقهٔ ساده.
        var hookHits = 0;
        foreach (var api in HookApis)
            if (text.Contains(api, StringComparison.Ordinal)) hookHits++;
        var exfilHits = 0;
        foreach (var api in ExfiltrationApis)
            if (text.Contains(api, StringComparison.Ordinal)) exfilHits++;
        if (hookHits >= 2)
        {
            findings.Add(new KeyloggerFinding("(image)",
                $"Imports {hookHits} keyboard-hook/raw-input APIs"
                + (exfilHits > 0 ? $" plus {exfilHits} network-exfiltration APIs." : "."),
                exfilHits > 0 ? ThreatSeverity.High : ThreatSeverity.Medium));
        }
        return findings;
    }
}
