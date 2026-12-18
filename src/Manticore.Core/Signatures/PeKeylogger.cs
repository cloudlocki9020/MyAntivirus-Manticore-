using Manticore.Core.Models;

namespace Manticore.Core.Signatures;

/// <summary>
/// Static keyboard-keylogger / infostealer view of a PE image: keyboard-hook
/// or raw-input APIs combined with network-exfiltration imports.
/// </summary>
public static class PeKeylogger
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

    public static (ThreatSeverity Severity, string Evidence)? Heuristic(byte[] pe)
    {
        var text = System.Text.Encoding.Latin1.GetString(pe);
        var hookHits = HookApis.Count(a => text.Contains(a, StringComparison.Ordinal));
        if (hookHits < 2) return null;
        var exfilHits = ExfiltrationApis.Count(a => text.Contains(a, StringComparison.Ordinal));
        return (exfilHits > 0 ? ThreatSeverity.High : ThreatSeverity.Medium,
            $"Imports {hookHits} keyboard-hook/raw-input APIs"
            + (exfilHits > 0 ? $" plus {exfilHits} network-exfiltration APIs." : "."));
    }
}
