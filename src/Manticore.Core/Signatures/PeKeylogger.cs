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

    // فقط APIهای واقعاً اختصاصیِ «ارسال داده به بیرون»؛ socket/connect/WSAStartup
    // در هر برنامه‌ی شبکه‌ای سالم (مرورگر، Discord، هر برنامه‌ی Electron) هست و
    // قبلاً باعث می‌شد این برنامه‌ها «کی‌لاگر» نام بگیرند.
    private static readonly string[] ExfiltrationApis =
    {
        "InternetOpen", "HttpSendRequest", "InternetWriteFile", "URLDownloadToFile",
    };

    // APIهایی که واقعاً یک hook کیبورد نصب می‌کنند (نه صرفاً خواندن وضعیت کلید).
    private static readonly string[] RealHookApis =
    {
        "SetWindowsHookEx", "RegisterRawInputDevices", "SetWinEventHook",
    };

    public static (ThreatSeverity Severity, string Evidence)? Heuristic(ReadOnlySpan<byte> pe)
    {
        var text = System.Text.Encoding.Latin1.GetString(pe);
        var realHook = RealHookApis.Any(a => text.Contains(a, StringComparison.Ordinal));
        var hookHits = HookApis.Count(a => text.Contains(a, StringComparison.Ordinal));
        var exfilHits = ExfiltrationApis.Count(a => text.Contains(a, StringComparison.Ordinal));
        // یک hook واقعی + خواندن وضعیت کلید + کد ارسال به بیرون = کی‌لاگر.
        // بدون hook واقعی یا بدون ارسال داده، فقط «برنامه‌ای که کلید را می‌خواند»
        // است (بازی، صفحه‌کلید روی‌صفحه‌ای، هر ابزار سالم) و مشکوک نیست.
        if (!realHook || hookHits < 2 || exfilHits == 0) return null;
        return (ThreatSeverity.High,
            $"Installs a keyboard hook ({hookHits} hook/input APIs) and ships data out ({exfilHits} exfiltration APIs).");
    }
}
