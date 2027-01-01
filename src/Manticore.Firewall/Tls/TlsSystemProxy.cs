using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Manticore.Core.Diagnostics;

namespace Manticore.Firewall.Tls;

/// <summary>
/// پراکسی TLS فقط روی loopback گوش می‌دهد؛ تا وقتی نشانی‌اش در تنظیمات
/// پروکسی ویندوز (WinINET) نوشته نشود هیچ ترافیکی از آن عبور نمی‌کند.
/// این کلاس همان کار را می‌کند: مقدار قبلی پروکسی کاربر را نگه می‌دارد،
/// نشانی پراکسی محلی را می‌نویسد و هنگام خاموش‌شدن، دقیقاً همان مقدار قبلی
/// را برمی‌گرداند. روی غیرویندوز یا بدون دسترسی لازم بی‌صدا false می‌دهد.
/// </summary>
public static class TlsSystemProxy
{
    private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    [DllImport("wininet.dll", SetLastError = true)]
    [SupportedOSPlatform("windows")]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    private const int InternetOptionRefresh = 37;
    private const int InternetOptionSettingsChanged = 39;

    /// <summary>نشانی پراکسی محلی برای پورت داده‌شده.</summary>
    public static string BuildProxyString(int port) => "http=127.0.0.1:" + port + ";https=127.0.0.1:" + port;

    /// <summary>
    /// پراکسی سیستم را به 127.0.0.1:port وصل می‌کند. مقدار قبلی (فعال‌بودن و
    /// نشانی) برگردانده می‌شود تا <see cref="Restore"/> همان را برگرداند.
    /// </summary>
    public static bool TryApply(int port, out SystemProxySnapshot previous, out string error)
    {
        previous = SystemProxySnapshot.Empty;
        error = string.Empty;
        if (!OperatingSystem.IsWindows())
        {
            error = "system proxy is only supported on Windows";
            return false;
        }
        if (port <= 0)
        {
            error = "invalid proxy port";
            return false;
        }
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true)
                ?? Microsoft.Win32.Registry.CurrentUser.CreateSubKey(InternetSettingsKey);
            if (key is null)
            {
                error = "Internet Settings key is not accessible";
                return false;
            }
            var wasEnabled = key.GetValue("ProxyEnable") is int enabled && enabled != 0;
            var previousServer = key.GetValue("ProxyServer") as string ?? string.Empty;
            previous = new SystemProxySnapshot(true, wasEnabled, previousServer);

            key.SetValue("ProxyEnable", 1, Microsoft.Win32.RegistryValueKind.DWord);
            key.SetValue("ProxyServer", BuildProxyString(port), Microsoft.Win32.RegistryValueKind.String);
            // PAC کاربر اگر فعال باشد بر پروکسی ثابت اولویت دارد و بازرسی TLS را
            // کامل دور می‌زند؛ مقدارش در snapshot نگه داشته می‌شود.
            if (key.GetValue("AutoConfigURL") is string pac && pac.Length > 0)
            {
                previous = previous with { AutoConfigUrl = pac };
                key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
            }
            Notify();
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
            or System.IO.IOException or InvalidOperationException or PlatformNotSupportedException)
        {
            AppLog.Warn("TlsSystemProxy.Apply", ex.Message);
            error = ex.Message;
            return false;
        }
    }

    /// <summary>تنظیمات پروکسی کاربر را به همان حالتی که بود برمی‌گرداند.</summary>
    public static bool Restore(SystemProxySnapshot snapshot, out string error)
    {
        error = string.Empty;
        if (!snapshot.Applied) return true;
        if (!OperatingSystem.IsWindows())
        {
            error = "system proxy is only supported on Windows";
            return false;
        }
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true);
            if (key is null)
            {
                error = "Internet Settings key is not accessible";
                return false;
            }
            key.SetValue("ProxyEnable", snapshot.WasEnabled ? 1 : 0, Microsoft.Win32.RegistryValueKind.DWord);
            if (string.IsNullOrEmpty(snapshot.PreviousServer))
                key.DeleteValue("ProxyServer", throwOnMissingValue: false);
            else
                key.SetValue("ProxyServer", snapshot.PreviousServer, Microsoft.Win32.RegistryValueKind.String);
            if (!string.IsNullOrEmpty(snapshot.AutoConfigUrl))
                key.SetValue("AutoConfigURL", snapshot.AutoConfigUrl, Microsoft.Win32.RegistryValueKind.String);
            Notify();
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
            or System.IO.IOException or InvalidOperationException or PlatformNotSupportedException)
        {
            AppLog.Warn("TlsSystemProxy.Restore", ex.Message);
            error = ex.Message;
            return false;
        }
    }

    /// <summary>WinINET را از تغییر باخبر می‌کند تا برنامه‌های باز همان لحظه تنظیم تازه را بخوانند.</summary>
    private static void Notify()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            AppLog.Swallow("TlsSystemProxy.Notify", ex);
        }
    }
}

/// <summary>وضعیت پروکسی سیستم پیش از اعمال پراکسی محلی.</summary>
public sealed record SystemProxySnapshot(bool Applied, bool WasEnabled, string PreviousServer)
{
    public static SystemProxySnapshot Empty { get; } = new(false, false, string.Empty);
    public string AutoConfigUrl { get; init; } = string.Empty;
}
