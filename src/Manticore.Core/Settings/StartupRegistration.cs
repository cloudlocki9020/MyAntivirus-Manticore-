using Microsoft.Win32;

namespace Manticore.Core.Settings;

/// <summary>
/// Registers Manticore to start with Windows for the current user. The run
/// command is built as a pure function so it can be checked without touching
/// the registry.
/// </summary>
public static class StartupRegistration
{
    public const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string ValueName = "Manticore";

    public static string BuildRunCommand(string exePath)
    {
        var clean = (exePath ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(clean)) return string.Empty;
        // کوتیشن داخل مسیر (یا مسیر نسبی) در Run یک دستور شکسته می‌سازد؛ مسیر
        // باید مطلق باشد تا Windows Explorer دقیقاً همان فایل را اجرا کند.
        if (clean.Contains('"')) return string.Empty;
        if (!IsFullyQualified(clean)) return string.Empty;
        return "\"" + clean + "\"";
    }

    /// <summary>
    /// مسیر مطلق؛ <see cref="Path.IsPathFullyQualified(string)"/> روی لینوکس مسیر
    /// ویندوزی (C:\Apps\a.exe) را نسبی می‌داند و بدون این بررسی تست‌ها و رفتار
    /// فرمان Run در CI لینوکس فرق می‌کرد.
    /// </summary>
    private static bool IsFullyQualified(string path) =>
        Path.IsPathFullyQualified(path)
        || (path.Length >= 3 && char.IsLetter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/'))
        || path.StartsWith(@"\\", StringComparison.Ordinal);

    public static bool TryApply(bool enabled, string exePath, out string message)
    {
        var command = BuildRunCommand(exePath);
        if (enabled && string.IsNullOrWhiteSpace(command))
        {
            message = "Executable path is empty.";
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            message = "Startup registration is only available on Windows.";
            return false;
        }

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true)
                ?? Registry.CurrentUser.CreateSubKey(RunKeyPath);
            if (enabled)
            {
                key.SetValue(ValueName, command, RegistryValueKind.String);
                message = "Startup entry registered.";
            }
            else
            {
                if (key.GetValue(ValueName) is not null) key.DeleteValue(ValueName, throwOnMissingValue: false);
                message = "Startup entry removed.";
            }
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
            or PlatformNotSupportedException or NotSupportedException or IOException)
        {
            message = ex.Message;
            return false;
        }
    }
}
