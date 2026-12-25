using System.Diagnostics;

namespace Manticore.Core.Settings;

/// <summary>
/// ثبت اسکن زمان‌بندی‌شده در Task Scheduler ویندوز تا حتی وقتی اپ باز نیست
/// اجرا شود. دستور به‌صورت تابع خالص ساخته می‌شود تا بدون لمس سیستم تست شود.
/// </summary>
public static class ScheduledScanTask
{
    public const string TaskName = "Manticore\\ManticoreScheduledScan";

    /// <summary>
    /// دستور schtasks برای ثبت یک اجرای روزانه از CLI. <paramref name="cliPath"/> مسیر
    /// manticore.exe و <paramref name="scanPath"/> مسیری است که اسکن می‌شود.
    /// </summary>
    public static string BuildCreateCommand(string cliPath, string scanPath, int intervalHours, string scanType)
    {
        var hours = SelfScanPolicy.NormalizeInterval(intervalHours);
        var mode = SelfScanPolicy.NormalizeScanType(scanType) == "full" ? "--full" : "--quick";
        var exe = (cliPath ?? string.Empty).Trim().Trim('"');
        var target = (scanPath ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(exe)) return string.Empty;
        if (string.IsNullOrWhiteSpace(target)) target = "%SystemDrive%";
        // کوتیشن در مسیر، آرگومان /TR را می‌شکند (تزریق آرگومان به schtasks)؛
        // مسیر اجرایی باید مطلق باشد تا Task Scheduler دقیقاً همان فایل را اجرا کند.
        if (exe.Contains('"') || target.Contains('"')) return string.Empty;
        if (!Path.IsPathFullyQualified(exe)) return string.Empty;
        return $"schtasks /Create /TN \"{TaskName}\" /SC DAILY /MO {Math.Max(1, hours / 24)} " +
               $"/TR \"\\\"{exe}\\\" scan \\\"{target}\\\" {mode}\" /F";
    }

    public static string BuildDeleteCommand() => $"schtasks /Delete /TN \"{TaskName}\" /F";

    /// <summary>ثبت/حذف تسک. روی غیر ویندوز یا بدون دسترسی پیام خطا برمی‌گرداند و false.</summary>
    public static bool TryApply(bool enabled, string cliPath, string scanPath, int intervalHours,
        string scanType, out string message)
    {
        if (!OperatingSystem.IsWindows())
        {
            message = "Scheduled scan tasks are only available on Windows.";
            return false;
        }
        var command = enabled
            ? BuildCreateCommand(cliPath, scanPath, intervalHours, scanType)
            : BuildDeleteCommand();
        if (string.IsNullOrWhiteSpace(command))
        {
            message = "Executable path is empty.";
            return false;
        }
        try
        {
            var psi = new ProcessStartInfo("schtasks.exe", command.Substring("schtasks ".Length))
            {
                UseShellExecute = false,
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                CreateNoWindow = true,
            };
            using var proc = Process.Start(psi);
            if (proc is null) { message = "schtasks could not be started."; return false; }
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(15000);
            if (proc.ExitCode != 0)
            {
                message = string.IsNullOrWhiteSpace(stderr) ? $"schtasks exited with {proc.ExitCode}" : stderr.Trim();
                return false;
            }
            message = enabled ? "Scheduled scan task registered." : "Scheduled scan task removed.";
            return true;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or UnauthorizedAccessException)
        {
            message = ex.Message;
            return false;
        }
    }
}
