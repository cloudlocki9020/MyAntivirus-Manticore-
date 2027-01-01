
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
        // کوتیشن در مسیر، آرگومان /TR را می‌شکند (تزریق آرگمان به schtasks)؛
        // مسیر اجرایی باید مطلق باشد تا Task Scheduler دقیقاً همان فایل را اجرا کند.
        if (exe.Contains('"') || target.Contains('"')) return string.Empty;
        if (!IsFullyQualified(exe)) return string.Empty;
        // Task Scheduler باید یک فایل اجرایی را اجرا کند؛ اگر مسیر .dll باشد با
        // میزبان dotnet و آرگومان dll اجرا می‌شود (چون .dll در ویندوز خوداجرا نیست).
        var isManagedDll = exe.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);
        // کاراکترهای کنترلی و متغیرهای %VAR% در رشتهٔ /TR توسط schtasks تفسیر
        // می‌شوند؛ مسیری که کاربر وارد می‌کند نباید بتواند آرگومان اضافه بسازد
        // (مثلاً «C:\x %SystemRoot%» یا مسیر با خط جدید).
        if (HasUnsafeTaskArgumentChars(exe) || HasUnsafeTaskArgumentChars(target)) return string.Empty;
        var action = isManagedDll
            ? $"\\\"dotnet.exe\\\" \\\"{exe}\\\" scan \\\"{target}\\\" {mode}"
            : $"\\\"{exe}\\\" scan \\\"{target}\\\" {mode}";
        return $"schtasks /Create /TN \"{TaskName}\" {BuildScheduleFlags(hours)} " +
               $"/TR \"{action}\" /F";
    }


    /// <summary>
    /// آیا مسیر مطلق است؟ <see cref="Path.IsPathFullyQualified(string)"/> روی
    /// لینوکس مسیرهای ویندوزی (C:\Apps\a.exe) را نسبی می‌داند؛ مسیرهای ویندوزی
    /// باید همیشه مطلق شمرده شوند تا فرمان schtasks روی هر پلتفرمی یکسان ساخته شود.
    /// </summary>
    private static bool IsFullyQualified(string path) =>
        Path.IsPathFullyQualified(path)
        || (path.Length >= 3 && char.IsLetter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/'))
        || path.StartsWith(@"\\", StringComparison.Ordinal);

    /// <summary>
    /// پرچم‌های زمان‌بندی schtasks برای یک بازهٔ ساعت.
    /// <para>
    /// /MO در schtasks فقط برای /SC MINUTE|HOURLY|MONTHLY معنی «تعداد» دارد؛ برای
    /// /SC DAILY حداکثر ۱ است (365 = هر روز). قبلاً برای بازهٔ ۱۲ ساعته
    /// <c>/MO 1</c> ساخته می‌شد که هر ۲۴ ساعت اجرا می‌شد (رفتار اشتباه). حالا:
    /// زیر ۲۴ ساعت → /SC HOURLY /MO n؛ ۲۴ ساعت → /SC DAILY /MO 1؛ بیشتر → /SC DAILY /MO n روز.
    /// </para>
    /// </summary>
    internal static string BuildScheduleFlags(int hours)
    {
        var normalized = hours > 0 && hours < 24
            ? hours // بازهٔ ساعتی دلخواه (۱ تا ۲۳) را باید HOURLY اجرا کرد، نه گِرد به ۶
            : SelfScanPolicy.NormalizeInterval(hours);
        if (normalized < 24)
            return $"/SC HOURLY /MO {Math.Max(1, normalized)}";
        var days = Math.Max(1, normalized / 24);
        return $"/SC DAILY /MO {Math.Min(365, days)}";
    }

    public static string BuildDeleteCommand() => $"schtasks /Delete /TN \"{TaskName}\" /F";

    /// <summary>
    /// رشتهٔ آرگومان‌های ساخته‌شده با کوتیشن را به آرگومان‌های جدا برمی‌گرداند تا
    /// از <see cref="System.Diagnostics.ProcessStartInfo.ArgumentList"/> استفاده
    /// شود (نه رشتهٔ خط فرمان). هر چیزی داخل «...» یک آرگومان است؛ کوتیشنِ داخل
    /// با بک‌اسلش (\") جزو همان آرگومان می‌ماند.
    /// </summary>
    internal static IReadOnlyList<string> SplitCommandLine(string arguments)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(arguments)) return result;
        var current = new System.Text.StringBuilder();
        var inQuotes = false;
        var hasToken = false;
        for (var i = 0; i < arguments.Length; i++)
        {
            var ch = arguments[i];
            if (inQuotes && ch == '\\' && i + 1 < arguments.Length && arguments[i + 1] == '"')
            {
                current.Append('"');
                i++;
                hasToken = true;
                continue;
            }
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                hasToken = true;
                continue;
            }
            if (!inQuotes && char.IsWhiteSpace(ch))
            {
                if (hasToken) { result.Add(current.ToString()); current.Clear(); hasToken = false; }
                continue;
            }
            current.Append(ch);
            hasToken = true;
        }
        if (hasToken) result.Add(current.ToString());
        return result;
    }

    /// <summary>
    /// کاراکترهایی که در رشتهٔ /TR معنی دارند و باید در مسیر رد شوند:
    /// درصد (بسط %VAR%)، کاراکترهای کنترلی/خط جدید، و جداکنندهٔ دستور.
    /// </summary>
    internal static bool HasUnsafeTaskArgumentChars(string value)
    {
        foreach (var c in value)
        {
            if (c == '%' || c == '\r' || c == '\n' || c == '\0' || c < 0x20) return true;
            if (c == '&' || c == '|' || c == '^' || c == '>' || c == '<') return true;
        }
        return false;
    }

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
        // ChildProcess: مهلت واقعی (پیش‌تر WaitForExit(15000) بعد از ReadToEnd
        // اجرا می‌شد و اگر schtasks خروجی خطای بزرگ می‌داد یا گیر می‌کرد، مهلت
        // بی‌اثر بود) و خواندن هم‌زمان stdout/stderr.
        // از توکن‌های خودِ دستور استفاده می‌کنیم (BuildCreateCommand/BuildDeleteCommand
        // که تست‌ها هم رویشان قفل‌اند) و همان‌ها را به‌صورت آرگومان جدا می‌دهیم.
        var args = SplitCommandLine(command.Substring("schtasks ".Length));
        if (args.Count == 0) { message = "schtasks command is empty."; return false; }
        var result = Manticore.Core.Diagnostics.ChildProcess.Run(
            "schtasks.exe", args, TimeSpan.FromSeconds(15));
        if (result.TimedOut) { message = "schtasks timed out."; return false; }
        if (result.ExitCode != 0)
        {
            message = string.IsNullOrWhiteSpace(result.StdErr)
                ? $"schtasks exited with {result.ExitCode}"
                : result.StdErr;
            return false;
        }
        message = enabled ? "Scheduled scan task registered." : "Scheduled scan task removed.";
        return true;
    }
}
