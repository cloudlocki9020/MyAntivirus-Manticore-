
using System;
using System.Linq;

namespace Manticore.Core.Detection;

/// <summary>
/// امتیازدهی سبک «مشکوک‌بودن» یک فرآیند برای نمایش روی رادار.
/// این یک هشدار دیداری است، نه تشخیص قطعی: فقط مسیر اجرا، مصرف CPU و
/// زنجیره‌ی والد را نگاه می‌کند تا فرآیندهایی که از پوشه‌های کاربر اجرا
/// شده‌اند یا نام فرآیندهای سیستمی را جعل کرده‌اند سریع دیده شوند.
/// </summary>
public static class ProcessSuspicion
{
    private static readonly string[] SystemNames =
    {
        "svchost", "lsass", "csrss", "services", "winlogon", "wininit", "smss", "spoolsv",
        "explorer", "taskhostw", "dllhost", "conhost", "runtimebroker", "searchhost",
        "sihost", "dwm", "fontdrvhost", "audiodg", "msiexec", "lsaiso"
    };

    private static readonly string[] UserWritableMarkers =
    {
        "\\appdata\\", "\\temp\\", "\\tmp\\", "\\downloads\\", "\\desktop\\", "\\public\\",
        "\\programdata\\", "\\$recycle.bin\\"
    };

    /// <summary>امتیاز ۰..۱۰۰ و دلیل کوتاه (فارسی/انگلیسی) برای نمایش.</summary>
    public static (int Score, string Reason) Score(string name, string path, TimeSpan cpuDelta, int parentPid)
    {
        var score = 0;
        string? reason = null;
        var lowerPath = (path ?? string.Empty).ToLowerInvariant();
        var lowerName = (name ?? string.Empty).Trim().ToLowerInvariant();

        if (lowerPath.Length > 0 && UserWritableMarkers.Any(m => lowerPath.Contains(m)))
        {
            score += 35;
            reason = "از پوشه‌ی قابل‌نوشتن کاربر اجرا شده";
        }

        if (SystemNames.Contains(lowerName) && lowerPath.Length > 0
            && !lowerPath.StartsWith("c:\\windows\\", StringComparison.Ordinal))
        {
            score += 45;
            reason = "نام فرآیند سیستمی ولی مسیر غیرسیستمی";
        }

        if (lowerPath.Length == 0 && cpuDelta.TotalMilliseconds > 400)
        {
            score += 20;
            reason ??= "مصرف CPU بالا بدون دسترسی به مسیر ایمیج";
        }

        if (parentPid is 0 && cpuDelta.TotalMilliseconds > 600)
        {
            score += 10;
            reason ??= "والد ناشناخته با مصرف CPU بالا";
        }

        if (lowerPath.EndsWith(".scr", StringComparison.Ordinal) || lowerPath.EndsWith(".pif", StringComparison.Ordinal)
            || lowerPath.EndsWith(".hta", StringComparison.Ordinal) || lowerPath.EndsWith(".cpl", StringComparison.Ordinal)
            || lowerPath.EndsWith(".js", StringComparison.Ordinal) || lowerPath.EndsWith(".vbs", StringComparison.Ordinal))
        {
            score += 25;
            reason = "پسوند اجرایی غیرمعمول";
        }

        return score == 0 ? (0, string.Empty) : (Math.Min(100, score), reason ?? string.Empty);
    }
}
