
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

        // اجرا از AppData/Temp/Downloads/Desktop امروز برای خیلی از برنامه‌های سالم
        // (مرورگرها، Discord، Slack، VS Code، نصب‌کننده‌ها) عادی است. قبلاً همین تنهایی
        // ۳۵ امتیاز می‌داد و بیشتر فرآیندها را «مشکوک» می‌کرد. حالا فقط یک نشانهٔ
        // کوچک است و وزن کامل را فقط با نشانهٔ قوی‌تر (مصرف CPU بالا) می‌گیرد.
        var fromUserWritable = lowerPath.Length > 0 && UserWritableMarkers.Any(m => lowerPath.Contains(m));
        if (fromUserWritable)
        {
            score += 10;
            reason = "از پوشه‌ی قابل‌نوشتن کاربر اجرا شده";
        }

        if (SystemNames.Contains(lowerName) && lowerPath.Length > 0
            && !lowerPath.StartsWith("c:\\windows\\", StringComparison.Ordinal))
        {
            score += 60;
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

        // پوشهٔ کاربر فقط با مصرف CPU بالا وزن بیشتری می‌گیرد؛ فرآیند بی‌کارِ
        // سالم در Downloads مشکوک نیست.
        if (fromUserWritable && cpuDelta.TotalMilliseconds > 400) score += 15;

        // جعل نام فرآیند سیستمی قوی‌ترین نشانه است؛ با مسیر کاربر وزن کامل می‌گیرد.
        if (fromUserWritable && SystemNames.Contains(lowerName) && lowerPath.Length > 0
            && !lowerPath.StartsWith("c:\\\\windows\\\\", StringComparison.Ordinal)) score += 20;

        // فقط پسوندهای واقعاً غیرمعمول برای یک «فرآیند در حال اجرا»؛ .js و .vbs را
        // ابزارهای سالم (node، اسکریپت‌های ویندوز) هم اجرا می‌کنند و دیگر به‌تنهایی
        // نشانهٔ مشکوک نیستند.
        if (lowerPath.EndsWith(".scr", StringComparison.Ordinal) || lowerPath.EndsWith(".pif", StringComparison.Ordinal)
            || lowerPath.EndsWith(".hta", StringComparison.Ordinal) || lowerPath.EndsWith(".cpl", StringComparison.Ordinal))
        {
            score += 20;
            reason = "پسوند اجرایی غیرمعمول";
        }

        return score == 0 ? (0, string.Empty) : (Math.Min(100, score), reason ?? string.Empty);
    }
}
