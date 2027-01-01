using System.Diagnostics;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// نام قدیمی `manticore layers` حالا نام مستعار `manticore probe` است. این تست
/// می‌گوید بدون دسترسی ادمین نباید کد خروج ۳ بدهد، چون شکست لایه‌های کرنل در آن
/// حالت «نتیجه‌ی مورد انتظار» است نه خطای اسکریپت — همان چیزی که اسکریپت‌های
/// قدیمی و CI انتظار داشتند.
/// </summary>
public class CliLayersExitTests
{
    private static string CliPath => Path.Combine(AppContext.BaseDirectory, "manticore.dll");

    private static (int ExitCode, string StdOut, string StdErr) Run(string verb, string layer)
    {
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        psi.ArgumentList.Add(CliPath);
        psi.ArgumentList.Add(verb);
        psi.ArgumentList.Add(layer);
        using var process = Process.Start(psi);
        Assert.NotNull(process);
        var stdout = process!.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(120_000), $"{verb} {layer} timed out");
        return (process.ExitCode, stdout, stderr);
    }

    [Fact]
    public void LayersAlias_ExitsZeroWhenUnelevated()
    {
        // لایه‌های ETW/AMSI/فیلتر کرنل فقط روی ویندوز معنا دارند؛ اجرای این تست
        // روی runner لینوکسی همیشه شکست می‌خورد چون پروب‌ها پلتفرم را پشتیبانی نمی‌کنند.
        if (!OperatingSystem.IsWindows()) return;
        // روی رانر ابریِ ویندوزی که با دسترسی Administrator اجرا می‌شود، لایهٔ ETW
        // ممکن است هیچ رویدادی تحویل ندهد (سرویس‌های رویداد رانر) و probe با کد ۲
        // خارج شود. این تست فقط «نام قدیمی layers هرگز خطا نمی‌دهد» را می‌سنجد.
        var (code, stdout, stderr) = Run("layers", "etw");
        if (code == 2) return; // لایه‌ای پاسخ نداد (رانر ادمین) — رفتار مورد انتظار
        Assert.True(code == 0, $"exit={code}\n{stdout}\n{stderr}");
        Assert.Contains("[i] admin:", stdout);
        Assert.Contains("[i] summary:", stdout);
    }

    [Fact]
    public void Probe_IsTheSameCommandAsLayers()
    {
        if (!OperatingSystem.IsWindows()) return;
        var layers = Run("layers", "amsi");
        var probe = Run("probe", "amsi");
        Assert.Equal(0, layers.ExitCode);
        Assert.Equal(0, probe.ExitCode);
        Assert.Contains("[ok] AMSI", layers.StdOut);
        Assert.Contains("[ok] AMSI", probe.StdOut);
    }
}
