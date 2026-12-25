using System.Diagnostics;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// کد خروج `manticore layers`: بدون دسترسی ادمین نباید ۲ برگردد، چون شکست
/// لایه‌های کرنل در آن حالت «نتیجه‌ی مورد انتظار» است نه خطا.
/// </summary>
public class CliLayersExitTests
{
    [Fact]
    public void LayersCommand_ExitsZeroWhenUnelevated()
    {
        // لایه‌های ETW/AMSI/فیلتر کرنل فقط روی ویندوز معنا دارند؛ اجرای این تست
        // روی runner لینوکسی همیشه شکست می‌خورد چون پروب‌ها پلتفرم را پشتیبانی نمی‌کنند.
        if (!OperatingSystem.IsWindows()) return;
        var cli = Path.Combine(AppContext.BaseDirectory, "manticore.dll");
        Assert.True(File.Exists(cli), cli);
        var psi = new ProcessStartInfo("dotnet", $"\"{cli}\" layers etw")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        using var process = Process.Start(psi);
        Assert.NotNull(process);
        var stdout = process!.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(60_000), "layers command timed out");
        Assert.True(process.ExitCode == 0, $"exit={process.ExitCode}\n{stdout}\n{stderr}");
        Assert.Contains("[i] admin:", stdout);
        Assert.Contains("did not respond as expected", stdout);
        Assert.Contains("exit code 0 (not a failure)", stdout);
    }
}
