using System.Diagnostics;
using Manticore.Core.Diagnostics;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست‌های تشخیص «میزبان بیگانه»: لاگی که testhost.exe نوشته هیچ‌وقت WPF را
/// بالا نمی‌آورد، پس «شکست WPF/XAML» نتیجه‌گیری غلطی است. تشخیص باید
/// ForeignHost را ست کند، خلاصه را اصلاح کند و CLI به‌جای FAIL (کد ۲) هشدار
/// (کد ۱) بدهد. برای Manticore.exe واقعی رفتار قبلی دست‌نخورده می‌ماند.
/// </summary>
public class StartupForeignHostTests
{
    private const string TestHostLog = """
        [2026-12-26 15:12:30Z] module loaded (pid 1788, .NET 8.0.11, x64, exe C:\repo\tests\Manticore.App.Tests\bin\Release\net8.0-windows\testhost.exe)
        """;

    private const string RealAppLog = """
        [2026-12-16 19:53:18Z] module loaded (pid 5712, .NET 8.0.34, x64, exe C:\Program Files\Manticore\Manticore.exe)
        [2026-12-16 19:53:18Z] process started (pid 5712, .NET 8.0.34, x64) args: []
        [2026-12-16 19:53:18Z] creating main window
        [2026-12-16 19:53:20Z] startup complete: window and tray are up
        """;

    [Fact]
    public void TestHostLog_IsFlaggedAsForeignHost_AndSummaryDeniesXamlFailure()
    {
        var d = StartupDfa.Analyze(TestHostLog);

        Assert.Equal(StartupStage.HostLoaded, d.Stage);
        Assert.True(d.ForeignHost);
        Assert.False(d.Healthy);
        Assert.False(d.Running);
        Assert.Contains("testhost.exe", d.Summary);
        Assert.Contains("not a WPF/XAML failure", d.Summary);
        Assert.DoesNotContain("WPF/XAML initialization failed", d.Summary);
    }

    [Fact]
    public void DotnetHostLog_IsAlsoForeign()
    {
        var content = """
            [2026-12-26 15:12:30Z] module loaded (pid 42, .NET 8.0.11, x64, exe C:\Program Files\dotnet\dotnet.exe)
            """;
        var d = StartupDfa.Analyze(content);

        Assert.True(d.ForeignHost);
        Assert.Contains("dotnet.exe", d.Summary);
    }

    [Fact]
    public void RealManticoreLog_IsNotForeign_AndStaysHealthy()
    {
        var d = StartupDfa.Analyze(RealAppLog);

        Assert.False(d.ForeignHost);
        Assert.Equal(StartupStage.Running, d.Stage);
        Assert.True(d.Healthy);
    }

    [Fact]
    public void RealManticoreLog_StuckAtHostLoaded_StillReportsXamlFailure()
    {
        // رگرسیون: برای Manticore.exe واقعی، همان پیام قبلی باید بماند.
        var content = """
            [2026-12-16 19:53:18Z] module loaded (pid 5712, .NET 8.0.34, x64, exe C:\Program Files\Manticore\Manticore.exe)
            """;
        var d = StartupDfa.Analyze(content);

        Assert.False(d.ForeignHost);
        Assert.Equal(StartupStage.HostLoaded, d.Stage);
        Assert.Contains("WPF/XAML initialization failed", d.Summary);
    }

    [Fact]
    public void MixedLog_UsesTheNewestRunOnly()
    {
        // اجرای واقعی سالم، بعد یک اجرای testhost: آخرین اجرا میزبان بیگانه است.
        var content = RealAppLog + "\n" +
            "[2026-12-26 15:12:30Z] module loaded (pid 1788, .NET 8.0.11, x64, exe C:\\t\\testhost.exe)";
        var d = StartupDfa.Analyze(content);

        Assert.True(d.ForeignHost);
        Assert.Equal(StartupStage.HostLoaded, d.Stage);
    }

    [Fact]
    public void Cli_OnForeignHostLog_ExitsWithWarnCodeNotFail()
    {
        var cli = Path.Combine(AppContext.BaseDirectory, "manticore.dll");
        if (!File.Exists(cli)) return;
        var log = Path.Combine(Path.GetTempPath(), "manticore-foreign-" + Guid.NewGuid().ToString("N") + ".log");
        File.WriteAllText(log, TestHostLog);
        try
        {
            var psi = new ProcessStartInfo("dotnet", $"\"{cli}\" diagnose-startup \"{log}\"")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEnd();
            p.WaitForExit(30_000);
            Assert.Equal(1, p.ExitCode);
            Assert.Contains("[warn]", stdout);
            Assert.DoesNotContain("[fail]", stdout);
            Assert.Contains("foreign", stdout);
        }
        finally
        {
            try { File.Delete(log); } catch (IOException) { }
        }
    }
}
