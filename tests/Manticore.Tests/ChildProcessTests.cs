using Manticore.Core.Diagnostics;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// اجرای فرایند فرزند: یک پیاده‌سازی مشترک با مهلت واقعی و خواندن هم‌زمان
/// لوله‌ها. این تست‌ها روی لینوکس و ویندوز هر دو سبز می‌شوند (فقط echo و
/// خروجی بزرگ و مهلت).
/// </summary>
public class ChildProcessTests
{
    private static (string FileName, string[] Args) Echo()
    {
        if (OperatingSystem.IsWindows())
            return ("cmd.exe", new[] { "/c", "echo", "hello-child" });
        return ("/bin/sh", new[] { "-c", "echo hello-child" });
    }

    [Fact]
    public void Run_CapturesStdOutAndExitCodeZero()
    {
        var (file, args) = Echo();
        var result = ChildProcess.Run(file, args, TimeSpan.FromSeconds(20));
        Assert.False(result.TimedOut);
        Assert.Equal(0, result.ExitCode);
        Assert.True(result.Succeeded);
        Assert.Contains("hello-child", result.StdOut, StringComparison.Ordinal);
    }

    [Fact]
    public void Run_ReportsNonZeroExitCodeAndStderr()
    {
        var (file, args) = OperatingSystem.IsWindows()
            ? ("cmd.exe", new[] { "/c", "echo boom 1>&2 & exit 3" })
            : ("/bin/sh", new[] { "-c", "echo boom 1>&2; exit 3" });
        var result = ChildProcess.Run(file, args, TimeSpan.FromSeconds(20));
        Assert.Equal(3, result.ExitCode);
        Assert.False(result.Succeeded);
        Assert.Contains("boom", result.StdErr, StringComparison.Ordinal);
    }

    [Fact]
    public void Run_LargeOutputOnBothPipes_DoesNotDeadlock()
    {
        // رگرسیون: خواندن ترتیبی stdout و بعد stderr با خروجی بزرگ‌تر از بافر
        // (۶۴KB) قفل می‌کرد. هر دو لوله باید هم‌زمان خوانده شوند.
        var (file, args) = OperatingSystem.IsWindows()
            ? ("cmd.exe", new[] { "/c", "for /L %i in (1,1,3000) do @(echo out %i & echo err %i 1>&2)" })
            : ("/bin/sh", new[] { "-c", "i=1; while [ $i -le 3000 ]; do echo out $i; echo err $i >&2; i=$((i+1)); done" });
        var result = ChildProcess.Run(file, args, TimeSpan.FromSeconds(60));
        Assert.False(result.TimedOut);
        Assert.Equal(0, result.ExitCode);
        Assert.True(result.StdOut.Length > 10_000);
        Assert.True(result.StdErr.Length > 10_000);
    }

    [Fact]
    public void Run_TimesOutAndKillsTheProcess()
    {
        var (file, args) = OperatingSystem.IsWindows()
            ? ("cmd.exe", new[] { "/c", "ping -n 30 127.0.0.1 > NUL" })
            : ("/bin/sh", new[] { "-c", "sleep 30" });
        var started = DateTime.UtcNow;
        var result = ChildProcess.Run(file, args, TimeSpan.FromSeconds(1));
        Assert.True(result.TimedOut);
        Assert.Equal(-2, result.ExitCode);
        Assert.False(result.Succeeded);
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(20));
    }

    [Fact]
    public void Run_FeedsStandardInput()
    {
        var (file, args) = OperatingSystem.IsWindows()
            ? ("cmd.exe", new[] { "/c", "findstr x" })
            : ("/bin/sh", new[] { "-c", "cat" });
        var result = ChildProcess.Run(file, args, TimeSpan.FromSeconds(20), standardInput: "xyz-123");
        Assert.False(result.TimedOut);
        Assert.Contains("xyz-123", result.StdOut, StringComparison.Ordinal);
    }

    [Fact]
    public void Run_MissingExecutable_ReturnsFailureNotException()
    {
        var result = ChildProcess.Run("definitely-not-a-real-binary-xyz-987",
            Array.Empty<string>(), TimeSpan.FromSeconds(5));
        Assert.False(result.Succeeded);
        Assert.Equal(-1, result.ExitCode);
    }
}
