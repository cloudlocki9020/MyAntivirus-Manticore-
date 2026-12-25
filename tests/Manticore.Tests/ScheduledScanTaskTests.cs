using Manticore.Core.Settings;
using Xunit;

namespace Manticore.Tests;

/// <summary>دستور ثبت/حذف اسکن زمان‌بندی‌شده در Task Scheduler.</summary>
public class ScheduledScanTaskTests
{
    [Fact]
    public void CreateCommand_QuotesPathsAndMode_AndUsesDailySchedule()
    {
        var cmd = ScheduledScanTask.BuildCreateCommand(@"C:\Program Files\Manticore\cli\manticore.exe",
            @"C:\Users\me\Downloads", 24, "full");
        Assert.Contains("schtasks /Create", cmd);
        Assert.Contains("/SC DAILY", cmd);
        Assert.Contains("/MO 1", cmd);
        Assert.Contains("ManticoreScheduledScan", cmd);
        Assert.Contains("scan", cmd);
        Assert.Contains("--full", cmd);
        Assert.Contains(@"/F", cmd);
    }

    [Fact]
    public void CreateCommand_SmartTypeUsesQuick_AndEmptyExeIsRejected()
    {
        var cmd = ScheduledScanTask.BuildCreateCommand(@"C:\Program Files\Manticore\manticore.exe", "C:\\", 72, "smart");
        Assert.Contains("--quick", cmd);
        Assert.Contains("/MO 3", cmd);
        Assert.Equal(string.Empty, ScheduledScanTask.BuildCreateCommand("   ", "C:\\", 24, "smart"));
    }

    [Fact]
    public void CreateCommand_RejectsRelativeExeOrEmbeddedQuotes()
    {
        // مسیر نسبی در Task Scheduler با دایرکتوری نامشخص اجرا می‌شود و کوتیشن
        // تزریق‌شده آرگومان /TR را می‌شکند.
        Assert.Equal(string.Empty,
            ScheduledScanTask.BuildCreateCommand("manticore.exe", "C:\\", 24, "smart"));
        Assert.Equal(string.Empty,
            ScheduledScanTask.BuildCreateCommand("C:\\Apps\\a\" /RU x \"", "C:\\", 24, "smart"));
    }

    [Fact]
    public void DeleteCommand_TargetsTheTaskName()
    {
        var cmd = ScheduledScanTask.BuildDeleteCommand();
        Assert.Contains("schtasks /Delete", cmd);
        Assert.Contains("ManticoreScheduledScan", cmd);
    }

    [Fact]
    public void Apply_OnNonWindows_ReportsUnavailable()
    {
        if (OperatingSystem.IsWindows()) return;
        var ok = ScheduledScanTask.TryApply(true, "/usr/bin/manticore", "/tmp", 24, "smart", out var message);
        Assert.False(ok);
        Assert.Contains("Windows", message);
    }
}
