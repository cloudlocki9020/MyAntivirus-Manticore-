using Manticore.Core.Diagnostics;
using Xunit;

namespace Manticore.Tests;

public class StartupDfaTests
{
    [Fact]
    public void FullSequence_ReachesRunningAndHealthy()
    {
        var d = StartupDfa.Run(new[]
        {
            StartupEvent.ModuleLoaded,
            StartupEvent.ProcessStarted,
            StartupEvent.CreatingWindow,
            StartupEvent.WindowShown,
            StartupEvent.StartupComplete,
        });

        Assert.Equal(StartupStage.Running, d.Stage);
        Assert.True(d.Healthy);
        Assert.True(d.Running);
        Assert.Null(d.ExpectedNext);
        Assert.Equal(StartupEvent.StartupComplete, d.LastEvent);
    }

    [Fact]
    public void StopsAfterModuleLoaded_ReportsHostLoadedAndExpectedProcessStarted()
    {
        var d = StartupDfa.Run(new[] { StartupEvent.ModuleLoaded });

        Assert.Equal(StartupStage.HostLoaded, d.Stage);
        Assert.False(d.Healthy);
        Assert.False(d.Running);
        Assert.Equal(StartupEvent.ProcessStarted, d.ExpectedNext);
        Assert.Contains("ProcessStarted", d.Summary);
    }

    [Fact]
    public void LegacyLogWithoutWindowShown_StillReachesRunning()
    {
        var content = """
            [2026-12-16 10:00:00Z] module loaded (pid 1, .NET 8, x64, exe C:\Manticore\Manticore.exe)
            [2026-12-16 10:00:01Z] process started (pid 1, .NET 8, x64) args: []
            [2026-12-16 10:00:01Z] creating main window
            [2026-12-16 10:00:02Z] startup complete: window and tray are up
            """;

        var d = StartupDfa.Analyze(content);

        Assert.Equal(StartupStage.Running, d.Stage);
        Assert.True(d.Healthy);
    }

    [Fact]
    public void FatalLogLine_ReportsFailed()
    {
        var content = """
            [2026-12-16 10:00:00Z] module loaded (pid 1, .NET 8, x64)
            [2026-12-16 10:00:01Z] process started (pid 1, .NET 8, x64) args: []
            [2026-12-16 10:00:01Z] creating main window
            [2026-12-16 10:00:01Z] unhandled before WPF startup: System.Windows.Markup.XamlParseException
            """;

        var d = StartupDfa.Analyze(content);

        Assert.Equal(StartupStage.Failed, d.Stage);
        Assert.Equal(StartupEvent.Fatal, d.LastEvent);
        Assert.False(d.Healthy);
        Assert.False(d.Running);
    }

    [Fact]
    public void TrayFailed_ReportsDegradedWithRunningWindow()
    {
        var d = StartupDfa.Run(new[]
        {
            StartupEvent.ModuleLoaded,
            StartupEvent.ProcessStarted,
            StartupEvent.CreatingWindow,
            StartupEvent.WindowShown,
            StartupEvent.TrayFailed,
        });

        Assert.Equal(StartupStage.Degraded, d.Stage);
        Assert.False(d.Healthy);
        Assert.True(d.Running);
    }

    [Fact]
    public void DuplicateModuleLoaded_IsRejectedByDfa()
    {
        var d = StartupDfa.Run(new[]
        {
            StartupEvent.ModuleLoaded,
            StartupEvent.ModuleLoaded,
        });

        Assert.Equal(StartupStage.Failed, d.Stage);
        Assert.Contains("Invalid event", d.Summary);
    }

    [Fact]
    public void Analyze_AppendOnlyLog_UsesNewestRun()
    {
        var content = """
            [2026-12-16 10:00:00Z] module loaded (pid 1, .NET 8, x64)
            [2026-12-16 10:00:01Z] process started (pid 1, .NET 8, x64) args: []
            [2026-12-16 10:00:01Z] creating main window
            [2026-12-16 10:00:02Z] main window shown
            [2026-12-16 10:00:02Z] startup complete: window and tray are up
            [2026-12-16 11:00:00Z] module loaded (pid 2, .NET 8, x64)
            [2026-12-16 11:00:01Z] process started (pid 2, .NET 8, x64) args: []
            """;

        var d = StartupDfa.Analyze(content);

        Assert.Equal(StartupStage.ManagedStarted, d.Stage);
        Assert.Equal(StartupEvent.CreatingWindow, d.ExpectedNext);
        Assert.False(d.Healthy);
    }

    [Fact]
    public void Analyze_MissingLog_ReportsNotLoaded()
    {
        var d = StartupDfa.Analyze(null);

        Assert.Equal(StartupStage.NotLoaded, d.Stage);
        Assert.False(d.Running);
        Assert.Equal(StartupEvent.ModuleLoaded, d.ExpectedNext);
    }
}
