using System;
using Manticore.Core.Detection;
using Xunit;

namespace Manticore.Tests;

public class ProcessSuspicionTests
{
    private static readonly TimeSpan Idle = TimeSpan.Zero;

    [Fact]
    public void SystemProcessInWindowsFolder_IsNotFlagged()
    {
        var (score, _) = ProcessSuspicion.Score("svchost", @"C:\Windows\System32\svchost.exe", Idle, 600);
        Assert.Equal(0, score);
    }

    [Fact]
    public void UserWritablePath_IsFlagged()
    {
        var (score, reason) = ProcessSuspicion.Score("dropper", @"C:\Users\a\AppData\Local\Temp\dropper.exe", Idle, 100);
        Assert.True(score >= 35);
        Assert.False(string.IsNullOrEmpty(reason));
    }

    [Fact]
    public void SpoofedSystemNameFromUserPath_ScoresHigher()
    {
        var (score, _) = ProcessSuspicion.Score("svchost", @"C:\Users\a\Downloads\svchost.exe", Idle, 100);
        Assert.True(score >= 80);
    }

    [Fact]
    public void HighCpuWithoutReadablePath_IsFlagged()
    {
        var (score, _) = ProcessSuspicion.Score("unknown", "", TimeSpan.FromMilliseconds(500), 0);
        Assert.True(score > 0);
    }

    [Fact]
    public void ScreenSaverExtension_IsFlagged()
    {
        var (score, _) = ProcessSuspicion.Score("screensaver", @"C:\Windows\screen.scr", Idle, 10);
        Assert.True(score >= 25);
    }

    [Fact]
    public void EmptyPathAndIdleCpu_IsClean()
    {
        var (score, _unused) = ProcessSuspicion.Score("idle", "", Idle, 0);
        Assert.Equal(0, score);
    }
}
