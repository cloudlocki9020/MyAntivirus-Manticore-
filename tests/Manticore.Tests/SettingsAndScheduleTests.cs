using Manticore.Core.Settings;
using Xunit;

namespace Manticore.Tests;

public class SettingsAndScheduleTests
{
    [Fact]
    public void Defaults_enable_startup_protection_and_daily_self_scan()
    {
        var s = new ManticoreSettings().Normalize();
        Assert.True(s.StartWithWindows);
        Assert.True(s.SelfScanEnabled);
        Assert.Equal(24, s.SelfScanIntervalHours);
        Assert.Equal("smart", s.SelfScanType);
        Assert.True(s.ThreatNotifications);
    }

    [Theory]
    [InlineData(0, 24)]
    [InlineData(-5, 24)]
    [InlineData(1, 6)]
    [InlineData(6, 6)]
    [InlineData(12, 12)]
    [InlineData(24, 24)]
    [InlineData(72, 72)]
    [InlineData(168, 168)]
    [InlineData(10, 12)]
    [InlineData(30, 24)]
    [InlineData(100, 72)]
    [InlineData(1000, 168)]
    public void Interval_is_normalized_to_an_allowed_value(int input, int expected)
    {
        Assert.Equal(expected, SelfScanPolicy.NormalizeInterval(input));
        Assert.Contains(SelfScanPolicy.NormalizeInterval(input), SelfScanPolicy.AllowedIntervalsHours);
    }

    [Fact]
    public void Scan_type_normalizes_to_smart_or_full()
    {
        Assert.Equal("full", SelfScanPolicy.NormalizeScanType("FULL"));
        Assert.Equal("smart", SelfScanPolicy.NormalizeScanType("quick"));
        Assert.Equal("smart", SelfScanPolicy.NormalizeScanType(null));
    }

    [Fact]
    public void Never_run_schedule_is_due_immediately()
    {
        var now = new DateTime(2026, 12, 17, 10, 0, 0, DateTimeKind.Utc);
        Assert.True(SelfScanPolicy.IsDue(true, null, 24, now));
        Assert.Equal(now, SelfScanPolicy.NextRunUtc(true, null, 24, now));
    }

    [Fact]
    public void Daily_schedule_becomes_due_one_day_after_last_run()
    {
        var last = new DateTime(2026, 12, 16, 9, 0, 0, DateTimeKind.Utc);
        Assert.False(SelfScanPolicy.IsDue(true, last, 24, last.AddHours(23)));
        Assert.True(SelfScanPolicy.IsDue(true, last, 24, last.AddHours(24)));
        Assert.Equal(last.AddHours(24), SelfScanPolicy.NextRunUtc(true, last, 24, last.AddHours(2)));
    }

    [Fact]
    public void Disabled_schedule_is_never_due_and_has_no_next_run()
    {
        var now = new DateTime(2026, 12, 17, 10, 0, 0, DateTimeKind.Utc);
        Assert.False(SelfScanPolicy.IsDue(false, null, 24, now));
        Assert.Null(SelfScanPolicy.NextRunUtc(false, null, 24, now));
        Assert.Null(SelfScanPolicy.NextRunUtc(false, now.AddDays(-5), 6, now));
    }

    [Fact]
    public void Every_six_hours_runs_on_the_configured_cadence()
    {
        var last = new DateTime(2026, 12, 17, 0, 0, 0, DateTimeKind.Utc);
        Assert.False(SelfScanPolicy.IsDue(true, last, 6, last.AddHours(5).AddMinutes(59)));
        Assert.True(SelfScanPolicy.IsDue(true, last, 6, last.AddHours(6)));
    }

    [Fact]
    public void Settings_round_trip_persists_and_normalizes()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-settings-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(dir, "settings.json");
        try
        {
            var saved = new ManticoreSettings
            {
                StartWithWindows = false,
                SelfScanEnabled = true,
                SelfScanIntervalHours = 500,
                SelfScanType = "FULL",
                LastSelfScanUtc = new DateTime(2026, 12, 17, 8, 30, 0, DateTimeKind.Utc),
                Exclusions = new List<string> { " C:\\Temp ", "", "c:\\temp", "D:\\Games" },
            };
            Assert.True(SettingsStore.Save(path, saved));

            var loaded = SettingsStore.Load(path);
            Assert.False(loaded.StartWithWindows);
            Assert.Equal(168, loaded.SelfScanIntervalHours);
            Assert.Equal("full", loaded.SelfScanType);
            Assert.Equal(saved.LastSelfScanUtc, loaded.LastSelfScanUtc);
            Assert.Equal(new[] { "C:\\Temp", "D:\\Games" }, loaded.Exclusions);
        }
        finally
        {
            try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch (IOException) { }
        }
    }

    [Fact]
    public void Missing_settings_file_returns_safe_defaults()
    {
        var path = Path.Combine(Path.GetTempPath(), "manticore-missing-" + Guid.NewGuid().ToString("N"), "settings.json");
        var loaded = SettingsStore.Load(path);
        Assert.True(loaded.StartWithWindows);
        Assert.True(loaded.SelfScanEnabled);
        Assert.Equal(24, loaded.SelfScanIntervalHours);
    }

    [Fact]
    public void Run_command_quotes_the_executable_path()
    {
        Assert.Equal("\"C:\\Program Files\\Manticore\\Manticore.exe\"",
            StartupRegistration.BuildRunCommand(@"C:\Program Files\Manticore\Manticore.exe"));
        Assert.Equal("\"C:\\Apps\\Manticore.exe\"",
            StartupRegistration.BuildRunCommand("\"C:\\Apps\\Manticore.exe\""));
        Assert.Equal(string.Empty, StartupRegistration.BuildRunCommand("   "));
    }

    [Fact]
    public void Run_command_rejects_relative_or_quoted_paths()
    {
        // مسیر نسبی در کلید Run با دایرکتوری جاری اجرا می‌شود، نه محل نصب؛
        // کوتیشن تزریق‌شده هم دستور را می‌شکند.
        Assert.Equal(string.Empty, StartupRegistration.BuildRunCommand("Manticore.exe"));
        Assert.Equal(string.Empty, StartupRegistration.BuildRunCommand("C:\\Apps\\Manticore.exe\" -c x"));
    }
}
