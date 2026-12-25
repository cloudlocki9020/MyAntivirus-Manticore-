using Manticore.Core;
using Manticore.Core.Signatures;
using Manticore.Realtime;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// «ریکاوری خودکار» محافظت لحظه‌ای: پایشگرهای فایل‌سیستم پس از خطا/سرریز باید
/// بدون دخالت کاربر بازسازی شوند، و شمارنده‌های سلامت درست گزارش شوند.
/// </summary>
public class RealtimeRecoveryTests
{
    private static ManticoreEngine Engine() => new(new SignatureDatabase
    {
        Version = "2.19.0-test",
        UpdatedAt = DateTime.UtcNow,
        Entries = new List<SignatureEntry>()
    });

    [Fact]
    public void EnsureWatchersAlive_RearmsWatchersForStoppedAndRunningStates()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-rt-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            using var protector = new RealTimeProtector(Engine());
            protector.Watch(dir);
            protector.CommitWatchers();
            Assert.Equal(1, protector.WatcherCount);
            Assert.Equal(0, protector.EnsureWatchersAlive()); // همه زنده‌اند

            protector.Stop();
            Assert.Equal(0, protector.WatcherCount);
            // وقتی متوقف است، هیچ پایشگری نباید ساخته شود.
            Assert.Equal(0, protector.EnsureWatchersAlive());
            Assert.Equal(0, protector.WatcherCount);
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch (IOException) { } }
    }

    [Fact]
    public void EnsureWatchersAlive_RebuildsMissingWatcherAfterStateIsRunning()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-rt-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            using var protector = new RealTimeProtector(Engine());
            protector.Watch(dir);
            protector.CommitWatchers();
            Assert.Equal(1, protector.WatcherCount);
            // شبیه‌سازی «پایشگر مرده»: Stop پایشگرها را دور می‌ریزد و سپس وضعیت
            // را دستی به Running برمی‌گردانیم (همان چیزی که پس از خطای بافر رخ می‌دهد).
            protector.Stop();
            protector.RestoreRunningForTests();
            var repaired = protector.EnsureWatchersAlive();
            Assert.Equal(1, repaired);
            Assert.Equal(1, protector.WatcherCount);
            Assert.Equal(1, protector.WatchRestarts);
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch (IOException) { } }
    }

    [Fact]
    public void LastFileActivity_IsUpdatedByWatcherEvents()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-rt-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            using var protector = new RealTimeProtector(Engine());
            protector.Watch(dir);
            protector.CommitWatchers();
            var before = protector.LastFileActivityUtc;
            File.WriteAllText(Path.Combine(dir, "trigger.txt"), "hello");
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (protector.LastFileActivityUtc <= before && DateTime.UtcNow < deadline)
                Thread.Sleep(50);
            Assert.True(protector.LastFileActivityUtc > before, "watcher event did not update LastFileActivityUtc");
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch (IOException) { } }
    }
}
