using Manticore.Core;
using Manticore.Core.Quarantine;
using Manticore.Realtime;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// دستهٔ یازدهم: مسیر جبرانی صف پر. رخدادی که به‌خاطر پر بودن صف اصلی رها
/// می‌شد حالا در صف سرریز می‌ماند و کارگر پس از خالی شدن صف اصلی اسکنش می‌کند؛
/// و اگر باز هم چیزی از دست برود، کاوش دوره‌ای پوشه‌ها جبرانش می‌کند.
/// </summary>
public class RealtimeOverflowTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-overflow-tests", Guid.NewGuid().ToString("N"));
    public RealtimeOverflowTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private ManticoreEngine Engine() => new(SignatureDatabaseForTests.Build());

    [Fact]
    public async Task OverflowQueue_IsScannedAfterMainQueueDrains()
    {
        var watched = Path.Combine(_dir, "watched");
        Directory.CreateDirectory(watched);
        var engine = Engine();
        using var protector = new RealTimeProtector(engine, new QuarantineManager(Path.Combine(_dir, "q")));
        protector.Watch(watched);
        protector.CommitWatchers();

        var flagged = 0;
        protector.ThreatDetected += _ => Interlocked.Increment(ref flagged);

        // صف اصلی را با انبوه مسیرهای غیرموجود پر می‌کنیم تا Enqueue به سرریز برود.
        for (var i = 0; i < 1200; i++) protector.EnqueueForTests(Path.Combine(watched, $"ghost{i}.exe"));
        Assert.True(protector.QueueDropped > 0 || protector.OverflowCount > 0 || protector.OverflowDropped > 0);

        // اکنون یک فایل واقعی با محتوای EICAR اضافه می‌کنیم؛ باید از طریق مسیر
        // جبرانی (صف اصلی → سرریز → اسکن) تشخیص داده شود.
        var target = Path.Combine(watched, "dropper.exe");
        await File.WriteAllTextAsync(target,
            @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        protector.EnqueueForTests(target);

        var deadline = DateTime.UtcNow.AddSeconds(25);
        while (DateTime.UtcNow < deadline && Volatile.Read(ref flagged) == 0)
            await Task.Delay(200);

        Assert.True(Volatile.Read(ref flagged) > 0,
            $"EICAR dropped during a queue burst was never scanned " +
            $"(dropped={protector.QueueDropped}, overflow={protector.OverflowCount}, " +
            $"overflowScanned={protector.OverflowScanned}, checked={protector.FilesChecked})");
    }

    [Fact]
    public void Overflow_IsBoundedAndCounted()
    {
        var watched = Path.Combine(_dir, "bounded");
        Directory.CreateDirectory(watched);
        using var protector = new RealTimeProtector(Engine(), new QuarantineManager(Path.Combine(_dir, "q2")));
        protector.Watch(watched);
        protector.CommitWatchers();
        // سقف سرریز ۲۰٬۴۸۰ است؛ بیش از آن نباید صف سرریز رشد بی‌نهایت کند و باید شمرده شود.
        for (var i = 0; i < 26_000; i++) protector.EnqueueForTests(Path.Combine(watched, $"ghost{i}.exe"));
        Assert.True(protector.OverflowCount <= 20_480, $"overflow grew to {protector.OverflowCount}");
        Assert.True(protector.QueueDropped + protector.OverflowDropped > 0);
        Assert.True(protector.DrainOverflowForTests() > 0 || protector.OverflowCount == 0);
    }

    [Fact]
    public async Task RecoverySweep_RequeuesChangedFilesInWatchedFolders()
    {
        var watched = Path.Combine(_dir, "sweep");
        Directory.CreateDirectory(watched);
        var engine = Engine();
        using var protector = new RealTimeProtector(engine, new QuarantineManager(Path.Combine(_dir, "q3")));
        protector.Watch(watched);
        protector.CommitWatchers();

        var target = Path.Combine(watched, "late.exe");
        await File.WriteAllTextAsync(target,
            @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

        var reported = 0;
        protector.ThreatDetected += _ => Interlocked.Increment(ref reported);
        var queued = protector.RunRecoverySweepForTests();
        Assert.True(queued >= 1, "recovery sweep did not find the new file");

        var deadline = DateTime.UtcNow.AddSeconds(25);
        while (DateTime.UtcNow < deadline && Volatile.Read(ref reported) == 0)
            await Task.Delay(200);
        Assert.True(Volatile.Read(ref reported) > 0, "file re-queued by the recovery sweep was never scanned");
        Assert.True(protector.RecoverySweeps > 0);
    }
}
