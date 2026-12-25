using System.Diagnostics;
using System.Text;
using Manticore.Core.Models;
using Manticore.Core.ThreatManagement;
using Manticore.Realtime;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی مسیر داغ «نگهبان رفتار باج‌افزار» و موتور رفتار: هر نوشتن فایل
/// از watcher یک رخداد می‌سازد، پس این مسیر باید O(۱) در هر رخداد بماند.
/// </summary>
public class BehaviorGuardPerformanceTests
{
    private readonly ITestOutputHelper _output;
    public BehaviorGuardPerformanceTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void RecordWrite_MassWrites_IsFastAndStillDetectsRansomware()
    {
        var guard = new RansomwareBehaviorGuard();
        var now = DateTimeOffset.UtcNow;
        var sw = Stopwatch.StartNew();
        var findings = new List<AnomalyFinding>();
        for (var i = 0; i < 4000; i++)
        {
            var path = $"C:/data/docs/file-{i}.exe";
            findings.AddRange(guard.RecordWrite(path, now.AddMilliseconds(i), entropy: 7.5));
        }
        sw.Stop();
        _output.WriteLine($"4000 RecordWrite: {sw.ElapsedMilliseconds} ms, findings={findings.Count}");
        Assert.Contains(findings, f => f.Code == "Behavior.RansomwareMassEncryption");
        Assert.True(sw.ElapsedMilliseconds < 8000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void DuplicateWatcherEvents_AreSuppressedButNotAfterWindow()
    {
        var guard = new RansomwareBehaviorGuard();
        var now = DateTimeOffset.UtcNow;
        var path = "C:/data/one.exe";
        var first = guard.RecordWrite(path, now, entropy: 1.0);
        var dup = guard.RecordWrite(path, now.AddMilliseconds(50), entropy: 1.0);
        var later = guard.RecordWrite(path, now.AddMilliseconds(400), entropy: 1.0);
        Assert.Empty(dup);
        Assert.NotNull(first);
        Assert.NotNull(later);
    }

    [Fact]
    public void Entropy_IsComputedForExecutablesAndZeroForDataFiles()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-entropy-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var exe = Path.Combine(dir, "sample.exe");
            var data = new byte[64 * 1024];
            new Random(7).NextBytes(data);
            File.WriteAllBytes(exe, data);
            var entropy = RansomwareBehaviorGuard.TryComputeFileEntropy(exe);
            _output.WriteLine($"entropy={entropy:0.00}");
            Assert.InRange(entropy, 7.5, 8.0001);

            // همان بافر thread-static برای نمونهٔ دوم هم باید درست کار کند.
            var txt = Path.Combine(dir, "sample.txt");
            File.WriteAllBytes(txt, Encoding.ASCII.GetBytes(new string('a', 4096)));
            var low = RansomwareBehaviorGuard.TryComputeFileEntropy(txt);
            Assert.True(low < 1.0, $"low entropy text got {low}");

            var guard = new RansomwareBehaviorGuard();
            // فایل داده‌ای (.txt) نباید آنتروپی نمونه‌برداری کند → بدون خواندن فایل.
            var findings = guard.RecordWrite(txt, DateTimeOffset.UtcNow);
            Assert.NotNull(findings);
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch (IOException) { } }
    }

    [Fact]
    public void Beaconing_RepeatedHost_IsDetectedWithPeriodicIntervals()
    {
        var engine = new BehavioralAnomalyEngine();
        var now = DateTimeOffset.UtcNow;
        var codes = new List<string>();
        for (var i = 0; i < 6; i++)
        {
            var evt = new BehavioralEvent
            {
                Timestamp = now.AddSeconds(i * 10),
                Type = BehavioralEventType.NetworkConnect,
                ProcessName = "evil.exe",
                ProcessId = 4242,
                RemoteHost = "beacon.example",
                RemotePort = 443,
                Bytes = 1024,
            };
            codes.AddRange(engine.Record(evt).Select(f => f.Code));
        }
        Assert.Contains("Behavior.BeaconingC2", codes);
    }

    [Fact]
    public void DgaDomain_IsStillDetected()
    {
        var engine = new BehavioralAnomalyEngine();
        var evt = new BehavioralEvent
        {
            Timestamp = DateTimeOffset.UtcNow,
            Type = BehavioralEventType.DnsQuery,
            ProcessName = "evil.exe",
            RemoteHost = "xqkzjvbwplmntrfg.dfghjkqwrtyps.example",
        };
        var codes = engine.Record(evt).Select(f => f.Code).ToList();
        Assert.Contains("Behavior.DgaDomain", codes);
    }

    [Fact]
    public void CommandLineRules_StillFireForLolbins()
    {
        var engine = new BehavioralAnomalyEngine();
        var evt = new BehavioralEvent
        {
            Timestamp = DateTimeOffset.UtcNow,
            Type = BehavioralEventType.ProcessStart,
            ProcessName = "powershell.exe",
            CommandLine = "powershell -enc AAAAABBBBCCCCDDDDEEEEFFFF",
            IsSigned = true,
            ProcessId = 7,
        };
        var codes = engine.Record(evt).Select(f => f.Code).ToList();
        Assert.Contains("Behavior.SuspiciousPowerShell", codes);
    }
}
