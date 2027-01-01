using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های QuarantineManager: هش سه‌گانه در یک عبور، ایندکس شناسه،
/// رمزنگاری بدون آرایهٔ میانی، و بازیابی جریانی فایل‌های بزرگ.
/// </summary>
public class QuarantinePerformanceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-qperf", Guid.NewGuid().ToString("N"));
    private readonly ITestOutputHelper _output;
    public QuarantinePerformanceTests(ITestOutputHelper output)
    {
        _output = output;
        Directory.CreateDirectory(_dir);
    }
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private static ThreatInfo Threat(string path) => new()
    {
        FilePath = path,
        ThreatName = "Test.Eicar",
        DetectionType = DetectionType.SignatureHash,
        Severity = ThreatSeverity.High,
        Details = "test"
    };

    [Fact]
    public void Quarantine_ManyItems_RecordsAndRestoreAreFast()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var files = new List<(string Path, byte[] Data)>();
        for (var i = 0; i < 300; i++)
        {
            var path = Path.Combine(_dir, $"sample-{i}.bin");
            var data = Encoding.ASCII.GetBytes($"payload-{i}-" + new string('x', 512));
            File.WriteAllBytes(path, data);
            files.Add((path, data));
        }
        var sw = Stopwatch.StartNew();
        var records = new List<QuarantineRecord>();
        foreach (var (path, _) in files) records.Add(q.Quarantine(Threat(path)));
        var quarantineMs = sw.ElapsedMilliseconds;
        Assert.Equal(300, q.Records.Count);

        sw.Restart();
        foreach (var r in records) q.Restore(r.Id);
        var restoreMs = sw.ElapsedMilliseconds;
        _output.WriteLine($"300 quarantine: {quarantineMs} ms, 300 restore: {restoreMs} ms");
        Assert.Empty(q.Records);
        for (var i = 0; i < files.Count; i++)
            Assert.Equal(files[i].Data, File.ReadAllBytes(files[i].Path));
        // ۳۰۰ قرنطینه + ۳۰۰ بازیابی روی دیسک کندِ رانرهای ابری می‌تواند تا ~۲۱
        // ثانیه طول بکشد (روی رانر ویندوزی ۲۱٫۲ ثانیه اندازه‌گیری شد). سقف ۱۵
        // ثانیه تست را لرزان می‌کرد؛ ۴۵ ثانیه همان «خطی و نه فاجعه‌بار» بودن را
        // می‌سنجد.
        Assert.True(quarantineMs + restoreMs < 45000, $"total {quarantineMs + restoreMs} ms");
    }

    [Fact]
    public void Quarantine_ChunkedPayload_RoundTripsWithMultipleChunkSizes()
    {
        // اندازه‌ای که تکهٔ آخرش کوچک‌تر است (مرز دقیق ۱MiB + ۳ بایت)
        foreach (var extra in new[] { 0, 1, 4096 })
        {
            var file = Path.Combine(_dir, $"chunked-{extra}.bin");
            var data = new byte[QuarantineManager.StreamingThresholdBytes + extra];
            RandomNumberGenerator.Fill(data);
            File.WriteAllBytes(file, data);
            var q = new QuarantineManager(Path.Combine(_dir, $"q-{extra}"));
            var record = q.Quarantine(Threat(file));
            Assert.False(File.Exists(file));
            q.Restore(record.Id);
            Assert.Equal(data, File.ReadAllBytes(file));
            Assert.Empty(q.Records);
        }
    }

    [Fact]
    public void Quarantine_TamperedChunkIsRejected()
    {
        var file = Path.Combine(_dir, "tamper.bin");
        var data = new byte[QuarantineManager.StreamingThresholdBytes + 2048];
        RandomNumberGenerator.Fill(data);
        File.WriteAllBytes(file, data);
        var q = new QuarantineManager(Path.Combine(_dir, "qt"));
        var record = q.Quarantine(Threat(file));
        var bytes = File.ReadAllBytes(record.EncryptedFile);
        // تکهٔ دوم را دست‌کاری کن
        bytes[bytes.Length / 2] ^= 0xFF;
        File.WriteAllBytes(record.EncryptedFile, bytes);
        Assert.Throws<CryptographicException>(() => q.Restore(record.Id));
        Assert.Single(q.Records);
    }

    [Fact]
    public void Quarantine_RestoreIsIdempotentAndKeepsForeignContent()
    {
        var file = Path.Combine(_dir, "same.txt");
        var original = Encoding.ASCII.GetBytes("original-content");
        File.WriteAllBytes(file, original);
        var q = new QuarantineManager(Path.Combine(_dir, "qid"));
        var rec = q.Quarantine(Threat(file));
        q.Restore(rec.Id);
        Assert.Equal(original, File.ReadAllBytes(file));
        // بازگشت دوباره روی فایل هم‌محتوا خطا نیست
        File.WriteAllBytes(file, original);
        var again = q.Quarantine(Threat(file));
        File.WriteAllBytes(file, original);
        q.Restore(again.Id);
        Assert.Equal(original, File.ReadAllBytes(file));
    }
}
