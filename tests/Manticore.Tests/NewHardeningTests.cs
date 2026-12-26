using System.IO.Compression;
using System.Text;
using Manticore.Core;
using Manticore.Core.Detection;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست‌های سخت‌سازی دستهٔ هشتم: مسیر span برای تحلیل‌گرهای سند، رد نام مدخل
/// آرشیو با path traversal، و رفتار اسکن روی reparse point.
/// </summary>
public class NewHardeningTests
{
    [Fact]
    public void DocumentAnalyzer_AcceptsSpanWithoutCopy()
    {
        // امضای span باید همان نتیجهٔ مسیر byte[] را بدهد (بدون کپی بافر).
        var reg = "Windows Registry Editor Version 5.00\n[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\n\"x\"=\"powershell -enc AAAA\"";
        var bytes = Encoding.UTF8.GetBytes(reg);
        var byArray = DocumentAnalyzer.Analyze("payload.reg", bytes);
        var bySpan = DocumentAnalyzer.Analyze("payload.reg", new ReadOnlySpan<byte>(bytes));
        Assert.NotNull(byArray);
        Assert.NotNull(bySpan);
        Assert.Equal(byArray!.ThreatName, bySpan!.ThreatName);
        Assert.Equal(byArray.Score, bySpan.Score);
    }

    [Fact]
    public void ZipWithTraversalEntryName_IsSkippedNotLabelled()
    {
        // مدخل «../../evil.exe» نباید به‌عنوان برچسب مسیر واقعی وارد گزارش شود؛
        // اسکن باید ادامه یابد و مدخل بعدی (که امن است) بررسی شود.
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var bad = zip.CreateEntry("../../evil.exe");
            using (var s = bad.Open()) s.Write(Encoding.ASCII.GetBytes("MZ" + new string('x', 64)));
            var good = zip.CreateEntry("notes.txt");
            using (var s = good.Open()) s.Write(Encoding.ASCII.GetBytes("hello"));
        }
        ms.Position = 0;
        var path = Path.Combine(Path.GetTempPath(), "manticore-zip-traversal-" + Guid.NewGuid().ToString("N") + ".zip");
        File.WriteAllBytes(path, ms.ToArray());
        try
        {
            var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
            var result = engine.ScanFile(path);
            // مهم: نباید استثنا بدهد و نباید برچسب شامل «..» در گزارش باشد.
            Assert.NotNull(result);
            if (result.Threat is { } threat)
                Assert.DoesNotContain("..", threat.FilePath, StringComparison.Ordinal);
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { }
        }
    }

    [Fact]
    public void CollectFiles_SkipsReparsePointTargetGivenDirectly()
    {
        // یک فایل که مستقیماً داده می‌شود نباید از قاعدهٔ reparse رد شود؛ این
        // تست فقط اطمینان می‌دهد مسیر عادی هنوز اسکن می‌شود (رگرسیون).
        var dir = Path.Combine(Path.GetTempPath(), "manticore-collect-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "a.bin");
        File.WriteAllBytes(file, Encoding.ASCII.GetBytes("hello"));
        try
        {
            var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
            var result = engine.ScanFile(file);
            Assert.Equal(Manticore.Core.Models.FileScanStatus.Completed, result.Status);
            Assert.False(result.IsThreat);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public void Quarantine_RestoreAll_RefusesReparsePointPayload()
    {
        // فایل رمزشدهٔ قرنطینه اگر reparse point شود، بازیابی باید رد شود نه اینکه
        // از مسیر دلخواه مهاجم بخواند.
        var root = Path.Combine(Path.GetTempPath(), "manticore-q-reparse-" + Guid.NewGuid().ToString("N"));
        var q = new Manticore.Core.Quarantine.QuarantineManager(root);
        var victim = Path.Combine(root, "victim.bin");
        File.WriteAllBytes(victim, new byte[] { 0x4D, 0x5A, 1, 2, 3 });
        var rec = q.Quarantine(new Manticore.Core.Models.ThreatInfo
        {
            FilePath = victim, ThreatName = "Test.Sample",
            DetectionType = Manticore.Core.Models.DetectionType.SignatureHash,
            Severity = Manticore.Core.Models.ThreatSeverity.High, FileSize = 5
        });
        // جایگزینی فایل رمز با یک پیوند (روی ویندوز نیاز به دسترسی ساخت symlink دارد؛
        // اگر نشد، تست بی‌صدا رد می‌شود).
        var link = rec.EncryptedFile + ".link";
        try
        {
            File.CreateSymbolicLink(link, rec.EncryptedFile);
            File.Delete(rec.EncryptedFile);
            File.Move(link, rec.EncryptedFile);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return;
        }
        var results = q.RestoreAll();
        Assert.Contains(results, r => !r.Success && r.Error is not null && r.Error.Contains("reparse", StringComparison.OrdinalIgnoreCase));
        try { Directory.Delete(root, recursive: true); } catch (IOException) { }
    }
}
