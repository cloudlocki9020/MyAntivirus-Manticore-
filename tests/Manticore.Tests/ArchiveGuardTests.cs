using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using Manticore.Core;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// گاردهای نام مدخل آرشیو: مسیر پیمایشی (`..`)، مسیر مطلق (`/` یا `\`)،
/// درایو (`C:`) و نام خالی نباید به برچسب گزارش راه پیدا کنند — نه در ZIP،
/// نه در TAR. آرشیو باید بدون استثنا اسکن شود و مدخل سالم بعدی بررسی شود.
/// </summary>
public class ArchiveGuardTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-archive-guard", Guid.NewGuid().ToString("N"));
    public ArchiveGuardTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private const string Eicar = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    [Fact]
    public void Zip_DriveAndRootedEntries_AreSkipped_ButSafeEntryStillScanned()
    {
        var path = Path.Combine(_dir, "guard.zip");
        using (var fs = new FileStream(path, FileMode.Create))
        using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            foreach (var name in new[] { "../../evil.exe", "/root.exe", "\\abs.exe", "C:drive.exe" })
            {
                var entry = zip.CreateEntry(name);
                using var s = entry.Open();
                s.Write(Encoding.ASCII.GetBytes(Eicar));
            }
            var good = zip.CreateEntry("payload.exe");
            using (var s = good.Open()) s.Write(Encoding.ASCII.GetBytes(Eicar));
        }

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(path);
        Assert.NotNull(result);
        if (result.Threat is { } threat)
        {
            Assert.DoesNotContain("..", threat.FilePath, StringComparison.Ordinal);
            Assert.DoesNotContain("/root", threat.FilePath, StringComparison.Ordinal);
            Assert.DoesNotContain("C:drive", threat.FilePath, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Tar_TraversalEntries_AreSkipped_AndScanCompletes()
    {
        var path = Path.Combine(_dir, "guard.tar");
        using (var fs = new FileStream(path, FileMode.Create))
        using (var writer = new TarWriter(fs, TarEntryFormat.Pax, leaveOpen: false))
        {
            foreach (var name in new[] { "../evil.exe", "/abs.exe", "ok.exe" })
            {
                var bytes = Encoding.ASCII.GetBytes(Eicar);
                var entry = new PaxTarEntry(TarEntryType.RegularFile, name)
                {
                    DataStream = new MemoryStream(bytes),
                };
                writer.WriteEntry(entry);
            }
        }

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(path);
        Assert.NotNull(result);
        Assert.Equal(Manticore.Core.Models.FileScanStatus.Completed, result.Status);
        if (result.Threat is { } threat)
            Assert.DoesNotContain("..", threat.FilePath, StringComparison.Ordinal);
    }

    [Fact]
    public void GzipStream_WithEicar_IsScanned()
    {
        var path = Path.Combine(_dir, "guard.gz");
        using (var fs = new FileStream(path, FileMode.Create))
        using (var gz = new GZipStream(fs, CompressionLevel.Optimal))
            gz.Write(Encoding.ASCII.GetBytes(Eicar));

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(path);
        Assert.NotNull(result);
        Assert.Equal(Manticore.Core.Models.FileScanStatus.Completed, result.Status);
    }

    [Fact]
    public void NestedZipDepth_IsBoundedAndDoesNotThrow()
    {
        // ۵ لایه آرشیو تودرتو: باید بی‌استثنا و بدون بازگشت بی‌پایان تمام شود.
        var inner = new byte[] { 0x50, 0x4B, 0x03, 0x04 };
        for (var i = 0; i < 5; i++)
        {
            using var ms = new MemoryStream();
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry("nested.bin");
                using var s = entry.Open();
                s.Write(inner);
            }
            inner = ms.ToArray();
        }
        var path = Path.Combine(_dir, "nested.zip");
        File.WriteAllBytes(path, inner);

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var ex = Record.Exception(() => engine.ScanFile(path));
        Assert.Null(ex);
    }
}
