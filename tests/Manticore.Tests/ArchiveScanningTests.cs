using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Xunit;

namespace Manticore.Tests;

public class ArchiveScanningTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-archive-tests", Guid.NewGuid().ToString("N"));
    private const string Eicar = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    public ArchiveScanningTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private static byte[] Gzip(byte[] content)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
            gzip.Write(content);
        return output.ToArray();
    }

    private static byte[] Tar(params (string Name, byte[] Content)[] files)
    {
        using var output = new MemoryStream();
        using (var writer = new TarWriter(output, TarEntryFormat.Ustar, leaveOpen: true))
            foreach (var (name, content) in files)
            {
                var entry = new UstarTarEntry(TarEntryType.RegularFile, name);
                entry.DataStream = new MemoryStream(content);
                writer.WriteEntry(entry);
            }
        return output.ToArray();
    }

    private FileScanResult ScanBytes(string fileName, byte[] bytes)
    {
        var path = Path.Combine(_dir, fileName);
        File.WriteAllBytes(path, bytes);
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        return engine.ScanFile(path);
    }

    [Fact]
    public void EicarInsideGzip_IsDetected()
    {
        var result = ScanBytes("sample.gz", Gzip(Encoding.ASCII.GetBytes(Eicar)));
        Assert.True(result.IsThreat, "EICAR inside gzip must be detected");
        Assert.Equal("EICAR-Test-File", result.Threat!.ThreatName);
        Assert.Contains("::gunzip", result.Threat.FilePath);
    }

    [Fact]
    public void EicarInsideTar_IsDetected_ByMagicEvenWithRenamedExtension()
    {
        var tar = Tar(("readme.txt", Encoding.ASCII.GetBytes("clean")), ("payload.dat", Encoding.ASCII.GetBytes(Eicar)));
        var result = ScanBytes("archive.bin", tar);
        Assert.True(result.IsThreat, "EICAR inside tar must be detected by magic bytes");
        Assert.Equal("EICAR-Test-File", result.Threat!.ThreatName);
    }

    [Fact]
    public void TarEntry_WithHashOnlySignature_IsExtractedAndDetected()
    {
        var payload = Encoding.ASCII.GetBytes("MANTICORE-TAR-ENTRY-HASH-ONLY-TEST-CONTENT");
        var tar = Tar(("readme.txt", Encoding.ASCII.GetBytes("clean")), ("payload.dat", payload));
        var path = Path.Combine(_dir, "hashonly.tar");
        File.WriteAllBytes(path, tar);
        var db = SignatureDatabaseForTests.Build();
        db.Entries.Add(new Manticore.Core.Signatures.SignatureEntry
        {
            Name = "Test.Tar.Entry",
            Sha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(payload)).ToLowerInvariant(),
            Severity = "High",
            Description = "entry hash only"
        });
        var result = new ManticoreEngine(db).ScanFile(path);
        Assert.True(result.IsThreat);
        Assert.Equal("Test.Tar.Entry", result.Threat!.ThreatName);
        Assert.Contains("payload.dat", result.Threat.FilePath);
    }

    [Fact]
    public void EicarInsideTarGz_IsDetected()
    {
        var tarGz = Gzip(Tar(("inner/eicar.com", Encoding.ASCII.GetBytes(Eicar))));
        var result = ScanBytes("sample.tar.gz", tarGz);
        Assert.True(result.IsThreat, "EICAR inside tar.gz must be detected");
        Assert.Equal("EICAR-Test-File", result.Threat!.ThreatName);
        Assert.Contains("::gunzip", result.Threat.FilePath);
    }

    [Fact]
    public void CleanTarAndGzip_AreNotFlagged()
    {
        var tarResult = ScanBytes("clean.tar", Tar(("note.txt", Encoding.ASCII.GetBytes("nothing malicious here"))));
        Assert.False(tarResult.IsThreat);
        Assert.Equal(FileScanStatus.Completed, tarResult.Status);

        var gzipResult = ScanBytes("clean.gz", Gzip(Encoding.ASCII.GetBytes("nothing malicious here")));
        Assert.False(gzipResult.IsThreat);
        Assert.Equal(FileScanStatus.Completed, gzipResult.Status);
    }

    [Fact]
    public void GzipExpansionLimit_ReportsSkippedNotClean()
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            var chunk = new byte[1024 * 1024];
            for (var i = 0; i < 33; i++) gzip.Write(chunk);
        }
        var result = ScanBytes("bomb.gz", output.ToArray());
        Assert.False(result.IsThreat);
        Assert.Equal(FileScanStatus.Skipped, result.Status);
        Assert.False(string.IsNullOrEmpty(result.Error));
    }
}
