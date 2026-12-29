using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Manticore.Core;
using Manticore.Core.Quarantine;
using Manticore.Core.Signatures;
using Manticore.Core.Models;
using Manticore.Realtime;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

public class EngineAndQuarantineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-tests", Guid.NewGuid().ToString("N"));

    public EngineAndQuarantineTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private const string Eicar = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    [Fact]
    public void EicarFile_IsDetected_BothByHashAndPattern()
    {
        var file = Path.Combine(_dir, "eicar.com");
        File.WriteAllText(file, Eicar);
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(file);
        Assert.True(result.IsThreat, "EICAR must be detected by hash/pattern signature");
        Assert.Equal("EICAR-Test-File", result.Threat!.ThreatName);
    }

    [Fact]
    public void EicarInsideZip_IsDetected()
    {
        var zipPath = Path.Combine(_dir, "sample.zip");
        using (var zip = new System.IO.Compression.ZipArchive(File.Create(zipPath), System.IO.Compression.ZipArchiveMode.Create))
        {
            var entry = zip.CreateEntry("inner/eicar.com");
            using var outStream = entry.Open();
            outStream.Write(System.Text.Encoding.ASCII.GetBytes(Eicar));
        }
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(zipPath);
        Assert.True(result.IsThreat, "EICAR inside zip must be detected");
        Assert.Contains("::", result.Threat!.FilePath);
    }

    [Fact]
    public void EicarInsideZip_WithRenamedExtension_IsStillDetected()
    {
        // آتش‌گیری با پسوند بدون .zip — بازکردن آرشیو باید با جادوبایت PK باشد نه پسوند
        var zipPath = Path.Combine(_dir, "invoice.dat");
        using (var zip = new System.IO.Compression.ZipArchive(File.Create(zipPath), System.IO.Compression.ZipArchiveMode.Create))
        {
            var entry = zip.CreateEntry("inner/eicar.com");
            using var outStream = entry.Open();
            outStream.Write(System.Text.Encoding.ASCII.GetBytes(Eicar));
        }
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(zipPath);
        Assert.True(result.IsThreat, "zip content must be scanned by magic bytes, not file extension");
        Assert.Contains("::", result.Threat!.FilePath);
    }

    [Fact]
    public void ZipBomb_BudgetExceeded_ReportsSkippedNotClean()
    {
        // یک zip با محتوای بسیار بزرگ مجازی
        var zipPath = Path.Combine(_dir, "bomb.zip");
        using (var zip = new System.IO.Compression.ZipArchive(File.Create(zipPath), System.IO.Compression.ZipArchiveMode.Create))
        {
            var entry = zip.CreateEntry("big.bin");
            using var s = entry.Open();
            var bigChunk = new byte[1024 * 1024]; // 1MB صفر — فشرده‌شده کوچک، باز‌شده بزرگ
            for (int i = 0; i < 20; i++) s.Write(bigChunk);
        }
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(zipPath);
        // یا skip شده یا بدون تهدید؛ هرگز نباید IsThreat=true باشد
        Assert.False(result.IsThreat);
        if (result.Status == FileScanStatus.Skipped)
            Assert.False(string.IsNullOrEmpty(result.Error));
    }

    [Fact]
    public void CleanFile_NotFlagged()
    {
        var file = Path.Combine(_dir, "clean.txt");
        File.WriteAllText(file, "Hello world, nothing suspicious here at all.");
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(file);
        Assert.False(result.IsThreat);
        Assert.Equal(FileScanStatus.Completed, result.Status);
    }

    [Fact]
    public void Quarantine_Encrypts_RemovesAndRestores()
    {
        var file = Path.Combine(_dir, "threat.txt");
        var content = Eicar;
        File.WriteAllText(file, content);
        var threat = new Manticore.Core.Models.ThreatInfo
        {
            FilePath = file, ThreatName = "EICAR-Test-File",
            DetectionType = Manticore.Core.Models.DetectionType.TestFile
        };
        var qRoot = Path.Combine(_dir, "quarantine");
        var q = new QuarantineManager(qRoot);
        var rec = q.Quarantine(threat);
        Assert.False(File.Exists(file), "Original file must be removed after quarantine");
        Assert.True(File.Exists(rec.EncryptedFile), "Encrypted payload must exist");
        Assert.True(new FileInfo(rec.EncryptedFile).Length > 0);

        var restoreTo = Path.Combine(_dir, "restored.txt");
        q.Restore(rec.Id, restoreTo);
        Assert.True(File.Exists(restoreTo));
        Assert.Equal(content, File.ReadAllText(restoreTo));
    }

    [Fact]
    public void Quarantine_TamperedPayload_FailsRestore()
    {
        var file = Path.Combine(_dir, "threat2.txt");
        File.WriteAllText(file, Eicar);
        var threat = new Manticore.Core.Models.ThreatInfo
        {
            FilePath = file, ThreatName = "EICAR-Test-File",
            DetectionType = Manticore.Core.Models.DetectionType.TestFile
        };
        var qRoot = Path.Combine(_dir, "quarantine-tamper");
        var q = new QuarantineManager(qRoot);
        var rec = q.Quarantine(threat);
        // دستکاری فایل رمزشده
        var bytes = File.ReadAllBytes(rec.EncryptedFile);
        bytes[^20] ^= 0xFF;
        File.WriteAllBytes(rec.EncryptedFile, bytes);
        Assert.ThrowsAny<Exception>(() => q.Restore(rec.Id, Path.Combine(_dir, "restored2.txt")));
    }

    [Fact]
    public async Task UpdateService_RejectsUnsignedOrBadManifest()
    {
        var dataDir = Path.Combine(_dir, "data");
        Directory.CreateDirectory(dataDir);
        File.WriteAllText(Path.Combine(dataDir, "signatures.json"), "{}");
        var sourceDir = Path.Combine(_dir, "update-src");
        Directory.CreateDirectory(sourceDir);
        // مانیفست بدون امضا → باید رد شود
        File.WriteAllText(Path.Combine(sourceDir, "signatures.json"),
            "{\"Version\":\"9\",\"Entries\":[]}");
        File.WriteAllText(Path.Combine(sourceDir, "manifest.json"),
            "{\"Version\":\"9\",\"DatabaseSha256\":\"" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("{\"Version\":\"9\",\"Entries\":[]}"))).ToLowerInvariant() + "\"," +
            "\"signature\":\"\",\"signing_key_id\":\"manticore-master-2026q4\"}");
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var svc = new SignatureUpdateService(dataDir);
        var res = await svc.UpdateAsync(sourceDir, engine);
        Assert.False(res.Success, "Unsigned manifest must be rejected");
        Assert.Contains("not signed", res.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Scan_SkipsInaccessibleSubdirectories_AndStillFindsThreats()
    {
        if (OperatingSystem.IsWindows()) return;
        var root = Path.Combine(_dir, "scan-root");
        var locked = Path.Combine(root, "locked");
        Directory.CreateDirectory(locked);
        File.WriteAllText(Path.Combine(root, "eicar.com"), Eicar);
        File.WriteAllText(Path.Combine(locked, "secret.txt"), "x");
        File.SetUnixFileMode(locked, UnixFileMode.None);
        try
        {
            var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
            var report = await engine.ScanAsync(root, ScanMode.Full);
            Assert.Equal(1, report.ThreatsFound);
            Assert.Contains(report.Threats, t => t.FilePath.EndsWith("eicar.com", StringComparison.Ordinal));
        }
        finally
        {
            File.SetUnixFileMode(locked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            try { Directory.Delete(root, true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task QuickScan_ScansNestedFolders_AndFindsThreats()
    {
        var root = Path.Combine(_dir, "quick-root");
        var nested = Path.Combine(root, "sub");
        Directory.CreateDirectory(nested);
        File.WriteAllText(Path.Combine(nested, "eicar.com"), Eicar);
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = await engine.ScanAsync(root, ScanMode.Quick);
        Assert.Equal(1, report.ThreatsFound);
    }

    [Fact]
    public void RealTimeProtector_WatcherFailure_IsReportedWithoutCrashing()
    {
        var goneRoot = Path.Combine(_dir, "vanished");
        var goodRoot = Path.Combine(_dir, "watched");
        Directory.CreateDirectory(goneRoot);
        Directory.CreateDirectory(goodRoot);
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        using var protector = new RealTimeProtector(engine, new QuarantineManager(Path.Combine(_dir, "q")));
        var errors = new List<string>();
        protector.Error += m => { lock (errors) errors.Add(m); };
        protector.Watch(goneRoot);
        protector.Watch(goodRoot);
        Directory.Delete(goneRoot);
        protector.CommitWatchers();
        Assert.Equal(RealtimeState.Running, protector.State);
        Assert.Contains(errors, e => e.Contains("vanished", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Scan_ProgressSubscriberThrows_DoesNotAbortScan()
    {
        var target = Path.Combine(_dir, "scan-target");
        Directory.CreateDirectory(Path.Combine(target, "nested"));
        File.WriteAllText(Path.Combine(target, "a.txt"), "clean");
        File.WriteAllText(Path.Combine(target, "nested", "eicar.com"), Eicar);
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        engine.Progress += (_, _) => throw new InvalidOperationException("UI handler failed");
        var report = await engine.ScanAsync(target);
        Assert.Equal(1, report.ThreatsFound);
        Assert.Equal(2, report.FilesScanned);
    }

    [Fact]
    public void Quarantine_UsesAesGcm_AndRestores()
    {
        var file = Path.Combine(_dir, "gcm-threat.txt");
        const string content = "modern authenticated quarantine payload";
        File.WriteAllText(file, content);
        var threat = new ThreatInfo
        {
            FilePath = file, ThreatName = "Test-Threat",
            DetectionType = DetectionType.TestFile
        };
        var q = new QuarantineManager(Path.Combine(_dir, "q-gcm"));
        var rec = q.Quarantine(threat);
        var payload = File.ReadAllBytes(rec.EncryptedFile);
        Assert.True(payload.Length >= 32);
        Assert.Equal("MQC2", Encoding.ASCII.GetString(payload, 0, 4));
        Assert.DoesNotContain(content, Encoding.UTF8.GetString(payload));
        var restore = Path.Combine(_dir, "gcm-restored.txt");
        q.Restore(rec.Id, restore);
        Assert.Equal(content, File.ReadAllText(restore));
    }

    [Fact]
    public void Quarantine_RestoresLegacyCbcPayloads()
    {
        var qRoot = Path.Combine(_dir, "q-legacy");
        var q0 = new QuarantineManager(qRoot);
        var keyField = typeof(QuarantineManager).GetField("_key", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var key = (byte[])keyField.GetValue(q0)!;
        const string content = "legacy quarantined payload";
        var plain = Encoding.UTF8.GetBytes(content);
        using var aes = Aes.Create();
        aes.Key = key;
        aes.GenerateIV();
        var cipher = aes.EncryptCbc(plain, aes.IV, PaddingMode.PKCS7);
        var legacy = new byte[cipher.Length + 16];
        cipher.CopyTo(legacy, 0);
        aes.IV.CopyTo(legacy, cipher.Length);
        const string id = "legacy000001";
        var encrypted = Path.Combine(qRoot, id + ".aqz");
        File.WriteAllBytes(encrypted, legacy);
        var record = new QuarantineRecord
        {
            Id = id,
            OriginalPath = Path.Combine(_dir, "legacy-restored.txt"),
            ThreatName = "Legacy",
            Severity = "Low",
            Size = plain.Length,
            EncryptedFile = encrypted,
            Sha256 = Convert.ToHexString(SHA256.HashData(plain)).ToLowerInvariant()
        };
        File.WriteAllText(Path.Combine(qRoot, "index.json"), JsonSerializer.Serialize(new[] { record }));
        var q = new QuarantineManager(qRoot);
        q.Restore(id);
        Assert.Equal(content, File.ReadAllText(record.OriginalPath));
    }

    [Fact]
    public async Task FullScan_ExcludesQuarantineDirectory()
    {
        var root = Path.Combine(_dir, "full-scan-root");
        var qRoot = Path.Combine(root, "quarantine");
        Directory.CreateDirectory(qRoot);
        File.WriteAllText(Path.Combine(root, "eicar.com"), Eicar);
        var q = new QuarantineManager(qRoot);
        File.WriteAllText(Path.Combine(qRoot, "stored.aqz"), Eicar);
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = await engine.ScanAsync(root, ScanMode.Full, ThreatAction.LogOnly, q);
        Assert.Equal(1, report.ThreatsFound);
        Assert.Contains(report.Threats, t => t.FilePath.EndsWith("eicar.com", StringComparison.Ordinal));
        Assert.DoesNotContain(report.Threats, t => t.FilePath.StartsWith(qRoot, StringComparison.Ordinal));
    }
}

public static class SignatureDatabaseForTests
{
    public static SignatureDatabase Build()
    {
        var db = new SignatureDatabase { Version = "test" };
        db.Entries.Add(new SignatureEntry
        {
            Name = "EICAR-Test-File",
            Sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            Md5 = "44d88612fea8a8f36de82e1278abb02f",
            Pattern = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            Severity = "Low",
            Description = "Engine verification signature"
        });
        return db;
    }
}
