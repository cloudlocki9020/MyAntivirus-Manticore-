using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.Signatures;
using Manticore.Core.ThreatManagement;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست‌های نسخهٔ ۲.۲۶.۰: مسیر قرنطینهٔ تکه‌ای، اسکن فایل بزرگ، سخت‌سازی
/// سیاست اجرای PowerShell و تگ‌گذاری منبع امضاهای فید.
/// </summary>
public class UpgradeHardeningTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-upgrade-tests", Guid.NewGuid().ToString("N"));
    public UpgradeHardeningTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private static ThreatInfo Threat(string path) => new()
    {
        FilePath = path,
        ThreatName = "Test.Large",
        DetectionType = DetectionType.SignatureHash,
        Severity = ThreatSeverity.High,
        Details = "test"
    };

    [Fact]
    public async Task Quarantine_StreamsFileLargerThanThreshold_AndRestoresItByteForByte()
    {
        var file = Path.Combine(_dir, "big.bin");
        var payload = new byte[QuarantineManager.StreamingThresholdBytes + 4096];
        RandomNumberGenerator.Fill(payload);
        await File.WriteAllBytesAsync(file, payload);

        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var record = q.Quarantine(Threat(file));
        Assert.False(File.Exists(file));
        var encrypted = File.ReadAllBytes(record.EncryptedFile);
        Assert.Equal("MQC3", Encoding.ASCII.GetString(encrypted, 0, 4));
        Assert.Equal(Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant(), record.Sha256);

        q.Restore(record.Id);

        Assert.True(File.Exists(file));
        Assert.Equal(payload.Length, new FileInfo(file).Length);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant(), record.Sha256);
        Assert.Equal(payload, await File.ReadAllBytesAsync(file));
    }

    [Fact]
    public void Quarantine_ChunkedPayloadTamperIsRejected()
    {
        var file = Path.Combine(_dir, "tamper.bin");
        var payload = new byte[QuarantineManager.StreamingThresholdBytes + 1024];
        RandomNumberGenerator.Fill(payload);
        File.WriteAllBytes(file, payload);
        var q = new QuarantineManager(Path.Combine(_dir, "q2"));
        var record = q.Quarantine(Threat(file));
        var bytes = File.ReadAllBytes(record.EncryptedFile);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(record.EncryptedFile, bytes);
        Assert.Throws<CryptographicException>(() => q.Restore(record.Id));
    }

    [Fact]
    public void HardeningScript_NeverUsesExecutionPolicyBypass()
    {
        var service = new WindowsHardeningService();
        var script = service.BuildScript(new[] { "firewall.outbound" }, strictOutbound: true);
        Assert.DoesNotContain("ExecutionPolicy", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Bypass", script, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void FeedEntries_CarrySourceAndUntrustedFlag_WhenMerged()
    {
        var db = new SignatureDatabase
        {
            Version = "1.0.0",
            Entries = new List<SignatureEntry>
            {
                new() { Name = "Base", Sha256 = new string('a', 64), Source = null }
            }
        };
        var incoming = new List<SignatureEntry>
        {
            new() { Name = "FeedEntry", Sha256 = new string('b', 64), Source = "malwarebazaar-hourly", Untrusted = true, ImportedAt = DateTime.UtcNow }
        };
        var merged = db.Merge(incoming, "1.0.0+feeds");
        Assert.Contains(merged.Entries, e => e.Name == "FeedEntry" && e.Source == "malwarebazaar-hourly" && e.Untrusted);
        Assert.Contains(merged.Entries, e => e.Name == "Base" && !e.Untrusted);
    }

    [Fact]
    public async Task LargeFile_IsScannedByHashInsteadOfBeingSkipped()
    {
        // فایل ۱۲۹ مگابایتی (بالاتر از سقف ۱۲۸ مگابایت) با هش شناخته‌شده در پایگاه.
        var file = Path.Combine(_dir, "huge.bin");
        var length = 129L * 1024 * 1024;
        using (var fs = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.SetLength(length);
            fs.Write(new byte[] { 0x4D, 0x5A, 0x90, 0x00 }, 0, 4);
        }
        string sha;
        using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var hasher = SHA256.Create())
            sha = Convert.ToHexString(hasher.ComputeHash(fs)).ToLowerInvariant();

        var db = new SignatureDatabase
        {
            Version = "1.0.0",
            Entries = new List<SignatureEntry> { new() { Name = "Huge.Test", Sha256 = sha, Severity = "High" } }
        };
        var engine = new ManticoreEngine(db);

        var result = engine.ScanFile(file);

        Assert.True(result.IsThreat);
        Assert.Equal("Huge.Test", result.Threat!.ThreatName);
        Assert.Equal(DetectionType.SignatureHash, result.Threat.DetectionType);
    }
}
