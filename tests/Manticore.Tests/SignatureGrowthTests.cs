using System.IO.Compression;
using System.Text;
using Manticore.Core;
using Manticore.Core.Detection;
using Manticore.Core.Signatures;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// پایگاه امضاها چطور رشد می‌کند: آرشیو ZIP مالویربازار، SHA-1 در تکراری‌گیری،
/// و حافظه‌ی ایمنی قرنطینه. این‌ها هستند که پوشش واقعی را بالا می‌برند.
/// </summary>
public class SignatureGrowthTests
{
    private static byte[] Zip(params (string Name, string Body)[] items)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, body) in items)
            {
                var entry = zip.CreateEntry(name);
                using var s = entry.Open();
                s.Write(Encoding.UTF8.GetBytes(body));
            }
        }
        return ms.ToArray();
    }

    [Fact]
    public void MalwareBazaarZip_ReadsHashesFromEntryNames()
    {
        var h1 = new string('a', 64);
        var h2 = new string('b', 64);
        var bytes = Zip((h1 + ".exe", "MZ"), (h2 + ".elf", "ELF"), ("readme.txt", "x"));
        var warnings = new List<string>();
        var entries = OpenThreatImporter.MalwareBazaarZip(bytes, 100, warnings);
        Assert.Equal(2, entries.Count);
        Assert.Contains(entries, e => e.Sha256 == h1 && e.Name.Contains("MalwareBazaar"));
        Assert.Contains(entries, e => e.Sha256 == h2);
        Assert.All(entries, e => Assert.Equal("abuse.ch", e.Vendor));
    }

    [Fact]
    public void MalwareBazaarZip_CapsAtMaxEntries()
    {
        var items = Enumerable.Range(0, 20)
            .Select(i => (Name: i.ToString("x2") + new string('a', 62) + ".bin", Body: "x"))
            .ToArray();
        var bytes = Zip(items);
        var warnings = new List<string>();
        var entries = OpenThreatImporter.MalwareBazaarZip(bytes, 5, warnings);
        Assert.Equal(5, entries.Count);
    }

    [Fact]
    public void MalwareBazaarZip_RejectsNonZip()
    {
        var warnings = new List<string>();
        Assert.Throws<FormatException>(() => OpenThreatImporter.MalwareBazaarZip(Encoding.UTF8.GetBytes("not a zip at all"), 10, warnings));
    }

    [Fact]
    public void Merge_DeduplicatesBySha1()
    {
        var db = new SignatureDatabase { Version = "1.0", Entries = new List<SignatureEntry>() };
        var sha1 = new string('c', 40);
        var first = db.Merge(new[] { new SignatureEntry { Name = "one", Sha1 = sha1 } }, "1.0");
        var second = first.Merge(new[] { new SignatureEntry { Name = "two", Sha1 = sha1 } }, "1.0");
        Assert.Equal(1, second.Count);
    }

    [Fact]
    public void Merge_KeepsEntriesWithDifferentSha1()
    {
        var db = new SignatureDatabase { Version = "1.0", Entries = new List<SignatureEntry>() };
        var merged = db.Merge(new[]
        {
            new SignatureEntry { Name = "one", Sha1 = new string('d', 40) },
            new SignatureEntry { Name = "two", Sha1 = new string('e', 40) }
        }, "1.0");
        Assert.Equal(2, merged.Count);
    }

    [Fact]
    public void MalwareBazaarCsv_ImportsSha1Column()
    {
        var csv = "sha256_hash,sha1_hash,md5_hash,signature,file_name,imphash,tags\n" +
                           new string('f', 64) + "," + new string('1', 40) + "," + new string('2', 32) + ",AgentTesla,x.exe,,\"exe\"\n";
        var entries = ThreatFeedImporter.MalwareBazaar(csv);
        Assert.Single(entries);
        Assert.Equal(new string('1', 40), entries[0].Sha1);
    }

    [Fact]
    public void QuarantineMemory_BuildsEntryWithAllHashes()
    {
        var sha256 = new string('9', 64);
        var sha1 = new string('8', 40);
        var md5 = new string('7', 32);
        var entry = QuarantineSignatureMemory.FromHashes(sha256, sha1, md5, "Worm.Test", "High");
        Assert.NotNull(entry);
        Assert.Equal(sha256, entry!.Sha256);
        Assert.Equal(sha1, entry.Sha1);
        Assert.Equal(md5, entry.Md5);
        Assert.Equal("Worm.Test", entry.Family);
    }

    [Fact]
    public void QuarantineMemory_RejectsInvalidSha256()
    {
        Assert.Null(QuarantineSignatureMemory.FromHashes("not-a-hash", null, null, "x"));
        Assert.Null(QuarantineSignatureMemory.FromHashes(null, null, null, "x"));
    }

    [Fact]
    public void Engine_RememberQuarantined_AddsEntryOnce()
    {
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "1.0", Entries = new List<SignatureEntry>() });
        var sha256 = new string('5', 64);
        Assert.True(engine.RememberQuarantined(sha256, null, null, "Trojan.Test"));
        Assert.Equal(1, engine.SignatureCount);
        Assert.False(engine.RememberQuarantined(sha256, null, null, "Trojan.Test"));
        Assert.Equal(1, engine.SignatureCount);
    }

    [Fact]
    public void ThreatFeedSources_UseLiveAbuseChEndpoints()
    {
        var ids = ThreatFeedSources.All.Select(s => s.Id).ToHashSet();
        Assert.DoesNotContain("malwarebazaar", ids);
        Assert.DoesNotContain("threatfox", ids);
        Assert.DoesNotContain("urlhaus", ids);
        Assert.Contains("malwarebazaar-hourly", ids);
        var source = ThreatFeedSources.All.Single(s => s.Id == "malwarebazaar-hourly");
        Assert.Equal(ThreatFeedFormat.AbuseChCsv, source.Format);
        // MalwareBazaar از ۲۰۲۶ همهٔ اکسپورت‌ها را کلیددار کرده: مسیر mb-api با Auth-Key.
        Assert.Equal("https://mb-api.abuse.ch/v2/files/exports/{auth-key}/recent.csv", source.Url);
        Assert.True(source.RequiresAuthKey);
        Assert.Equal(ThreatFeedSources.AbuseChAuthKeyEnv, source.AuthEnvVar);
        var policy = new UpdatePolicy();
        policy.Validate(new Uri(source.Url));
        Assert.Contains("mb-api.abuse.ch", policy.AllowedHosts);
        Assert.Contains("threatfox-api.abuse.ch", policy.AllowedHosts);
    }

    [Fact]
    public void UpdatePolicy_Allows64MbDatabase()
    {
        Assert.Equal(64 * 1024 * 1024, new UpdatePolicy().MaxDatabaseSize);
    }
}
