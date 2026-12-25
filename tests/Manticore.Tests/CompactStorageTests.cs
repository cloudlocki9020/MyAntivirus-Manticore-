using System.Security.Cryptography;
using System.Text;
using Manticore.Core;
using Manticore.Core.Detection;
using Manticore.Core.Models;
using Manticore.Core.Signatures;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// ذخیره‌سازی فشرده: پایگاه امضا (.mcd، MCD3) و اینتل تهدید (MCI1)، و
/// پشتیبانی پسوند .mcd در همهٔ مسیرهای بارگذاری (CLI، موتور، به‌روزرسانی).
/// </summary>
public sealed class CompactStorageTests : IDisposable
{
    private readonly string _dir;

    public CompactStorageTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "manticore-compact-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (Exception) { }
    }

    private static SignatureDatabase SampleDb(int count = 40)
    {
        var db = new SignatureDatabase { Version = "2.32.0", UpdatedAt = DateTime.UtcNow };
        for (var i = 0; i < count; i++)
        {
            db.Entries.Add(new SignatureEntry
            {
                Name = "Test.Trojan." + i,
                Sha256 = new string((char)('a' + (i % 6)), 64),
                Severity = i % 2 == 0 ? "High" : "Medium",
                Description = "sample entry " + i,
                Family = "Family" + (i % 5),
                Vendor = "TestVendor",
                Confidence = 80,
                Untrusted = i % 3 == 0,
            });
        }
        return db;
    }

    // ---- .mcd پایگاه امضا ------------------------------------------------

    [Fact]
    public void Mcd_RoundTrips_AllFields_AndIsDetectedByContent()
    {
        var db = SampleDb();
        var path = Path.Combine(_dir, "signatures.mcd");
        db.SaveToFile(path);

        Assert.True(CompactDb.IsCompactFile(path));
        Assert.True(SignatureDatabase.IsCompactFile(path));

        var loaded = SignatureDatabase.LoadFromFile(path);
        Assert.Equal(db.Version, loaded.Version);
        Assert.Equal(db.Entries.Count, loaded.Entries.Count);
        var first = loaded.Entries[0];
        var original = db.Entries[0];
        Assert.Equal(original.Name, first.Name);
        Assert.Equal(original.Sha256, first.Sha256);
        Assert.Equal(original.Severity, first.Severity);
        Assert.Equal(original.Description, first.Description);
        Assert.Equal(original.Family, first.Family);
        Assert.Equal(original.Confidence, first.Confidence);
        Assert.Equal(original.Untrusted, first.Untrusted);
    }

    [Fact]
    public void Mcd_IsSmallerThanJson_ForSameDatabase()
    {
        var db = SampleDb(200);
        var json = Path.Combine(_dir, "signatures.json");
        var mcd = Path.Combine(_dir, "signatures.mcd");
        db.SaveToFile(json);
        db.SaveToFile(mcd);

        Assert.True(new FileInfo(mcd).Length < new FileInfo(json).Length,
            $"mcd {new FileInfo(mcd).Length} vs json {new FileInfo(json).Length}");
    }

    [Fact]
    public void LoadFromFile_AcceptsMcdRegardlessOfExtension()
    {
        var db = SampleDb(10);
        // مسیر با پسوند .json ولی محتوای فشرده: LoadFromFile باید از روی مگیک تشخیص دهد.
        var path = Path.Combine(_dir, "signatures.json");
        db.SaveCompact(path);

        Assert.True(CompactDb.IsCompactFile(path));
        var loaded = SignatureDatabase.LoadFromFile(path);
        Assert.Equal(10, loaded.Entries.Count);
    }

    [Fact]
    public void CompactDb_LoadFromBytes_RejectsNonCompactData()
    {
        var bytes = Encoding.UTF8.GetBytes("{\"Version\":\"1\"}");
        Assert.False(CompactDb.IsCompact(bytes));
        Assert.Throws<InvalidDataException>(() => CompactDb.LoadFromBytes(bytes));
    }

    [Fact]
    public void CompactDb_ToBytes_IsStableAndGzipFlagged()
    {
        var db = SampleDb(400);
        var bytes = CompactDb.ToBytes(db);
        Assert.True(CompactDb.IsCompact(bytes));
        // برای بدنهٔ کوچک‌تر از آستانه (۶۴KB) پرچم GZip روشن نمی‌شود و بدنه خام است؛
        // همین حالت را با پایین‌آوردن آستانه مجبور به GZip می‌کنیم تا هر دو مسیر آزموده شوند.
        Assert.Equal(0, bytes[4] & 1);
        var previous = CompactDb.GzipThresholdOverride;
        try
        {
            CompactDb.GzipThresholdOverride = 1;
            var gzipped = CompactDb.ToBytes(db);
            Assert.Equal(1, gzipped[4] & 1);
            var loadedGz = CompactDb.LoadFromBytes(gzipped);
            Assert.Equal(db.Entries.Count, loadedGz.Entries.Count);
        }
        finally { CompactDb.GzipThresholdOverride = previous; }

        var loaded = CompactDb.LoadFromBytes(bytes);
        Assert.Equal(db.Entries.Count, loaded.Entries.Count);
    }

    // ---- MCI1 اینتل تهدید -------------------------------------------------

    private static ThreatIntelStore SampleIntel()
    {
        var store = new ThreatIntelStore { UpdatedAt = DateTime.UtcNow };
        store.Network.Add(new NetworkIndicator("bad.example", "domain", "malware", "Emotet", "feed-a"));
        store.Network.Add(new NetworkIndicator("198.51.100.7", "ip", "c2", "unknown", "feed-b"));
        store.Network.Add(new NetworkIndicator("http://evil.example/payload.bin", "url", "malware", "Loader", "feed-c"));
        // نوع هش همان‌طور که فیدهای واقعی می‌نویسند (ThreatFox: sha256_hash).
        store.Network.Add(new NetworkIndicator(new string('a', 64), "sha256_hash", "malware", "RAT", "feed-d"));
        store.Vulnerabilities.Add(new KnownExploitedVulnerability(
            "CVE-2026-0001", "Vendor", "Product", "A very bad bug",
            new DateTime(2026, 1, 2, 0, 0, 0, DateTimeKind.Utc), true,
            "CISA KEV", "High", "CWE-89", "NETWORK", 9.8));
        return store;
    }

    [Fact]
    public void IntelCodec_RoundTrips_NetworkAndKev()
    {
        var store = SampleIntel();
        var bytes = ThreatIntelCodec.ToBytes(store);
        Assert.True(ThreatIntelCodec.IsCompact(bytes));

        var loaded = ThreatIntelCodec.LoadFromBytes(bytes);
        Assert.Equal(store.Network.Count, loaded.Network.Count);
        Assert.Equal(store.Network[0].Value, loaded.Network[0].Value);
        Assert.Equal(store.Network[0].Kind, loaded.Network[0].Kind);
        Assert.Equal(store.Network[3].Value, loaded.Network[3].Value);
        var kev = Assert.Single(loaded.Vulnerabilities);
        Assert.Equal("CVE-2026-0001", kev.Cve);
        Assert.True(kev.RansomwareUse);
        Assert.Equal(9.8, kev.CvssScore);
    }

    [Fact]
    public void ThreatIntelIndex_LoadsCompactFileWrittenByCodec()
    {
        var store = SampleIntel();
        ThreatIntelCodec.SaveFile(Path.Combine(_dir, "threat-intel.json"), store);

        var index = ThreatIntelIndex.Load(_dir);
        Assert.True(index.HasAny);
        // هش کامل در برخورد مستقیم فایل دیده می‌شود.
        var hashHit = index.Match(Array.Empty<byte>(), new string('a', 64));
        Assert.NotNull(hashHit);
        Assert.Equal("RAT", hashHit!.Family);
        // دامنه و IP از متن فایل استخراج و تطبیق داده می‌شوند.
        var domainHit = index.Match(Encoding.ASCII.GetBytes("visit bad.example now"), "");
        Assert.NotNull(domainHit);
        Assert.Equal("bad.example", domainHit!.Value);
        var ipHit = index.Match(Encoding.ASCII.GetBytes("connect 198.51.100.7"), "");
        Assert.NotNull(ipHit);
        Assert.Contains("bad.example", index.BlockedDomains);
    }

    // ---- CLI: پشتیبانی .mcd در انتخاب پوشهٔ داده ---------------------------

    [Fact]
    public void Cli_ResolveDatabaseFile_PrefersMcd()
    {
        var dir = Path.Combine(_dir, "cli-data");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "signatures.json"), "{}");
        Assert.Equal(Path.Combine(dir, "signatures.json"), Cli.Program.ResolveDatabaseFile(dir));

        SampleDb(5).SaveCompact(Path.Combine(dir, "signatures.mcd"));
        Assert.Equal(Path.Combine(dir, "signatures.mcd"), Cli.Program.ResolveDatabaseFile(dir));
    }

    // ---- به‌روزرسانی امضاشده با بستهٔ فشرده ---------------------------------

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Dictionary<string, byte[]> _responses = new(StringComparer.OrdinalIgnoreCase);
        public void Add(string url, byte[] bytes) => _responses[url] = bytes;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var key = request.RequestUri!.ToString();
            foreach (var pair in _responses)
            {
                if (key.EndsWith(pair.Key, StringComparison.OrdinalIgnoreCase)
                    || key.Contains(pair.Key, StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(pair.Value)
                    });
            }
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.NotFound));
        }
    }

    [Fact]
    public async Task SignedUpdate_AcceptsCompactSignaturePack()
    {
        var db = SampleDb(25);
        var dbBytes = CompactDb.ToBytes(db);
        var hash = Convert.ToHexString(SHA256.HashData(dbBytes)).ToLowerInvariant();

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var keyId = "test-compact-key";
        var manifest = new SignatureManifest
        {
            Version = db.Version,
            PublishedAt = DateTime.UtcNow,
            DatabaseSha256 = hash,
            SigningKeyId = keyId,
            ManifestVersion = 2,
            EntryCount = db.Entries.Count,
        };
        manifest.SignatureBase64 = Convert.ToBase64String(
            ecdsa.SignData(SignatureUpdateService.CanonicalPayload(manifest), HashAlgorithmName.SHA256));
        var manifestBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(manifest);

        var handler = new StubHandler();
        handler.Add("signatures.json", dbBytes);
        handler.Add("manifest.json", manifestBytes);
        using var http = new HttpClient(handler);

        var dataDir = Path.Combine(_dir, "update-data");
        Directory.CreateDirectory(dataDir);
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0.0.1" });
        var verifier = (string id, string? _) =>
            id == keyId ? ecdsa.ExportSubjectPublicKeyInfo() : null;

        // میزبان آزمون باید در فهرست مجاز سیاست به‌روزرسانی باشد؛ سیاست را فقط برای
        // همین آزمون گسترش می‌دهیم تا allow-list واقعی دست‌نخورده بماند.
        var policy = new UpdatePolicy();
        policy.AllowedHosts.Add("update.example");
        using var service = new SignatureUpdateService(dataDir, http, verifier, policy);
        var result = await service.UpdateAsync("https://update.example/", engine);

        Assert.True(result.Success, result.Message);
        Assert.Equal(db.Entries.Count, engine.SignatureCount);
        // فایل روی دیسک همان بایت‌های فشرده است و با LoadFromFile خوانده می‌شود.
        var onDisk = Path.Combine(dataDir, "signatures.json");
        Assert.True(CompactDb.IsCompactFile(onDisk));
        Assert.Equal(db.Entries.Count, SignatureDatabase.LoadFromFile(onDisk).Entries.Count);
    }
}
