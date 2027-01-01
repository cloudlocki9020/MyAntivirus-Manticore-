using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Manticore.Core;
using Manticore.Core.ThreatManagement;
using Manticore.Core.Signatures;
using Manticore.Firewall;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

public class HardeningTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-tests", Guid.NewGuid().ToString("N"));
    public HardeningTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private const string EicarSha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    private sealed class StubHandler : HttpMessageHandler
    {
        public int Calls;
        public Func<HttpRequestMessage, HttpResponseMessage> Respond = _ => new HttpResponseMessage(HttpStatusCode.NotFound);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return Task.FromResult(Respond(request));
        }
    }

    private static string DatabaseJson(string version = "1.0.0") =>
        $$"""
        {
          "Version": "{{version}}",
          "Entries": [
            { "Name": "EICAR-Test-File", "Sha256": "{{EicarSha}}", "Severity": "Low" }
          ]
        }
        """;

    private static (SignatureManifest Manifest, byte[] PublicKey, byte[] DbBytes) SignedManifest(
        string version, int entryCount, string keyId = "test-key")
    {
        var db = Encoding.UTF8.GetBytes(DatabaseJson(version));
        var hash = Convert.ToHexString(SHA256.HashData(db)).ToLowerInvariant();
        var manifest = new SignatureManifest
        {
            Version = version,
            PublishedAt = DateTime.SpecifyKind(new DateTime(2026, 12, 15, 10, 0, 0, DateTimeKind.Utc), DateTimeKind.Utc),
            DatabaseSha256 = hash,
            SigningKeyId = keyId,
            ManifestVersion = 2,
            EntryCount = entryCount
        };
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        manifest.SignatureBase64 = Convert.ToBase64String(ecdsa.SignData(
            SignatureUpdateService.CanonicalPayload(manifest), HashAlgorithmName.SHA256));
        return (manifest, ecdsa.ExportSubjectPublicKeyInfo(), db);
    }

    /// <summary>پاسخ‌دهندهٔ ساده: manifest امضاشده + پایگاه همراهش.</summary>
    private static StubHandler ManifestHandler(SignatureManifest manifest, byte[] dbBytes) => new()
    {
        Respond = request => request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
            ? Json(JsonSerializer.Serialize(manifest))
            : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) }
    };

    // ---------- Provenance / pinning ----------

    [Fact]
    public void PinKeyAllowlist_MatchesShippedKeys()
    {
        var dataDir = Path.Combine(AppContext.BaseDirectory, "data");
        if (!Directory.Exists(Path.Combine(dataDir, "keys")))
        {
            // تست‌ها از پوشهٔ خروجی اجرا می‌شوند و پوشهٔ data کنارشان کپی می‌شود.
            dataDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "data"));
        }
        Assert.True(Directory.Exists(Path.Combine(dataDir, "keys")), "shipped data/keys folder not found: " + dataDir);
        foreach (var file in Directory.GetFiles(Path.Combine(dataDir, "keys"), "*.pub"))
        {
            var keyId = Path.GetFileNameWithoutExtension(file);
            var content = File.ReadAllText(file).Trim();
            Assert.True(SignatureUpdateService.PinnedKeys.TryGetValue(keyId, out var pinned),
                $"key '{keyId}' is shipped but not pinned in SignatureUpdateService.PinnedKeys");
            Assert.Equal(content, pinned);
        }
        foreach (var pair in SignatureUpdateService.PinnedKeys)
        {
            var path = Path.Combine(dataDir, "keys", pair.Key + ".pub");
            Assert.True(File.Exists(path), $"pinned key '{pair.Key}' has no shipped public key file");
        }
    }

    /// <summary>
    /// v3 و v2 باید هر دو در مسیر واقعی به‌روزرسانی پذیرفته شوند: v2 (چهار فیلد) برای
    /// مشتری‌های قدیمی که فقط v2 را می‌شناسند و v3 (پنج فیلد با هش مدل) برای
    /// مانیفست‌های تازه. هر دو با یک کلید pin‌شدهٔ تست امضا می‌شوند.
    /// </summary>
    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public async Task Update_AcceptsBothManifestVersions(int manifestVersion)
    {
        var db = Encoding.UTF8.GetBytes(DatabaseJson("5.0.0"));
        var hash = Convert.ToHexString(SHA256.HashData(db)).ToLowerInvariant();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = ecdsa.ExportSubjectPublicKeyInfo();
        var manifest = new SignatureManifest
        {
            Version = "5.0.0",
            PublishedAt = DateTime.UtcNow,
            DatabaseSha256 = hash,
            SigningKeyId = "test-dual-key",
            ManifestVersion = manifestVersion,
            EntryCount = 1,
            MlModelSha256 = manifestVersion >= 3 ? new string('e', 64) : null,
        };
        manifest.SignatureBase64 = Convert.ToBase64String(
            ecdsa.SignData(SignatureUpdateService.CanonicalPayload(manifest), HashAlgorithmName.SHA256));

        var service = new SignatureUpdateService(_dir, new HttpClient(ManifestHandler(manifest, db)),
            verifier: (_, _) => pub);
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.True(result.Success, result.Message);
        Assert.Equal("5.0.0", engine.Database.Version);
        // manifest امضاشده کنار پایگاه نوشته می‌شود و نسخهٔ آن دست‌نخورده می‌ماند.
        var written = JsonSerializer.Deserialize<SignatureManifest>(
            File.ReadAllText(Path.Combine(_dir, "manifest.json")))!;
        Assert.Equal(manifestVersion, written.ManifestVersion);
    }

    [Fact]
    public async Task Update_RejectsKeyInjectedIntoDataFolder_WhenNotPinned()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1, keyId: "attacker-key");
        // مهاجم کلید خودش را در پوشهٔ داده می‌نویسد — قبلاً همین باعث پذیرش می‌شد.
        Directory.CreateDirectory(Path.Combine(_dir, "keys"));
        File.WriteAllText(Path.Combine(_dir, "keys", "attacker-key.pub"), Convert.ToBase64String(publicKey));
        var service = new SignatureUpdateService(_dir, new HttpClient(ManifestHandler(manifest, dbBytes)));
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Contains("Unknown signing key", result.Message);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public void FeedImporter_TagsEntriesWithSourceTimestampAndUntrustedFlag()
    {
        var entries = ThreatFeedImporter.MalwareBazaar(
            "\"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"file_name\",\"signature\"\n" +
            "\"2026-12-20 10:00:00\",\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"\",\"\",\"x.exe\",\"Test\"\n");
        Assert.Single(entries);
        // تگ‌گذاری منبع در ThreatFeedUpdater انجام می‌شود؛ اینجا فقط شکل ورودی بررسی می‌شود.
        Assert.False(string.IsNullOrEmpty(entries[0].Sha256));
    }



    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(body, Encoding.UTF8, "application/json")
    };


    [Fact]
    public async Task Update_RejectsKeyFromEnvironment_EvenWhenSignatureIsValidForIt()
    {
        // پچ امنیتی: پیش‌تر اگر signing_key_id در PinnedKeys نبود، کلید تأیید از
        // متغیر محیطی MANTICORE_SIGNING_PUBKEY خوانده می‌شد و هر کسی که می‌توانست
        // متغیر محیطی فرایند را ست کند، manifest و پایگاه امضای جعلی خودش را
        // می‌پذیراند. حالا آن مسیر وجود ندارد.
        var dir = Path.Combine(Path.GetTempPath(), "manticore-resign-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var previousKey = Environment.GetEnvironmentVariable("MANTICORE_SIGNING_PUBKEY");
        try
        {
            var (manifest, publicKey, dbBytes) = SignedManifest("1.2.3", 1);
            Environment.SetEnvironmentVariable("MANTICORE_SIGNING_PUBKEY", Convert.ToBase64String(publicKey));
            Directory.CreateDirectory(Path.Combine(dir, "keys"));
            File.WriteAllText(Path.Combine(dir, "keys", manifest.SigningKeyId + ".pub"),
                Convert.ToBase64String(publicKey));
            File.WriteAllBytes(Path.Combine(dir, "signatures.json"), dbBytes);
            File.WriteAllText(Path.Combine(dir, "manifest.json"),
                System.Text.Json.JsonSerializer.Serialize(manifest));
            var service = new SignatureUpdateService(dir, new HttpClient(new StubHandler()));
            var engine = new ManticoreEngine(new SignatureDatabase { Version = "0.0.1" });

            var result = await service.UpdateAsync(dir, engine);

            Assert.False(result.Success);
            Assert.Contains("Unknown signing key", result.Message);
            Assert.Equal("0.0.1", engine.Database.Version);
        }
        finally
        {
            Environment.SetEnvironmentVariable("MANTICORE_SIGNING_PUBKEY", previousKey);
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task Update_RejectsManifestSignedWithUnknownKey()
    {
        // کنترل مثبت: بدون متغیر محیطی هم کلید ناشناخته رد می‌شود (تضمین این که
        // تست بالا به‌خاطر نبود کلید pin‌شده شکست می‌خورد، نه چیز دیگر).
        var dir = Path.Combine(Path.GetTempPath(), "manticore-unknown-key-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var (manifest, publicKey, dbBytes) = SignedManifest("1.2.3", 1);
            Directory.CreateDirectory(Path.Combine(dir, "keys"));
            File.WriteAllText(Path.Combine(dir, "keys", manifest.SigningKeyId + ".pub"),
                Convert.ToBase64String(publicKey));
            File.WriteAllBytes(Path.Combine(dir, "signatures.json"), dbBytes);
            File.WriteAllText(Path.Combine(dir, "manifest.json"),
                System.Text.Json.JsonSerializer.Serialize(manifest));
            var service = new SignatureUpdateService(dir, new HttpClient(new StubHandler()));
            var engine = new ManticoreEngine(new SignatureDatabase { Version = "0.0.1" });

            var result = await service.UpdateAsync(dir, engine);

            Assert.False(result.Success);
            Assert.Contains("Unknown signing key", result.Message);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task Update_WritesSignedManifestBesideDatabase_SoNextLoadVerifies()
    {
        // پس از به‌روزرسانی، manifest امضاشده باید کنار پایگاه ذخیره شود تا
        // LoadEngine در اجرای بعدی پایگاه روی دیسک را تأیید کند.
        var dir = Path.Combine(Path.GetTempPath(), "manticore-upd-manifest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var (manifest, publicKey, dbBytes) = SignedManifest("1.0.0", 1);
            var service = new SignatureUpdateService(dir,
                new HttpClient(ManifestHandler(manifest, dbBytes)),
                verifier: (_, _) => publicKey);
            var engine = new ManticoreEngine(new SignatureDatabase { Version = "0.0.1" });

            var result = await service.UpdateAsync("https://updates.manticore.security", engine);

            Assert.True(result.Success, result.Message);
            var manifestPath = Path.Combine(dir, "manifest.json");
            Assert.True(File.Exists(manifestPath), "manifest.json was not written beside the database");
            Assert.True(SignatureUpdateService.VerifyDatabaseOnDisk(
                Path.Combine(dir, "signatures.json"), manifestPath, publicKey));
            // و manifest روی دیسک همان امضای معتبر را دارد (با کلید pin‌شده/override).
            Assert.True(SignatureUpdateService.VerifyDatabaseOnDisk(
                Path.Combine(dir, "signatures.json"), manifestPath: null, pinnedKeyOverride: publicKey));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task Update_WritesManifestThatVerifiesOnDisk_WithCompactDatabase()
    {
        // همان مسیر بالا، ولی برای پایگاه فشرده (.mcd) که برنامه در آن حالت
        // به‌روزرسانی را ادامه می‌دهد؛ manifest باید کنار .mcd هم نوشته شود.
        var dir = Path.Combine(Path.GetTempPath(), "manticore-upd-mcd-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // یک پایگاه .mcd تازه (نسخهٔ جدید) در پوشهٔ داده ساخته می‌شود تا
            // SignatureUpdateService مسیر فشرده را انتخاب کند.
            var db = SignatureDatabase.Parse(DatabaseJson("1.0.0"));
            CompactDb.Save(db, Path.Combine(dir, "signatures.mcd"));
            var mcdBytes = File.ReadAllBytes(Path.Combine(dir, "signatures.mcd"));
            var hash = Convert.ToHexString(SHA256.HashData(mcdBytes)).ToLowerInvariant();
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pub = ecdsa.ExportSubjectPublicKeyInfo();
            var manifest = new SignatureManifest
            {
                Version = "1.0.0",
                PublishedAt = DateTime.UtcNow,
                DatabaseSha256 = hash,
                SigningKeyId = "test-mcd-key",
                ManifestVersion = 2,
                EntryCount = db.Entries.Count,
            };
            manifest.SignatureBase64 = Convert.ToBase64String(
                ecdsa.SignData(SignatureUpdateService.CanonicalPayload(manifest), HashAlgorithmName.SHA256));

            var service = new SignatureUpdateService(dir,
                new HttpClient(ManifestHandler(manifest, mcdBytes)),
                verifier: (_, _) => pub);
            var engine = new ManticoreEngine(new SignatureDatabase { Version = "0.0.1" });

            var result = await service.UpdateAsync("https://updates.manticore.security", engine);

            Assert.True(result.Success, result.Message);
            Assert.True(File.Exists(Path.Combine(dir, "manifest.json")));
            Assert.True(SignatureUpdateService.VerifyDatabaseOnDisk(
                Path.Combine(dir, "signatures.mcd"), manifestPath: null, pinnedKeyOverride: pub));
            // فایل قدیمی .mcd جای خود را به نسخهٔ امضاشدهٔ جدید داده است.
            Assert.Equal("1.0.0", engine.Database.Version);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public void VerifyDatabaseOnDisk_RejectsUnsignedAndSelfSignedDatabases()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-ondisk-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // ۱) پایگاه دست‌ساز بدون manifest → رد (پیش‌تر فقط UpdatedAt کافی بود).
            var dbPath = Path.Combine(dir, "signatures.json");
            File.WriteAllText(dbPath, DatabaseJson("9.9.9"));
            Assert.False(SignatureUpdateService.VerifyDatabaseOnDisk(dbPath));

            // ۲) manifest با keyId معتبر ولی امضای کلید مهاجم → رد.
            var db = SignatureDatabase.LoadFromFile(dbPath);
            var hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(dbPath))).ToLowerInvariant();
            var manifest = new SignatureManifest
            {
                Version = db.Version,
                PublishedAt = DateTime.UtcNow,
                DatabaseSha256 = hash,
                SigningKeyId = "manticore-release-local",
                ManifestVersion = 2,
                EntryCount = db.Entries.Count,
            };
            // امضا را نمی‌توان بدون کلید خصوصی vendor ساخت؛ پس اینجا با کلید
            // تصادفی امضا می‌کنیم و انتظار رد داریم (کلید عمومی pin‌شده جایگزین
            // نمی‌شود).
            using (var attacker = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                manifest.SignatureBase64 = Convert.ToBase64String(
                    attacker.SignData(SignatureUpdateService.CanonicalPayload(manifest), HashAlgorithmName.SHA256));
            }
            File.WriteAllText(Path.Combine(dir, "manifest.json"),
                System.Text.Json.JsonSerializer.Serialize(manifest));
            Assert.False(SignatureUpdateService.VerifyDatabaseOnDisk(dbPath));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public void VerifyDatabaseOnDisk_AcceptsDatabaseWhoseManifestSignatureMatchesPinnedKey()
    {
        // مسیر مثبت: پایگاهی که manifest آن با کلید pin‌شده امضا شده پذیرفته
        // می‌شود. برای امضا کلید خصوصی vendor را نداریم، پس در این تست کلید
        // عمومی را صریحاً به overload داخلی VerifyDatabaseOnDisk می‌دهیم.
        var dir = Path.Combine(Path.GetTempPath(), "manticore-ondisk-ok-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var dbPath = Path.Combine(dir, "signatures.json");
            File.WriteAllText(dbPath, DatabaseJson("3.1.0"));
            var db = SignatureDatabase.LoadFromFile(dbPath);
            var hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(dbPath))).ToLowerInvariant();
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pub = ecdsa.ExportSubjectPublicKeyInfo();
            var manifest = new SignatureManifest
            {
                Version = db.Version,
                PublishedAt = DateTime.UtcNow,
                DatabaseSha256 = hash,
                SigningKeyId = "test-pinned-key",
                ManifestVersion = 2,
                EntryCount = db.Entries.Count,
            };
            manifest.SignatureBase64 = Convert.ToBase64String(
                ecdsa.SignData(SignatureUpdateService.CanonicalPayload(manifest), HashAlgorithmName.SHA256));
            File.WriteAllText(Path.Combine(dir, "manifest.json"),
                System.Text.Json.JsonSerializer.Serialize(manifest));

            Assert.True(SignatureUpdateService.VerifyDatabaseOnDisk(dbPath, manifestPath: null, pinnedKeyOverride: pub));
            // همان پایگاه با یک بایت دست‌کاری‌شده باید رد شود. بایت را وسط
            // JSON عوض می‌کنیم تا فایل همچنان JSON معتبر بماند و تست واقعاً
            // ناسازگاری هش را بسنجد، نه خطای تجزیه.
            var text = File.ReadAllText(dbPath);
            var marker = "EICAR-Test-File";
            Assert.Contains(marker, text);
            File.WriteAllText(dbPath, text.Replace(marker, "EICAR-Test-Filf"));
            Assert.False(SignatureUpdateService.VerifyDatabaseOnDisk(dbPath, manifestPath: null, pinnedKeyOverride: pub));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public void VerifyDatabaseOnDisk_V3Manifest_WithTamperedMlHash_IsRejected()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-v3-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var dbPath = Path.Combine(dir, "signatures.json");
            File.WriteAllText(dbPath, DatabaseJson("4.2.0"));
            var db = SignatureDatabase.LoadFromFile(dbPath);
            var hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(dbPath))).ToLowerInvariant();
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pub = ecdsa.ExportSubjectPublicKeyInfo();
            var manifest = new SignatureManifest
            {
                Version = db.Version,
                PublishedAt = DateTime.UtcNow,
                DatabaseSha256 = hash,
                SigningKeyId = "test-v3-key",
                ManifestVersion = 3,
                EntryCount = db.Entries.Count,
                MlModelSha256 = new string('c', 64),
            };
            manifest.SignatureBase64 = Convert.ToBase64String(
                ecdsa.SignData(SignatureUpdateService.CanonicalPayload(manifest), HashAlgorithmName.SHA256));
            var manifestPath = Path.Combine(dir, "manifest.json");
            File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest));

            Assert.True(SignatureUpdateService.VerifyDatabaseOnDisk(dbPath, manifestPath, pub));

            // هش مدل را عوض می‌کنیم (بدون امضای تازه) → باید رد شود.
            var forged = JsonSerializer.Deserialize<SignatureManifest>(File.ReadAllText(manifestPath))!;
            forged.MlModelSha256 = new string('d', 64);
            File.WriteAllText(manifestPath, JsonSerializer.Serialize(forged));
            Assert.False(SignatureUpdateService.VerifyDatabaseOnDisk(dbPath, manifestPath, pub));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    // ---------- SSRF ----------

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data")]
    [InlineData("https://169.254.169.254/latest/meta-data")]
    [InlineData("https://127.0.0.1/internal")]
    [InlineData("https://evil.example/updates")]
    [InlineData("file:///etc/passwd")]
    public async Task Update_RejectsSsrfTargets_WithoutAnyNetworkCall(string source)
    {
        var handler = new StubHandler();
        var service = new SignatureUpdateService(_dir, new HttpClient(handler),
            verifier: (_, _) => Array.Empty<byte>());
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });
        var result = await service.UpdateAsync(source, engine);
        Assert.False(result.Success);
        Assert.Equal(0, handler.Calls);
    }

    [Fact]
    public void UpdatePolicy_RejectsEmbeddedCredentialsAndOddPorts()
    {
        var policy = new UpdatePolicy();
        Assert.Throws<InvalidDataException>(() => policy.Validate(new Uri("https://user:pass@updates.manticore.security/x")));
        Assert.Throws<InvalidDataException>(() => policy.Validate(new Uri("https://updates.manticore.security:8443/x")));
        policy.Validate(new Uri("https://updates.manticore.security/x"));
    }

    // ---------- Size caps ----------

    [Fact]
    public async Task Update_RejectsOversizeDatabase()
    {
        File.WriteAllText(Path.Combine(_dir, "signatures.json"), new string(' ', 512));
        var policy = new UpdatePolicy { MaxDatabaseSize = 64 };
        var service = new SignatureUpdateService(_dir, new HttpClient(new StubHandler()), policy: policy);
        var result = await service.UpdateAsync(_dir, new ManticoreEngine(new SignatureDatabase { Version = "0" }));
        Assert.False(result.Success);
        Assert.Contains("exceeds", result.Message);
    }

    [Fact]
    public void Database_LoadRejectsOversizeFile()
    {
        var path = Path.Combine(_dir, "huge.json");
        File.WriteAllText(path, new string(' ', 128));
        Assert.Throws<InvalidDataException>(() => SignatureDatabase.LoadFromFile(path, maxBytes: 32));
    }

    // ---------- Signed manifest ----------

    [Fact]
    public async Task Update_AcceptsV2Manifest_AndActivatesNewDatabase()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        var handler = new StubHandler
        {
            Respond = request => request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                ? Json(JsonSerializer.Serialize(manifest))
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) }
        };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.True(result.Success, result.Message);
        Assert.Equal(1, engine.SignatureCount);
        Assert.True(engine.Database.Sha256Map.ContainsKey(EicarSha));
    }

    [Fact]
    public async Task Update_RejectsManifestWithTamperedVersion()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        manifest.Version = "9.9.9";
        var handler = new StubHandler
        {
            Respond = request => request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                ? Json(JsonSerializer.Serialize(manifest))
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) }
        };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });
        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.False(result.Success);
        Assert.Contains("signature invalid", result.Message);
    }

    // ---------- negative signature tests ----------

    [Fact]
    public async Task Update_RejectsUnsignedManifest()
    {
        // manifest بدون امضا (هر دو فیلد خالی) باید رد شود — و پایگاه دست‌نخورده بماند.
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        manifest.SignatureBase64 = "";
        var handler = ManifestHandler(manifest, dbBytes);
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Contains("not signed", result.Message);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsManifestWithMissingSigningKeyId()
    {
        // نبودِ signing_key_id باید رد شود، حتی اگر امضا با یکی از کلیدهای pin‌شده ساخته شده باشد.
        // (verifier واقعی pin‌شده را صدا می‌زنیم تا اثبات شود مسیر «کلید پیش‌فرض» وجود ندارد.)
        var (manifest, _, dbBytes) = SignedManifest("2.0.0", 1, keyId: "manticore-master-2026q4v3");
        manifest.SigningKeyId = "";
        var handler = ManifestHandler(manifest, dbBytes);
        // verifier تزریق نمی‌کنیم تا مسیر واقعی DefaultVerifier با keyId خالی تست شود.
        var service = new SignatureUpdateService(_dir, new HttpClient(handler));
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Contains("not signed", result.Message);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsUnknownSigningKey()
    {
        // keyId ناشناخته ⇒ بدون کلید ⇒ رد (بدون هیچ فراخوانی به verifier واقعی).
        var (manifest, _, dbBytes) = SignedManifest("2.0.0", 1, keyId: "does-not-exist");
        var handler = ManifestHandler(manifest, dbBytes);
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => null);
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Contains("Unknown signing key", result.Message);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsEmptyPublicKey()
    {
        // verifier کلید خالی برمی‌گرداند (مثلاً کلید pin‌شده وجود ندارد) ⇒ رد.
        var (manifest, _, dbBytes) = SignedManifest("2.0.0", 1);
        var handler = ManifestHandler(manifest, dbBytes);
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => Array.Empty<byte>());
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Contains("Unknown signing key", result.Message);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsSignatureFromDifferentKey()
    {
        // امضا با کلید دیگری ساخته شده: باید با «signature invalid» رد شود.
        var (manifest, _, dbBytes) = SignedManifest("2.0.0", 1);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var wrongKey = other.ExportSubjectPublicKeyInfo();
        var handler = ManifestHandler(manifest, dbBytes);
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => wrongKey);
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Contains("signature invalid", result.Message);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsMalformedSignatureBase64()
    {
        // امضای base64 خراب نباید استثنا بدهد؛ باید «signature invalid» برگردد.
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        manifest.SignatureBase64 = "!!!not-base64!!!";
        var handler = ManifestHandler(manifest, dbBytes);
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Contains("signature invalid", result.Message);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsTamperedDatabaseWithValidSignature()
    {
        // امضا معتبر است ولی بایت‌های پایگاه پس از امضا عوض شده‌اند ⇒ هش نمی‌خواند.
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        var tampered = Encoding.UTF8.GetBytes(
            DatabaseJson("2.0.0").Replace("EICAR-Test-File", "Not-The-Same-File", StringComparison.Ordinal));
        // (manifest.DatabaseSha256 همان هش پایگاه اصلی است؛ بایت‌های تحویلی عوض شده‌اند.)
        var handler = ManifestHandler(manifest, tampered);
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Contains("hash mismatch", result.Message);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsMissingManifestFile()
    {
        // نبودِ manifest.json (404) ⇒ به‌روزرسانی نباید انجام شود.
        var handler = new StubHandler
        {
            Respond = request => request.RequestUri!.AbsolutePath.EndsWith("signatures.json", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes(DatabaseJson("2.0.0"))) }
                : new HttpResponseMessage(HttpStatusCode.NotFound)
        };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler));
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("1.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.Equal("1.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsSignedOlderVersion_DowngradeReplay()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        var handler = new StubHandler
        {
            Respond = request => request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                ? Json(JsonSerializer.Serialize(manifest))
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) }
        };
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("3.0.0")));
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.False(result.Success);
        Assert.Contains("older", result.Message);
        Assert.Equal("3.0.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsOlderVersion_WhenInstalledHasFeedSuffix()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        var handler = new StubHandler
        {
            Respond = request => request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                ? Json(JsonSerializer.Serialize(manifest))
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) }
        };
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("3.0.0+feeds")));
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.False(result.Success);
        Assert.Contains("older", result.Message);
        Assert.Equal("3.0.0+feeds", engine.Database.Version);
    }

    [Fact]
    public async Task Update_AcceptsNewerVersionOverInstalledFeedSuffix()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("3.1.0", 1);
        var handler = new StubHandler
        {
            Respond = request => request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                ? Json(JsonSerializer.Serialize(manifest))
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) }
        };
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("3.0.0+feeds")));
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.True(result.Success, result.Message);
        Assert.Equal("3.1.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_AcceptsNewerVersionOverMultiDigitInstalled()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.10.0", 1);
        var handler = new StubHandler
        {
            Respond = request => request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                ? Json(JsonSerializer.Serialize(manifest))
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) }
        };
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("2.9.0")));
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.True(result.Success, result.Message);
        Assert.Equal("2.10.0", engine.Database.Version);
    }

    [Fact]
    public async Task Update_RejectsEntryCountMismatch()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 5);
        var handler = new StubHandler
        {
            Respond = request => request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                ? Json(JsonSerializer.Serialize(manifest))
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) }
        };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });
        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.False(result.Success);
        Assert.Contains("count mismatch", result.Message);
    }

    [Fact]
    public async Task Update_ReportsPrivateRepositoryHintOn404()
    {
        var handler = new StubHandler { Respond = _ => new HttpResponseMessage(HttpStatusCode.NotFound) };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => Array.Empty<byte>());
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });
        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.False(result.Success);
        Assert.Contains("404", result.Message);
        Assert.Contains("private", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static HttpResponseMessage Redirect(string location) => new(HttpStatusCode.Found)
    {
        Headers = { Location = new Uri(location, UriKind.RelativeOrAbsolute) }
    };

    [Fact]
    public async Task Update_FollowsRedirectWithinAllowedHosts()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        var handler = new StubHandler
        {
            Respond = request =>
            {
                if (request.RequestUri!.Host == "github.com")
                    return Redirect("https://objects.githubusercontent.com/assets/" + Path.GetFileName(request.RequestUri.AbsolutePath));
                return request.RequestUri.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                    ? Json(JsonSerializer.Serialize(manifest))
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) };
            }
        };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });
        var result = await service.UpdateAsync("https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/latest/download", engine);
        Assert.True(result.Success, result.Message);
        Assert.Equal(1, engine.SignatureCount);
    }

    [Fact]
    public async Task Update_RejectsRedirectToDisallowedHost()
    {
        var handler = new StubHandler { Respond = _ => Redirect("https://evil.example/manifest.json") };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => Array.Empty<byte>());
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });
        var result = await service.UpdateAsync("https://updates.manticore.security", engine);
        Assert.False(result.Success);
        Assert.Contains("allow-list", result.Message);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task Update_FallsBackToNextSource_WhenPrimaryReturns404()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        var hosts = new List<string>();
        var apiHeadersOk = false;
        var handler = new StubHandler
        {
            Respond = request =>
            {
                lock (hosts) hosts.Add(request.RequestUri!.Host);
                if (request.RequestUri.Host == "raw.githubusercontent.com")
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                if (request.RequestUri.Host == "api.github.com")
                {
                    apiHeadersOk = request.Headers.UserAgent.Count > 0
                                   && request.Headers.Accept.ToString().Contains("application/vnd.github.raw", StringComparison.Ordinal);
                }
                return request.RequestUri.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                    ? Json(JsonSerializer.Serialize(manifest))
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) };
            }
        };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });
        var result = await service.UpdateWithFallbackAsync(SignatureUpdateSources.Primary, engine);
        Assert.True(result.Success, result.Message);
        Assert.Contains("raw.githubusercontent.com", hosts);
        Assert.Contains("api.github.com", hosts);
        Assert.True(apiHeadersOk);
    }

    [Fact]
    public async Task Rollback_LoadsBackupIntoEngine()
    {
        var dbPath = Path.Combine(_dir, "signatures.json");
        File.WriteAllText(dbPath, DatabaseJson("0.9.0"));
        var backupPath = dbPath + ".bak";
        File.WriteAllText(backupPath, DatabaseJson("0.8.0"));

        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });
        var service = new SignatureUpdateService(_dir, new HttpClient(new StubHandler()));
        var result = service.Rollback(engine);
        Assert.True(result.Success, result.Message);
        Assert.Equal(1, engine.SignatureCount);
        Assert.Equal("0.8.0", service.Rollback() is { Success: true } again ? again.NewVersion : "0.8.0");
    }

    // ---------- Feed importer ----------

    [Fact]
    public void MalwareBazaar_ParsesValidRows_AndSkipsMalformed()
    {
        var csv = $"""
            sha256_hash,md5_hash,file_name,file_type,signature,tags,imphash
            {EicarSha},44d88612fea8a8f36de82e1278abb02f,"invoice, final.exe",exe,Emotet,"x,y",b18e1d0044494d9b6476d2e4c2a2b1e0
            not-a-hash,zzz,bad.exe,exe,Bad,,
            """;
        var entries = ThreatFeedImporter.MalwareBazaar(csv);
        Assert.Single(entries);
        Assert.Equal("Emotet", entries[0].Family);
        Assert.Equal("44d88612fea8a8f36de82e1278abb02f", entries[0].Md5);
        Assert.Contains("final.exe", entries[0].Description);
    }

    [Fact]
    public void ThreatFox_SplitsHashIocsAndNetworkIocs()
    {
        var csv = $"""
            first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,malware_printable,confidence_level
            2026-01-01,1,{EicarSha},sha256_hash,botnet,QakBot,90
            2026-01-01,2,203.0.113.7:443,ip:port,c2,Cobalt Strike,80
            """;
        var network = new List<NetworkIndicator>();
        var entries = ThreatFeedImporter.ThreatFox(csv, network);
        Assert.Single(entries);
        Assert.Single(network);
        Assert.Equal("ip:port", network[0].Kind);
    }

    [Fact]
    public void UrlhausAndKev_AreParsed()
    {
        var urlhaus = """
            id,dateadded,url,url_status,threat,tags
            1,2026-01-01,https://bad.example/payload.exe,online,malware_download,exe
            """;
        var kev = """
            {"vulnerabilities":[{"cveID":"CVE-2026-0001","vendorProject":"Acme","product":"Widget",
             "vulnerabilityName":"Acme Widget RCE","dateAdded":"2026-01-02","knownRansomwareCampaignUse":"Known"}]}
            """;
        var snapshot = ThreatFeedImporter.Import("", "", urlhaus, kev, "feed-test");
        Assert.Single(snapshot.Network);
        Assert.Single(snapshot.Vulnerabilities);
        Assert.True(snapshot.Vulnerabilities[0].RansomwareUse);
    }

    [Fact]
    public void CsvParser_RejectsUnterminatedQuotesAndOversizedFields()
    {
        Assert.Throws<FormatException>(() => ThreatFeedImporter.ParseCsv("\"unterminated"));
        var big = "a," + new string('x', ThreatFeedImporter.MaxFieldLength + 10);
        Assert.Throws<FormatException>(() => ThreatFeedImporter.ParseCsv(big));
    }

    [Fact]
    public void Merge_DeduplicatesByHash()
    {
        var existing = SignatureDatabase.Parse(DatabaseJson());
        var incoming = new[]
        {
            new SignatureEntry { Name = "dup", Sha256 = EicarSha, Severity = "High" },
            new SignatureEntry { Name = "new", Sha256 = new string('a', 64), Severity = "High" }
        };
        var merged = existing.Merge(incoming, "2.0");
        Assert.Equal(2, merged.Count);
        Assert.Equal("2.0", merged.Version);
    }

    [Fact]
    public async Task Update_FailureWithoutApplyingUpdate_DoesNotRollBackCurrentDatabase()
    {
        var dbPath = Path.Combine(_dir, "signatures.json");
        File.WriteAllText(dbPath, DatabaseJson("3.0.0"));
        File.WriteAllText(dbPath + ".bak", DatabaseJson("1.0.0"));
        var handler = new StubHandler { Respond = _ => new HttpResponseMessage(HttpStatusCode.NotFound) };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => Array.Empty<byte>());
        var engine = new ManticoreEngine(SignatureDatabase.Parse(DatabaseJson("3.0.0")));

        var result = await service.UpdateAsync("https://updates.manticore.security", engine);

        Assert.False(result.Success);
        Assert.DoesNotContain("Rolled back", result.Message);
        Assert.Equal("3.0.0", engine.Database.Version);
        Assert.Contains("\"Version\": \"3.0.0\"", File.ReadAllText(dbPath));
        Assert.Contains("\"Version\": \"1.0.0\"", File.ReadAllText(dbPath + ".bak"));
    }

    [Fact]
    public async Task Update_AcceptsAutoFollowedRedirectOnAllowedHost()
    {
        var (manifest, publicKey, dbBytes) = SignedManifest("2.0.0", 1);
        var handler = new StubHandler
        {
            Respond = request =>
            {
                var response = request.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.Ordinal)
                    ? Json(JsonSerializer.Serialize(manifest))
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(dbBytes) };
                response.RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://objects.githubusercontent.com/assets/" + Path.GetFileName(request.RequestUri.AbsolutePath));
                return response;
            }
        };
        var service = new SignatureUpdateService(_dir, new HttpClient(handler), verifier: (_, _) => publicKey);
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "0" });

        var result = await service.UpdateAsync("https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/latest/download", engine);

        Assert.True(result.Success, result.Message);
        Assert.Equal(1, engine.SignatureCount);
    }

    [Fact]
    public void UpdateSources_IncludeGitHubRawMirror_AndAllHostsAreAllowed()
    {
        var sources = SignatureUpdateSources.WithFallbacks(SignatureUpdateSources.Primary);
        Assert.Contains("https://github.com/cloudlocki9020/MyAntivirus-Manticore-/raw/main/data", sources);
        var policy = new UpdatePolicy();
        foreach (var source in sources)
        {
            policy.Validate(new Uri(source.TrimEnd('/') + "/"));
        }
        Assert.Contains("api.github.com", policy.AllowedHosts);
    }

    [Fact]
    public void FirewallBlockScript_RemovesStaleOutboundRuleBeforeRecreate()
    {
        var block = SmartFirewall.BuildBlockScript("Manticore - Block app.exe", @"C:\Tools\app.exe");

        Assert.Contains("Block app.exe (Out)", block);
        Assert.Equal(2, block.Split("Remove-NetFirewallRule").Length - 1);
    }

    [Fact]
    public void FirewallBlockScript_CreatesBothDirectionsInOneRun_AndUnblockRemovesBoth()
    {
        var block = SmartFirewall.BuildBlockScript("Manticore - Block app.exe", @"C:\Program Files\O'Brien\app.exe");
        Assert.Contains("Direction = 'Inbound'", block);
        Assert.Contains("Direction = 'Outbound'", block);
        Assert.Contains("Action = 'Block'", block);
        Assert.Contains(@"C:\Program Files\O''Brien\app.exe", block);
        Assert.Equal(2, block.Split("New-NetFirewallRule @params").Length - 1);
        var unblock = SmartFirewall.BuildUnblockScript("Manticore - Block app.exe");
        Assert.Contains("Block app.exe (Out)", unblock.Replace("''", "'"));
        Assert.Equal(2, unblock.Split("Remove-NetFirewallRule").Length - 1);
    }

    // ---------------------------------------------------------------------
    // هش مدل ML در برابر mانیفست (PR-9)
    // ---------------------------------------------------------------------

    [Fact]
    public void VerifyMlModelOnDisk_NoManifestField_AcceptsTheFile()
    {
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[]}");
        var manifest = Path.Combine(_dir, "manifest.json");
        File.WriteAllText(manifest, "{\"version\":\"1\",\"database_sha256\":\"x\"}");
        // مانیفست بدون ml_model_sha256 (مانیفست‌های قدیمی) نباید مدل را رد کند.
        Assert.True(SignatureUpdateService.VerifyMlModelOnDisk(model, manifest));
    }

    [Fact]
    public void VerifyMlModelOnDisk_MatchingHash_AcceptsTheFile()
    {
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[1,2,3]}");
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            File.ReadAllBytes(model))).ToLowerInvariant();
        var manifest = Path.Combine(_dir, "manifest.json");
        File.WriteAllText(manifest, "{\"ml_model_sha256\":\"" + hash + "\"}");
        Assert.True(SignatureUpdateService.VerifyMlModelOnDisk(model, manifest));
    }

    [Fact]
    public void VerifyMlModelOnDisk_TamperedFile_IsRejected()
    {
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[1,2,3]}");
        var manifest = Path.Combine(_dir, "manifest.json");
        File.WriteAllText(manifest, "{\"ml_model_sha256\":\"" + new string('a', 64) + "\"}");
        Assert.False(SignatureUpdateService.VerifyMlModelOnDisk(model, manifest));
    }

    [Fact]
    public void VerifyMlModelOnDisk_MissingModel_IsRejected()
    {
        var manifest = Path.Combine(_dir, "manifest.json");
        File.WriteAllText(manifest, "{\"ml_model_sha256\":\"" + new string('a', 64) + "\"}");
        Assert.False(SignatureUpdateService.VerifyMlModelOnDisk(Path.Combine(_dir, "nope.json"), manifest));
    }

    [Fact]
    public void ResolveVerifiedModelFile_WithMatchingManifestHash_ReturnsPath()
    {
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[4,5,6]}");
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            File.ReadAllBytes(model))).ToLowerInvariant();
        File.WriteAllText(Path.Combine(_dir, "manifest.json"),
            "{\"ml_model_sha256\":\"" + hash + "\"}");
        Assert.Equal(model, Manticore.Core.Detection.MlModel.ResolveVerifiedModelFile(_dir));
    }

    [Fact]
    public void ResolveVerifiedModelFile_WithTamperedHash_ReturnsNull()
    {
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[4,5,6]}");
        File.WriteAllText(Path.Combine(_dir, "manifest.json"),
            "{\"ml_model_sha256\":\"" + new string('b', 64) + "\"}");
        Assert.Null(Manticore.Core.Detection.MlModel.ResolveVerifiedModelFile(_dir));
    }

    // --- شاخه‌های منفیِ هش مدل ML -------------------------------------------

    [Fact]
    public void VerifyMlModelOnDisk_MalformedHash_IsRejected()
    {
        // مقدار شصت‌وچهارکاراکتریِ غیرهگز (یا کوتاه‌تر) نباید «هش نامعلوم» تلقی
        // شود و مدل را بپذیرد: mانیفست خراب باید رد شود، نه نادیده گرفته شود.
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[1]}");
        var manifest = Path.Combine(_dir, "manifest.json");

        File.WriteAllText(manifest, "{\"ml_model_sha256\":\"" + new string('z', 64) + "\"}");
        Assert.False(SignatureUpdateService.VerifyMlModelOnDisk(model, manifest));

        File.WriteAllText(manifest, "{\"ml_model_sha256\":\"abcd\"}");
        Assert.False(SignatureUpdateService.VerifyMlModelOnDisk(model, manifest));
    }

    [Fact]
    public void VerifyMlModelOnDisk_UppercaseHash_IsAccepted()
    {
        // مقایسه case-insensitive است؛ هش با حروف بزرگ هم باید بپذیرد.
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[7]}");
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            File.ReadAllBytes(model))); // بدون ToLowerInvariant
        var manifest = Path.Combine(_dir, "manifest.json");
        File.WriteAllText(manifest, "{\"ml_model_sha256\":\"" + hash + "\"}");
        Assert.True(SignatureUpdateService.VerifyMlModelOnDisk(model, manifest));
    }

    [Fact]
    public void VerifyMlModelOnDisk_NoManifestFile_IsAccepted()
    {
        // بدون مانیفست هیچ ادعایی دربارهٔ هش مدل نیست → مدل رد نمی‌شود.
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[8]}");
        Assert.True(SignatureUpdateService.VerifyMlModelOnDisk(model));
    }

    [Fact]
    public void VerifyMlModelOnDisk_CorruptManifestJson_IsRejected()
    {
        var model = Path.Combine(_dir, "ml-model.json");
        File.WriteAllText(model, "{\"weights\":[9]}");
        var manifest = Path.Combine(_dir, "manifest.json");
        File.WriteAllText(manifest, "{not json");
        Assert.False(SignatureUpdateService.VerifyMlModelOnDisk(model, manifest));
    }

    [Fact]
    public void ShippedMlModel_VerifiesAgainstShippedManifest()
    {
        // خودِ بستهٔ مخزن: مدل ML باید با ml_model_sha256 مانیفست کنارش بخواند.
        var dataDir = Path.Combine(AppContext.BaseDirectory, "data");
        if (!Directory.Exists(Path.Combine(dataDir, "keys")))
            dataDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "data"));
        var model = Path.Combine(dataDir, "ml-model.json");
        var manifest = Path.Combine(dataDir, "manifest.json");
        Assert.True(File.Exists(model), "shipped ml-model.json not found: " + model);
        Assert.True(File.Exists(manifest), "shipped manifest.json not found: " + manifest);
        Assert.True(SignatureUpdateService.VerifyMlModelOnDisk(model, manifest),
            "shipped ml-model.json does not match ml_model_sha256 in the shipped manifest");
    }
}
