using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>به‌روزرسانی باینری: مانیفست امضاشده، بررسی هش و مقایسهٔ نسخه.</summary>
public class ProductUpdateTests
{
    private sealed class StubHandler : HttpMessageHandler
    {
        public Func<HttpRequestMessage, HttpResponseMessage> Responder { get; set; } = _ =>
            new HttpResponseMessage(HttpStatusCode.NotFound);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(Responder(request));
    }

    private static (string Pem, string Pub) Key() => LicenseService.GenerateKeyPair();

    private static ProductRelease SignedRelease(string pem, string pub, string version, byte[] package, string url)
    {
        var r = new ProductRelease
        {
            Version = version,
            PublishedAt = DateTime.UtcNow,
            Url = url,
            Sha256 = Convert.ToHexString(SHA256.HashData(package)).ToLowerInvariant(),
            Notes = "test release",
            MinVersion = "2.33.0",
            SigningKeyId = "test-key",
        };
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(pem);
        r.Signature = Convert.ToBase64String(ecdsa.SignData(ProductUpdateService.CanonicalPayload(r), HashAlgorithmName.SHA256));
        return r;
    }

    private static HttpResponseMessage Json(object o) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(JsonSerializer.Serialize(o), Encoding.UTF8, "application/json"),
    };

    [Fact]
    public async Task Check_ReportsNewerVersionFromSignedRelease()
    {
        var (pem, pub) = Key();
        var package = Encoding.UTF8.GetBytes("zip-bytes");
        var release = SignedRelease(pem, pub, "2.34.0", package, "https://updates.manticore.security/Manticore-2.34.0-win64.zip");
        var handler = new StubHandler { Responder = _ => Json(release) };
        using var svc = new ProductUpdateService(new HttpClient(handler),
            (keyId, _) => keyId == "test-key" ? Convert.FromBase64String(pub) : null,
            new UpdatePolicy());
        var check = await svc.CheckAsync("https://updates.manticore.security/", "2.33.0");
        Assert.True(check.UpdateAvailable);
        Assert.Equal("2.34.0", check.Release!.Version);
    }

    [Fact]
    public async Task Check_NoUpdateWhenSameOrOlder()
    {
        var (pem, pub) = Key();
        var release = SignedRelease(pem, pub, "2.33.0", new byte[] { 1, 2, 3 }, "https://updates.manticore.security/x.zip");
        var handler = new StubHandler { Responder = _ => Json(release) };
        using var svc = new ProductUpdateService(new HttpClient(handler),
            (keyId, _) => Convert.FromBase64String(pub), new UpdatePolicy());
        var check = await svc.CheckAsync("https://updates.manticore.security/", "2.33.0");
        Assert.False(check.UpdateAvailable);
    }

    [Fact]
    public async Task Check_RejectsUnsignedRelease()
    {
        var release = new ProductRelease
        {
            Version = "9.9.9",
            Url = "https://updates.manticore.security/x.zip",
            Sha256 = new string('a', 64),
        };
        var handler = new StubHandler { Responder = _ => Json(release) };
        using var svc = new ProductUpdateService(new HttpClient(handler), (_, _) => null, new UpdatePolicy());
        var check = await svc.CheckAsync("https://updates.manticore.security/", "2.33.0");
        Assert.False(check.UpdateAvailable);
        Assert.Contains("not signed", check.Message);
    }

    [Fact]
    public async Task Check_RejectsTamperedRelease()
    {
        var (pem, pub) = Key();
        var release = SignedRelease(pem, pub, "2.34.0", new byte[] { 1 }, "https://updates.manticore.security/x.zip");
        release.Version = "9.9.9"; // تغییر بعد از امضا
        var handler = new StubHandler { Responder = _ => Json(release) };
        using var svc = new ProductUpdateService(new HttpClient(handler),
            (_, _) => Convert.FromBase64String(pub), new UpdatePolicy());
        var check = await svc.CheckAsync("https://updates.manticore.security/", "2.33.0");
        Assert.False(check.UpdateAvailable);
        Assert.Contains("signature invalid", check.Message);
    }

    [Fact]
    public async Task Check_RejectsHostOutsideAllowList()
    {
        using var svc = new ProductUpdateService(new HttpClient(new StubHandler()), (_, _) => null, new UpdatePolicy());
        var check = await svc.CheckAsync("https://evil.example/", "2.33.0");
        Assert.False(check.UpdateAvailable);
        Assert.Contains("check failed", check.Message);
    }

    [Fact]
    public async Task Download_VerifiesSha256AndWritesFile()
    {
        var (pem, pub) = Key();
        var package = Encoding.UTF8.GetBytes("package-bytes-123");
        var release = SignedRelease(pem, pub, "2.34.0", package,
            "https://updates.manticore.security/Manticore-2.34.0-win64.zip");
        var handler = new StubHandler
        {
            Responder = req => req.RequestUri!.AbsolutePath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(package) }
                : Json(release),
        };
        var dir = Path.Combine(Path.GetTempPath(), "manticore-appupdate", Guid.NewGuid().ToString("N"));
        try
        {
            using var svc = new ProductUpdateService(new HttpClient(handler), (_, _) => Convert.FromBase64String(pub), new UpdatePolicy());
            var (path, message) = await svc.DownloadAsync(release, dir);
            Assert.NotNull(path);
            Assert.Contains("verified", message);
            Assert.Equal(package, File.ReadAllBytes(path!));
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public async Task Download_RejectsHashMismatch()
    {
        var (pem, pub) = Key();
        var release = SignedRelease(pem, pub, "2.34.0", Encoding.UTF8.GetBytes("good"),
            "https://updates.manticore.security/Manticore-2.34.0-win64.zip");
        var handler = new StubHandler
        {
            Responder = _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes("tampered")),
            },
        };
        var dir = Path.Combine(Path.GetTempPath(), "manticore-appupdate", Guid.NewGuid().ToString("N"));
        using var svc = new ProductUpdateService(new HttpClient(handler), (_, _) => Convert.FromBase64String(pub), new UpdatePolicy());
        var (path, message) = await svc.DownloadAsync(release, dir);
        Assert.Null(path);
        Assert.Contains("hash mismatch", message);
        Assert.False(Directory.Exists(dir));
    }

    [Theory]
    [InlineData("2.34.0", "2.33.0", 1)]
    [InlineData("2.33.0", "2.33.0", 0)]
    [InlineData("2.32.9", "2.33.0", -1)]
    [InlineData("2.33.1", "2.33", 1)]
    public void CompareVersions_Numeric(string a, string b, int expected) =>
        Assert.Equal(expected, Math.Sign(ProductUpdateService.CompareVersions(a, b)));
}
