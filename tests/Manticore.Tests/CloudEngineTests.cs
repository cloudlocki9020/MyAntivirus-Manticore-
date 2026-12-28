using System.Net;
using System.Security.Cryptography;
using System.Text;
using Manticore.Core.Engines;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست‌های موتور ابری Manticore: قرارداد JSON، رد پاسخ بدساخت، و رفتار
/// ۴۰۴/۴۲۹/۲۰۰ بدون هیچ اتصال واقعی (HttpMessageHandler جعلی).
/// </summary>
public class CloudEngineTests
{
    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(_responder(request));
    }

    /// <summary>
    /// پاسخ‌های این تست‌ها عمداً بی‌امضا هستند (قرارداد JSON و ۴۰۴/۴۲۹). از پچ
    /// امنیتی، امضای پاسخ با کلید pin‌شده الزامی است؛ پس این تست‌ها با کلید
    /// صریح و امضای معتبر ساخته می‌شوند. (کلید ثابت مخصوص تست، نه کلید vendor.)
    /// </summary>
    private static ManticoreCloudEngine Engine(Func<HttpRequestMessage, HttpResponseMessage> responder)
    {
        // پاسخ‌های این تست‌ها بی‌امضا هستند؛ از پچ امنیتی امضا الزامی است، پس
        // پاسخ هر درخواست با کلید تست امضا می‌شود (کلید vendor دست نمی‌خورد).
        // کلید امضا فقط برای همین تست‌هاست: امضای پاسخ‌های ۲۰۰ را با کلید
        // تست تأیید می‌کنیم (کلید vendor pin‌شده دست نمی‌خورد).
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        return new ManticoreCloudEngine("test-key", "https://cloud.test",
            new HttpClient(new StubHandler(req =>
            {
                var response = responder(req);
                return response.StatusCode == HttpStatusCode.OK
                    ? TestCloudSignature.SignResponse(response, key)
                    : response;
            })),
            publicKeyBase64: pub);
    }

    private static FileIdentity Id(string hash) => new(hash, 1024, "x.bin", null);

    private static string Hash(char c) => new(c, 64);

    [Fact]
    public async Task MaliciousVerdict_IsParsedWithWeightTwo()
    {
        var engine = Engine(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                "{\"schema\":\"manticore.cloud.lookup/1\",\"sha256\":\"" + Hash('a') + "\",\"known\":true," +
                "\"verdict\":\"malicious\",\"threatName\":\"Trojan.Win32.Example\",\"severity\":\"high\",\"confidence\":95}",
                Encoding.UTF8, "application/json")
        });
        var verdict = await engine.CheckAsync(Id(Hash('a')));
        Assert.NotNull(verdict);
        Assert.True(verdict!.Detected);
        Assert.Equal("Trojan.Win32.Example", verdict.MalwareName);
        Assert.Equal(2, verdict.Weight);
        Assert.Equal("ManticoreCloud", verdict.Vendor);
    }

    [Fact]
    public async Task SuspiciousVerdict_CountsAsDetectionWithWeightOne()
    {
        var engine = Engine(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"verdict\":\"suspicious\"}", Encoding.UTF8, "application/json")
        });
        var verdict = await engine.CheckAsync(Id(Hash('b')));
        Assert.NotNull(verdict);
        Assert.True(verdict!.Detected);
        Assert.Equal(1, verdict.Weight);
    }

    [Fact]
    public async Task CleanVerdict_IsNotADetection()
    {
        var engine = Engine(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"verdict\":\"clean\"}", Encoding.UTF8, "application/json")
        });
        var verdict = await engine.CheckAsync(Id(Hash('c')));
        Assert.NotNull(verdict);
        Assert.False(verdict!.Detected);
        Assert.Null(verdict.MalwareName);
    }

    [Fact]
    public async Task NotFound_IsTreatedAsUnknownNotAnError()
    {
        var engine = Engine(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        var verdict = await engine.CheckAsync(Id(Hash('d')));
        Assert.NotNull(verdict);
        Assert.False(verdict!.Detected);
    }

    [Fact]
    public async Task ResponseWithoutVerdict_ThrowsJsonException()
    {
        var engine = Engine(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"known\":true}", Encoding.UTF8, "application/json")
        });
        await Assert.ThrowsAsync<System.Text.Json.JsonException>(() => engine.CheckAsync(Id(Hash('e'))));
    }

    [Fact]
    public async Task ResponseThatIsTooLarge_ThrowsJsonException()
    {
        var big = "{\"verdict\":\"clean\",\"pad\":\"" + new string('x', 70_000) + "\"}";
        var engine = Engine(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(big, Encoding.UTF8, "application/json")
        });
        await Assert.ThrowsAsync<System.Text.Json.JsonException>(() => engine.CheckAsync(Id(Hash('f'))));
    }

    [Fact]
    public async Task BadHash_ReturnsNullWithoutAnyRequest()
    {
        var called = false;
        var engine = Engine(_ => { called = true; return new HttpResponseMessage(HttpStatusCode.OK); });
        var verdict = await engine.CheckAsync(new FileIdentity("not-a-hash", 1));
        Assert.Null(verdict);
        Assert.False(called);
    }

    [Fact]
    public async Task CachedVerdict_DoesNotHitTheNetworkAgain()
    {
        var calls = 0;
        var engine = Engine(_ =>
        {
            calls++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"verdict\":\"malicious\"}", Encoding.UTF8, "application/json")
            };
        });
        await engine.CheckAsync(Id(Hash('1')));
        await engine.CheckAsync(Id(Hash('1')));
        Assert.Equal(1, calls);
    }

    [Fact]
    public void ApiKeyMustBeConfigured()
    {
        Assert.Throws<InvalidOperationException>(() => new ManticoreCloudEngine(apiKey: ""));
    }

    [Fact]
    public void BaseAddressMustBeHttps()
    {
        Assert.Throws<ArgumentException>(() => new ManticoreCloudEngine("k", "http://cloud.test"));
    }

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public HttpRequestMessage? Request { get; private set; }
        public string? Body { get; private set; }
        private readonly HttpStatusCode _status;
        public CapturingHandler(HttpStatusCode status) => _status = status;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Request = request;
            if (request.Content is not null) Body = await request.Content.ReadAsStringAsync(ct);
            return new HttpResponseMessage(_status);
        }
    }

    [Fact]
    public async Task Report_PostsToV1ReportWithSchemaAndKind()
    {
        var handler = new CapturingHandler(HttpStatusCode.Accepted);
        using var engine = new ManticoreCloudEngine("k", "https://cloud.test", new HttpClient(handler));
        var ok = await engine.ReportAsync(Hash('a'), ManticoreCloudEngine.CloudReportKind.FalsePositive,
            "Trojan.Win32.Example", "this file is a vendor installer");
        Assert.True(ok);
        Assert.Equal(HttpMethod.Post, handler.Request!.Method);
        Assert.EndsWith("/v1/report", handler.Request.RequestUri!.AbsolutePath);
        Assert.Equal("Bearer k", handler.Request.Headers.Authorization!.ToString());
        Assert.Contains("manticore.cloud.report/1", handler.Body);
        Assert.Contains("false_positive", handler.Body);
        Assert.Contains("\"sha256\"", handler.Body);
    }

    [Fact]
    public async Task Report_RejectsBadHashBeforeAnyRequest()
    {
        var handler = new CapturingHandler(HttpStatusCode.Accepted);
        using var engine = new ManticoreCloudEngine("k", "https://cloud.test", new HttpClient(handler));
        await Assert.ThrowsAsync<ArgumentException>(() => engine.ReportAsync("short", ManticoreCloudEngine.CloudReportKind.Suspicious));
        Assert.Null(handler.Request);
    }

    [Fact]
    public async Task Report_TruncatesLongNote()
    {
        var handler = new CapturingHandler(HttpStatusCode.OK);
        using var engine = new ManticoreCloudEngine("k", "https://cloud.test", new HttpClient(handler));
        await engine.ReportAsync(Hash('b'), ManticoreCloudEngine.CloudReportKind.FalseNegative,
            note: new string('x', 2000));
        Assert.Contains(new string('x', 512), handler.Body);
        Assert.DoesNotContain(new string('x', 513), handler.Body);
    }

    [Fact]
    public async Task Report_RejectsServerError()
    {
        var handler = new CapturingHandler(HttpStatusCode.InternalServerError);
        using var engine = new ManticoreCloudEngine("k", "https://cloud.test", new HttpClient(handler));
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            engine.ReportAsync(Hash('c'), ManticoreCloudEngine.CloudReportKind.Suspicious));
    }

    [Fact]
    public async Task Report_InvalidatesCachedVerdict()
    {
        var lookups = 0;
        var reports = 0;
        using var engine = Engine(req =>
        {
            if (req.Method == HttpMethod.Post)
            {
                reports++;
                return new HttpResponseMessage(HttpStatusCode.Accepted);
            }
            lookups++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"verdict\":\"malicious\"}", Encoding.UTF8, "application/json")
            };
        });
        await engine.CheckAsync(Id(Hash('7')));
        await engine.CheckAsync(Id(Hash('7')));
        Assert.Equal(1, lookups);
        await engine.ReportAsync(Hash('7'), ManticoreCloudEngine.CloudReportKind.FalsePositive);
        Assert.Equal(1, reports);
        await engine.CheckAsync(Id(Hash('7')));
        Assert.Equal(2, lookups);
    }
}
