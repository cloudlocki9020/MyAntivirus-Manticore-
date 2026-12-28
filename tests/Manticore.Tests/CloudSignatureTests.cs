using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Manticore.Core.Engines;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// امضای ECDSA-P256-SHA256 پاسخ‌های موتور ابری: پاسخ درست امضاشده پذیرفته می‌شود،
/// دست‌کاری در بدنه یا امضای جعلی رد می‌شود، و در حالت RequireSignature پاسخ
/// بی‌امضا هم رد می‌شود (تا سرور جعلی نتواند رأی جعل کند).
/// </summary>
public class CloudSignatureTests
{
    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(_responder(request));
    }

    private const string KeyId = "test-cloud-key";

    private static (ECDsa Key, string PublicKeyBase64) NewKey()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key, Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
    }

    /// <summary>بدنهٔ کانونیک سرور: بدون keyId/signature، کلیدها مرتب، بدون فاصله.</summary>
    private static byte[] Canonical(Dictionary<string, object?> fields)
    {
        var ordered = fields.OrderBy(kv => kv.Key, StringComparer.Ordinal).ToList();
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            foreach (var (k, v) in ordered)
            {
                w.WritePropertyName(k);
                switch (v)
                {
                    case string s: w.WriteStringValue(s); break;
                    case bool b: w.WriteBooleanValue(b); break;
                    case int i: w.WriteNumberValue(i); break;
                    default: w.WriteNullValue(); break;
                }
            }
            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    private static string SignedBody(ECDsa key, Dictionary<string, object?> fields)
    {
        var sig = key.SignData(Canonical(fields), HashAlgorithmName.SHA256);
        var all = new Dictionary<string, object?>(fields)
        {
            ["keyId"] = KeyId,
            ["signature"] = Convert.ToBase64String(sig),
        };
        return JsonSerializer.Serialize(all);
    }

    private static Dictionary<string, object?> Fields(string hash, string verdict) => new()
    {
        ["schema"] = ManticoreCloudEngine.SchemaVersion,
        ["sha256"] = hash,
        ["known"] = true,
        ["verdict"] = verdict,
        ["threatName"] = "Trojan.Win32.Signed",
        ["severity"] = "high",
        ["confidence"] = 90,
    };

    private static ManticoreCloudEngine Engine(string json, string publicKeyBase64)
    {
        // متغیر محیطی دیگر مسیر تعیین کلید نیست (fallback حذف شد)؛ تست‌ها کلید
        // تأیید را صریح به سازنده می‌دهند.
        var e = new ManticoreCloudEngine("test-key", "https://cloud.test",
            new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            })), publicKeyBase64: publicKeyBase64);
        return e;
    }

    private static FileIdentity Id(string hash) => new(hash, 1024, "x.bin", null);

    private static string Hash(char c) => new(c, 64);

    [Fact]
    public void EnvironmentVariable_DoesNotReplacePinnedCloudKey()
    {
        // پچ امنیتی: MANTICORE_CLOUD_PUBKEY دیگر مسیر تعیین کلید تأیید نیست.
        // با ست کردن متغیر محیطی به کلید مهاجم، موتور نباید کلید vendor را
        // کنار بگذارد؛ امضای مهاجم باید رد شود.
        var (attackerKey, attackerPub) = NewKey();
        var hash = Hash('f');
        var json = SignedBody(attackerKey, Fields(hash, "clean"));
        Environment.SetEnvironmentVariable(ManticoreCloudEngine.PublicKeyEnvironmentVariable, attackerPub);
        try
        {
            var engine = new ManticoreCloudEngine("test-key", "https://cloud.test",
                new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json"),
                })));
            Assert.True(engine.RequireSignature); // کلید pin‌شده هست
            var ex = Record.Exception(() => engine.CheckAsync(Id(hash)).GetAwaiter().GetResult());
            Assert.IsType<JsonException>(ex);
            Assert.False(engine.LastResponseVerified);
        }
        finally
        {
            Environment.SetEnvironmentVariable(ManticoreCloudEngine.PublicKeyEnvironmentVariable, null);
        }
    }

    [Fact]
    public async Task SignedResponse_IsVerifiedAndAccepted()
    {
        var (key, pub) = NewKey();
        var hash = Hash('a');
        var json = SignedBody(key, Fields(hash, "malicious"));
        var engine = Engine(json, pub);

        Assert.True(engine.RequireSignature);
        var verdict = await engine.CheckAsync(Id(hash));

        Assert.NotNull(verdict);
        Assert.True(verdict!.Detected);
        Assert.Equal("Trojan.Win32.Signed", verdict.MalwareName);
        Assert.True(engine.LastResponseVerified);
        Environment.SetEnvironmentVariable(ManticoreCloudEngine.PublicKeyEnvironmentVariable, null);
    }

    [Fact]
    public async Task TamperedBody_WithValidSignatureForOtherBody_IsRejected()
    {
        var (key, pub) = NewKey();
        var hash = Hash('b');
        var signed = SignedBody(key, Fields(hash, "clean"));
        // مهاجم verdict را در بدنه عوض می‌کند ولی امضای پاسخ اصلی را نگه می‌دارد.
        var tampered = signed.Replace("\"clean\"", "\"malicious\"");
        Assert.NotEqual(signed, tampered);

        var engine = Engine(tampered, pub);
        var ex = await Record.ExceptionAsync(() => engine.CheckAsync(Id(hash)));
        Assert.IsType<JsonException>(ex);
        Assert.False(engine.LastResponseVerified);
        Environment.SetEnvironmentVariable(ManticoreCloudEngine.PublicKeyEnvironmentVariable, null);
    }

    [Fact]
    public async Task UnsignedResponse_IsRejectedWhenSignatureIsRequired()
    {
        var (_, pub) = NewKey();
        var hash = Hash('c');
        var json = "{\"schema\":\"manticore.cloud.lookup/1\",\"verdict\":\"malicious\"}";
        var engine = Engine(json, pub);

        Assert.True(engine.RequireSignature);
        var ex = await Record.ExceptionAsync(() => engine.CheckAsync(Id(hash)));
        Assert.IsType<JsonException>(ex);
        Environment.SetEnvironmentVariable(ManticoreCloudEngine.PublicKeyEnvironmentVariable, null);
    }

    [Fact]
    public async Task UnsignedResponse_IsRejectedEvenWithoutOverrideKey()
    {
        // پچ امنیتی: پیش‌تر با نبود کلید (نه متغیر محیطی و نه pin‌شده) مقدار
        // RequireSignature=false می‌شد و پاسخ بی‌امضای سرور پذیرفته می‌شد. حالا
        // کلید vendor همیشه pin‌شده است و پاسخ بی‌امضا رد می‌شود.
        var hash = Hash('d');
        var json = "{\"verdict\":\"malicious\",\"threatName\":\"X\"}";
        var engine = new ManticoreCloudEngine("test-key", "https://cloud.test",
            new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            })));
        Assert.True(engine.RequireSignature);
        var ex = await Record.ExceptionAsync(() => engine.CheckAsync(Id(hash)));
        Assert.IsType<JsonException>(ex);
        Assert.False(engine.LastResponseVerified);
    }

    [Fact]
    public async Task SignatureFromAnotherKey_IsRejected()
    {
        var (otherKey, _) = NewKey();
        var (_, pub) = NewKey();
        var hash = Hash('e');
        var json = SignedBody(otherKey, Fields(hash, "malicious"));
        var engine = Engine(json, pub);

        var ex = await Record.ExceptionAsync(() => engine.CheckAsync(Id(hash)));
        Assert.IsType<JsonException>(ex);
        Environment.SetEnvironmentVariable(ManticoreCloudEngine.PublicKeyEnvironmentVariable, null);
    }

    [Fact]
    public void VerifyResponseSignature_RejectsGarbageAndMissingFields()
    {
        Assert.False(ManticoreCloudEngine.VerifyResponseSignature("not json", out _, out _));
        Assert.False(ManticoreCloudEngine.VerifyResponseSignature("{\"verdict\":\"malicious\"}", out _, out _));
        Assert.False(ManticoreCloudEngine.VerifyResponseSignature(
            "{\"keyId\":\"nope\",\"signature\":\"AAAA\",\"verdict\":\"malicious\"}", out _, out _));
    }
}
