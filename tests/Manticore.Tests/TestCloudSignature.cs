using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Manticore.Tests;

/// <summary>
/// امضای پاسخ‌های ابری در تست‌ها با یک کلید مخصوص تست (نه کلید vendor).
/// امضا روی «بدنهٔ کانونیک» زده می‌شود: همان JSON پاسخ بدون فیلدهای
/// keyId/signature، با کلیدهای مرتب و بدون فاصله — همان قراردادی که
/// <c>ManticoreCloudEngine.VerifyResponseSignature</c> بررسی می‌کند.
/// </summary>
public static class TestCloudSignature
{
    public const string TestKeyId = "test-key";

    public static HttpResponseMessage SignResponse(HttpResponseMessage response, ECDsa key)
    {
        // تست‌ها روی رشتهٔ پاسخ داخل StringContent کار می‌کنند؛ خواندن رشته‌ای
        // بدون بلوکه‌کردن نخ (xUnit1031) و مستقل از async بودن بدنه.
        var body = response.Content is StringContent sc && sc.ReadAsStringAsync().IsCompletedSuccessfully
            ? sc.ReadAsStringAsync().Result
            : "{}";
        var signed = SignJson(body, key, TestKeyId);
        response.Content = new StringContent(signed, Encoding.UTF8, "application/json");
        return response;
    }

    /// <summary>بدنهٔ JSON را با افزودن keyId و signature امضا و برمی‌گرداند.</summary>
    public static string SignJson(string body, ECDsa key, string keyId = TestKeyId)
    {
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) return body;
        var canonical = Canonical(root);
        var signature = Convert.ToBase64String(key.SignData(canonical, HashAlgorithmName.SHA256));

        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            foreach (var prop in root.EnumerateObject())
            {
                if (prop.Name is "keyId" or "signature") continue;
                w.WritePropertyName(prop.Name);
                prop.Value.WriteTo(w);
            }
            w.WriteString("keyId", keyId);
            w.WriteString("signature", signature);
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static byte[] Canonical(JsonElement root)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            foreach (var prop in root.EnumerateObject()
                .Where(p => p.Name is not ("keyId" or "signature"))
                .OrderBy(p => p.Name, StringComparer.Ordinal))
            {
                w.WritePropertyName(prop.Name);
                prop.Value.WriteTo(w);
            }
            w.WriteEndObject();
        }
        return ms.ToArray();
    }
}
