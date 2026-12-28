using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Manticore.Tests;

/// <summary>
/// ابزار تست برای امضای پاسخ‌های موتور ابری با کلید P-256 درون‌فرایندی
/// (مخصوص تست، نه کلید vendor). تست‌های قرارداد JSON از پچ امنیتی باید پاسخ
/// امضاشده بدهند چون ManticoreCloudEngine امضای پاسخ را الزامی می‌کند.
/// </summary>
internal static class TestCloudSignature
{
    public static HttpResponseMessage SignResponse(HttpResponseMessage response, ECDsa key)
    {
        var body = response.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
        var signed = SignBody(body, key);
        response.Content.Dispose();
        response.Content = new StringContent(signed, Encoding.UTF8, "application/json");
        return response;
    }

    public static string SignBody(string json, ECDsa key)
    {
        using var doc = JsonDocument.Parse(json);
        var fields = new Dictionary<string, object?>();
        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            if (prop.Name is "keyId" or "signature") continue;
            fields[prop.Name] = prop.Value.ValueKind switch
            {
                JsonValueKind.String => prop.Value.GetString(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Number => prop.Value.TryGetInt32(out var n) ? n : prop.Value.GetDouble(),
                _ => null,
            };
        }
        var canonical = Canonical(fields);
        var sig = key.SignData(canonical, HashAlgorithmName.SHA256);
        fields["keyId"] = "test-cloud-key";
        fields["signature"] = Convert.ToBase64String(sig);
        return JsonSerializer.Serialize(fields);
    }

    private static byte[] Canonical(Dictionary<string, object?> fields)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            foreach (var (k, v) in fields.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                w.WritePropertyName(k);
                switch (v)
                {
                    case string s: w.WriteStringValue(s); break;
                    case bool b: w.WriteBooleanValue(b); break;
                    case int i: w.WriteNumberValue(i); break;
                    case double d: w.WriteNumberValue(d); break;
                    default: w.WriteNullValue(); break;
                }
            }
            w.WriteEndObject();
        }
        return ms.ToArray();
    }
}
