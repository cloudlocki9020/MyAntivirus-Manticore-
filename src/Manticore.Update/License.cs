using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Manticore.Update;

/// <summary>سطح مجوز محصول. ترتیب عددی = سطح دسترسی.</summary>
public enum LicenseTier
{
    Unknown = 0,
    Community = 1,
    Pro = 2,
    Enterprise = 3,
}

/// <summary>
/// بار دادهٔ مجوز (payload) که توسط فروشنده امضا می‌شود. این کلاس همان چیزی است
/// که در فایل مجوز به‌صورت Base64 ذخیره و با کلید عمومی همراه محصول بررسی می‌شود.
/// </summary>
public sealed class LicensePayload
{
    [JsonPropertyName("v")] public int Version { get; set; } = 1;
    [JsonPropertyName("id")] public string LicenseId { get; set; } = "";
    [JsonPropertyName("tier")] public string Tier { get; set; } = "pro";
    [JsonPropertyName("holder")] public string Holder { get; set; } = "";
    [JsonPropertyName("email")] public string Email { get; set; } = "";
    [JsonPropertyName("seats")] public int Seats { get; set; } = 1;
    [JsonPropertyName("issued_at")] public DateTime IssuedAt { get; set; }
    [JsonPropertyName("expires_at")] public DateTime? ExpiresAt { get; set; }
    [JsonPropertyName("features")] public List<string> Features { get; set; } = new();
    [JsonPropertyName("notes")] public string Notes { get; set; } = "";
}

/// <summary>فایل مجوز روی دیسک: payload (Base64 از JSON) + امضای ECDSA P-256 + شناسهٔ کلید.</summary>
public sealed class LicenseFile
{
    [JsonPropertyName("payload")] public string Payload { get; set; } = "";
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
    [JsonPropertyName("key_id")] public string KeyId { get; set; } = "";
}

public sealed record LicenseStatus(
    bool Valid,
    string Message,
    LicenseTier Tier,
    LicensePayload? Payload,
    string KeyId,
    DateTime? ExpiresAt)
{
    public static LicenseStatus Invalid(string message, string keyId = "") =>
        new(false, message, LicenseTier.Community, null, keyId, null);

    public bool HasFeature(string feature) =>
        Payload is not null && (Payload.Features.Count == 0 ||
            Payload.Features.Any(f => string.Equals(f, feature, StringComparison.OrdinalIgnoreCase)) ||
            Payload.Features.Any(f => f == "*"));
}

/// <summary>
/// بررسی و صدور مجوز آفلاین. امضا با ECDSA P-256 روی SHA-256 از payload خام
/// (رشتهٔ Base64) انجام می‌شود؛ کلید عمومی pin‌شده در خود برنامه است تا فایل
/// مجوز جعلی یا کلید تزریق‌شده در پوشهٔ داده پذیرفته نشود.
/// </summary>
public static class LicenseService
{
    /// <summary>
    /// کلید عمومی فروشنده (SubjectPublicKeyInfo، Base64). با
    /// <c>manticore license-keygen</c> ساخته و اینجا pin می‌شود.
    /// </summary>
    public const string VendorPublicKeyBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEu0KTRxTw9QA84dZGzuWE/2t9vm0B6l/iLZHYRCzFv1HLyoKwYr7roXb8hw3Ck9fqt+y/qprGosMVvH2o5GRR4Q==";

    public const string VendorKeyId = "manticore-release-local";

    /// <summary>حداکثر نشست (seat) مجاز برای هر سطح.</summary>
    public static int MaxSeatsFor(LicenseTier tier) => tier switch
    {
        LicenseTier.Community => 1,
        LicenseTier.Pro => 5,
        LicenseTier.Enterprise => 250,
        _ => 1,
    };

    /// <summary>قابلیت‌های هر سطح؛ در مجوز صادرشده با features مشخص می‌شود.</summary>
    public static IReadOnlyList<string> FeaturesFor(LicenseTier tier) => tier switch
    {
        LicenseTier.Community => new[] { "core-protection", "signature-updates" },
        LicenseTier.Pro => new[] { "core-protection", "signature-updates", "edr-auto-response", "tls-inspection", "priority-updates", "email-support" },
        LicenseTier.Enterprise => new[] { "core-protection", "signature-updates", "edr-auto-response", "tls-inspection", "priority-updates", "email-support", "multi-seat", "central-policy", "sso", "sla-24h" },
        _ => new[] { "core-protection" },
    };

    /// <summary>مسیر پیش‌فرض فایل مجوز: %LOCALAPPDATA%\Manticore\license.json</summary>
    public static string DefaultLicensePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Manticore", "license.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static LicenseStatus Load(string? path = null)
    {
        path ??= DefaultLicensePath;
        if (!File.Exists(path))
            return LicenseStatus.Invalid("no license file — running as Community (free tier).");
        try
        {
            var file = JsonSerializer.Deserialize<LicenseFile>(File.ReadAllText(path), JsonOptions);
            if (file is null || string.IsNullOrWhiteSpace(file.Payload) || string.IsNullOrWhiteSpace(file.Signature))
                return LicenseStatus.Invalid("license file is malformed.");
            return Verify(file, DateTime.UtcNow);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return LicenseStatus.Invalid("license file cannot be read: " + ex.Message);
        }
    }

    /// <summary>بررسی امضا و اعتبار زمانی یک مجوز خوانده‌شده.</summary>
    public static LicenseStatus Verify(LicenseFile file, DateTime utcNow, string? vendorKeyBase64 = null)
    {
        var keyB64 = vendorKeyBase64 ?? VendorPublicKeyBase64;
        if (string.IsNullOrWhiteSpace(file.KeyId) ||
            !string.Equals(file.KeyId, VendorKeyId, StringComparison.OrdinalIgnoreCase))
            return LicenseStatus.Invalid($"unknown license key '{file.KeyId}'.", file.KeyId);

        byte[] payloadBytes;
        try { payloadBytes = Convert.FromBase64String(file.Payload); }
        catch (FormatException) { return LicenseStatus.Invalid("license payload is not valid Base64.", file.KeyId); }

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(keyB64), out _);
            var sig = Convert.FromBase64String(file.Signature);
            // امضا روی رشتهٔ Base64 (همان چیزی که در فایل است) زده می‌شود؛
            // سازگاری با هر دو قالب امضا (IEEE P1363 و DER) هم بررسی می‌شود.
            var signed = Encoding.UTF8.GetBytes(file.Payload);
            var ok = ecdsa.VerifyData(signed, sig, HashAlgorithmName.SHA256) ||
                     ecdsa.VerifyData(signed, sig, HashAlgorithmName.SHA256,
                         DSASignatureFormat.Rfc3279DerSequence);
            if (!ok) return LicenseStatus.Invalid("license signature is invalid.", file.KeyId);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return LicenseStatus.Invalid("license signature cannot be verified: " + ex.Message, file.KeyId);
        }

        LicensePayload? payload;
        try { payload = JsonSerializer.Deserialize<LicensePayload>(payloadBytes, JsonOptions); }
        catch (JsonException) { return LicenseStatus.Invalid("license payload is not valid JSON.", file.KeyId); }
        if (payload is null || string.IsNullOrWhiteSpace(payload.LicenseId))
            return LicenseStatus.Invalid("license payload has no id.", file.KeyId);

        var tier = ParseTier(payload.Tier);
        if (tier == LicenseTier.Unknown)
            return LicenseStatus.Invalid($"unknown license tier '{payload.Tier}'.", file.KeyId);

        if (payload.ExpiresAt is { } expires && expires.ToUniversalTime() < utcNow.ToUniversalTime())
            return new LicenseStatus(false, $"license expired on {expires:yyyy-MM-dd}.", tier, payload, file.KeyId, expires);

        return new LicenseStatus(true, $"licensed to {payload.Holder} ({tier}).", tier, payload, file.KeyId, payload.ExpiresAt);
    }

    public static LicenseTier ParseTier(string? tier) => tier?.Trim().ToLowerInvariant() switch
    {
        "community" => LicenseTier.Community,
        "pro" => LicenseTier.Pro,
        "enterprise" => LicenseTier.Enterprise,
        _ => LicenseTier.Unknown,
    };

    /// <summary>صدور مجوز امضاشده (فقط برای فروشنده/ابزار داخلی — کلید خصوصی لازم است).</summary>
    public static LicenseFile Issue(LicensePayload payload, string privateKeyPem, string? keyId = null)
    {
        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions
        {
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });
        var payloadB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(privateKeyPem);
        var sig = ecdsa.SignData(Encoding.UTF8.GetBytes(payloadB64), HashAlgorithmName.SHA256);
        return new LicenseFile
        {
            Payload = payloadB64,
            Signature = Convert.ToBase64String(sig),
            KeyId = keyId ?? VendorKeyId,
        };
    }

    public static string Serialize(LicenseFile file) => JsonSerializer.Serialize(file, JsonOptions);

    /// <summary>ساخت یک جفت‌کلید تازه (PEM خصوصی + Base64 عمومی SubjectPublicKeyInfo).</summary>
    public static (string PrivateKeyPem, string PublicKeyBase64) GenerateKeyPair()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportPkcs8PrivateKeyPem();
        var pub = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        return (pem, pub);
    }
}
