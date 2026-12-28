using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Manticore.Update;

/// <summary>یک نسخهٔ منتشرشدهٔ محصول با آدرس دانلود و هش SHA-256.</summary>
public sealed class ProductRelease
{
    [JsonPropertyName("version")] public string Version { get; set; } = "";
    [JsonPropertyName("published_at")] public DateTime PublishedAt { get; set; }
    [JsonPropertyName("url")] public string Url { get; set; } = "";
    [JsonPropertyName("sha256")] public string Sha256 { get; set; } = "";
    [JsonPropertyName("notes")] public string Notes { get; set; } = "";
    [JsonPropertyName("min_version")] public string MinVersion { get; set; } = "";
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
    [JsonPropertyName("signing_key_id")] public string SigningKeyId { get; set; } = "";
}

public sealed record ProductUpdateCheck(
    bool UpdateAvailable,
    ProductRelease? Release,
    string Message,
    string CurrentVersion);

/// <summary>
/// به‌روزرسانی خودِ باینری برنامه (نه پایگاه امضا). فایل <c>release.json</c> امضاشده با
/// همان کلید ECDSA محصول است؛ هش فایل دانلودی پیش از نصب بررسی می‌شود. نصب واقعی
/// توسط <see cref="ProductUpdateInstaller"/> در پوشهٔ نصب انجام می‌شود.
/// </summary>
public sealed class ProductUpdateService : IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Func<string, string?, byte[]?> _verify;
    private readonly UpdatePolicy _policy;

    public const string ReleaseFileName = "release.json";

    public ProductUpdateService(HttpClient? http = null,
        Func<string, string?, byte[]?>? verifier = null, UpdatePolicy? policy = null)
    {
        _policy = policy ?? new UpdatePolicy();
        if (http is null)
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = true,
                ConnectTimeout = TimeSpan.FromSeconds(10),
                AutomaticDecompression = System.Net.DecompressionMethods.None,
            };
            _http = new HttpClient(handler) { Timeout = _policy.Timeout };
            _ownsHttp = true;
        }
        else _http = http;
        _verify = verifier ?? DefaultVerifier;
    }

    /// <summary>
    /// فقط کلیدهای pin‌شدهٔ داخل باینری پذیرفته می‌شوند. (منطق قبلی FirstOrDefault
    /// زائد بود: همان TryGetValue نتیجه را می‌داد و فقط خواندن کد را گیج می‌کرد.)
    /// </summary>
    private static byte[]? DefaultVerifier(string keyId, string? _)
    {
        if (string.IsNullOrWhiteSpace(keyId)) return null;
        return SignatureUpdateService.PinnedKeys.TryGetValue(keyId, out var pinned)
            ? Convert.FromBase64String(pinned)
            : null;
    }

    /// <summary>بررسی وجود نسخهٔ جدید در منبع داده‌شده.</summary>
    public async Task<ProductUpdateCheck> CheckAsync(string source, string currentVersion, CancellationToken ct = default)
    {
        try
        {
            var baseUri = new Uri(source.TrimEnd('/') + "/");
            var uri = new Uri(baseUri, ReleaseFileName);
            _policy.Validate(uri);
            var bytes = await FetchAsync(uri, _policy.MaxManifestSize, ct).ConfigureAwait(false);
            var release = JsonSerializer.Deserialize<ProductRelease>(bytes,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (release is null || string.IsNullOrWhiteSpace(release.Version))
                return new ProductUpdateCheck(false, null, "release.json is malformed.", currentVersion);

            if (string.IsNullOrEmpty(release.Signature) || string.IsNullOrEmpty(release.SigningKeyId))
                return new ProductUpdateCheck(false, null, "release.json is not signed; rejected.", currentVersion);

            var key = _verify(release.SigningKeyId, null);
            if (key is not { Length: > 0 })
                return new ProductUpdateCheck(false, null,
                    $"unknown signing key '{release.SigningKeyId}'; rejected.", currentVersion);

            var payload = CanonicalPayload(release);
            if (!Verify(key, payload, release.Signature))
                return new ProductUpdateCheck(false, null, "release.json signature invalid; rejected.", currentVersion);

            var newer = CompareVersions(release.Version, currentVersion) > 0;
            return new ProductUpdateCheck(newer, release,
                newer ? $"update available: {currentVersion} → {release.Version}"
                      : $"already up to date ({currentVersion}).",
                currentVersion);
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or TaskCanceledException
            or InvalidDataException or JsonException or UriFormatException)
        {
            return new ProductUpdateCheck(false, null, "check failed: " + ex.Message, currentVersion);
        }
    }

    /// <summary>دانلود بسته و بررسی هش SHA-256 آن؛ خروجی مسیر فایل موقت است.</summary>
    public async Task<(string? Path, string Message)> DownloadAsync(ProductRelease release, string destinationDir,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(release.Url) || !IsHex(release.Sha256, 64))
            return (null, "release has no url or sha256.");
        var uri = new Uri(release.Url, UriKind.Absolute);
        _policy.Validate(uri);
        var bytes = await FetchAsync(uri, _policy.MaxDatabaseSize, ct).ConfigureAwait(false);
        var actual = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        if (!string.Equals(actual, release.Sha256, StringComparison.OrdinalIgnoreCase))
            return (null, $"hash mismatch (expected {release.Sha256[..12]}…, got {actual[..12]}…).");
        Directory.CreateDirectory(destinationDir);
        var fileName = Path.GetFileName(uri.LocalPath);
        if (string.IsNullOrWhiteSpace(fileName)) fileName = "manticore-update.zip";
        var path = Path.Combine(destinationDir, fileName);
        await File.WriteAllBytesAsync(path, bytes, ct).ConfigureAwait(false);
        return (path, $"downloaded {bytes.Length} bytes, sha256 verified.");
    }

    private async Task<byte[]> FetchAsync(Uri uri, int maxBytes, CancellationToken ct)
    {
        using var response = await _http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new InvalidDataException($"HTTP {(int)response.StatusCode} for {uri}");
        if (response.Content.Headers.ContentLength is { } len && len > maxBytes)
            throw new InvalidDataException("response is larger than the allowed size");
        using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maxBytes) throw new InvalidDataException("response is larger than the allowed size");
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    public static byte[] CanonicalPayload(ProductRelease r)
    {
        var text = string.Join("\n",
            r.Version.Trim(),
            r.PublishedAt.ToUniversalTime().ToString("O"),
            r.Url.Trim(),
            r.Sha256.Trim().ToLowerInvariant(),
            r.Notes ?? string.Empty,
            r.MinVersion ?? string.Empty);
        return System.Text.Encoding.UTF8.GetBytes(text);
    }

    public static bool Verify(byte[] subjectPublicKeyInfo, byte[] payload, string signatureBase64)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
            var sig = Convert.FromBase64String(signatureBase64);
            return ecdsa.VerifyData(payload, sig, HashAlgorithmName.SHA256) ||
                   ecdsa.VerifyData(payload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException) { return false; }
    }

    public static int CompareVersions(string left, string right)
    {
        var a = (left ?? "").Trim().Split('.');
        var b = (right ?? "").Trim().Split('.');
        var length = Math.Max(a.Length, b.Length);
        for (var i = 0; i < length; i++)
        {
            var x = i < a.Length ? a[i] : "0";
            var y = i < b.Length ? b[i] : "0";
            if (!int.TryParse(x, out var nx) || !int.TryParse(y, out var ny))
                return string.CompareOrdinal(left, right);
            if (nx != ny) return nx.CompareTo(ny);
        }
        return 0;
    }

    private static bool IsHex(string? value, int length)
    {
        if (string.IsNullOrEmpty(value) || value.Length != length) return false;
        foreach (var c in value)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}
