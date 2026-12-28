using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;

namespace Manticore.Core.Engines;

/// <summary>
/// موتور ابری خودِ Manticore: فقط هش SHA-256 فایل به سرور می‌رود (هرگز محتوا، نام یا مسیر
/// فایل). سرور پاسخ می‌دهد که این هش در پایگاه «شهرت ابری» چه وضعیتی دارد.
/// </summary>
/// <remarks>
/// قرارداد (نسخهٔ ۱) عمداً کوچک است:
/// <code>
/// GET {BaseAddress}/v1/lookup/{sha256}
/// Authorization: Bearer &lt;api key&gt;
/// Accept: application/json
///
/// 200 OK
/// {
///   "schema": "manticore.cloud.lookup/1",
///   "sha256": "…64 hex…",
///   "known": true,
///   "verdict": "malicious" | "clean" | "suspicious" | "unknown",
///   "threatName": "Trojan.Win32.Example",
///   "severity": "low" | "medium" | "high" | "critical",
///   "confidence": 0-100,
///   "firstSeen": "2026-01-01T00:00:00Z",
///   "lastSeen": "2026-01-02T00:00:00Z",
///   "reports": 12,
///   "keyId": "manticore-cloud-2026q4",
///   "signature": "&lt;base64 ECDSA-P256-SHA256 over the canonical JSON without keyId/signature&gt;"
/// }
/// 404 Not Found  → هش ناشناخته است (خطا نیست)
/// 429 Too Many Requests → سقف نرخ؛ هدر Retry-After رعایت می‌شود
///
/// POST {BaseAddress}/v1/report
/// Authorization: Bearer &lt;api key&gt;
/// Content-Type: application/json
///
/// {
///   "schema": "manticore.cloud.report/1",
///   "sha256": "…64 hex…",
///   "kind": "false_positive" | "false_negative" | "suspicious",
///   "threatName": "Trojan.Win32.Example",
///   "note": "optional free text (max 512 chars)",
///   "appVersion": "2.33.0",
///   "os": "Windows 11 x64"
/// }
///
/// 202 Accepted → گزارش در صف بازبینی ثبت شد
/// </code>
/// </remarks>
public sealed class ManticoreCloudEngine : IVendorEngine, IDisposable
{
    public const string ApiKeyEnvironmentVariable = "MANTICORE_CLOUD_API_KEY";
    public const string BaseAddressEnvironmentVariable = "MANTICORE_CLOUD_URL";
    public const string SchemaVersion = "manticore.cloud.lookup/1";
    public const string ReportSchemaVersion = "manticore.cloud.report/1";
    private const int MaxReportNoteChars = 512;

    /// <summary>
    /// کلیدهای عمومی ECDSA-P256 (SubjectPublicKeyInfo، base64) که پاسخ ابری با آن‌ها
    /// امضا می‌شود. کلید تأیید فقط از همین فهرست pin‌شده می‌آید؛ متغیر محیطی
    /// MANTICORE_CLOUD_PUBKEY دیگر پذیرفته نمی‌شود (حذف‌شده در پچ امنیتی).
    /// </summary>
    public const string PublicKeyEnvironmentVariable = "MANTICORE_CLOUD_PUBKEY";

    public static readonly IReadOnlyDictionary<string, string> PinnedKeys =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            // کلید امضای پاسخ‌های ابری (جدا از کلید به‌روزرسانی امضاها).
            ["manticore-cloud-2026q4"] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7umhRKJq5xovrcYVH1Tfua9pkYgTtdpAVSsZZGHpygWtHpL8HCkEnS3XOUIlNin/cDqF57ukJM8IxgDleMlvLw=="
        };

    private const int MaxResponseBytes = 64 * 1024;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromHours(6);
    private static readonly TimeSpan MinInterval = TimeSpan.FromMilliseconds(200);
    private const int MaxCacheEntries = 4096;

    private readonly HttpClient _client;
    private readonly string _apiKey;
    // فقط برای تست/تزریق وابستگی: کلید تأیید صریح به‌جای کلید pin‌شده. در مسیر
    // محصول هیچ‌گاه از محیط خوانده نمی‌شود.
    private readonly string? _publicKeyOverride;
    private readonly bool _ownsClient;
    private readonly ConcurrentDictionary<string, (DateTime Expires, VendorVerdict Verdict)> _cache = new();
    private readonly SemaphoreSlim _rate = new(1, 1);
    private DateTime _lastRequest = DateTime.MinValue;

    public const string VendorName = "ManticoreCloud";

    public string Name => VendorName;

    public Uri BaseAddress { get; }

    /// <summary>
    /// اگر true باشد، پاسخ‌های ۲۰۰ باید امضای معتبر داشته باشند وگرنه رد می‌شوند
    /// (به‌جای رأی جعلی). پیش‌فرض: اگر کلید عمومی در دسترس باشد، سخت‌گیر است.
    /// </summary>
    public bool RequireSignature { get; set; }

    /// <summary>آیا امضای پاسخ‌های امضاشده بررسی و تأیید شد؟</summary>
    public bool LastResponseVerified { get; private set; }

    public ManticoreCloudEngine(string? apiKey = null, string? baseAddress = null, HttpClient? client = null,
        string? publicKeyBase64 = null)
    {
        _publicKeyOverride = string.IsNullOrWhiteSpace(publicKeyBase64) ? null : publicKeyBase64.Trim();
        _apiKey = apiKey ?? Environment.GetEnvironmentVariable(ApiKeyEnvironmentVariable) ?? string.Empty;
        if (_apiKey.Length == 0)
            throw new InvalidOperationException(
                $"Manticore cloud API key is not configured (set {ApiKeyEnvironmentVariable}).");

        var raw = baseAddress ?? Environment.GetEnvironmentVariable(BaseAddressEnvironmentVariable)
                  ?? "https://cloud.manticore.security";
        if (!Uri.TryCreate(raw.TrimEnd('/'), UriKind.Absolute, out var uri)
            || !uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Manticore cloud base address must be an https URL.", nameof(baseAddress));

        BaseAddress = uri;
        // اگر کلید عمومی داریم، امضا را الزامی می‌کنیم؛ اگر نه، سرور بی‌امضا هم پذیرفته
        // است ولی رأی آن «تأییدنشده» شمرده می‌شود (RequireSignature=false).
        RequireSignature = ResolvePublicKey() is not null;
        _ownsClient = client is null;
        _client = client ?? new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
    }

    public async Task<VendorVerdict?> CheckAsync(FileIdentity identity, CancellationToken ct = default)
    {
        var hash = identity?.Sha256?.Trim().ToLowerInvariant();
        if (hash is null || hash.Length != 64 || !hash.All(Uri.IsHexDigit)) return null;

        if (_cache.TryGetValue(hash, out var cached) && cached.Expires > DateTime.UtcNow)
            return cached.Verdict;

        await _rate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var wait = MinInterval - (DateTime.UtcNow - _lastRequest);
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct).ConfigureAwait(false);
            _lastRequest = DateTime.UtcNow;
        }
        finally
        {
            _rate.Release();
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(BaseAddress, $"/v1/lookup/{hash}"));
        request.Headers.TryAddWithoutValidation("authorization", "Bearer " + _apiKey);
        request.Headers.TryAddWithoutValidation("accept", "application/json");

        using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

        // هش ناشناخته خطا نیست: پاسخ ۴۰۴ یعنی «در پایگاه شهرت ابری نیستیم».
        if (response.StatusCode == HttpStatusCode.NotFound)
            return Cache(hash, new VendorVerdict(Name, false, null, "manticore-cloud"));

        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            var retryAfter = response.Headers.RetryAfter?.Delta ?? TimeSpan.FromSeconds(30);
            if (retryAfter > TimeSpan.FromMinutes(5)) retryAfter = TimeSpan.FromMinutes(5);
            await Task.Delay(retryAfter, ct).ConfigureAwait(false);
            throw new HttpRequestException("Manticore cloud rate limit reached.");
        }

        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"Manticore cloud returned HTTP {(int)response.StatusCode}.");

        var body = await ReadLimitedAsync(response.Content, ct).ConfigureAwait(false);
        // امضای پاسخ: اگر کلید عمومی داریم (یا RequireSignature=true) پاسخ بی‌امضا
        // یا با امضای بد رد می‌شود تا سرورِ جعلی نتواند رأی جعل کند.
        if (RequireSignature)
        {
            if (!VerifyResponseSignature(body, out var keyId, out var signature, _publicKeyOverride))
                throw new JsonException(
                    $"Manticore cloud response signature is missing or invalid (keyId: {keyId ?? "(none)"}).");
            LastResponseVerified = true;
        }
        else
        {
            LastResponseVerified = false;
        }
        return Cache(hash, Parse(body));
    }

    /// <summary>
    /// گزارش یک تشخیص اشتباه یا مشکوک به سرور (مثبت کاذب/منفی کاذب). فقط هش و فرادادهٔ
    /// کوتاه می‌رود؛ محتوا، نام فایل و مسیر هرگز. سرور ۲۰۲ می‌دهد و گزارش به صف
    /// بازبینی می‌رود. نتیجهٔ true یعنی «پذیرفته شد»، نه اینکه بررسی هم شده است.
    /// </summary>
    public async Task<bool> ReportAsync(string sha256, CloudReportKind kind, string? threatName = null,
        string? note = null, CancellationToken ct = default)
    {
        var hash = sha256?.Trim().ToLowerInvariant();
        if (hash is null || hash.Length != 64 || !hash.All(Uri.IsHexDigit))
            throw new ArgumentException("A 64-character hex SHA-256 is required.", nameof(sha256));

        var payload = new Dictionary<string, object?>
        {
            ["schema"] = ReportSchemaVersion,
            ["sha256"] = hash,
            ["kind"] = KindName(kind),
        };
        if (!string.IsNullOrWhiteSpace(threatName)) payload["threatName"] = Truncate(threatName.Trim(), 128);
        if (!string.IsNullOrWhiteSpace(note)) payload["note"] = Truncate(note.Trim(), MaxReportNoteChars);

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(BaseAddress, "/v1/report"));
        request.Headers.TryAddWithoutValidation("authorization", "Bearer " + _apiKey);
        request.Headers.TryAddWithoutValidation("accept", "application/json");
        request.Content = new StringContent(JsonSerializer.Serialize(payload), System.Text.Encoding.UTF8,
            "application/json");

        using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

        // ۲۰۲ = در صف بازبینی ثبت شد؛ ۲۰۰ هم پذیرفته است (سرورهای قدیمی‌تر).
        if (response.StatusCode is HttpStatusCode.Accepted or HttpStatusCode.OK or HttpStatusCode.Created)
        {
            // رأی کش‌شده برای این هش کهنه شده؛ پاک کردنش باعث می‌شود پرس‌وجوی بعدی تازه باشد.
            _cache.TryRemove(hash, out _);
            return true;
        }

        if (response.StatusCode == HttpStatusCode.TooManyRequests)
            throw new HttpRequestException("Manticore cloud rate limit reached while submitting a report.");

        throw new HttpRequestException($"Manticore cloud report returned HTTP {(int)response.StatusCode}.");
    }

    public enum CloudReportKind
    {
        FalsePositive,
        FalseNegative,
        Suspicious,
    }

    public static string KindName(CloudReportKind kind) => kind switch
    {
        CloudReportKind.FalsePositive => "false_positive",
        CloudReportKind.FalseNegative => "false_negative",
        CloudReportKind.Suspicious => "suspicious",
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    private static string Truncate(string value, int max)
        => value.Length <= max ? value : value[..max];

    private VendorVerdict Cache(string hash, VendorVerdict verdict)
    {
        if (_cache.Count >= MaxCacheEntries)
        {
            foreach (var key in _cache.Where(kv => kv.Value.Expires <= DateTime.UtcNow).Select(kv => kv.Key).Take(512).ToArray())
                _cache.TryRemove(key, out _);
            if (_cache.Count >= MaxCacheEntries) _cache.Clear();
        }
        _cache[hash] = (DateTime.UtcNow + CacheTtl, verdict);
        return verdict;
    }

    /// <summary>
    /// بررسی امضای ECDSA-P256-SHA256 پاسخ. امضا روی «بدنهٔ کانونیک» محاسبه می‌شود:
    /// همان JSON پاسخ بدون دو فیلد keyId و signature، با مرتب‌سازی الفبایی کلیدها و
    /// بدون فاصله. سرور باید همین شکل را امضا کند.
    /// </summary>
    public static bool VerifyResponseSignature(string json, out string? keyId, out string? signatureBase64)
        => VerifyResponseSignature(json, out keyId, out signatureBase64, null);

    internal static bool VerifyResponseSignature(string json, out string? keyId, out string? signatureBase64,
        string? publicKeyOverride)
    {
        keyId = null;
        signatureBase64 = null;
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;
            if (!root.TryGetProperty("keyId", out var keyEl) || keyEl.ValueKind != JsonValueKind.String) return false;
            if (!root.TryGetProperty("signature", out var sigEl) || sigEl.ValueKind != JsonValueKind.String) return false;
            keyId = keyEl.GetString();
            signatureBase64 = sigEl.GetString();
            if (string.IsNullOrWhiteSpace(keyId) || string.IsNullOrWhiteSpace(signatureBase64)) return false;

            var publicKey = !string.IsNullOrWhiteSpace(publicKeyOverride)
                ? Convert.FromBase64String(publicKeyOverride!.Trim())
                : ResolvePinnedKey(keyId);
            if (publicKey is null) return false;

            var canonical = CanonicalPayload(root);
            var sig = Convert.FromBase64String(signatureBase64!);
            using var ecdsa = System.Security.Cryptography.ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(publicKey, out _);
            return ecdsa.VerifyData(canonical, sig, System.Security.Cryptography.HashAlgorithmName.SHA256)
                || ecdsa.VerifyData(canonical, sig, System.Security.Cryptography.HashAlgorithmName.SHA256,
                    System.Security.Cryptography.DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception ex) when (ex is JsonException or FormatException
            or System.Security.Cryptography.CryptographicException)
        {
            return false;
        }
    }

    /// <summary>بدنهٔ کانونیک: کلیدها مرتب، بدون keyId/signature، بدون فاصله.</summary>
    private static byte[] CanonicalPayload(JsonElement root)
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

    private byte[]? ResolvePublicKey(string? keyId = null)
    {
        if (_publicKeyOverride is not null) return Convert.FromBase64String(_publicKeyOverride);
        return ResolvePinnedKey(keyId);
    }

    /// <summary>
    /// کلید تأیید فقط از کلیدهای pin‌شدهٔ داخل باینری می‌آید. fallback قبلی به
    /// متغیر محیطی MANTICORE_CLOUD_PUBKEY اجازه می‌داد با ست کردن یک متغیر
    /// محیطی کلید مهاجم جای کلید vendor بنشیند و رأی جعلی «پاک» صادر شود.
    /// </summary>
    private static byte[]? ResolvePinnedKey(string? keyId)
    {
        if (!string.IsNullOrWhiteSpace(keyId))
        {
            return PinnedKeys.TryGetValue(keyId, out var pinned)
                ? Convert.FromBase64String(pinned)
                : null;
        }
        // keyId خالی: اگر فقط یک کلید pin‌شده وجود دارد همان استفاده می‌شود
        // (سازگاری با سرورهای قدیمی که keyId را در پاسخ نمی‌فرستند).
        if (PinnedKeys.Count != 1) return null;
        foreach (var value in PinnedKeys.Values) return Convert.FromBase64String(value);
        return null;
    }

    /// <summary>
    /// تفسیر پاسخ سرور. هر پاسخ بدساخت <see cref="JsonException"/> بالا می‌رود تا
    /// <see cref="MultiEngineConsensus"/> آن را به‌عنوان خطای موتور ثبت کند و رأی جعلی نسازد.
    /// </summary>
    public static VendorVerdict Parse(string json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new JsonException("unexpected Manticore cloud response shape");

        if (!root.TryGetProperty("verdict", out var verdictElement) || verdictElement.ValueKind != JsonValueKind.String)
            throw new JsonException("Manticore cloud response has no verdict field");

        var verdict = verdictElement.GetString()?.Trim().ToLowerInvariant() ?? string.Empty;
        var detected = verdict is "malicious" or "suspicious";
        var threatName = root.TryGetProperty("threatName", out var nameElement) && nameElement.ValueKind == JsonValueKind.String
            ? nameElement.GetString()
            : null;

        // «suspicious» با وزن ۱ رأی می‌دهد و «malicious» با وزن ۲؛ ولی هر دو «تشخیص»
        // شمرده می‌شوند تا حد نصاب موتورها را برآورده کنند.
        var weight = verdict == "malicious" ? 2 : 1;
        return new VendorVerdict(VendorName, detected, detected ? threatName ?? "Cloud.Malicious" : null,
            "manticore-cloud", weight);
    }

    private static async Task<string> ReadLimitedAsync(HttpContent content, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buffer = new byte[MaxResponseBytes];
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), ct).ConfigureAwait(false);
            if (read <= 0) break;
            total += read;
        }
        if (total == buffer.Length && stream.CanRead)
        {
            // یک بایت اضافه یعنی پاسخ بزرگ‌تر از سقف است.
            var probe = new byte[1];
            if (await stream.ReadAsync(probe, ct).ConfigureAwait(false) > 0)
                throw new JsonException("Manticore cloud response exceeds the size limit");
        }
        return System.Text.Encoding.UTF8.GetString(buffer, 0, total);
    }

    public void Dispose()
    {
        if (_ownsClient) _client.Dispose();
        _rate.Dispose();
    }
}
