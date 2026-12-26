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
///   "reports": 12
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

    private const int MaxResponseBytes = 64 * 1024;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromHours(6);
    private static readonly TimeSpan MinInterval = TimeSpan.FromMilliseconds(200);
    private const int MaxCacheEntries = 4096;

    private readonly HttpClient _client;
    private readonly string _apiKey;
    private readonly bool _ownsClient;
    private readonly ConcurrentDictionary<string, (DateTime Expires, VendorVerdict Verdict)> _cache = new();
    private readonly SemaphoreSlim _rate = new(1, 1);
    private DateTime _lastRequest = DateTime.MinValue;

    public const string VendorName = "ManticoreCloud";

    public string Name => VendorName;

    public Uri BaseAddress { get; }

    public ManticoreCloudEngine(string? apiKey = null, string? baseAddress = null, HttpClient? client = null)
    {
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
