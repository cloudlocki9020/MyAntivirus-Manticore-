using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;

namespace Manticore.Core.Engines;

/// <summary>
/// موتور چندفروشنده‌ای بر پایه‌ی VirusTotal (نسخه ۳): گزارش موتورهای Bitdefender،
/// Avast، AVG، Avira، ESET، Kaspersky، Microsoft و … را برای «هش» فایل می‌خواند.
/// هیچ فایلی آپلود نمی‌شود و کلید فقط در هدر درخواست به همان میزبان می‌رود.
/// </summary>
public sealed class VirusTotalEngine : IVendorEngine, IDisposable
{
    public const string ApiKeyEnvironmentVariable = "MANTICORE_VT_API_KEY";
    private const int MaxResponseBytes = 4 * 1024 * 1024;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromHours(24);
    private const int MaxCacheEntries = 4096;

    /// <summary>نام موتورهایی که به‌عنوان رأی معتبر شمرده می‌شوند.</summary>
    private static readonly Dictionary<string, string> CanonicalVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        ["BitDefender"] = "Bitdefender",
        ["Avast"] = "Avast",
        ["AVG"] = "AVG",
        ["Avira"] = "Avira",
        ["ESET-NOD32"] = "ESET",
        ["Kaspersky"] = "Kaspersky",
        ["Microsoft"] = "Microsoft",
        ["Sophos"] = "Sophos",
        ["GData"] = "G Data",
        ["Ikarus"] = "Ikarus",
        ["Fortinet"] = "Fortinet",
        ["McAfee"] = "McAfee",
        ["Symantec"] = "Symantec",
        ["TrendMicro"] = "Trend Micro",
        ["F-Secure"] = "F-Secure",
        ["QuickHeal"] = "Quick Heal",
        ["Comodo"] = "Comodo",
        ["VIPRE"] = "VIPRE",
        ["Cylance"] = "Cylance",
        ["SentinelOne"] = "SentinelOne"
    };

    private readonly HttpClient _client;
    private readonly string _apiKey;
    private readonly bool _ownsClient;
    private readonly ConcurrentDictionary<string, (DateTime Expires, VendorVerdict Verdict)> _cache = new();
    private readonly SemaphoreSlim _rate = new(1, 1);
    /// <summary>پنجره‌ی لغزان درخواست‌ها: ویروس‌توتال برای کلید رایگان ۴ درخواست در دقیقه می‌دهد.</summary>
    private readonly Queue<DateTime> _recentRequests = new();
    private const int MaxRequestsPerMinute = 4;
    private readonly TimeSpan _minInterval;
    private DateTime _lastRequest = DateTime.MinValue;

    public string Name => "VirusTotal";

    /// <summary>اگر در ۶۰ ثانیه‌ی اخیر به سقف درخواست رسیده باشیم، تا آزاد شدن پنجره صبر می‌کند.</summary>
    private async Task RespectQuotaAsync(CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        while (_recentRequests.Count > 0 && (now - _recentRequests.Peek()).TotalSeconds >= 60)
            _recentRequests.Dequeue();
        if (_recentRequests.Count >= MaxRequestsPerMinute)
        {
            var wait = TimeSpan.FromSeconds(60) - (now - _recentRequests.Peek());
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct).ConfigureAwait(false);
            now = DateTime.UtcNow;
            while (_recentRequests.Count > 0 && (now - _recentRequests.Peek()).TotalSeconds >= 60)
                _recentRequests.Dequeue();
        }
        _recentRequests.Enqueue(now);
    }

    public VirusTotalEngine(string? apiKey = null, HttpClient? client = null,
        string baseAddress = "https://www.virustotal.com", TimeSpan? minInterval = null)
    {
        _apiKey = apiKey ?? Environment.GetEnvironmentVariable(ApiKeyEnvironmentVariable) ?? string.Empty;
        if (string.IsNullOrWhiteSpace(_apiKey)) throw new InvalidOperationException(
            $"VirusTotal API key is not configured (set {ApiKeyEnvironmentVariable}).");
        _minInterval = minInterval ?? TimeSpan.FromSeconds(15);

        if (client is null)
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(10),
                AutomaticDecompression = DecompressionMethods.None
            };
            _client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
            _ownsClient = true;
        }
        else
        {
            _client = client;
        }

        var uri = new Uri(baseAddress, UriKind.Absolute);
        if (uri.Scheme != Uri.UriSchemeHttps) throw new ArgumentException("VirusTotal base address must use https.", nameof(baseAddress));
        if (!uri.Host.Equals("www.virustotal.com", StringComparison.OrdinalIgnoreCase)
            && !uri.Host.Equals("virustotal.com", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("VirusTotal base address must be a virustotal.com host.", nameof(baseAddress));
        BaseAddress = uri;
    }

    public Uri BaseAddress { get; }

    public async Task<VendorVerdict?> CheckAsync(FileIdentity identity, CancellationToken ct = default)
    {
        var hash = identity?.Sha256?.Trim().ToLowerInvariant();
        if (hash is null || hash.Length != 64 || !hash.All(Uri.IsHexDigit)) return null;

        if (_cache.TryGetValue(hash, out var cached) && cached.Expires > DateTime.UtcNow)
            return cached.Verdict;

        await _rate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await RespectQuotaAsync(ct).ConfigureAwait(false);
            var wait = _minInterval - (DateTime.UtcNow - _lastRequest);
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct).ConfigureAwait(false);
            _lastRequest = DateTime.UtcNow;
        }
        finally
        {
            _rate.Release();
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(BaseAddress, $"/api/v3/files/{hash}"));
        request.Headers.TryAddWithoutValidation("x-apikey", _apiKey);
        request.Headers.TryAddWithoutValidation("accept", "application/json");

        using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return Cache(hash, new VendorVerdict(Name, false, null, "virustotal"));
        if (response.StatusCode == HttpStatusCode.TooManyRequests)
            throw new HttpRequestException("VirusTotal rate limit reached.");
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"VirusTotal returned HTTP {(int)response.StatusCode}.");

        var body = await ReadLimitedAsync(response.Content, ct).ConfigureAwait(false);
        var verdict = Parse(body);
        return Cache(hash, verdict);
    }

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

    /// <summary>تفسیر گزارش per-engine؛ خطای ساختار به‌صورت JsonException بالا می‌رود.</summary>
    public static VendorVerdict Parse(string json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        if (!doc.RootElement.TryGetProperty("data", out var data)
            || !data.TryGetProperty("attributes", out var attributes)
            || !attributes.TryGetProperty("last_analysis_results", out var results))
            throw new JsonException("unexpected VirusTotal response shape");

        var detections = new List<string>();
        foreach (var vendor in results.EnumerateObject())
        {
            if (!CanonicalVendors.TryGetValue(vendor.Name, out var canonical)) continue;
            if (!vendor.Value.TryGetProperty("category", out var category)) continue;
            var value = category.GetString();
            if (!string.Equals(value, "malicious", StringComparison.OrdinalIgnoreCase)) continue;
            var name = vendor.Value.TryGetProperty("result", out var result) ? result.GetString() : null;
            detections.Add($"{canonical}={(string.IsNullOrWhiteSpace(name) ? "malicious" : name)}");
        }

        if (detections.Count == 0) return new VendorVerdict("VirusTotal", false, null, "virustotal");
        return new VendorVerdict("VirusTotal", true,
            string.Join(" ", detections.Take(3)), "virustotal", Weight: Math.Min(detections.Count, 5));
    }

    private static async Task<string> ReadLimitedAsync(HttpContent content, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxResponseBytes)
                throw new HttpRequestException("VirusTotal response exceeded the size limit.");
            buffer.Write(chunk, 0, read);
        }
        return System.Text.Encoding.UTF8.GetString(buffer.ToArray());
    }

    public void Dispose()
    {
        if (_ownsClient) _client.Dispose();
        _rate.Dispose();
    }
}
