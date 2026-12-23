using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Manticore.Core.Detection;

public sealed record ThreatIntelHit(string Value, string Kind, string Threat, string Family, string Source);

/// <summary>
/// In-memory index over the public threat-intelligence feeds imported by the
/// updater (threat-intel.json): malware hashes, C2 domains/URLs and hostile
/// IPs. The scan engine consults it for file hashes and for indicators
/// embedded in scripts, documents and binaries, so freshly fetched feed data
/// becomes detection coverage immediately without waiting for a signed
/// database release.
/// </summary>
public sealed class ThreatIntelIndex
{
    public static readonly ThreatIntelIndex Empty = new();

    private readonly Dictionary<string, ThreatIntelHit> _hashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ThreatIntelHit> _domains = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ThreatIntelHit> _urls = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ThreatIntelHit> _ips = new(StringComparer.OrdinalIgnoreCase);

    public int Count => _hashes.Count + _domains.Count + _urls.Count + _ips.Count;
    public bool HasAny => Count > 0;
    public int HashCount => _hashes.Count;
    public int DomainCount => _domains.Count;
    public int UrlCount => _urls.Count;
    public int IpCount => _ips.Count;

    private static readonly Regex DomainRegex = new(
        @"(?<![a-z0-9.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,4}[a-z]{2,24})(?![a-z0-9-])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex UrlRegex = new(
        @"https?://[^\s""'<>\)\]]{4,512}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex IpRegex = new(
        @"(?<!\d)((?:\d{1,3}\.){3}\d{1,3})(?!\d)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private const int MaxScanBytes = 4 * 1024 * 1024;
    private const int MaxMatchesPerKind = 128;

    private sealed class Store
    {
        public List<IndicatorDto> Network { get; set; } = new();
    }

    private sealed class IndicatorDto
    {
        public string? Value { get; set; }
        public string? Kind { get; set; }
        public string? Threat { get; set; }
        public string? Family { get; set; }
        public string? Source { get; set; }
    }

    public static ThreatIntelIndex Load(string dataDir)
    {
        try
        {
            var path = Path.Combine(dataDir, "threat-intel.json");
            if (!File.Exists(path)) return Empty;
            using var stream = File.OpenRead(path);
            if (stream.Length > 128 * 1024 * 1024) return Empty;
            if (stream.Length == 0) return Empty;
            using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 16 });
            return FromJson(doc);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or JsonException or NotSupportedException or ArgumentException)
        {
            return Empty;
        }
    }

    public static ThreatIntelIndex FromJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return Empty;
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
            return FromJson(doc);
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)
        {
            return Empty;
        }
    }

    private static ThreatIntelIndex FromJson(JsonDocument doc)
    {
        if (doc.RootElement.ValueKind != JsonValueKind.Object) return Empty;
        if (!doc.RootElement.TryGetProperty("Network", out var network)
            && !doc.RootElement.TryGetProperty("network", out network)) return Empty;
        if (network.ValueKind != JsonValueKind.Array) return Empty;

        var index = new ThreatIntelIndex();
        var count = 0;
        foreach (var item in network.EnumerateArray())
        {
            if (++count > 1_000_000) break;
            if (item.ValueKind != JsonValueKind.Object) continue;
            var value = Get(item, "Value")?.Trim().ToLowerInvariant().TrimEnd('.');
            if (string.IsNullOrEmpty(value) || value.Length > 512) continue;
            var kind = Get(item, "Kind")?.ToLowerInvariant() ?? "domain";
            var hit = new ThreatIntelHit(value, kind, Get(item, "Threat") ?? "malware",
                Get(item, "Family") ?? "", Get(item, "Source") ?? "feed");
            switch (kind)
            {
                case "hash":
                case "sha256":
                case "md5":
                case "sha1":
                    if (value.Length >= 32) index._hashes[value] = hit;
                    break;
                case "url":
                    index._urls[value] = hit;
                    if (Uri.TryCreate(value, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
                        index._domains.TryAdd(uri.Host.ToLowerInvariant(), hit);
                    break;
                case "ip":
                    index._ips[value] = hit;
                    break;
                default:
                    index._domains[value] = hit;
                    break;
            }
        }
        return index;
    }

    private static string? Get(JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)
                && p.Value.ValueKind == JsonValueKind.String) return p.Value.GetString();
        return null;
    }

    /// <summary>
    /// فهرست دامنه‌های مسدود (فقط کلیدهای دامنه‌ای) برای دادن به فایروال/پراکسی
    /// TLS؛ سقف تعداد دارد تا سیاست فیلتر بسته‌ها بی‌مرز نشود.
    /// </summary>
    public IReadOnlyList<string> BlockedDomainsSample(int max = 50_000)
    {
        if (_domains.Count == 0 || max <= 0) return Array.Empty<string>();
        var result = new List<string>(Math.Min(max, _domains.Count));
        foreach (var domain in _domains.Keys)
        {
            if (result.Count >= max) break;
            result.Add(domain);
        }
        return result;
    }

    public ThreatIntelHit? Match(byte[] bytes, string sha256)
    {
        if (Count == 0 || bytes.Length == 0) return null;
        if (!string.IsNullOrEmpty(sha256) && _hashes.TryGetValue(sha256, out var byHash)) return byHash;
        // هش‌های MD5/SHA-1 فیدها (۳۲ یا ۴۰ رقم) هم باید در برخورد مستقیم فایل
        // دیده شوند؛ قبلاً فقط sha256 بررسی می‌شد و هش‌های کوتاه‌تر فقط با
        // جست‌وجوی متنی (که هگز ۴۰ رقمی را پیدا نمی‌کند) کشف می‌شدند.
        if (_hashes.Count > 0)
        {
            var md5 = Convert.ToHexString(System.Security.Cryptography.MD5.HashData(bytes)).ToLowerInvariant();
            if (_hashes.TryGetValue(md5, out var byMd5)) return byMd5;
            var sha1 = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(bytes)).ToLowerInvariant();
            if (_hashes.TryGetValue(sha1, out var bySha1)) return bySha1;
        }

        // Scan the whole file in bounded, overlapping chunks so large binaries
        // keep full indicator coverage instead of a silent 4 MiB skip.
        var chunkSize = MaxScanBytes;
        var overlap = 1024; // > the 512-byte max indicator length
        for (var start = 0; start < bytes.Length; start += chunkSize - overlap)
        {
            var text = ExtractText(bytes, start, Math.Min(bytes.Length - start, chunkSize));
            if (text.Length == 0) continue;
            if (ScanText(text) is { } hit) return hit;
        }
        return null;
    }

    private ThreatIntelHit? ScanText(string text)
    {
        if (_urls.Count > 0)
        {
            var hits = 0;
            foreach (Match m in UrlRegex.Matches(text))
            {
                if (_urls.TryGetValue(m.Value.ToLowerInvariant().TrimEnd('/', '.', ','), out var hit)) return hit;
                var trimmed = m.Value.ToLowerInvariant().TrimEnd('/', '.', ',');
                if (_urls.TryGetValue(trimmed, out hit)) return hit;
                if (++hits >= MaxMatchesPerKind) break;
            }
        }
        if (_domains.Count > 0)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Match m in DomainRegex.Matches(text))
            {
                var domain = m.Groups[1].Value.ToLowerInvariant().TrimEnd('.');
                if (!seen.Add(domain)) continue;
                if (_domains.TryGetValue(domain, out var hit)) return hit;
                if (seen.Count >= MaxMatchesPerKind) break;
            }
        }
        if (_ips.Count > 0)
        {
            var seen = 0;
            foreach (Match m in IpRegex.Matches(text))
            {
                if (_ips.TryGetValue(m.Groups[1].Value, out var hit)) return hit;
                if (++seen >= MaxMatchesPerKind) break;
            }
        }
        return null;
    }

    private static string ExtractText(byte[] bytes, int start, int count)
    {
        // ASCII/UTF-8 plus UTF-16LE printable runs (macro/script strings)
        var sb = new StringBuilder(Math.Min(count, 1024 * 1024) + 64);
        var end = start + count;
        var run = new StringBuilder();
        for (var i = start; i < end; i++)
        {
            var b = bytes[i];
            if (b >= 0x20 && b <= 0x7E) run.Append((char)b);
            else
            {
                if (run.Length >= 4) sb.Append(run).Append(' ');
                run.Clear();
            }
            if (sb.Length > 2 * 1024 * 1024) break;
        }
        if (run.Length >= 4) sb.Append(run);
        return sb.ToString();
    }
}
