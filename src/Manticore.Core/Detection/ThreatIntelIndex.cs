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

    // ۵۰۰ هزار نشانهٔ دامنه‌ای در یک List<string> بود و هر جست‌وجو یک پیمایش
    // خطی (Contains) بود؛ روی هر فایل این یعنی ده‌ها میلیون مقایسه و فریز UI.
    // اکنون یک جدول هش ۶۴ بیتی (باز/بسته‌شونده، فقط چند مگابایت) داریم و
    // تطبیق دقیق دامنه/زیردامنه روی همان ۸ بایت اول انجام می‌شود.
    private readonly HashSet<string> _blockedDomainSet = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<ulong>? _domainHashes;
    private readonly object _domainHashGate = new();

    // خوراک‌های عمومی فید (Phishing.Database و مانند آن) هر از گاهی دامنهٔ
    // مشروع و پرکاربرد را هم اشتباه «فیشینگ» علامت می‌زنند (نمونهٔ واقعی:
    // microsoft.design در اسکریپت‌های WPF همین برنامه → مثبت کاذب). هر
    // دامنه‌ای که زیر یکی از این پسوندهای مشهور باشد یا دامنهٔ اصلی همین
    // فهرست باشد، هرگز از فید مسدود نمی‌شود.
    private static readonly string[] TrustedSuffixes =
    {
        "microsoft.com", "microsoft.design", "microsoft.net", "windows.com", "windowsupdate.com",
        "office.com", "office365.com", "live.com", "msn.com", "bing.com", "azure.com",
        "azureedge.net", "msftauth.net", "msocsp.com", "visualstudio.com", "nuget.org",
        "google.com", "googleapis.com", "gstatic.com", "youtube.com", "android.com",
        "github.com", "githubusercontent.com", "gitlab.com", "npmjs.org", "npmjs.com",
        "apple.com", "icloud.com", "amazon.com", "aws.amazon.com", "cloudflare.com",
        "mozilla.org", "mozilla.net", "adobe.com", "oracle.com", "java.com",
        "digicert.com", "verisign.com", "globalsign.com", "letsencrypt.org", "sectigo.com",
        "w3.org", "schema.org", "json-schema.org", "ietf.org", "iana.org",
        "stackoverflow.com", "stackexchange.com", "wikipedia.org", "wikimedia.org",
        "python.org", "dotnet.microsoft.com", "nodejs.org", "docker.com", "kubernetes.io",
    };
    private static readonly HashSet<string> TrustedDomains = new(TrustedSuffixes, StringComparer.OrdinalIgnoreCase);

    /// <summary>آیا این دامنه زیر یکی از پسوندهای مورد اعتماد است؟</summary>
    public static bool IsTrustedDomain(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain)) return false;
        var d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (TrustedDomains.Contains(d)) return true;
        foreach (var suffix in TrustedSuffixes)
            if (d.Length > suffix.Length && d.EndsWith("." + suffix, StringComparison.Ordinal)) return true;
        return false;
    }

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
            // قالب فشردهٔ «MCI1» (نوشته‌شده توسط ThreatFeedUpdater با CompactStorage):
            // از همان مسیر threat-intel.json خوانده می‌شود ولی بدنه‌اش ستونی است.
            Span<byte> head = stackalloc byte[4];
            if (stream.Read(head) == 4 && head.SequenceEqual(CompactIntelMagic))
            {
                stream.Position = 0;
                var bytes = new byte[stream.Length];
                stream.ReadExactly(bytes);
                return FromCompact(bytes);
            }
            stream.Position = 0;
            using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 16 });
            return FromJson(doc);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or JsonException or NotSupportedException or ArgumentException
            or InvalidDataException)
        {
            return Empty;
        }
    }

    private static ReadOnlySpan<byte> CompactIntelMagic => "MCI1"u8;

    /// <summary>ساخت ایندکس از بایت‌های قالب فشردهٔ اینتل (MCI1).</summary>
    private static ThreatIntelIndex FromCompact(byte[] bytes)
    {
        if (bytes.Length < 5 || bytes[4] > 1) return Empty;
        var body = (bytes[4] & 1) != 0
            ? GunZip(bytes, 5)
            : bytes.AsSpan(5).ToArray();
        using var ms = new MemoryStream(body, writable: false);
        using var r = new BinaryReader(ms, Encoding.UTF8, leaveOpen: true);
        _ = ReadVarInt(r); // updated
        var stringCount = ReadVarInt(r);
        if (stringCount < 0 || stringCount > 5_000_000) return Empty;
        var table = new string[stringCount];
        for (var i = 0; i < stringCount; i++)
        {
            var len = ReadVarInt(r);
            if (len < 0 || ms.Position + len > ms.Length) return Empty;
            table[i] = Encoding.UTF8.GetString(r.ReadBytes(len));
        }
        var networkCount = ReadVarInt(r);
        if (networkCount < 0 || networkCount > 5_000_000) return Empty;
        var index = new ThreatIntelIndex();
        for (var i = 0; i < networkCount; i++)
        {
            var value = Str(table, ReadVarInt(r));
            var kind = Str(table, ReadVarInt(r)) ?? "domain";
            var threat = Str(table, ReadVarInt(r)) ?? "malware";
            var family = Str(table, ReadVarInt(r)) ?? "";
            var source = Str(table, ReadVarInt(r)) ?? "feed";
            AddIndicator(index, value, kind, threat, family, source);
        }
        // بخش KEV (آسیب‌پذیری‌ها) در ایندکس شبکه استفاده نمی‌شود؛ رد می‌شود.
        var kevCount = ReadVarInt(r);
        for (var i = 0; i < kevCount; i++)
        {
            ReadVarInt(r); ReadVarInt(r); ReadVarInt(r); ReadVarInt(r); ReadVarInt(r);
            ReadVarInt(r); ReadVarInt(r); ReadVarInt(r); ReadVarInt(r); ReadVarInt(r);
            ReadVarInt(r);
        }
        index.MarkShortHashes();
        return index;
    }

    private static string? Str(string[] table, int id) =>
        id < 0 || id >= table.Length ? null : table[id];

    /// <summary>سقف حجم بدنهٔ بازشده (دفاع در برابر compression bomb).</summary>
    public const int MaxDecompressedBytes = 256 * 1024 * 1024;

    private static byte[] GunZip(byte[] bytes, int offset) =>
        Manticore.Core.Signatures.BoundedGunZip.Decompress(bytes, offset, MaxDecompressedBytes);

    private static void WriteVarInt(BinaryWriter w, int value)
    {
        var v = (uint)value;
        while (v >= 0x80)
        {
            w.Write((byte)(v | 0x80));
            v >>= 7;
        }
        w.Write((byte)v);
    }

    private static int ReadVarInt(BinaryReader r)
    {
        var result = 0;
        var shift = 0;
        while (true)
        {
            var b = r.ReadByte();
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) return result;
            shift += 7;
            if (shift > 35) throw new InvalidDataException("compact intel: varint too long");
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
            AddIndicator(index, Get(item, "Value"), Get(item, "Kind"),
                Get(item, "Threat"), Get(item, "Family"), Get(item, "Source"));
        }
        index.MarkShortHashes();
        return index;
    }

    /// <summary>افزودن یک نشانه به ایندکس (مشترک بین مسیر JSON و قالب فشرده).</summary>
    private static void AddIndicator(ThreatIntelIndex index, string? rawValue, string? rawKind,
        string? rawThreat, string? rawFamily, string? rawSource)
    {
        var value = rawValue?.Trim().ToLowerInvariant().TrimEnd('.');
        if (string.IsNullOrEmpty(value) || value.Length > 512) return;
        var kind = rawKind?.ToLowerInvariant() ?? "domain";
        var hit = new ThreatIntelHit(value, kind, rawThreat ?? "malware",
            rawFamily ?? "", rawSource ?? "feed");
        switch (kind)
        {
            // فیدهای واقعی نوع هش را با پسوند _hash می‌نویسند
            // (sha256_hash / md5_hash / sha1_hash در ThreatFox)؛ قبلاً این سه
            // نوع به‌جای ایندکس هش، به‌عنوان «دامنه» ثبت می‌شدند و هش‌های
            // فید هرگز با فایل‌ها تطبیق نمی‌خوردند.
            case "hash":
            case "sha256":
            case "sha256_hash":
            case "md5":
            case "md5_hash":
            case "sha1":
            case "sha1_hash":
                if (value.Length >= 32) index._hashes[value] = hit;
                break;
            case "url":
                index._urls[value] = hit;
                if (Uri.TryCreate(value, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host)
                    && !IsTrustedDomain(uri.Host))
                    index._domains.TryAdd(uri.Host.ToLowerInvariant(), hit);
                break;
            case "ip":
                index._ips[value] = hit;
                break;
            default:
                if (IsTrustedDomain(value)) break;
                index._domains[value] = hit;
                if (value.Length is > 0 and <= 253) index._blockedDomainSet.Add(value);
                break;
        }
    }

    /// <summary>
    /// آیا فید هش کوتاه (MD5/SHA-1) دارد؟ اگر نه، Match لازم نیست دو هش
    /// اضافه را روی هر فایل محاسبه کند.
    /// </summary>
    private void MarkShortHashes()
    {
        foreach (var key in _hashes.Keys)
        {
            if (key.Length < 64) { _hasShortHashes = true; break; }
        }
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
    /// <summary>
    /// همهٔ دامنه‌های مسدود به شکل یک HashSet (بدون کپی و بدون سقف ۵۰ هزارتایی).
    /// این همان چیزی است که فیلتر بسته‌ها برای بررسی SNI/Host لازم دارد؛
    /// نسخهٔ قبلی هر بار یک List می‌ساخت و Contains روی آن خطی بود.
    /// </summary>
    public IReadOnlySet<string> BlockedDomains => _blockedDomainSet;

    /// <summary>هش‌های ۶۴ بیتی دامنه‌های مسدود (برای جست‌وجوی O(1) روی بستهٔ شبکه).</summary>
    public IReadOnlySet<ulong> BlockedDomainHashes
    {
        get
        {
            var existing = Volatile.Read(ref _domainHashes);
            if (existing is not null) return existing;
            lock (_domainHashGate)
            {
                existing = _domainHashes;
                if (existing is null)
                {
                    var set = new HashSet<ulong>(_blockedDomainSet.Count);
                    foreach (var d in _blockedDomainSet) set.Add(HashDomain(d));
                    existing = set;
                    Volatile.Write(ref _domainHashes, existing);
                }
            }
            return existing;
        }
    }

    /// <summary>هش FNV-1a ۶۴ بیتی یک دامنهٔ نرمال‌شده (کوچک).</summary>
    public static ulong HashDomain(string domain)
    {
        var hash = 14695981039346656037UL;
        foreach (var c in domain)
        {
            var lower = c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;
            hash ^= lower;
            hash *= 1099511628211UL;
        }
        return hash;
    }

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

    // طول هش‌های موجود در فید: اگر فید فقط sha256 دارد، محاسبهٔ MD5/SHA-1
    // (دو عبور کامل دیگر روی بایت‌های فایل) هدر است. این پرچم‌ها در پایان
    // بارگذاری فید محاسبه می‌شوند.
    private bool _hasShortHashes;

    public ThreatIntelHit? Match(ReadOnlySpan<byte> bytes, string sha256)
    {
        // برخورد هش به محتوای فایل نیاز ندارد: اگر هش فایل (حتی بدون بایت‌ها)
        // در ایندکس باشد باید تطبیق داده شود. شرط قبلی bytes.Length == 0
        // باعث می‌شد هش‌های فید هرگز برای فایل‌های خالی/فقط‌هش تطبیق نخورند.
        if (Count == 0) return null;
        if (!string.IsNullOrEmpty(sha256) && _hashes.TryGetValue(sha256, out var byHash)) return byHash;
        // هش‌های MD5/SHA-1 فیدها (۳۲ یا ۴۰ رقم) هم باید در برخورد مستقیم فایل
        // دیده شوند؛ قبلاً فقط sha256 بررسی می‌شد و هش‌های کوتاه‌تر فقط با
        // جست‌وجوی متنی (که هگز ۴۰ رقمی را پیدا نمی‌کند) کشف می‌شدند.
        // اگر فید هیچ هش کوتاهی ندارد، این دو هش (هر کدام یک عبور کامل) محاسبه
        // نمی‌شوند.
        if (_hashes.Count > 0 && _hasShortHashes)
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
        // اگر هیچ نشانه‌ای در متن ASCII پیدا نشد، نسخهٔ UTF-16LE را هم بگرد
        // (اسکریپت‌های PowerShell/WScript و رشته‌های ماکرو UTF-16 هستند و
        // regex قبلی روی بایت‌های 0x00 نمی‌دید).
        if (HasUtf16Text(bytes))
        {
            var wide = ExtractTextUtf16(bytes, 0, Math.Min(bytes.Length, 2 * 1024 * 1024));
            if (wide.Length > 0 && ScanText(wide) is { } wideHit) return wideHit;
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
                // یک بار نرمال‌سازی (پیش‌تر دو بار ToLowerInvariant/TrimEnd و دو
                // جست‌وجوی واژه‌نامه‌ای روی همان مقدار بود).
                var value = m.Value.ToLowerInvariant().TrimEnd('/', '.', ',');
                if (_urls.TryGetValue(value, out var hit)) return hit;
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
                if (IsTrustedDomain(domain)) continue;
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

    private static bool HasUtf16Text(ReadOnlySpan<byte> bytes)
    {
        // نسخهٔ span: هر بایت یک بازبینی محدوده داشت. این تابع برای هر فایل
        // (حتی باینری‌های تصادفی) اجرا می‌شود، پس باید ارزان باشد.
        var limit = Math.Min(bytes.Length, 2 * 1024 * 1024);
        var span = bytes;
        var pairs = 0;
        for (var i = 0; i + 1 < limit; i += 2)
        {
            if (span[i + 1] == 0 && span[i] >= 0x20 && span[i] <= 0x7E) pairs++;
        }
        return pairs >= 64;
    }

    private static string ExtractTextUtf16(ReadOnlySpan<byte> bytes, int start, int count)
    {
        var sb = new StringBuilder(Math.Min(count / 2, 1024 * 1024) + 64);
        var run = new StringBuilder();
        var span = bytes;
        var end = Math.Min(bytes.Length, start + count);
        // start باید زوج باشد وگرنه جفت‌های UTF-16LE یکی جابه‌جا می‌شوند و
        // اسکریپت‌های wide (PowerShell/WScript) در پنجره‌های بعدی گم می‌شوند.
        if ((start & 1) != 0) start++;
        for (var i = start; i + 1 < end; i += 2)
        {
            var lo = span[i];
            var hi = span[i + 1];
            if (hi == 0 && lo >= 0x20 && lo <= 0x7E) run.Append((char)lo);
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

    private static string ExtractText(ReadOnlySpan<byte> bytes, int start, int count)
    {
        // ASCII/UTF-8 printable runs. پیمایش با span به‌جای foreach/آرایه‌ای
        // (حذف بازبینی محدوده در هر بایت روی فایل‌های چندمگابایتی).
        var sb = new StringBuilder(Math.Min(count, 1024 * 1024) + 64);
        var span = bytes;
        var end = Math.Min(bytes.Length, start + count);
        var run = new StringBuilder();
        for (var i = start; i < end; i++)
        {
            var b = span[i];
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
