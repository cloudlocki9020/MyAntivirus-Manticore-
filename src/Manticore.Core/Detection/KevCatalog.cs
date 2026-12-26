using System.Text;
using System.Text.RegularExpressions;

namespace Manticore.Core.Detection;

/// <summary>
/// فهرست آسیب‌پذیری‌های «در حال بهره‌برداری واقعی» (CISA KEV) که از فید
/// threat-intel.json بارگذاری می‌شود و هنگام اسکن، ارجاع به همان CVE را در
/// محتوای فایل (اسکریپت، سند، باینری) به یک تشخیص Exploit.&lt;CVE&gt; تبدیل می‌کند.
///
/// چرا مهم است: CISA KEV فهرست رسمی آسیب‌پذیری‌هایی است که مهاجم واقعاً از آن‌ها
/// استفاده می‌کند؛ الگوی رفتاری مهاجم هم اغلب شناسهٔ CVE را در payload یا
/// ابزار اکسپلویت می‌نویسد. این لایه بدون افزودن یک قاعدهٔ سنگین، هر KEV جدید
/// را با به‌روزرسانی فید به پوشش تشخیص اضافه می‌کند.
/// </summary>
public sealed class KevCatalog
{
    public static readonly KevCatalog Empty = new();

    private readonly Dictionary<string, string> _byCve = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _ransomware = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, KevEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly string[] _cves = Array.Empty<string>();
    private readonly string? _source;

    private KevCatalog() { }

    private KevCatalog(Dictionary<string, KevEntry> entries, string? source)
    {
        _entries = entries;
        _byCve = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in entries)
        {
            _byCve[kv.Key] = kv.Value.Name;
            if (kv.Value.Ransomware) _ransomware.Add(kv.Key);
        }
        _source = source;
        // طولانی‌ترها اول تا CVE-2021-44228 قبل از CVE-2021-4422 بررسی شود.
        var keys = new List<string>(_byCve.Keys);
        keys.Sort(static (a, b) => b.Length.CompareTo(a.Length));
        _cves = keys.ToArray();
    }

    /// <summary>یک رکورد KEV: شناسه، نام، فروشنده/محصول، تاریخ افزوده‌شدن، کاربرد باج‌افزاری و منبع.</summary>
    public sealed record KevEntry(string Cve, string Name, string Vendor, string Product,
        string DateAdded, bool Ransomware, string Source, string? Severity = null,
        string? AttackVector = null, string? Cwe = null);

    /// <summary>همهٔ رکوردهای KEV (برای نمایش در UI و گزارش‌گیری).</summary>
    public IReadOnlyCollection<KevEntry> Entries => _entries.Values;

    /// <summary>رکورد کامل یک CVE، اگر در فهرست باشد.</summary>
    public KevEntry? Find(string? cve) =>
        !string.IsNullOrEmpty(cve) && _entries.TryGetValue(cve, out var e) ? e : null;

    /// <summary>مرتب‌شده بر اساس تاریخ افزوده‌شدن (تازه‌ترین اول) — برای صفحهٔ KEV در برنامه.</summary>
    public IReadOnlyList<KevEntry> Newest(int max)
    {
        if (max <= 0 || _entries.Count == 0) return Array.Empty<KevEntry>();
        return _entries.Values
            .OrderByDescending(e => e.DateAdded, StringComparer.Ordinal)
            .ThenBy(e => e.Cve, StringComparer.Ordinal)
            .Take(max)
            .ToArray();
    }

    /// <summary>تعداد موارد دارای کاربرد باج‌افزاری.</summary>
    public int RansomwareCount => _ransomware.Count;

    public int Count => _byCve.Count;
    public bool HasAny => _byCve.Count > 0;
    public string? Source => _source;

    /// <summary>آیا این CVE در فهرست «در حال بهره‌برداری» است؟</summary>
    public bool Contains(string? cve) => !string.IsNullOrEmpty(cve) && _byCve.ContainsKey(cve);

    /// <summary>توضیح کوتاه CVE (نام آسیب‌پذیری) اگر در فهرست باشد.</summary>
    public string? NameOf(string? cve) =>
        !string.IsNullOrEmpty(cve) && _byCve.TryGetValue(cve, out var name) ? name : null;

    public bool IsRansomware(string? cve) => !string.IsNullOrEmpty(cve) && _ransomware.Contains(cve);

    /// <summary>
    /// بارگذاری از threat-intel.json (یا threat-intel.mci). فایل ممکن است
    /// ده‌ها مگابایت باشد؛ فقط بخش Vulnerabilities خوانده می‌شود.
    /// </summary>
    public static KevCatalog Load(string dataDir)
    {
        try
        {
            var path = Path.Combine(dataDir, "threat-intel.json");
            if (!File.Exists(path)) return Empty;
            using var stream = File.OpenRead(path);
            if (stream.Length == 0 || stream.Length > 128 * 1024 * 1024) return Empty;
            Span<byte> head = stackalloc byte[4];
            if (stream.Read(head) == 4 && head.SequenceEqual(Encoding.ASCII.GetBytes("MCI1")))
            {
                stream.Position = 0;
                var bytes = new byte[stream.Length];
                stream.ReadExactly(bytes);
                return FromCompact(bytes);
            }
            stream.Position = 0;
            using var doc = System.Text.Json.JsonDocument.Parse(stream,
                new System.Text.Json.JsonDocumentOptions { MaxDepth = 16 });
            return FromJson(doc);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Text.Json.JsonException or NotSupportedException or ArgumentException
            or InvalidDataException)
        {
            return Empty;
        }
    }

    public static KevCatalog FromJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return Empty;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(json,
                new System.Text.Json.JsonDocumentOptions { MaxDepth = 16 });
            return FromJson(doc);
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or ArgumentException)
        {
            return Empty;
        }
    }

    private static KevCatalog FromJson(System.Text.Json.JsonDocument doc)
    {
        if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object) return Empty;
        if (!doc.RootElement.TryGetProperty("Vulnerabilities", out var list)
            && !doc.RootElement.TryGetProperty("vulnerabilities", out list)) return Empty;
        if (list.ValueKind != System.Text.Json.JsonValueKind.Array) return Empty;

        var entries = new Dictionary<string, KevEntry>(StringComparer.OrdinalIgnoreCase);
        string? source = null;
        foreach (var item in list.EnumerateArray())
        {
            if (item.ValueKind != System.Text.Json.JsonValueKind.Object) continue;
            var cve = Str(item, "Cve") ?? Str(item, "cveID");
            if (string.IsNullOrWhiteSpace(cve) || !cve.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) continue;
            // فقط فهرست CISA KEV (نه همهٔ CVEهای فیدهای دیگر مثل Nuclei).
            var origin = Str(item, "Source") ?? Str(item, "source") ?? string.Empty;
            if (origin.Length > 0 && !origin.Contains("KEV", StringComparison.OrdinalIgnoreCase)
                && !origin.Contains("Known Exploited", StringComparison.OrdinalIgnoreCase)) continue;
            source ??= origin;
            var name = Clip(Str(item, "Name") ?? Str(item, "vulnerabilityName") ?? cve, 180);
            var entry = new KevEntry(
                cve.ToUpperInvariant(), name,
                Clip(Str(item, "Vendor") ?? Str(item, "vendorProject") ?? string.Empty, 80),
                Clip(Str(item, "Product") ?? Str(item, "product") ?? string.Empty, 120),
                Clip(Str(item, "DateAdded") ?? Str(item, "dateAdded") ?? string.Empty, 40),
                Bool(item, "RansomwareUse") || Bool(item, "knownRansomwareCampaignUse"),
                origin,
                Str(item, "Severity"), Str(item, "AttackVector"), Str(item, "Cwe"));
            entries[entry.Cve] = entry;
            if (entries.Count >= 100_000) break;
        }
        return entries.Count == 0 ? Empty : new KevCatalog(entries, source);
    }

    private static string Clip(string value, int max) => value.Length > max ? value[..max] : value;

    private static KevCatalog FromCompact(byte[] bytes)
    {
        if (bytes.Length < 5 || bytes[4] > 1) return Empty;
        var body = (bytes[4] & 1) != 0 ? GunZip(bytes, 5) : bytes.AsSpan(5).ToArray();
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
        for (var i = 0; i < networkCount; i++)
        {
            ReadVarInt(r); ReadVarInt(r); ReadVarInt(r); ReadVarInt(r); ReadVarInt(r);
        }
        var kevCount = ReadVarInt(r);
        if (kevCount < 0 || kevCount > 1_000_000) return Empty;
        var entries = new Dictionary<string, KevEntry>(StringComparer.OrdinalIgnoreCase);
        string? source = null;
        for (var i = 0; i < kevCount; i++)
        {
            var cve = Str(table, ReadVarInt(r)) ?? string.Empty;
            var vendor = Str(table, ReadVarInt(r)) ?? string.Empty;
            var product = Str(table, ReadVarInt(r)) ?? string.Empty;
            var name = Str(table, ReadVarInt(r)) ?? cve;
            var added = Str(table, ReadVarInt(r)) ?? string.Empty;
            var ransom = ReadVarInt(r) != 0;
            var origin = Str(table, ReadVarInt(r)) ?? string.Empty;
            var severity = Str(table, ReadVarInt(r));
            var cwe = Str(table, ReadVarInt(r));
            var vector = Str(table, ReadVarInt(r));
            ReadVarInt(r); // cvss
            if (cve.Length == 0 || !cve.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) continue;
            if (origin.Length > 0 && !origin.Contains("KEV", StringComparison.OrdinalIgnoreCase)
                && !origin.Contains("Known Exploited", StringComparison.OrdinalIgnoreCase)) continue;
            source ??= origin;
            var entry = new KevEntry(cve.ToUpperInvariant(), Clip(name, 180), Clip(vendor, 80),
                Clip(product, 120), added, ransom, origin, severity, vector, cwe);
            entries[entry.Cve] = entry;
        }
        return entries.Count == 0 ? Empty : new KevCatalog(entries, source);
    }

    private static readonly Regex CveRegex = new(@"\bCVE-\d{4}-\d{4,6}\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// یافتن نخستین CVE شناخته‌شده (KEV) در متن استخراج‌شدهٔ فایل.
    /// </summary>
    public string? MatchCve(string text)
    {
        if (_cves.Length == 0 || string.IsNullOrEmpty(text)) return null;
        foreach (Match m in CveRegex.Matches(text))
        {
            var value = m.Value.ToUpperInvariant();
            if (_byCve.ContainsKey(value)) return value;
        }
        return null;
    }

    /// <summary>جست‌وجوی CVE در بایت‌های فایل (ASCII و UTF-16LE) و برگرداندن نخستین تطبیق.</summary>
    public (string Cve, string Name, bool Ransomware)? Match(ReadOnlySpan<byte> bytes)
    {
        if (_cves.Length == 0 || bytes.Length == 0) return null;
        var text = ExtractText(bytes);
        if (text.Length == 0) return null;
        var cve = MatchCve(text);
        if (cve is null) return null;
        return (cve, _byCve[cve], _ransomware.Contains(cve));
    }

    private const int MaxTextChars = 1 * 1024 * 1024;

    private static string ExtractText(ReadOnlySpan<byte> bytes)
    {
        var sb = new StringBuilder(Math.Min(bytes.Length, MaxTextChars) + 16);
        var run = new StringBuilder(64);
        for (var i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            if (b >= 0x20 && b <= 0x7E) run.Append((char)b);
            else
            {
                if (run.Length >= 4) sb.Append(run).Append(' ');
                run.Clear();
            }
            if (sb.Length > MaxTextChars) break;
        }
        if (run.Length >= 4) sb.Append(run);
        // UTF-16LE: کاراکترهای قابل چاپ با بایت دوم صفر.
        var wide = new StringBuilder(256);
        var wideRun = new StringBuilder(64);
        for (var i = 0; i + 1 < bytes.Length; i += 2)
        {
            var lo = bytes[i];
            var hi = bytes[i + 1];
            if (hi == 0 && lo >= 0x20 && lo <= 0x7E) wideRun.Append((char)lo);
            else
            {
                if (wideRun.Length >= 4) wide.Append(wideRun).Append(' ');
                wideRun.Clear();
            }
            if (wide.Length > MaxTextChars) break;
        }
        if (wideRun.Length >= 4) wide.Append(wideRun);
        if (wide.Length > 0) sb.Append(' ').Append(wide);
        return sb.Length > MaxTextChars ? sb.ToString(0, MaxTextChars) : sb.ToString();
    }

    private static string? Str(string[] table, int id) =>
        id < 0 || id >= table.Length ? null : table[id];

    private static string? Str(System.Text.Json.JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)
                && p.Value.ValueKind == System.Text.Json.JsonValueKind.String) return p.Value.GetString();
        return null;
    }

    private static bool Bool(System.Text.Json.JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
                return p.Value.ValueKind switch
                {
                    System.Text.Json.JsonValueKind.True => true,
                    System.Text.Json.JsonValueKind.String => string.Equals(p.Value.GetString(), "Known", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(p.Value.GetString(), "true", StringComparison.OrdinalIgnoreCase),
                    _ => false
                };
        return false;
    }

    private static byte[] GunZip(byte[] bytes, int offset)
    {
        using var inMs = new MemoryStream(bytes, offset, bytes.Length - offset, writable: false);
        using var gz = new System.IO.Compression.GZipStream(inMs,
            System.IO.Compression.CompressionMode.Decompress);
        using var outMs = new MemoryStream();
        gz.CopyTo(outMs);
        return outMs.ToArray();
    }

    private static void WriteVarInt(BinaryWriter w, int value) { }
    private static int ReadVarInt(BinaryReader r)
    {
        var result = 0;
        var shift = 0;
        while (shift < 35)
        {
            var b = r.ReadByte();
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) return result;
            shift += 7;
        }
        return result;
    }
}
