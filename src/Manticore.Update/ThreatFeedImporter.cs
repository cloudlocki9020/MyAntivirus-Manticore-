using Manticore.Core.Signatures;

namespace Manticore.Update;

/// <summary>شاخص شبکه‌ای (C2 یا URL آلوده) که فایروال می‌تواند مسدود کند.</summary>
public sealed record NetworkIndicator(string Value, string Kind, string Threat, string Family, string Source);

/// <summary>آسیب‌پذیری شناخته‌شده و در حال بهره‌برداری (CISA KEV).</summary>
public sealed record KnownExploitedVulnerability(
    string Cve, string Vendor, string Product, string Name, DateTime DateAdded,
    bool RansomwareUse, string Source = "CISA KEV",
    string Severity = "", string Cwe = "", string AttackVector = "", double CvssScore = 0);

public sealed record ThreatFeedSnapshot(
    SignatureDatabase Database,
    IReadOnlyList<NetworkIndicator> Network,
    IReadOnlyList<KnownExploitedVulnerability> Vulnerabilities,
    int ImportedEntries,
    int RejectedRows,
    IReadOnlyList<string> Warnings)
{
    public int TotalSignatures => Database.Count;
    public int NetworkIndicators => Network.Count;
    public int KevCount => Vulnerabilities.Count;
}

/// <summary>
/// واردکننده‌ی فیدهای عمومی و قابل استفاده‌ی مجدد (abuse.ch: MalwareBazaar/ThreatFox/URLhaus و CISA KEV).
/// هیچ داده‌ای کد اجرا نمی‌شود؛ هر ردیف اعتبارسنجی و سقف‌گذاری می‌شود و ورودی نامعتبر رد می‌شود.
/// </summary>
public static class ThreatFeedImporter
{
    public const int MaxCsvBytes = 256 * 1024 * 1024;
    public const int MaxRows = 200_000;
    public const int MaxFieldLength = 2048;
    private const int MaxNameLength = 160;

    public static SignatureDatabase Merge(SignatureDatabase existing,
        IEnumerable<SignatureEntry> imported, string version, int maxEntries = SignatureDatabase.MaxEntries)
    {
        if (existing is null) throw new ArgumentNullException(nameof(existing));
        return existing.Merge(imported ?? throw new ArgumentNullException(nameof(imported)), version, maxEntries);
    }

    public static ThreatFeedSnapshot Import(string malwareBazaarCsv, string threatFoxCsv,
        string urlhausCsv, string kevJson, string version, int maxEntries = SignatureDatabase.MaxEntries)
    {
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var warnings = new List<string>();
        var rejected = 0;

        Collect(() => MalwareBazaar(malwareBazaarCsv), entries, warnings, ref rejected);
        Collect(() => ThreatFox(threatFoxCsv, network), entries, warnings, ref rejected);
        CollectNetwork(urlhausCsv, network, warnings, ref rejected);
        var kev = new List<KnownExploitedVulnerability>();
        if (!string.IsNullOrWhiteSpace(kevJson))
            try { kev.AddRange(CisaKev(kevJson)); }
            catch (FormatException ex) { warnings.Add($"CISA KEV: {ex.Message}"); }

        var kept = entries.Count <= maxEntries ? entries : entries.GetRange(0, maxEntries);
        var db = new SignatureDatabase { Version = version, Entries = new List<SignatureEntry>(kept) };
        db.RebuildIndex();
        if (entries.Count > maxEntries) warnings.Add($"entry cap reached: kept {maxEntries} of {entries.Count}");
        return new ThreatFeedSnapshot(db, network, kev, db.Count, rejected, warnings);
    }

    private static void Collect(Func<List<SignatureEntry>> parse, List<SignatureEntry> sink,
        List<string> warnings, ref int rejected)
    {
        try { sink.AddRange(parse()); }
        catch (FormatException ex) { warnings.Add(ex.Message); rejected++; }
    }

    private static void CollectNetwork(string csv, List<NetworkIndicator> sink, List<string> warnings, ref int rejected)
    {
        try
        {
            foreach (var indicator in Urlhaus(csv)) sink.Add(indicator);
        }
        catch (FormatException ex) { warnings.Add(ex.Message); rejected++; }
    }

    /// <summary>MalwareBazaar: ستون‌های sha256_hash, md5_hash, signature, tags, imphash.</summary>
    public static List<SignatureEntry> MalwareBazaar(string csv)
    {
        var entries = new List<SignatureEntry>();
        var rows = ParseCsv(csv);
        if (rows.Count == 0) throw new FormatException("MalwareBazaar: empty document");
        var header = Header(rows[0], "sha256_hash");
        for (var rowIndex = 1; rowIndex < rows.Count; rowIndex++)
        {
            var row = rows[rowIndex];
            var sha = Field(row, header, "sha256_hash");
            if (!IsHex(sha, 64)) continue;
            var md5 = Field(row, header, "md5_hash");
            var sha1 = Field(row, header, "sha1_hash");
            var imphash = Field(row, header, "imphash");
            var family = Sanitize(Field(row, header, "signature"));
            var tags = Sanitize(Field(row, header, "tags"));
            var fileName = Sanitize(Field(row, header, "file_name"));
            entries.Add(new SignatureEntry
            {
                Name = Clip($"abuse.ch.MalwareBazaar.{Or(family, "unknown")}.{sha![..12]}"),
                Sha256 = sha,
                Sha1 = IsHex(sha1, 40) ? sha1!.ToLowerInvariant() : null,
                Md5 = IsHex(md5, 32) ? md5!.ToLowerInvariant() : null,
                Imphash = IsHex(imphash, 32) ? imphash!.ToLowerInvariant() : null,
                Severity = "High",
                Confidence = 90,
                Vendor = "abuse.ch",
                Family = Or(family, tags ?? "unknown"),
                Description = Clip($"MalwareBazaar sample file={Or(fileName, "unknown")} tags={Or(tags, "none")}")
            });
            if (entries.Count >= MaxRows) break;
        }
        return entries;
    }

    /// <summary>ThreatFox: ioc_value/ioc_type/threat_type/malware_printable/confidence_level.</summary>
    public static List<SignatureEntry> ThreatFox(string csv, List<NetworkIndicator>? network = null)
    {
        var entries = new List<SignatureEntry>();
        var rows = ParseCsv(csv);
        if (rows.Count == 0) throw new FormatException("ThreatFox: empty document");
        var header = Header(rows[0], "ioc_value");
        for (var rowIndex = 1; rowIndex < rows.Count; rowIndex++)
        {
            var row = rows[rowIndex];
            var value = Sanitize(Field(row, header, "ioc_value"));
            var type = Sanitize(Field(row, header, "ioc_type"))?.ToLowerInvariant() ?? "";
            var threat = Or(Sanitize(Field(row, header, "threat_type")), "malware");
            var family = Or(Sanitize(Field(row, header, "malware_printable")), "unknown");
            var confidence = Field(row, header, "confidence_level");
            int.TryParse(confidence, out var score);

            if (type is "sha256_hash" or "sha256")
            {
                if (!IsHex(value, 64)) continue;
                entries.Add(new SignatureEntry
                {
                    Name = Clip($"abuse.ch.ThreatFox.{family}.{value![..12]}"),
                    Sha256 = value, Severity = "Critical", Confidence = Math.Clamp(score, 50, 100),
                    Vendor = "abuse.ch", Family = family,
                    Description = Clip($"ThreatFox IOC {threat} ({family}) confidence={score}")
                });
            }
            else if (type is "md5_hash" or "md5")
            {
                if (!IsHex(value, 32)) continue;
                entries.Add(new SignatureEntry
                {
                    Name = Clip($"abuse.ch.ThreatFox.{family}.{value![..12]}"),
                    Md5 = value!.ToLowerInvariant(), Severity = "High",
                    Confidence = Math.Clamp(score, 50, 100), Vendor = "abuse.ch", Family = family,
                    Description = Clip($"ThreatFox IOC {threat} ({family}) confidence={score}")
                });
            }
            else if (type is "sha1_hash" or "sha1")
            {
                if (!IsHex(value, 40)) continue;
                entries.Add(new SignatureEntry
                {
                    Name = Clip($"abuse.ch.ThreatFox.{family}.{value![..12]}"),
                    Sha1 = value!.ToLowerInvariant(), Severity = "High",
                    Confidence = Math.Clamp(score, 50, 100), Vendor = "abuse.ch", Family = family,
                    Description = Clip($"ThreatFox IOC {threat} ({family}) confidence={score}")
                });
            }
            else if (!string.IsNullOrWhiteSpace(value))
            {
                network?.Add(new NetworkIndicator(value!, type, threat, family, "ThreatFox"));
            }
            if (entries.Count >= MaxRows || (network?.Count ?? 0) >= MaxRows) break;
        }
        return entries;
    }

    /// <summary>URLhaus: فهرست URLهای فعال توزیع بدافزار.</summary>
    public static List<NetworkIndicator> Urlhaus(string csv)
    {
        var indicators = new List<NetworkIndicator>();
        var rows = ParseCsv(csv);
        if (rows.Count == 0) throw new FormatException("URLhaus: empty document");
        var header = Header(rows[0], "url");
        for (var rowIndex = 1; rowIndex < rows.Count; rowIndex++)
        {
            var row = rows[rowIndex];
            var url = Sanitize(Field(row, header, "url"));
            if (url is null || !Uri.TryCreate(url, UriKind.Absolute, out var uri)) continue;
            indicators.Add(new NetworkIndicator(uri.Host, "domain", Sanitize(Field(row, header, "threat")) ?? "malware",
                Or(Sanitize(Field(row, header, "tags")), "unknown"), "URLhaus"));
            if (indicators.Count >= MaxRows) break;
        }
        return indicators;
    }

    /// <summary>CISA KEV: آسیب‌پذیری‌های در حال بهره‌برداری واقعی.</summary>
    public static List<KnownExploitedVulnerability> CisaKev(string json)
    {
        using var doc = System.Text.Json.JsonDocument.Parse(json, new System.Text.Json.JsonDocumentOptions { MaxDepth = 16 });
        if (!doc.RootElement.TryGetProperty("vulnerabilities", out var list) || list.ValueKind != System.Text.Json.JsonValueKind.Array)
            throw new FormatException("CISA KEV: missing vulnerabilities array");

        var result = new List<KnownExploitedVulnerability>();
        foreach (var item in list.EnumerateArray())
        {
            var cve = Str(item, "cveID");
            if (cve is null || !cve.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) continue;
            DateTime.TryParse(Str(item, "dateAdded"), out var added);
            result.Add(new KnownExploitedVulnerability(
                cve,
                Or(Str(item, "vendorProject"), "unknown"),
                Or(Str(item, "product"), "unknown"),
                Clip(Or(Str(item, "vulnerabilityName"), cve)),
                added,
                string.Equals(Str(item, "knownRansomwareCampaignUse"), "Known", StringComparison.OrdinalIgnoreCase)));
            if (result.Count >= MaxRows) break;
        }
        return result;
    }

    private static string? Str(System.Text.Json.JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == System.Text.Json.JsonValueKind.String
            ? Sanitize(value.GetString()) : null;

    private static string Or(string? value, string fallback) =>
        string.IsNullOrWhiteSpace(value) ? fallback : value;

    private static string Clip(string value) =>
        value.Length <= MaxNameLength ? value : value[..MaxNameLength];

    private static string? Sanitize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var trimmed = value.Trim();
        if (trimmed.Length > MaxFieldLength) trimmed = trimmed[..MaxFieldLength];
        // مسیر سریع: در بیشتر فیلدها کاراکتر کنترلی نیست و نیازی به ساخت رشتهٔ
        // تازه نیست (قبلاً Where(...).ToArray() + new string در هر فیلد CSV اجرا می‌شد).
        var clean = true;
        foreach (var c in trimmed)
        {
            if (c >= 0x20 && c != 0x7F) continue;
            clean = false;
            break;
        }
        if (clean) return trimmed;
        var builder = new System.Text.StringBuilder(trimmed.Length);
        foreach (var c in trimmed)
            if (c >= 0x20 && c != 0x7F) builder.Append(c);
        return builder.Length == 0 ? null : builder.ToString();
    }

    private static bool IsHex(string? value, int length)
    {
        if (value is null || value.Length != length) return false;
        foreach (var c in value)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    private static Dictionary<string, int> Header(string[] header, string required)
    {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < header.Length; i++) map[header[i].Trim()] = i;
        if (!map.ContainsKey(required)) throw new FormatException($"CSV header is missing '{required}'");
        return map;
    }

    private static string? Field(string[] row, Dictionary<string, int> header, string name) =>
        header.TryGetValue(name, out var index) && index < row.Length ? row[index] : null;

    /// <summary>پارسر CSV با پشتیبانی نقل‌قول و خط جدید داخل فیلد، با سقف‌های اکید.</summary>
    public static List<string[]> ParseCsv(string text)
    {
        if (text is null) throw new FormatException("CSV document is null");
        if (text.Length > MaxCsvBytes) throw new FormatException("CSV document exceeds size limit");
        var rows = new List<string[]>();
        var fields = new List<string>();
        var field = new System.Text.StringBuilder();
        var inQuotes = false;
        var fieldLength = 0;

        void EndField()
        {
            fields.Add(field.ToString());
            field.Clear();
            fieldLength = 0;
        }

        void EndRow()
        {
            EndField();
            rows.Add(fields.ToArray());
            fields.Clear();
            if (rows.Count > MaxRows) throw new FormatException("CSV document exceeds row limit");
        }

        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"') { field.Append('"'); i++; }
                    else inQuotes = false;
                }
                else
                {
                    if (++fieldLength > MaxFieldLength) throw new FormatException("CSV field exceeds length limit");
                    field.Append(c);
                }
                continue;
            }

            switch (c)
            {
                case '"' when field.Length == 0:
                    inQuotes = true;
                    break;
                case ',':
                    EndField();
                    break;
                case '\r':
                    if (i + 1 < text.Length && text[i + 1] == '\n') i++;
                    EndRow();
                    break;
                case '\n':
                    EndRow();
                    break;
                default:
                    if (++fieldLength > MaxFieldLength) throw new FormatException("CSV field exceeds length limit");
                    field.Append(c);
                    break;
            }
        }

        if (inQuotes) throw new FormatException("CSV document has an unterminated quoted field");
        if (field.Length > 0 || fields.Count > 0) EndRow();
        return rows;
    }
}
