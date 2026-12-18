using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Manticore.Core.Signatures;

/// <summary>یک امضای شناخته‌شده در پایگاه امضا.</summary>
public sealed class SignatureEntry
{
    public required string Name { get; set; }
    public string? Sha256 { get; set; }
    public string? Md5 { get; set; }
    [JsonPropertyName("pattern")] public string? Pattern { get; set; }
    public string Severity { get; set; } = "High";
    public string Description { get; set; } = string.Empty;

    /// <summary>imphash فایل‌های PE؛ برای تشخیص نمونه‌های هم‌خانواده با ایمپورت یکسان.</summary>
    public string? Imphash { get; set; }
    /// <summary>sketch فازی برای تشخیص واریانت‌های تغییر‌یافته.</summary>
    public string? FuzzyHash { get; set; }
    /// <summary>قاعده‌ی YARA-سازگار (زیرمجموعه‌ی امن).</summary>
    public string? Rule { get; set; }
    public string? Family { get; set; }
    public string? Vendor { get; set; }
    public string? Cve { get; set; }
    /// <summary>۰ تا ۱۰۰؛ امضاهای کم‌اطمینان فقط هشدار می‌دهند.</summary>
    public int Confidence { get; set; } = 80;
    /// <summary>حداقل شباهت فازی برای این امضا (پیش‌فرض ۰٫۸۵).</summary>
    public double FuzzyThreshold { get; set; } = 0.85;
}

/// <summary>پایگاه امضای موتور Manticore.</summary>
public sealed class SignatureDatabase
{
    public const int MaxEntries = 500_000;
    public const int MaxFileBytes = 64 * 1024 * 1024;
    public const int MaxPatternBytes = 4096;
    public const int MaxSourceBytes = 64 * 1024;

    public string Version { get; set; } = "0";
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
    public List<SignatureEntry> Entries { get; set; } = new();

    [JsonIgnore] public Dictionary<string, SignatureEntry> Sha256Map { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public Dictionary<string, SignatureEntry> Md5Map { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public Dictionary<string, SignatureEntry> ImphashMap { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public List<(byte[] Bytes, SignatureEntry Source)> Patterns { get; private set; } = new();
    [JsonIgnore] public List<(string Sketch, SignatureEntry Source)> FuzzyEntries { get; private set; } = new();
    [JsonIgnore] public List<(YaraRule Rule, SignatureEntry Source)> Rules { get; private set; } = new();
    [JsonIgnore] public List<string> LoadWarnings { get; } = new();
    [JsonIgnore] public bool NeedsCaseFold { get; private set; }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 32
    };

    public int Count => Entries.Count;

    /// <summary>ساخت ایندکس‌های جست‌وجوی سریع با اعتبارسنجی هر ورودی.</summary>
    public void RebuildIndex()
    {
        Sha256Map = new(StringComparer.OrdinalIgnoreCase);
        Md5Map = new(StringComparer.OrdinalIgnoreCase);
        ImphashMap = new(StringComparer.OrdinalIgnoreCase);
        Patterns = new();
        FuzzyEntries = new();
        Rules = new();
        LoadWarnings.Clear();
        NeedsCaseFold = false;

        if (Entries.Count > MaxEntries)
            throw new InvalidDataException($"signature database exceeds {MaxEntries} entries");

        foreach (var e in Entries)
        {
            if (string.IsNullOrWhiteSpace(e.Name)) continue;
            if (IsHex(e.Sha256, 64)) Sha256Map[e.Sha256!.Trim()] = e;
            else if (!string.IsNullOrWhiteSpace(e.Sha256)) LoadWarnings.Add($"{e.Name}: invalid sha256");

            if (IsHex(e.Md5, 32)) Md5Map[e.Md5!.Trim()] = e;
            else if (!string.IsNullOrWhiteSpace(e.Md5)) LoadWarnings.Add($"{e.Name}: invalid md5");

            if (IsHex(e.Imphash, 32)) ImphashMap[e.Imphash!.Trim()] = e;
            else if (!string.IsNullOrWhiteSpace(e.Imphash)) LoadWarnings.Add($"{e.Name}: invalid imphash");

            if (!string.IsNullOrWhiteSpace(e.Pattern))
            {
                var bytes = Encoding.Latin1.GetBytes(e.Pattern);
                if (bytes.Length is >= 3 and <= MaxPatternBytes) Patterns.Add((bytes, e));
                else LoadWarnings.Add($"{e.Name}: pattern length out of bounds");
            }

            if (FuzzyHash.IsValidSketch(e.FuzzyHash)) FuzzyEntries.Add((e.FuzzyHash!, e));
            else if (!string.IsNullOrWhiteSpace(e.FuzzyHash)) LoadWarnings.Add($"{e.Name}: invalid fuzzy hash");

            if (!string.IsNullOrWhiteSpace(e.Rule))
            {
                try
                {
                    var rule = YaraRule.Parse(e.Rule);
                    Rules.Add((rule, e));
                    NeedsCaseFold |= rule.NeedsCaseFold;
                }
                catch (FormatException ex)
                {
                    LoadWarnings.Add($"{e.Name}: rule rejected ({ex.Message})");
                }
            }
        }

        Rules = Rules
            .OrderByDescending(r => SeverityRank(r.Source.Severity))
            .ThenByDescending(r => r.Source.Confidence)
            .ToList();
    }

    private static int SeverityRank(string? severity) => severity?.Trim().ToLowerInvariant() switch
    {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0
    };

    public static SignatureDatabase LoadFromFile(string path) => LoadFromFile(path, MaxFileBytes);

    public static SignatureDatabase LoadFromFile(string path, int maxBytes)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("signature database not found", path);
        if (info.Length > maxBytes) throw new InvalidDataException($"signature database exceeds {maxBytes} bytes");

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var db = JsonSerializer.Deserialize<SignatureDatabase>(stream, JsonOpts)
                 ?? throw new InvalidDataException($"Invalid signature database: {path}");
        db.RebuildIndex();
        return db;
    }

    public static SignatureDatabase Parse(string json)
    {
        if (Encoding.UTF8.GetByteCount(json) > MaxFileBytes)
            throw new InvalidDataException($"signature database exceeds {MaxFileBytes} bytes");
        var db = JsonSerializer.Deserialize<SignatureDatabase>(json, JsonOpts)
                 ?? throw new InvalidDataException("Invalid signature database document");
        db.RebuildIndex();
        return db;
    }

    public void SaveToFile(string path)
    {
        UpdatedAt = DateTime.UtcNow;
        File.WriteAllText(path, JsonSerializer.Serialize(this, JsonOpts));
    }

    /// <summary>ادغام امن: امضاهای موجود حفظ و تکراری‌ها بر اساس sha256/نام حذف می‌شوند.</summary>
    public SignatureDatabase Merge(IEnumerable<SignatureEntry> incoming, string version, int maxEntries = MaxEntries)
    {
        var merged = new SignatureDatabase { Version = version, UpdatedAt = DateTime.UtcNow, Entries = new List<SignatureEntry>(Entries) };
        var seenSha = new HashSet<string>(
            Entries.Where(e => IsHex(e.Sha256, 64)).Select(e => e.Sha256!.Trim()), StringComparer.OrdinalIgnoreCase);
        var seenMd5 = new HashSet<string>(
            Entries.Where(e => IsHex(e.Md5, 32)).Select(e => e.Md5!.Trim()), StringComparer.OrdinalIgnoreCase);
        var seenNames = new HashSet<string>(Entries.Select(e => e.Name), StringComparer.OrdinalIgnoreCase);
        foreach (var entry in incoming)
        {
            if (merged.Entries.Count >= maxEntries) break;
            if (string.IsNullOrWhiteSpace(entry.Name) || !seenNames.Add(entry.Name)) continue;
            if (IsHex(entry.Sha256, 64) && !seenSha.Add(entry.Sha256!.Trim())) continue;
            if (IsHex(entry.Md5, 32) && !seenMd5.Add(entry.Md5!.Trim())) continue;
            merged.Entries.Add(entry);
        }
        merged.RebuildIndex();
        return merged;
    }

    private static bool IsHex(string? value, int length) =>
        value is not null && value.Trim().Length == length && value.Trim().All(Uri.IsHexDigit);
}
