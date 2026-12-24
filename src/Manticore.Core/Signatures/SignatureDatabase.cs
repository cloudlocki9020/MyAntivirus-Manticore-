using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Manticore.Core.Signatures;

/// <summary>یک امضای شناخته‌شده در پایگاه امضا.</summary>
public sealed class SignatureEntry
{
    public required string Name { get; set; }
    public string? Sha256 { get; set; }
    /// <summary>هش SHA-1 (۴۰ رقم هگز) برای IOCهای قدیمی‌تر و فیدهای بالغ.</summary>
    public string? Sha1 { get; set; }
    public string? Md5 { get; set; }
    [JsonPropertyName("pattern")] public string? Pattern { get; set; }
    public string Severity { get; set; } = "High";
    public string Description { get; set; } = string.Empty;

    /// <summary>imphash فایل‌های PE؛ برای تشخیص نمونه‌های هم‌خانواده با ایمپورت یکسان.</summary>
    public string? Imphash { get; set; }
    /// <summary>sketch فازی برای تشخیص واریانت‌های تغییر‌یافته.</summary>
    public string? FuzzyHash { get; set; }
    /// <summary>هش فازی ssdeep برای تطبیق واریانت‌های نزدیک.</summary>
    public string? SsdeepHash { get; set; }
    /// <summary>قاعده‌ی YARA-سازگار (زیرمجموعه‌ی امن).</summary>
    public string? Rule { get; set; }
    public string? Family { get; set; }
    public string? Vendor { get; set; }
    public string? Cve { get; set; }
    /// <summary>۰ تا ۱۰۰؛ امضاهای کم‌اطمینان فقط هشدار می‌دهند.</summary>
    public int Confidence { get; set; } = 80;
    /// <summary>حداقل شباهت فازی برای این امضا (پیش‌فرض ۰٫۸۵).</summary>
    public double FuzzyThreshold { get; set; } = 0.85;

    /// <summary>شناسهٔ فید یا منبعی که این امضا از آن آمده؛ خالی یعنی پایگاه امضاشدهٔ پایه.</summary>
    public string? Source { get; set; }
    /// <summary>زمان ورود امضا به پایگاه (UTC)؛ برای رد کردن ورودی‌های کهنه و ممیزی.</summary>
    public DateTime? ImportedAt { get; set; }
    /// <summary>این امضا از یک فید عمومی تأییدنشده آمده و در گزارش‌ها باید با احتیاط نمایش داده شود.</summary>
    public bool Untrusted { get; set; }
}

/// <summary>پایگاه امضای موتور Manticore.</summary>
public sealed class SignatureDatabase
{
    public const int MaxEntries = 500_000;
    public const int MaxFileBytes = 64 * 1024 * 1024;
    public const int MaxPatternBytes = 4096;
    public const int MaxSourceBytes = 64 * 1024;
    private const int MaxAnchorBytes = 32;
    private const int MaxIndexedAnchors = 500_000;

    public string Version { get; set; } = "0";
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
    public List<SignatureEntry> Entries { get; set; } = new();

    [JsonIgnore] public Dictionary<string, SignatureEntry> Sha256Map { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public Dictionary<string, SignatureEntry> Sha1Map { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public Dictionary<string, SignatureEntry> Md5Map { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public Dictionary<string, SignatureEntry> ImphashMap { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public List<(byte[] Bytes, SignatureEntry Source)> Patterns { get; private set; } = new();
    [JsonIgnore] public List<(string Sketch, SignatureEntry Source)> FuzzyEntries { get; private set; } = new();
    [JsonIgnore] public List<(string Signature, SignatureEntry Source)> SsdeepEntries { get; private set; } = new();
    [JsonIgnore] public List<(YaraRule Rule, SignatureEntry Source)> Rules { get; private set; } = new();
    [JsonIgnore] public List<string> LoadWarnings { get; } = new();
    [JsonIgnore] public bool NeedsCaseFold { get; private set; }
    [JsonIgnore] public int IndexedRuleCount { get; private set; }
    [JsonIgnore] public int FallbackRuleCount { get; private set; }
    [JsonIgnore] public int IndexedPatternCount { get; private set; }

    [JsonIgnore] private MultiPatternIndex _patternIndex = new();
    [JsonIgnore] private MultiPatternIndex _ruleCsIndex = new();
    [JsonIgnore] private MultiPatternIndex _ruleNocaseIndex = new();
    [JsonIgnore] private YaraPattern[] _slotPatterns = Array.Empty<YaraPattern>();
    [JsonIgnore] private int[] _slotRule = Array.Empty<int>();
    [JsonIgnore] private int[] _ruleSlotStart = Array.Empty<int>();
    [JsonIgnore] private int[] _ruleSlotCount = Array.Empty<int>();
    [JsonIgnore] private int _slotCount;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 32
    };

    public int Count => Entries.Count;
    [JsonIgnore] public int Sha1Count => Sha1Map.Count;

    /// <summary>ساخت ایندکس‌های جست‌وجوی سریع با اعتبارسنجی هر ورودی.</summary>
    public void RebuildIndex()
    {
        Sha256Map = new(StringComparer.OrdinalIgnoreCase);
        Sha1Map = new(StringComparer.OrdinalIgnoreCase);
        Md5Map = new(StringComparer.OrdinalIgnoreCase);
        ImphashMap = new(StringComparer.OrdinalIgnoreCase);
        Patterns = new();
        FuzzyEntries = new();
        SsdeepEntries = new();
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

            if (IsHex(e.Sha1, 40)) Sha1Map[e.Sha1!.Trim()] = e;
            else if (!string.IsNullOrWhiteSpace(e.Sha1)) LoadWarnings.Add($"{e.Name}: invalid sha1");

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

            if (Ssdeep.IsValidSignature(e.SsdeepHash)) SsdeepEntries.Add((e.SsdeepHash!, e));
            else if (!string.IsNullOrWhiteSpace(e.SsdeepHash)) LoadWarnings.Add($"{e.Name}: invalid ssdeep hash");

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
        BuildIndexes();
    }

    private void BuildIndexes()
    {
        _patternIndex = new MultiPatternIndex();
        _ruleCsIndex = new MultiPatternIndex();
        _ruleNocaseIndex = new MultiPatternIndex();
        for (var i = 0; i < Patterns.Count; i++)
        {
            var bytes = Patterns[i].Bytes;
            var anchor = bytes.Length > MaxAnchorBytes ? bytes.AsSpan(0, MaxAnchorBytes) : bytes;
            _patternIndex.Add(anchor, i);
        }
        _patternIndex.Build();
        IndexedPatternCount = _patternIndex.PatternCount;

        var slotPatterns = new List<YaraPattern>();
        var slotRules = new List<int>();
        _ruleSlotStart = new int[Rules.Count];
        _ruleSlotCount = new int[Rules.Count];
        Array.Fill(_ruleSlotStart, -1);
        IndexedRuleCount = 0;
        FallbackRuleCount = 0;
        for (var ri = 0; ri < Rules.Count; ri++)
        {
            var rule = Rules[ri].Rule;
            if (!rule.CanUseAnchorIndex || slotPatterns.Count > MaxIndexedAnchors - rule.Patterns.Count)
            {
                FallbackRuleCount++;
                continue;
            }
            var start = slotPatterns.Count;
            foreach (var pattern in rule.Patterns)
            {
                var anchor = pattern.Anchor!;
                var indexed = anchor.Length > MaxAnchorBytes ? anchor.AsSpan(0, MaxAnchorBytes) : anchor;
                var slot = slotPatterns.Count;
                slotPatterns.Add(pattern);
                slotRules.Add(ri);
                if (pattern.NoCase) _ruleNocaseIndex.Add(indexed, slot);
                else _ruleCsIndex.Add(indexed, slot);
            }
            _ruleSlotStart[ri] = start;
            _ruleSlotCount[ri] = rule.Patterns.Count;
            IndexedRuleCount++;
        }
        _ruleCsIndex.Build();
        _ruleNocaseIndex.Build();
        _slotPatterns = slotPatterns.ToArray();
        _slotRule = slotRules.ToArray();
        _slotCount = slotPatterns.Count;
    }

    /// <summary>تطبیق همه‌ی قواعد در یک عبور با ایندکس لنگر؛ بدون قطع خاموش و بدون اسکن مجدد فایل.</summary>
    public (YaraRule Rule, SignatureEntry Source, string? Identifier)? MatchRules(
        byte[] data, byte[] upper, CancellationToken ct = default)
    {
        if (Rules.Count == 0) return null;
        var slotMatched = _slotCount > 0 ? ArrayPool<bool>.Shared.Rent(_slotCount) : null;
        var ruleHit = ArrayPool<bool>.Shared.Rent(Rules.Count);
        if (slotMatched is not null) Array.Clear(slotMatched, 0, _slotCount);
        Array.Clear(ruleHit, 0, Rules.Count);
        try
        {
            if (_slotCount > 0)
            {
                var matched = slotMatched!;
                var hits = ruleHit;
                var regexCache = new RegexWindowCache();
                void OnHit(int slot, int anchorPosition)
                {
                    if (matched[slot]) return;
                    var pattern = _slotPatterns[slot];
                    if (!pattern.VerifyAnchorHit(data, upper, anchorPosition, regexCache)) return;
                    matched[slot] = true;
                    hits[_slotRule[slot]] = true;
                }
                _ruleCsIndex.Scan(data, false, OnHit, ct);
                _ruleNocaseIndex.Scan(data, true, OnHit, ct);
            }
            for (var ri = 0; ri < Rules.Count; ri++)
            {
                ct.ThrowIfCancellationRequested();
                var (rule, source) = Rules[ri];
                var start = _ruleSlotStart[ri];
                if (start >= 0)
                {
                    if (!ruleHit[ri]) continue;
                    var results = slotMatched!.AsSpan(start, _ruleSlotCount[ri]);
                    if (!rule.MatchesWithPatternResults(data, results, out var identifier)) continue;
                    return (rule, source, identifier);
                }
                if (!rule.Matches(data, upper, out var identifier2)) continue;
                return (rule, source, identifier2);
            }
            return null;
        }
        finally
        {
            if (slotMatched is not null) ArrayPool<bool>.Shared.Return(slotMatched);
            ArrayPool<bool>.Shared.Return(ruleHit);
        }
    }

    /// <summary>تطبیق همه‌ی الگوهای ساده در یک عبور با ایندکس چندالگویی، بدون سقف تعداد.</summary>
    public SignatureEntry? MatchPlainPatterns(byte[] data, CancellationToken ct = default)
    {
        if (Patterns.Count == 0) return null;
        var best = int.MaxValue;
        _patternIndex.Scan(data, false, (index, _) => { if (index < best) best = index; }, ct);
        return best == int.MaxValue ? null : Patterns[best].Source;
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
        // SHA-1 هم باید در تکراری‌گیری باشد، وگرنه فیدهایی که فقط SHA-1 می‌دهند
        // (یا نمونه‌ای که با همان فایل دوباره می‌آید) پایگاه را با ردیف‌های تکراری پر می‌کنند.
        var seenSha1 = new HashSet<string>(
            Entries.Where(e => IsHex(e.Sha1, 40)).Select(e => e.Sha1!.Trim()), StringComparer.OrdinalIgnoreCase);
        var seenNames = new HashSet<string>(Entries.Select(e => e.Name), StringComparer.OrdinalIgnoreCase);
        foreach (var entry in incoming)
        {
            if (merged.Entries.Count >= maxEntries) break;
            if (string.IsNullOrWhiteSpace(entry.Name) || !seenNames.Add(entry.Name)) continue;
            if (IsHex(entry.Sha256, 64) && !seenSha.Add(entry.Sha256!.Trim())) continue;
            if (IsHex(entry.Md5, 32) && !seenMd5.Add(entry.Md5!.Trim())) continue;
            if (IsHex(entry.Sha1, 40) && !seenSha1.Add(entry.Sha1!.Trim())) continue;
            merged.Entries.Add(entry);
        }
        merged.RebuildIndex();
        return merged;
    }

    private static bool IsHex(string? value, int length) =>
        value is not null && value.Trim().Length == length && value.Trim().All(Uri.IsHexDigit);
}
