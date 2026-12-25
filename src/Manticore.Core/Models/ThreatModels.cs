namespace Manticore.Core.Models;

public enum DetectionType
{
    SignatureHash, SignaturePattern, Heuristic, TestFile,
    SignatureRule, SignatureImphash, SignatureFuzzy, MultiEngine
}
public enum ThreatSeverity { Low, Medium, High, Critical }
public enum ScanMode { Quick, Full, Custom }
public enum ThreatAction { Quarantine, Allow, LogOnly }
public enum FileScanStatus { Completed, Skipped, Failed }

public sealed record ThreatInfo
{
    public required string FilePath { get; init; }
    public required string ThreatName { get; init; }
    public required DetectionType DetectionType { get; init; }
    public ThreatSeverity Severity { get; init; } = ThreatSeverity.High;
    public string Details { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public long FileSize { get; init; }
    /// <summary>شاهد تشخیص: نام قاعده، imphash یا درصد شباهت فازی.</summary>
    public string Evidence { get; init; } = string.Empty;
    /// <summary>موتور یا منبعی که تشخیص را داده است.</summary>
    public string Source { get; init; } = "manticore";
    /// <summary>فهرست موتورهای هم‌نظر در تشخیص چندموتوره.</summary>
    public IReadOnlyList<string> CorroboratingEngines { get; init; } = Array.Empty<string>();
}

public sealed record FileScanResult
{
    public required string FilePath { get; init; }
    public FileScanStatus Status { get; init; } = FileScanStatus.Completed;
    public string? Error { get; init; }
    public bool IsThreat { get; init; }
    public ThreatInfo? Threat { get; init; }
    public long ScanDurationMs { get; init; }
    public long FileSize { get; init; }
}

public sealed record FamilyGroup
{
    /// <summary>نام خانواده: دو جزء اول نام تهدید.</summary>
    public required string Family { get; init; }
    public int Count { get; init; }
    /// <summary>imphashهای هم‌خانواده — پیوند تشخیص فازی/هیوریستیک با ایمپورت یکسان.</summary>
    public IReadOnlyList<string> Imphashes { get; init; } = Array.Empty<string>();
    /// <summary>شواهد هش فازی (ssdeep/fuzzy) هم‌خانواده برای گزارش شباهت.</summary>
    public IReadOnlyList<string> FuzzyMatches { get; init; } = Array.Empty<string>();
    public ThreatSeverity MaxSeverity { get; init; }
}

public sealed class ScanReport
{
    public ScanMode Mode { get; set; }
    public DateTime StartedAt { get; set; } = DateTime.UtcNow;
    public DateTime? FinishedAt { get; set; }
    public long FilesScanned { get; set; }
    public long FilesSkipped { get; set; }
    public long BytesScanned { get; set; }
    public long ThreatsFound { get; set; }
    public List<ThreatInfo> Threats { get; } = new();
    public List<string> Errors { get; } = new();
    public string? Error { get; set; }

    /// <summary>خانواده‌بندی تشخیص‌ها با ادغام imphash برای دید هم‌خانواده‌ها در گزارش.</summary>
    /// <summary>
    /// خانواده‌بندی تشخیص‌ها. بدون LINQ و بدون Split در مسیر داغ: هر تشخیص
    /// (که در گزارش‌های بزرگ هزاران ردیف است) قبلاً یک آرایهٔ Split و یک
    /// iterator GroupBy می‌ساخت.
    /// </summary>
    public IReadOnlyList<FamilyGroup> Families()
    {
        if (Threats.Count == 0) return Array.Empty<FamilyGroup>();
        var groups = new Dictionary<string, FamilyBuilder>(StringComparer.OrdinalIgnoreCase);
        foreach (var threat in Threats)
        {
            var family = FamilyOf(threat.ThreatName);
            if (!groups.TryGetValue(family, out var group))
            {
                group = new FamilyBuilder(family);
                groups.Add(family, group);
            }
            group.Count++;
            if (threat.Severity > group.MaxSeverity) group.MaxSeverity = threat.Severity;
            var imphash = ImphashOf(threat.Evidence);
            if (imphash is not null) group.Imphashes.Add(imphash);
            var fuzzy = FuzzyOf(threat.Evidence);
            if (fuzzy is not null) group.FuzzyMatches.Add(fuzzy);
        }

        var result = new List<FamilyGroup>(groups.Count);
        foreach (var builder in groups.Values)
            result.Add(new FamilyGroup
            {
                Family = builder.Family,
                Count = builder.Count,
                Imphashes = Distinct(builder.Imphashes),
                FuzzyMatches = Distinct(builder.FuzzyMatches),
                MaxSeverity = builder.MaxSeverity
            });
        result.Sort(static (left, right) =>
        {
            var byCount = right.Count.CompareTo(left.Count);
            return byCount != 0
                ? byCount
                : StringComparer.OrdinalIgnoreCase.Compare(left.Family, right.Family);
        });
        return result;
    }

    private sealed class FamilyBuilder
    {
        public FamilyBuilder(string family) => Family = family;
        public string Family { get; }
        public int Count;
        public ThreatSeverity MaxSeverity;
        public List<string> Imphashes { get; } = new();
        public List<string> FuzzyMatches { get; } = new();
    }

    private static IReadOnlyList<string> Distinct(List<string> values)
    {
        if (values.Count == 0) return Array.Empty<string>();
        if (values.Count == 1) return new[] { values[0] };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var unique = new List<string>(values.Count);
        foreach (var value in values)
            if (seen.Add(value)) unique.Add(value);
        return unique;
    }

    /// <summary>دو جزء اول نام تهدید، بدون Split و LINQ.</summary>
    private static string FamilyOf(string threatName)
    {
        if (string.IsNullOrEmpty(threatName)) return string.Empty;
        var i = 0;
        while (i < threatName.Length && threatName[i] == '.') i++;
        var first = i;
        while (i < threatName.Length && threatName[i] != '.') i++;
        if (i == first) return string.Empty;
        var stop = i;
        while (stop < threatName.Length && threatName[stop] == '.') stop++;
        if (stop < threatName.Length)
        {
            var second = stop;
            while (stop < threatName.Length && threatName[stop] != '.') stop++;
            if (stop > second) return threatName[first..stop];
        }
        return threatName[first..i];
    }

    private static string? ImphashOf(string evidence)
    {
        if (!evidence.StartsWith("imphash ", StringComparison.OrdinalIgnoreCase)) return null;
        var rest = evidence["imphash ".Length..].Trim();
        var end = rest.IndexOfAny(new[] { ' ', '|' });
        return end >= 0 ? rest[..end] : rest;
    }

    private static string? FuzzyOf(string evidence)
    {
        foreach (var part in evidence.Split('|', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (part.StartsWith("fuzzy similarity ", StringComparison.OrdinalIgnoreCase)
                || part.StartsWith("ssdeep similarity ", StringComparison.OrdinalIgnoreCase))
                return part;
        }
        return null;
    }
}
