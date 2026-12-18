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
    public IReadOnlyList<FamilyGroup> Families()
    {
        if (Threats.Count == 0) return Array.Empty<FamilyGroup>();
        return Threats
            .GroupBy(t => FamilyOf(t.ThreatName), StringComparer.OrdinalIgnoreCase)
            .Select(g => (FamilyGroup)new FamilyGroup
            {
                Family = g.Key,
                Count = g.Count(),
                Imphashes = g.Select(t => ImphashOf(t.Evidence))
                    .Where(h => h is not null)
                    .Cast<string>()
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList(),
                FuzzyMatches = g.Select(t => FuzzyOf(t.Evidence))
                    .Where(h => h is not null)
                    .Cast<string>()
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList(),
                MaxSeverity = g.Max(t => t.Severity)
            })
            .OrderByDescending(f => f.Count)
            .ThenBy(f => f.Family, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string FamilyOf(string threatName) =>
        string.Join('.', threatName.Split('.', StringSplitOptions.RemoveEmptyEntries).Take(2));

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
