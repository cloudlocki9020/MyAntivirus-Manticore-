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
}
