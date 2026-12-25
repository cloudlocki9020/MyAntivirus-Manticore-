using Manticore.Core.Models;

namespace Manticore.Core.ThreatManagement;

public enum SystemMetricKind
{
    CpuPercent,
    MemoryPercent,
    DiskWriteBytesPerSecond,
    NetworkOutBytesPerSecond,
    NetworkInBytesPerSecond,
    ProcessCount,
    ThreadCount,
    FileWritesPerMinute,
    FileRenamesPerMinute,
    FailedLogonsPerMinute,
    ListenerCount
}

public enum BehavioralEventType
{
    FileWrite,
    FileRename,
    FileDelete,
    ProcessStart,
    NetworkConnect,
    DnsQuery,
    RegistryChange,
    ServiceInstall,
    AutorunChange,
    PrivilegeEscalation,
    CredentialAccess,
    DefenseEvasion,
    ScriptExecution
}

public enum ThreatResponseAction
{
    None,
    Alert,
    QuarantineFile,
    BlockProcess,
    BlockNetworkAddress,
    IsolateHost,
    RemediatePosture
}

public enum IncidentStatus
{
    Open,
    Contained,
    Resolved,
    FalsePositive
}

public sealed record SystemMetricSnapshot
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyDictionary<SystemMetricKind, double> Metrics { get; init; } =
        new Dictionary<SystemMetricKind, double>();
}

public sealed record BehavioralEvent
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public required BehavioralEventType Type { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string ProcessPath { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public string ParentProcessName { get; init; } = string.Empty;
    public string CommandLine { get; init; } = string.Empty;
    public string FilePath { get; init; } = string.Empty;
    public string RemoteHost { get; init; } = string.Empty;
    public int RemotePort { get; init; }
    public string Protocol { get; init; } = string.Empty;
    public long Bytes { get; init; }
    public double Entropy { get; init; }
    public bool IsSigned { get; init; } = true;
    public string UserName { get; init; } = string.Empty;
}

public sealed record AnomalyFinding
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public required string Code { get; init; }
    public required string Title { get; init; }
    public ThreatSeverity Severity { get; init; } = ThreatSeverity.Medium;
    public double Score { get; init; }
    public string MitreTechnique { get; init; } = string.Empty;
    public string Evidence { get; init; } = string.Empty;
    public string ProcessName { get; init; } = string.Empty;
    public string ProcessPath { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public string FilePath { get; init; } = string.Empty;
    public string RemoteHost { get; init; } = string.Empty;
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public ThreatResponseAction RecommendedAction { get; init; } = ThreatResponseAction.Alert;
    public bool IsZeroDayHeuristic { get; init; }
}

public sealed record IncidentTimelineEntry
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public required string Description { get; init; }
    public ThreatSeverity Severity { get; init; }
    public string Source { get; init; } = string.Empty;
}

public sealed class ThreatIncident
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string Title { get; set; } = string.Empty;
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.Medium;
    public IncidentStatus Status { get; set; } = IncidentStatus.Open;
    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ClosedAt { get; set; }
    public string PrimaryAsset { get; set; } = string.Empty;
    public string PrimaryProcess { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public double RiskScore { get; set; }
    public ThreatResponseAction RecommendedAction { get; set; } = ThreatResponseAction.Alert;
    public SortedSet<string> MitreTechniques { get; } = new(StringComparer.Ordinal);
    public List<AnomalyFinding> Findings { get; } = new();
    public List<IncidentTimelineEntry> Timeline { get; } = new();
    public string Summary { get; set; } = string.Empty;
}

public sealed record ThreatResponseRequest(
    ThreatResponseAction Action,
    string Target,
    ThreatSeverity Severity,
    string IncidentId,
    string Reason,
    int ProcessId = 0);

public sealed record ThreatManagerSummary(
    int OpenIncidents,
    int CriticalIncidents,
    double RiskScore,
    string RiskLevel,
    IReadOnlyList<ThreatIncident> RecentIncidents);
