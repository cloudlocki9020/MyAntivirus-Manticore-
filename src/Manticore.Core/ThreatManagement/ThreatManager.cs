using Manticore.Core.Models;

namespace Manticore.Core.ThreatManagement;

/// <summary>
/// Central threat-management layer: ingests scanner verdicts, behavioural
/// anomalies and telemetry, correlates related signals into incidents,
/// preserves an evidence timeline, scores risk and emits response requests.
/// </summary>
public sealed class ThreatManager
{
    private static readonly TimeSpan CorrelationWindow = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan DuplicateWindow = TimeSpan.FromSeconds(30);

    private readonly object _gate = new();
    private readonly List<ThreatIncident> _incidents = new();
    // ایندکس شناسه: GetIncident/SetStatus/FindOpenIncidentLocked قبلاً FirstOrDefault
    // خطی روی فهرست (تا ۱۰۰۰ پرونده) بودند.
    private readonly Dictionary<string, ThreatIncident> _incidentsById = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _activeByAsset = new(StringComparer.OrdinalIgnoreCase);
    private readonly BehavioralAnomalyEngine _engine;
    private readonly List<ThreatResponseRequest> _responses = new();

    public BehavioralAnomalyEngine AnomalyEngine => _engine;
    public event Action<ThreatResponseRequest>? ResponseRequested;

    public ThreatManager(BehavioralAnomalyEngine? anomalyEngine = null)
    {
        _engine = anomalyEngine ?? new BehavioralAnomalyEngine();
    }

    public IReadOnlyList<ThreatResponseRequest> ResponseHistory
    {
        get { lock (_gate) return _responses.ToList(); }
    }

    public IReadOnlyList<AnomalyFinding> Ingest(SystemMetricSnapshot snapshot)
    {
        var findings = _engine.ObserveSnapshot(snapshot);
        foreach (var finding in findings) Report(finding);
        return findings;
    }

    public IReadOnlyList<AnomalyFinding> Ingest(BehavioralEvent evt)
    {
        var findings = _engine.Record(evt);
        foreach (var finding in findings) Report(finding);
        return findings;
    }

    public ThreatIncident Report(ThreatInfo threat)
    {
        var finding = new AnomalyFinding
        {
            Code = $"Detection.{threat.ThreatName}",
            Title = $"{threat.ThreatName} detected in {Path.GetFileName(threat.FilePath)}",
            Severity = threat.Severity,
            Score = SeverityScore(threat.Severity),
            MitreTechnique = TechniqueForDetection(threat.ThreatName),
            Evidence = string.IsNullOrWhiteSpace(threat.Evidence) ? threat.Details : threat.Evidence,
            ProcessName = string.Empty,
            FilePath = threat.FilePath,
            RecommendedAction = threat.Severity >= ThreatSeverity.High
                ? ThreatResponseAction.QuarantineFile
                : ThreatResponseAction.Alert,
            Timestamp = DateTimeOffset.UtcNow,
        };
        return Report(finding);
    }

    public ThreatIncident Report(AnomalyFinding finding)
    {
        ThreatIncident? incident = null;
        ThreatResponseRequest? response = null;

        lock (_gate)
        {
            var asset = AssetKey(finding);
            incident = FindOpenIncidentLocked(asset, finding.Timestamp);
            if (incident is null)
            {
                incident = new ThreatIncident
                {
                    Title = finding.Title,
                    Severity = finding.Severity,
                    PrimaryAsset = asset,
                    PrimaryProcess = finding.ProcessName,
                    ProcessId = finding.ProcessId,
                    RiskScore = SeverityScore(finding.Severity),
                    RecommendedAction = finding.RecommendedAction,
                    Summary = finding.Title,
                    CreatedAt = finding.Timestamp,
                    UpdatedAt = finding.Timestamp,
                };
                incident.Timeline.Add(new IncidentTimelineEntry
                {
                    Timestamp = finding.Timestamp,
                    Description = $"Opened: {finding.Title}",
                    Severity = finding.Severity,
                    Source = "manticore-analysis"
                });
                _incidents.Add(incident);
                _incidentsById[incident.Id] = incident;
                // سقف پرونده‌ها: بدون آن هر تشخیص تازه (هر فرآیند/فایل تازه) یک پروندهٔ
                // کامل با تایم‌لاین به فهرست اضافه می‌کرد و حافظه در طول روز بالا می‌رفت.
                if (_incidents.Count > 1000)
                {
                    // بدون LINQ: فهرست کهنه‌ها یک بار پیمایش و مرتب می‌شود.
                    var oldest = new List<ThreatIncident>(_incidents.Count);
                    foreach (var incidentItem in _incidents)
                        if (incidentItem.Status != IncidentStatus.Open) oldest.Add(incidentItem);
                    oldest.Sort(static (left, right) => left.UpdatedAt.CompareTo(right.UpdatedAt));
                    var removeCount = Math.Min(200, oldest.Count);
                    for (var i = 0; i < removeCount; i++)
                    {
                        var stale = oldest[i];
                        _incidents.Remove(stale);
                        _incidentsById.Remove(stale.Id);
                        _activeByAsset.Remove(stale.PrimaryAsset);
                    }
                }
                _activeByAsset[asset] = incident.Id;
            }
            else
            {
                // بدون LINQ: این بررسی برای هر سیگنال تازه روی پروندهٔ باز اجرا می‌شود.
                var duplicate = false;
                for (var i = 0; i < incident.Findings.Count; i++)
                {
                    var existingFinding = incident.Findings[i];
                    if (!string.Equals(existingFinding.Code, finding.Code, StringComparison.OrdinalIgnoreCase)) continue;
                    if (finding.Timestamp < existingFinding.Timestamp) continue;
                    if (finding.Timestamp - existingFinding.Timestamp > DuplicateWindow) continue;
                    duplicate = true;
                    break;
                }
                if (duplicate) return incident;
                incident.UpdatedAt = finding.Timestamp;
                incident.Timeline.Add(new IncidentTimelineEntry
                {
                    Timestamp = finding.Timestamp,
                    Description = $"Correlated: {finding.Title}",
                    Severity = finding.Severity,
                    Source = "manticore-analysis"
                });
            }

            var previousAction = incident.RecommendedAction;
            incident.Findings.Add(finding);
            if (finding.Severity > incident.Severity) incident.Severity = finding.Severity;
            if (!string.IsNullOrWhiteSpace(finding.MitreTechnique)) incident.MitreTechniques.Add(finding.MitreTechnique);
            if (finding.RecommendedAction > incident.RecommendedAction) incident.RecommendedAction = finding.RecommendedAction;
            if (incident.PrimaryProcess.Length == 0 && finding.ProcessName.Length > 0)
            {
                incident.PrimaryProcess = finding.ProcessName;
                incident.ProcessId = finding.ProcessId;
            }

            ApplyKillChainEscalation(incident);
            incident.RiskScore = ComputeRisk(incident);
            incident.Title = BuildTitle(incident);
            incident.Summary = BuildSummary(incident);

            if (incident.RecommendedAction != ThreatResponseAction.None &&
                (incident.Findings.Count == 1 || incident.RecommendedAction > previousAction || finding.Severity >= ThreatSeverity.High))
            {
                var target = TargetFor(incident, finding);
                response = new ThreatResponseRequest(
                    incident.RecommendedAction,
                    target,
                    incident.Severity,
                    incident.Id,
                    incident.Summary,
                    incident.ProcessId);
                _responses.Add(response);
                if (_responses.Count > 500) _responses.RemoveRange(0, _responses.Count - 500);
            }
        }

        if (response is not null)
        {
            try { ResponseRequested?.Invoke(response); }
            catch (Exception ex) { Manticore.Core.Diagnostics.AppLog.Swallow("ThreatManager.ResponseRequested", ex); }
        }
        return incident;
    }

    public bool SetStatus(string incidentId, IncidentStatus status)
    {
        lock (_gate)
        {
            if (!_incidentsById.TryGetValue(incidentId, out var incident)) return false;
            incident.Status = status;
            incident.UpdatedAt = DateTimeOffset.UtcNow;
            if (status is IncidentStatus.Resolved or IncidentStatus.FalsePositive)
            {
                incident.ClosedAt = DateTimeOffset.UtcNow;
                if (_activeByAsset.TryGetValue(incident.PrimaryAsset, out var mapped) && mapped == incident.Id)
                    _activeByAsset.Remove(incident.PrimaryAsset);
            }
            incident.Timeline.Add(new IncidentTimelineEntry
            {
                Timestamp = DateTimeOffset.UtcNow,
                Description = $"Status changed to {status}",
                Severity = ThreatSeverity.Low,
                Source = "analyst"
            });
            return true;
        }
    }

    public IReadOnlyList<ThreatIncident> GetIncidents(IncidentStatus? status = null, int limit = 100)
    {
        lock (_gate)
        {
            var max = Math.Max(1, limit);
            var result = new List<ThreatIncident>();
            if (status is { } wanted)
            {
                foreach (var i in _incidents)
                    if (i.Status == wanted) result.Add(i);
            }
            else
            {
                result.AddRange(_incidents);
            }
            result.Sort(static (a, b) => b.UpdatedAt.CompareTo(a.UpdatedAt));
            if (result.Count > max) result.RemoveRange(max, result.Count - max);
            return result;
        }
    }

    public ThreatIncident? GetIncident(string id)
    {
        lock (_gate) return _incidentsById.TryGetValue(id, out var incident) ? incident : null;
    }

    public ThreatManagerSummary Summary()
    {
        lock (_gate)
        {
            // یک پیمایش: قبلاً Where+ToList و سپس دو Count جدا و OrderBy روی همان فهرست.
            var open = new List<ThreatIncident>();
            var critical = 0;
            foreach (var i in _incidents)
            {
                if (i.Status is not (IncidentStatus.Open or IncidentStatus.Contained)) continue;
                open.Add(i);
                if (i.Severity == ThreatSeverity.Critical) critical++;
            }
            var risk = ComputeOverallRisk(open);
            var level = risk >= 70 ? "Critical" : risk >= 40 ? "High" : risk >= 20 ? "Moderate" : "Low";
            return new ThreatManagerSummary(
                open.Count,
                critical,
                risk,
                level,
                TopIncidents(open, 10));
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _incidents.Clear();
            _incidentsById.Clear();
            _activeByAsset.Clear();
            _responses.Clear();
            _engine.Reset();
        }
    }

    private ThreatIncident? FindOpenIncidentLocked(string asset, DateTimeOffset timestamp)
    {
        if (_activeByAsset.TryGetValue(asset, out var id))
        {
            _incidentsById.TryGetValue(id, out var mapped);
            if (mapped is not null && mapped.Status is IncidentStatus.Open or IncidentStatus.Contained
                && timestamp - mapped.UpdatedAt <= CorrelationWindow)
                return mapped;
            _activeByAsset.Remove(asset);
        }

        // Correlate by process identity across assets only when a strong process key exists.
        if (asset.Contains("proc:", StringComparison.OrdinalIgnoreCase))
        {
            for (var i = 0; i < _incidents.Count; i++)
            {
                var candidate = _incidents[i];
                if (candidate.Status is not (IncidentStatus.Open or IncidentStatus.Contained)) continue;
                if (!string.Equals(candidate.PrimaryAsset, asset, StringComparison.OrdinalIgnoreCase)) continue;
                if (timestamp - candidate.UpdatedAt > CorrelationWindow) continue;
                return candidate;
            }
        }
        return null;
    }

    /// <summary>پرریسک‌ترین پرونده‌ها بدون LINQ (این متد هر ۵ ثانیه از UI صدا زده می‌شود).</summary>
    private static List<ThreatIncident> TopIncidents(List<ThreatIncident> open, int limit)
    {
        var sorted = new List<ThreatIncident>(open);
        sorted.Sort(static (left, right) =>
        {
            var byRisk = right.RiskScore.CompareTo(left.RiskScore);
            return byRisk != 0 ? byRisk : right.UpdatedAt.CompareTo(left.UpdatedAt);
        });
        if (sorted.Count > limit) sorted.RemoveRange(limit, sorted.Count - limit);
        return sorted;
    }

    private static void ApplyKillChainEscalation(ThreatIncident incident)
    {
        // یک پیمایش روی مجموعهٔ تکنیک‌ها به‌جای شش پیمایش LINQ جدا + آرایهٔ bool
        // تازه؛ این تابع روی هر رکورد تازه (هر سیگنال) اجرا می‌شود.
        var hasExecution = false;
        var hasEvasion = false;
        var hasCredential = false;
        var hasImpact = false;
        var hasPersistence = false;
        var hasC2 = false;
        foreach (var t in incident.MitreTechniques)
        {
            if (t.StartsWith("T1059", StringComparison.Ordinal) || t.StartsWith("T1204", StringComparison.Ordinal)) hasExecution = true;
            else if (t.StartsWith("T1562", StringComparison.Ordinal) || t.StartsWith("T1490", StringComparison.Ordinal)) hasEvasion = true;
            else if (t.StartsWith("T1003", StringComparison.Ordinal)) hasCredential = true;
            else if (t.StartsWith("T1486", StringComparison.Ordinal) || t.StartsWith("T1485", StringComparison.Ordinal)) hasImpact = true;
            else if (t.StartsWith("T154", StringComparison.Ordinal) || t.StartsWith("T1053", StringComparison.Ordinal)) hasPersistence = true;
            else if (t.StartsWith("T107", StringComparison.Ordinal) || t.StartsWith("T1048", StringComparison.Ordinal)) hasC2 = true;
        }

        var chainSignals = (hasExecution ? 1 : 0) + (hasEvasion ? 1 : 0) + (hasCredential ? 1 : 0)
            + (hasImpact ? 1 : 0) + (hasPersistence ? 1 : 0) + (hasC2 ? 1 : 0);
        if (incident.Findings.Any(f => f.IsZeroDayHeuristic) && chainSignals >= 2)
        {
            incident.Severity = ThreatSeverity.Critical;
            incident.RecommendedAction = ThreatResponseAction.IsolateHost;
            if (!HasZeroDayChainFinding(incident))
            {
                incident.Findings.Add(new AnomalyFinding
                {
                    Code = "Chain.SuspectedZeroDay",
                    Title = "Unsigned process shows multi-stage behavioural kill chain (suspected zero-day)",
                    Severity = ThreatSeverity.Critical,
                    Score = 0.97,
                    MitreTechnique = "T1203",
                    Evidence = string.Join(", ", incident.MitreTechniques),
                    ProcessName = incident.PrimaryProcess,
                    ProcessId = incident.ProcessId,
                    IsZeroDayHeuristic = true,
                    RecommendedAction = ThreatResponseAction.IsolateHost,
                    Timestamp = incident.UpdatedAt,
                });
                incident.MitreTechniques.Add("T1203");
            }
        }
        else if ((hasImpact && (hasEvasion || hasExecution || hasC2)) || (hasEvasion && hasCredential) || (hasPersistence && hasCredential))
        {
            incident.Severity = ThreatSeverity.Critical;
            incident.RecommendedAction = incident.RecommendedAction < ThreatResponseAction.BlockProcess
                ? ThreatResponseAction.BlockProcess
                : incident.RecommendedAction;
        }
    }

    private static double ComputeRisk(ThreatIncident incident)
    {
        // یک پیمایش روی یافته‌ها (Max + Count + Any در سه پیمایش LINQ جدا بود).
        double score = 0;
        var highOrAbove = 0;
        var zeroDayChain = false;
        foreach (var f in incident.Findings)
        {
            var value = SeverityScore(f.Severity) * 0.75 + Math.Clamp(f.Score, 0, 1) * 25;
            if (value > score) score = value;
            if (f.Severity >= ThreatSeverity.High) highOrAbove++;
            if (f.IsZeroDayHeuristic && f.Code == "Chain.SuspectedZeroDay") zeroDayChain = true;
        }
        score += Math.Min(15, Math.Max(0, incident.MitreTechniques.Count - 1) * 4);
        if (highOrAbove >= 3) score += 5;
        if (zeroDayChain) score = Math.Max(score, 92);
        if (incident.Severity == ThreatSeverity.Critical) score = Math.Max(score, 70);
        return Math.Round(Math.Clamp(score, 0, 100), 1);
    }

    private static double ComputeOverallRisk(List<ThreatIncident> open)
    {
        if (open.Count == 0) return 0;
        var worst = open.Max(i => i.RiskScore);
        var extra = Math.Min(20, (open.Count - 1) * 3.0);
        var hasCritical = false;
        for (var i = 0; i < open.Count; i++)
            if (open[i].Severity == ThreatSeverity.Critical) { hasCritical = true; break; }
        var criticalBoost = hasCritical && open.Count > 1 ? 5 : 0;
        return Math.Round(Math.Clamp(worst + extra + criticalBoost, 0, 100), 1);
    }

    private static string AssetKey(AnomalyFinding finding)
    {
        if (finding.ProcessId > 0 || finding.ProcessName.Length > 0)
            return $"proc:{finding.ProcessName}:{finding.ProcessId}";
        if (!string.IsNullOrWhiteSpace(finding.FilePath)) return $"file:{finding.FilePath}";
        if (!string.IsNullOrWhiteSpace(finding.RemoteHost)) return $"net:{finding.RemoteHost}";
        return "system";
    }

    private static string TargetFor(ThreatIncident incident, AnomalyFinding finding)
    {
        return incident.RecommendedAction switch
        {
            ThreatResponseAction.QuarantineFile => finding.FilePath.Length > 0 ? finding.FilePath : incident.PrimaryAsset,
            ThreatResponseAction.BlockProcess => finding.ProcessPath.Length > 0
                ? finding.ProcessPath
                : finding.ProcessName.Length > 0 ? finding.ProcessName : incident.PrimaryProcess,
            ThreatResponseAction.BlockNetworkAddress => finding.RemoteHost.Length > 0 ? finding.RemoteHost : incident.PrimaryAsset,
            _ => incident.PrimaryAsset,
        };
    }

    private static bool HasZeroDayChainFinding(ThreatIncident incident)
    {
        foreach (var f in incident.Findings)
            if (f.Code == "Chain.SuspectedZeroDay") return true;
        return false;
    }

    private static string BuildTitle(ThreatIncident incident)
    {
        // یک پیمایش برای هر دو نشانهٔ عنوان (قبلاً دو Any جدا).
        var hasRansomware = false;
        foreach (var f in incident.Findings)
        {
            if (f.Code == "Chain.SuspectedZeroDay")
                return $"Suspected zero-day behavioural chain — {incident.PrimaryProcess}";
            if (f.Code.Contains("Ransomware", StringComparison.OrdinalIgnoreCase)) hasRansomware = true;
        }
        if (hasRansomware)
            return $"Ransomware activity — {incident.PrimaryProcess}";
        return incident.Findings.Count > 1
            ? $"{incident.Findings[0].Title} (+{incident.Findings.Count - 1} correlated signals)"
            : incident.Findings.Count == 0 ? incident.PrimaryAsset : incident.Findings[0].Title;
    }

    private static string BuildSummary(ThreatIncident incident)
    {
        var techniques = incident.MitreTechniques.Count > 0 ? string.Join(", ", incident.MitreTechniques) : "none";
        return $"{incident.Findings.Count} signal(s), severity {incident.Severity}, risk {incident.RiskScore:0.0}/100, MITRE {techniques}, action {incident.RecommendedAction}.";
    }

    private static double SeverityScore(ThreatSeverity severity) => severity switch
    {
        ThreatSeverity.Critical => 85,
        ThreatSeverity.High => 60,
        ThreatSeverity.Medium => 35,
        _ => 15,
    };

    private static string TechniqueForDetection(string threatName)
    {
        var name = threatName.ToLowerInvariant();
        if (name.Contains("ransom") || name.Contains("canary")) return "T1486";
        if (name.Contains("script") || name.Contains("powershell")) return "T1059";
        if (name.Contains("keylog") || name.Contains("credential")) return "T1056";
        if (name.Contains("backdoor") || name.Contains("trojan")) return "T1547";
        if (name.Contains("worm")) return "T1210";
        if (name.Contains("miner")) return "T1496";
        return "T1204";
    }
}
