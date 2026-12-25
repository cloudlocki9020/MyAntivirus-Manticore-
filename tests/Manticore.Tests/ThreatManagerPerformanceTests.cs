using System.Diagnostics;
using Manticore.Core.Models;
using Manticore.Core.ThreatManagement;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های ThreatManager: ایندکس شناسهٔ پرونده‌ها، پیمایش واحد در
/// امتیازدهی/زنجیرهٔ حمله/خلاصه، و فهرست بدون LINQ در GetIncidents.
/// </summary>
public class ThreatManagerPerformanceTests
{
    private readonly ITestOutputHelper _output;
    public ThreatManagerPerformanceTests(ITestOutputHelper output) => _output = output;

    private static AnomalyFinding Finding(string code, string process, int pid, ThreatSeverity severity = ThreatSeverity.High,
        string technique = "T1059", string file = "", bool zeroDay = false) => new()
    {
        Code = code,
        Title = $"finding {code}",
        Severity = severity,
        Score = 0.8,
        MitreTechnique = technique,
        Evidence = "evidence",
        ProcessName = process,
        ProcessId = pid,
        FilePath = file,
        IsZeroDayHeuristic = zeroDay,
        RecommendedAction = ThreatResponseAction.Alert,
        Timestamp = DateTimeOffset.UtcNow,
    };

    [Fact]
    public void Report_ManyDistinctProcesses_IsFastAndKeepsIncidentCountBounded()
    {
        var manager = new ThreatManager();
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 3000; i++)
            manager.Report(Finding($"Behavior.Test{i % 7}", $"proc{i}", i + 1, file: $"C:/f{i}.exe"));
        sw.Stop();
        _output.WriteLine($"3000 reports: {sw.ElapsedMilliseconds} ms, incidents={manager.GetIncidents(limit: 5000).Count}");
        Assert.True(sw.ElapsedMilliseconds < 20000, $"took {sw.ElapsedMilliseconds} ms");
        // همهٔ پرونده‌ها باز هستند، پس سقف فقط پرونده‌های بسته را دور می‌کند؛
        // اما ۳۰۰۰ گزارش باید بدون خطا و سریع ثبت شوند.
        Assert.Equal(3000, manager.GetIncidents(limit: 5000).Count);
        // پرونده‌های بسته‌شده در سقف پاک می‌شوند.
        var closed = manager.GetIncidents(IncidentStatus.Open, limit: 300);
        foreach (var incident in closed) manager.SetStatus(incident.Id, IncidentStatus.Resolved);
        for (var i = 0; i < 50; i++) manager.Report(Finding("Behavior.Late", $"late{i}", 900_000 + i));
        Assert.True(manager.GetIncidents(limit: 5000).Count < 3000,
            "closed incidents should be pruned once the incident cap is exceeded");
    }

    [Fact]
    public void Report_SameProcess_IsCorrelatedAndLookupByIdIsFast()
    {
        var manager = new ThreatManager();
        var first = manager.Report(Finding("Behavior.A", "evil.exe", 42));
        var second = manager.Report(Finding("Behavior.B", "evil.exe", 42, technique: "T1486"));
        Assert.Equal(first.Id, second.Id);
        Assert.True(manager.GetIncident(first.Id) is not null);
        Assert.True(manager.SetStatus(first.Id, IncidentStatus.Resolved));
        Assert.False(manager.SetStatus("does-not-exist", IncidentStatus.Resolved));
        var third = manager.Report(Finding("Behavior.C", "evil.exe", 42));
        Assert.NotEqual(first.Id, third.Id);
    }

    [Fact]
    public void KillChainEscalation_ZeroDayChain_ReachesCriticalAndIsolate()
    {
        var manager = new ThreatManager();
        manager.Report(Finding("Behavior.Exec", "dropper.exe", 99, technique: "T1059", zeroDay: true));
        var incident = manager.Report(Finding("Behavior.Impact", "dropper.exe", 99, technique: "T1486", zeroDay: true));
        Assert.Equal(ThreatSeverity.Critical, incident.Severity);
        Assert.Equal(ThreatResponseAction.IsolateHost, incident.RecommendedAction);
        Assert.Contains(incident.Findings, f => f.Code == "Chain.SuspectedZeroDay");
        Assert.Contains("T1203", incident.MitreTechniques);
        Assert.True(incident.RiskScore >= 92, $"risk={incident.RiskScore}");
    }

    [Fact]
    public void Summary_CountsOpenAndCriticalOnly()
    {
        var manager = new ThreatManager();
        var a = manager.Report(Finding("Behavior.A", "a.exe", 1, ThreatSeverity.Critical));
        var b = manager.Report(Finding("Behavior.B", "b.exe", 2, ThreatSeverity.Medium));
        var summary = manager.Summary();
        Assert.Equal(2, summary.OpenIncidents);
        Assert.Equal(1, summary.CriticalIncidents);
        Assert.True(summary.RiskScore > 0);
        manager.SetStatus(a.Id, IncidentStatus.Resolved);
        var after = manager.Summary();
        Assert.Equal(1, after.OpenIncidents);
        Assert.Equal(0, after.CriticalIncidents);
        Assert.NotEqual(b.Id, a.Id);
    }

    [Fact]
    public void GetIncidents_FiltersByStatusAndOrdersByUpdatedAt()
    {
        var manager = new ThreatManager();
        var first = manager.Report(Finding("Behavior.A", "x.exe", 10));
        var second = manager.Report(Finding("Behavior.B", "y.exe", 20));
        manager.SetStatus(first.Id, IncidentStatus.Resolved);
        var open = manager.GetIncidents(IncidentStatus.Open);
        Assert.Single(open);
        Assert.Equal(second.Id, open[0].Id);
        var all = manager.GetIncidents();
        Assert.Equal(2, all.Count);
        Assert.True(all[0].UpdatedAt >= all[1].UpdatedAt);
    }
}
