using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Xunit;

namespace Manticore.Tests;

public class SelfTestAndFamilyTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-selftest-tests", Guid.NewGuid().ToString("N"));
    public SelfTestAndFamilyTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    [Fact]
    public void PenetrationSelfTest_AllChecksPassOnHealthyEngine()
    {
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = Manticore.Core.Detection.PenetrationSelfTest.Run(engine, _dir);
        Assert.True(report.AllPassed, string.Join("; ", report.Checks.Select(c => $"{c.Name}: {c.Detail}")));
        Assert.Equal(3, report.Checks.Count);
    }

    [Fact]
    public void Families_GroupsThreatsAndMergesImphashEvidence()
    {
        var report = new ScanReport();
        report.Threats.Add(new ThreatInfo
        {
            FilePath = "/a", ThreatName = "Trojan.Ransom.Locky", DetectionType = DetectionType.SignatureHash,
            Evidence = "imphash 0a1b2c3d4e5f60718a9bacbdcedfe012"
        });
        report.Threats.Add(new ThreatInfo
        {
            FilePath = "/b", ThreatName = "Trojan.Ransom.Gootkit", DetectionType = DetectionType.SignatureFuzzy,
            Evidence = "imphash 0a1b2c3d4e5f60718a9bacbdcedfe012"
        });
        report.Threats.Add(new ThreatInfo
        {
            FilePath = "/c", ThreatName = "Exploit.PDF.ActiveContent", DetectionType = DetectionType.Heuristic,
            Severity = ThreatSeverity.Critical
        });

        var families = report.Families();
        Assert.Equal(2, families.Count);
        var trojan = Assert.Single(families, f => f.Family == "Trojan.Ransom");
        Assert.Equal(2, trojan.Count);
        Assert.Equal(ThreatSeverity.High, trojan.MaxSeverity);
        var imphash = Assert.Single(trojan.Imphashes);
        Assert.Equal("0a1b2c3d4e5f60718a9bacbdcedfe012", imphash);
        var exploit = Assert.Single(families, f => f.Family == "Exploit.PDF");
        Assert.Equal(ThreatSeverity.Critical, exploit.MaxSeverity);
        Assert.Empty(exploit.Imphashes);
    }

    [Fact]
    public void Families_EmptyReport_ReturnsEmpty()
    {
        Assert.Empty(new ScanReport().Families());
    }
}
