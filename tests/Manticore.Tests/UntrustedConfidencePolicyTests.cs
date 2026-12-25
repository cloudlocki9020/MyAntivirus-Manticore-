using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// سیاست اطمینان: امضای فید عمومی (<c>Untrusted</c>) یا امضای کم‌اطمینان
/// (<c>Confidence &lt; 50</c>) نباید با شدت کامل گزارش شود و باید در متن
/// جزئیات صریح «با احتیاط» علامت بخورد. امضای پایگاه امضاشده و EICAR دست‌نخورده می‌مانند.
/// </summary>
public class UntrustedConfidencePolicyTests
{
    private static ManticoreEngine EngineWith(params SignatureEntry[] entries)
    {
        var db = new SignatureDatabase { Version = "test", Entries = new List<SignatureEntry>(entries) };
        return new ManticoreEngine(db);
    }

    private static string WriteSample(string name, string content)
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-untrusted", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, name);
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes(content));
        return path;
    }

    private static SignatureEntry RuleEntry(string name, string needle, string severity,
        bool untrusted = false, int confidence = 90) => new()
    {
        Name = name,
        Rule = $"rule {name} {{ meta: family = \"Test\" strings: $a = \"{needle}\" ascii condition: all of them }}",
        Severity = severity,
        Confidence = confidence,
        Untrusted = untrusted,
        Vendor = "test"
    };

    [Fact]
    public void TrustedHighConfidenceSignature_KeepsSeverity()
    {
        var path = WriteSample("trusted.bin", "needle-trusted-payload");
        try
        {
            var engine = EngineWith(RuleEntry("Test.Trusted", "needle-trusted-payload", "High"));
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal(ThreatSeverity.High, result.Threat!.Severity);
            Assert.DoesNotContain("Caution", result.Threat.Details);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public void UntrustedFeedSignature_IsDowngradedOneStep_AndFlaggedInDetails()
    {
        var path = WriteSample("untrusted.bin", "needle-untrusted-payload");
        try
        {
            var engine = EngineWith(RuleEntry("Test.Untrusted", "needle-untrusted-payload", "High",
                untrusted: true, confidence: 95));
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal(ThreatSeverity.Medium, result.Threat!.Severity);
            Assert.Contains("Caution", result.Threat.Details);
            Assert.Contains("unverified", result.Threat.Details);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public void LowConfidenceSignature_IsDowngradedOneStep_AndFlaggedInDetails()
    {
        var path = WriteSample("lowconf.bin", "needle-low-confidence-payload");
        try
        {
            var engine = EngineWith(RuleEntry("Test.LowConfidence", "needle-low-confidence-payload", "Critical",
                untrusted: false, confidence: 20));
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal(ThreatSeverity.High, result.Threat!.Severity);
            Assert.Contains("low confidence 20", result.Threat.Details);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public void EicarTestFile_IsNeverDowngraded()
    {
        var path = WriteSample("eicar.com", "EICAR-Test-File");
        try
        {
            var engine = EngineWith(new SignatureEntry
            {
                Name = "EICAR-Test-File",
                Pattern = "EICAR-Test-File",
                Severity = "High",
                Confidence = 10,
                Untrusted = true
            });
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal(DetectionType.TestFile, result.Threat!.DetectionType);
            Assert.Equal(ThreatSeverity.High, result.Threat.Severity);
            Assert.DoesNotContain("Caution", result.Threat.Details);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public void DowngradeSeverity_IsMonotonic_AndFloorsAtLow()
    {
        Assert.Equal(ThreatSeverity.High, ManticoreEngine.DowngradeSeverity(ThreatSeverity.Critical));
        Assert.Equal(ThreatSeverity.Medium, ManticoreEngine.DowngradeSeverity(ThreatSeverity.High));
        Assert.Equal(ThreatSeverity.Low, ManticoreEngine.DowngradeSeverity(ThreatSeverity.Medium));
        Assert.Equal(ThreatSeverity.Low, ManticoreEngine.DowngradeSeverity(ThreatSeverity.Low));
    }

    private static void TryDelete(string path)
    {
        try
        {
            var dir = Path.GetDirectoryName(path);
            if (dir is not null && Directory.Exists(dir)) Directory.Delete(dir, true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
