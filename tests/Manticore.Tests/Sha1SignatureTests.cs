using System.Text;
using Manticore.Core;
using Manticore.Core.Signatures;
using Manticore.Core.Models;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// پشتیبانی هش SHA-1 در پایگاه امضا (برای IOCهای قدیمی و فیدهای بالغ).
/// </summary>
public class Sha1SignatureTests
{
    private static readonly string SampleSha1 = "a9993e364706816aba3e25717850c26c9cd0d89d"; // sha1("abc")

    private static SignatureDatabase DbWith(IEnumerable<SignatureEntry> extra)
    {
        var entries = new List<SignatureEntry>
        {
            new() { Name = "EICAR-Test-File", Rule = "rule EICAR_Test_File { strings: $a = \"EICAR-STANDARD-ANTIVIRUS-TEST-FILE\" ascii condition: any of them }",
                    Severity = "High", Confidence = 100, Family = "TestFile", Vendor = "manticore-rules" }
        };
        entries.AddRange(extra);
        return new SignatureDatabase { Version = "2.18.0-test", UpdatedAt = DateTime.UtcNow, Entries = entries };
    }

    [Fact]
    public void Sha1_IsIndexedAndDetected()
    {
        var db = DbWith(new[]
        {
            new SignatureEntry { Name = "Test.Sha1.Only", Sha1 = SampleSha1, Severity = "Critical", Confidence = 90, Family = "Test", Vendor = "test" }
        });
        var engine = new ManticoreEngine(db);
        var dir = Path.Combine(Path.GetTempPath(), "sha1-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var file = Path.Combine(dir, "abc.bin");
            File.WriteAllBytes(file, Encoding.ASCII.GetBytes("abc"));
            var result = engine.ScanFile(file);
            Assert.True(result.IsThreat);
            Assert.Equal("Test.Sha1.Only", result.Threat!.ThreatName);
            Assert.Equal(DetectionType.SignatureHash, result.Threat.DetectionType);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Sha1_UppercaseAndMalformedEntries_DoNotBreakIndex()
    {
        var db = DbWith(new[]
        {
            new SignatureEntry { Name = "Test.Sha1.Upper", Sha1 = SampleSha1.ToUpperInvariant(), Severity = "High", Confidence = 80, Family = "Test", Vendor = "test" },
            new SignatureEntry { Name = "Test.Sha1.Bad", Sha1 = "not-a-hash", Severity = "High", Confidence = 80, Family = "Test", Vendor = "test" }
        });
        var engine = new ManticoreEngine(db);
        Assert.Equal(1, db.Sha1Count);
        var dir = Path.Combine(Path.GetTempPath(), "sha1-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var file = Path.Combine(dir, "abc.bin");
            File.WriteAllBytes(file, Encoding.ASCII.GetBytes("abc"));
            var result = engine.ScanFile(file);
            Assert.True(result.IsThreat);
            Assert.Equal("Test.Sha1.Upper", result.Threat!.ThreatName);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Sha1_DoesNotMatchUnrelatedFile()
    {
        var db = DbWith(new[]
        {
            new SignatureEntry { Name = "Test.Sha1.Only", Sha1 = SampleSha1, Severity = "Critical", Confidence = 90, Family = "Test", Vendor = "test" }
        });
        var engine = new ManticoreEngine(db);
        var dir = Path.Combine(Path.GetTempPath(), "sha1-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var file = Path.Combine(dir, "other.bin");
            File.WriteAllBytes(file, Encoding.ASCII.GetBytes("abcd"));
            var result = engine.ScanFile(file);
            Assert.False(result.IsThreat);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Sha1_SurvivesJsonRoundTrip()
    {
        var db = DbWith(new[]
        {
            new SignatureEntry { Name = "Test.Sha1.Json", Sha1 = SampleSha1, Severity = "Medium", Confidence = 70, Family = "Test", Vendor = "test" }
        });
        var dir = Path.Combine(Path.GetTempPath(), "sha1-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var file = Path.Combine(dir, "signatures.json");
            db.SaveToFile(file);
            var back = SignatureDatabase.LoadFromFile(file);
            Assert.Contains(back.Entries, e => e.Sha1 == SampleSha1 && e.Name == "Test.Sha1.Json");
            Assert.Equal(1, back.Sha1Count);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
