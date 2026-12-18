using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

public class SsdeepTests
{
    private static byte[] Fixture(string name) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    [Theory]
    [InlineData("upx32.exe", "96:slmbv5//WLXgxPOOgKD3S5ko9jXYGI2dDWywhC6elfuDTTap67nu2Vry:gmZMOhD3WkS7YGIM/cC6elWfTaMHRy")]
    [InlineData("upx64.exe", "96:farZBZVVZxapSihxqJgRaGJ4ApFYtfOXR9wBHKD/fm3TvBLWdk92Oi:f29ZxapSihxpcAp+iReBHmedWdkkOi")]
    public void Compute_MatchesLibfuzzyReferenceOutput(string file, string expected)
    {
        var hash = Ssdeep.Compute(Fixture(file));
        Assert.Equal(expected, hash);
        Assert.True(Ssdeep.IsValidSignature(hash));
    }

    [Fact]
    public void Compare_IdenticalAndInvalidSignatures()
    {
        const string sig = "96:slmbv5//WLXgxPOOgKD3S5ko9jXYGI2dDWywhC6elfuDTTap67nu2Vry:gmZMOhD3WkS7YGIM/cC6elWfTaMHRy";
        Assert.Equal(100, Ssdeep.Compare(sig, sig));
        Assert.Equal(-1, Ssdeep.Compare("not-a-signature", sig));
        Assert.Equal(-1, Ssdeep.Compare(null, sig));
        Assert.Equal(-1, Ssdeep.Compare("96:!!!:???", sig));
    }

    [Fact]
    public void Compute_MatchesLibfuzzyReferenceOnModifiedFixtures()
    {
        var original = Fixture("upx32.exe");
        var tailFlip = (byte[])original.Clone();
        tailFlip[^1] ^= 0xFF;
        var zeroedBlock = (byte[])original.Clone();
        Array.Clear(zeroedBlock, 1000, 200);
        var hashOriginal = Ssdeep.Compute(original);
        var hashTail = Ssdeep.Compute(tailFlip);
        var hashZeroed = Ssdeep.Compute(zeroedBlock);
        Assert.Equal("96:slmbv5//WLXgxPOOgKD3S5ko9jXYGI2dDWywhC6elfuDTTap67nu2VryY:gmZMOhD3WkS7YGIM/cC6elWfTaMHRyY", hashTail);
        Assert.Equal("96:slmbv51LXgxPOOgKD3S5ko9jXYGI2dDWywhC6elfuDTTap67nu2Vry:gm8MOhD3WkS7YGIM/cC6elWfTaMHRy", hashZeroed);
        Assert.InRange(Ssdeep.Compare(hashOriginal, hashZeroed), 1, 99);
        Assert.True(Ssdeep.Compare(hashOriginal, hashTail) >= 90);
    }

    [Fact]
    public void Compare_UnrelatedFilesScoreLowOrZero()
    {
        var hashA = Ssdeep.Compute(Fixture("upx32.exe"));
        var hashB = Ssdeep.Compute(Fixture("upx64.exe"));
        Assert.True(Ssdeep.Compare(hashA, hashB) < 50);
    }

    [Fact]
    public void Engine_DetectsSsdeepFuzzyMatch()
    {
        var path = Path.Combine(Path.GetTempPath(), "manticore-ssdeep-" + Guid.NewGuid().ToString("N") + ".exe");
        try
        {
            File.WriteAllBytes(path, Fixture("upx32.exe"));
            var db = new SignatureDatabase { Version = "test" };
            db.Entries.Add(new SignatureEntry
            {
                Name = "Test.Ssdeep.Variant",
                SsdeepHash = "96:slmbv5//WLXgxPOOgKD3S5ko9jXYGI2dDWywhC6elfuDTTap67nu2Vry:gmZMOhD3WkS7YGIM/cC6elWfTaMHRy",
                Severity = "High",
                Description = "ssdeep variant family"
            });
            var engine = new ManticoreEngine(db);
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal("Test.Ssdeep.Variant", result.Threat!.ThreatName);
            Assert.Equal(DetectionType.SignatureFuzzy, result.Threat.DetectionType);
            Assert.Contains("ssdeep similarity", result.Threat.Evidence);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }
}
