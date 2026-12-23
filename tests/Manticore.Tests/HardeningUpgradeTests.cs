using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Settings;
using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// Regression tests for the 2.16.0 hardening pass: safe defaults, enforced exclusions,
/// correct archive budget accounting and robust YARA rule header detection.
/// </summary>
public class HardeningUpgradeTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-hardening", Guid.NewGuid().ToString("N"));

    public HardeningUpgradeTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private const string Eicar = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    // ---- safe defaults -----------------------------------------------------

    [Fact]
    public void Defaults_AreSafe_NoAutomaticDestructiveResponse()
    {
        var s = new ManticoreSettings();
        Assert.Equal("normal", s.ProtectionMode);
        Assert.Equal(ProtectionLevel.Normal, s.Level);
        Assert.False(s.EdrAutoResponseEnabled);
        Assert.False(s.TlsInspectionEnabled);
    }

    [Fact]
    public void DefaultLevel_DoesNotEnableEdrAutoResponse()
    {
        var gate = new ProtectionLevelGate(() => new ManticoreSettings().Level);
        Assert.False(gate.EdrAutoResponse);
        Assert.False(gate.AutomaticResponse);
    }

    // ---- exclusions are enforced ------------------------------------------

    [Fact]
    public void Engine_Exclusion_SkipsFileAndItsSubtree()
    {
        var excludedDir = Path.Combine(_dir, "excluded");
        Directory.CreateDirectory(Path.Combine(excludedDir, "nested"));
        var excludedFile = Path.Combine(excludedDir, "nested", "eicar.com");
        var otherFile = Path.Combine(_dir, "other.com");
        File.WriteAllText(excludedFile, Eicar);
        File.WriteAllText(otherFile, Eicar);

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build())
        {
            Exclusions = new[] { excludedDir }
        };

        var report = engine.ScanAsync(_dir, ScanMode.Custom, ThreatAction.LogOnly, null)
            .GetAwaiter().GetResult();

        Assert.Equal(1, report.ThreatsFound);
        Assert.Equal(otherFile, report.Threats[0].FilePath);
        Assert.True(engine.IsExcluded(excludedFile));
        Assert.False(engine.IsExcluded(otherFile));
    }

    [Fact]
    public void Engine_Exclusion_DirectScan_IsReportedSkippedNotThreat()
    {
        var file = Path.Combine(_dir, "eicar.com");
        File.WriteAllText(file, Eicar);
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build())
        {
            Exclusions = new[] { file }
        };
        var result = engine.ScanFile(file);
        Assert.Equal(FileScanStatus.Skipped, result.Status);
        Assert.False(result.IsThreat);
    }

    [Fact]
    public void Settings_IsExcluded_MatchesFolderAndChildrenOnly()
    {
        var settings = new ManticoreSettings { Exclusions = { Path.Combine(_dir, "keep") } };
        Assert.True(settings.IsExcluded(Path.Combine(_dir, "keep", "a.exe")));
        Assert.False(settings.IsExcluded(Path.Combine(_dir, "keeper", "a.exe")));
        Assert.False(settings.IsExcluded(null));
    }

    // ---- archive expansion budget -----------------------------------------

    [Fact]
    public void ZipBomb_IsReportedSkipped_NotClean()
    {
        var zipPath = Path.Combine(_dir, "bomb.zip");
        using (var zip = new System.IO.Compression.ZipArchive(
                   File.Create(zipPath), System.IO.Compression.ZipArchiveMode.Create))
        {
            var entry = zip.CreateEntry("big.bin");
            using var s = entry.Open();
            var chunk = new byte[1024 * 1024];
            for (var i = 0; i < 200; i++) s.Write(chunk);
        }
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(zipPath);
        Assert.Equal(FileScanStatus.Skipped, result.Status);
        Assert.False(result.IsThreat);
    }

    // ---- Aho-Corasick index with the dense child table ---------------------

    [Fact]
    public void MultiPatternIndex_FindsEveryPattern_WithOverlappingMatches()
    {
        var index = new MultiPatternIndex();
        index.Add("abc"u8, 0);
        index.Add("bcd"u8, 1);
        index.Add("cd"u8, 2);
        index.Add("z"u8, 3);
        index.Build();

        var hits = new List<int>();
        index.Scan("xxabcdz"u8, false, (value, _) => hits.Add(value));

        // یک تطبیق برای هر الگو (با نادیده‌گرفتن تطبیق‌های تکراریِ خروجی‌های زنجیره‌ای)
        Assert.Contains(0, hits);
        Assert.Contains(1, hits);
        Assert.Contains(2, hits);
        Assert.Contains(3, hits);
    }

    [Fact]
    public void MultiPatternIndex_NoCase_FoldsAsciiToUpper()
    {
        var index = new MultiPatternIndex();
        index.Add("MZ"u8, 0);
        index.Build();

        var hits = new List<int>();
        index.Scan("xxmz"u8, true, (value, _) => hits.Add(value));
        Assert.Equal(new[] { 0 }, hits);
    }

    // ---- YARA rule header detection ---------------------------------------

    [Fact]
    public void YaraRule_WithRuleWordInsideMeta_StillParses()
    {
        const string source = """
            rule Demo_Rule
            {
                meta:
                    description = "rule text inside a string"
                strings:
                    $a = "MZ"
                condition:
                    $a
            }
            """;
        var rule = YaraRule.Parse(source);
        Assert.Equal("Demo_Rule", rule.Name);
        Assert.Single(rule.Patterns);
    }

    [Fact]
    public void YaraRule_WithoutKeyword_Throws()
    {
        Assert.Throws<FormatException>(() => YaraRule.Parse("meta: description = \"rule inside\"\n// nothing else"));
    }
}
