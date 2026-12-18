using System.Text;
using Manticore.Core;
using Manticore.Core.Detection;
using Manticore.Core.Models;
using Xunit;

namespace Manticore.Tests;

public class ContentRoutingTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-routing-tests", Guid.NewGuid().ToString("N"));
    public ContentRoutingTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private const string MaliciousBatch = "@echo off\r\nvssadmin delete shadows /all /quiet\r\nreg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v up /d C:\\x.exe\r\n";

    [Fact]
    public void RenamedBatchFile_IsDetectedByContentWithoutExtension()
    {
        var path = Path.Combine(_dir, "invoice.txt");
        File.WriteAllBytes(path, Encoding.ASCII.GetBytes(MaliciousBatch));
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var result = engine.ScanFile(path);
        Assert.True(result.IsThreat, "renamed batch must be detected via content routing");
        Assert.Equal("Heuristic.Script.DeepStatic", result.Threat!.ThreatName);
        Assert.True(result.Threat.Severity >= ThreatSeverity.High);
    }

    [Fact]
    public void RenamedPeWithMzMagic_IsAnalyzedAsExecutable()
    {
        var fakePe = Encoding.ASCII.GetBytes("MZ this is not a real portable executable");
        Assert.False(StaticDeepAnalyzer.Handles("renamed.dat"));
        Assert.True(StaticDeepAnalyzer.HandlesContent("renamed.dat", fakePe));
        var analysis = StaticDeepAnalyzer.Analyze("renamed.dat", fakePe, runSandbox: false);
        Assert.True(analysis.Severity >= ThreatSeverity.Medium);
        Assert.Contains(analysis.Findings, f => f.Contains("not a valid PE", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void CleanTextFile_IsNotRoutedToScriptAnalysis()
    {
        var bytes = Encoding.ASCII.GetBytes("Quarterly report summary: nothing suspicious in this document.");
        Assert.False(StaticDeepAnalyzer.HandlesContent("notes.txt", bytes));
        var path = Path.Combine(_dir, "notes.txt");
        File.WriteAllBytes(path, bytes);
        var result = new ManticoreEngine(SignatureDatabaseForTests.Build()).ScanFile(path);
        Assert.False(result.IsThreat);
        Assert.Equal(FileScanStatus.Completed, result.Status);
    }

    [Fact]
    public void Utf16RenamedScript_IsDetectedByContent()
    {
        var path = Path.Combine(_dir, "data.log");
        var bytes = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(MaliciousBatch)).ToArray();
        File.WriteAllBytes(path, bytes);
        Assert.True(StaticDeepAnalyzer.LooksLikeScriptContent(bytes));
        var result = new ManticoreEngine(SignatureDatabaseForTests.Build()).ScanFile(path);
        Assert.True(result.IsThreat);
        Assert.Equal("Heuristic.Script.DeepStatic", result.Threat!.ThreatName);
    }
}
