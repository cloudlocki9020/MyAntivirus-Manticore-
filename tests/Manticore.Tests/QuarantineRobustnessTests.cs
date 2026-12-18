using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Xunit;

namespace Manticore.Tests;

public class QuarantineRobustnessTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-quarantine-tests", Guid.NewGuid().ToString("N"));
    public QuarantineRobustnessTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private const string MaliciousBatch = "@echo off\r\nvssadmin delete shadows /all /quiet\r\nreg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v up /d C:\\x.exe\r\n";

    [Fact]
    public async Task ExplicitQuarantineAction_QuarantinesHeuristicDetection()
    {
        var file = Path.Combine(_dir, "invoice.txt");
        var original = Encoding.ASCII.GetBytes(MaliciousBatch);
        await File.WriteAllBytesAsync(file, original);
        var quarantine = new QuarantineManager(Path.Combine(_dir, "q"));
        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = await engine.ScanAsync(file, ScanMode.Custom, ThreatAction.Quarantine, quarantine);
        Assert.Equal(1, report.ThreatsFound);
        Assert.Equal(DetectionType.Heuristic, report.Threats[0].DetectionType);
        Assert.False(File.Exists(file), "heuristic-detected file must be moved to quarantine");
        var record = Assert.Single(quarantine.Records);
        Assert.Equal("Heuristic.Script.DeepStatic", record.ThreatName);
        quarantine.Restore(record.Id);
        Assert.Equal(original, await File.ReadAllBytesAsync(file));
        Assert.Empty(quarantine.Records);
    }
}
