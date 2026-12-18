using System.Text;
using Manticore.Core.Models;

namespace Manticore.Core.Detection;

public sealed record SelfTestCheck(string Name, bool Passed, string Detail);
public sealed record SelfTestReport(bool AllPassed, IReadOnlyList<SelfTestCheck> Checks);

/// <summary>
/// تست نفوذ دوره‌ای پیشنهادی در گزارش ارزیابی: EICAR، فایل پاک و اسکریپت خطرناک
/// را در پوشه‌ای موقت می‌نویسد و موتور را از سر تا ته می‌سنجد.
/// </summary>
public static class PenetrationSelfTest
{
    private const string Eicar = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    private const string MaliciousBatch =
        "@echo off\r\nvssadmin delete shadows /all /quiet\r\n" +
        "reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v up /d C:\\x.exe\r\n";
    private const string CleanText = "Quarterly report: routine operations, no anomalies recorded.";

    public static SelfTestReport Run(ManticoreEngine engine, string workDir)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentException.ThrowIfNullOrEmpty(workDir);
        Directory.CreateDirectory(workDir);

        var checks = new List<SelfTestCheck>
        {
            CheckEicar(engine, workDir),
            CheckClean(engine, workDir),
            CheckHeuristicScript(engine, workDir),
        };
        return new SelfTestReport(checks.All(c => c.Passed), checks);
    }

    private static SelfTestCheck CheckEicar(ManticoreEngine engine, string dir)
    {
        var path = Path.Combine(dir, "eicar-selftest.com");
        try
        {
            File.WriteAllText(path, Eicar);
            var result = engine.ScanFile(path);
            var passed = result.IsThreat && result.Threat?.ThreatName == "EICAR-Test-File";
            return new SelfTestCheck("eicar-detection", passed,
                passed ? $"detected {result.Threat!.ThreatName} via {result.Threat.DetectionType}"
                       : "EICAR was NOT detected");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new SelfTestCheck("eicar-detection", false, $"error: {ex.Message}");
        }
        finally { TryDelete(path); }
    }

    private static SelfTestCheck CheckClean(ManticoreEngine engine, string dir)
    {
        var path = Path.Combine(dir, "clean-selftest.txt");
        try
        {
            File.WriteAllText(path, CleanText);
            var result = engine.ScanFile(path);
            var passed = !result.IsThreat && result.Status == FileScanStatus.Completed;
            return new SelfTestCheck("clean-file", passed,
                passed ? "clean file reported clean" : "false positive on clean file");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new SelfTestCheck("clean-file", false, $"error: {ex.Message}");
        }
        finally { TryDelete(path); }
    }

    private static SelfTestCheck CheckHeuristicScript(ManticoreEngine engine, string dir)
    {
        var path = Path.Combine(dir, "selftest.log");
        try
        {
            File.WriteAllText(path, MaliciousBatch, new UTF8Encoding(false));
            var result = engine.ScanFile(path);
            var passed = result.IsThreat && result.Threat!.DetectionType == DetectionType.Heuristic;
            return new SelfTestCheck("heuristic-script", passed,
                passed ? $"renamed destructive script detected as {result.Threat!.ThreatName}"
                       : "renamed destructive script was NOT detected");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new SelfTestCheck("heuristic-script", false, $"error: {ex.Message}");
        }
        finally { TryDelete(path); }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (IOException) { }
    }
}
