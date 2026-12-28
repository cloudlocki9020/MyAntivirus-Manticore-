using System.Diagnostics;
using System.Security.Cryptography;
using Manticore.Cli;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// تست‌های عملکردی و رگرسیون بخش CLI: انتخاب پوشهٔ داده (تازه‌ترین
/// signatures.json)، هش جریانی فایل و تجزیهٔ آرگومان‌ها.
/// </summary>
public sealed class CliPerformanceTests : IDisposable
{
    private readonly ITestOutputHelper _output;
    private readonly string _root;
    private readonly string _previousCwd;

    public CliPerformanceTests(ITestOutputHelper output)
    {
        _output = output;
        _root = Path.Combine(Path.GetTempPath(), "manticore-cli-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
        // نامزد نسبی "data" (پوشهٔ کاری پردازه) در پچ امنیتی حذف شد؛ تست همچنان
        // در پوشه‌ای خالی اجرا می‌شود تا پوشهٔ data مخزن جواب را نگیرد.
        _previousCwd = Directory.GetCurrentDirectory();
        Directory.SetCurrentDirectory(_root);
    }

    public void Dispose()
    {
        Directory.SetCurrentDirectory(_previousCwd);
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    [Fact]
    public void FindDataDir_PrefersNewestSignatureDatabase()
    {
        var baseDir = Path.Combine(_root, "bin");
        var dataUnder = Path.Combine(baseDir, "data");
        var siblingData = Path.Combine(_root, "data");
        Directory.CreateDirectory(dataUnder);
        Directory.CreateDirectory(siblingData);

        var older = Path.Combine(dataUnder, "signatures.json");
        var newer = Path.Combine(siblingData, "signatures.json");
        File.WriteAllText(older, "{}");
        File.WriteAllText(newer, "{}");
        File.SetLastWriteTimeUtc(older, new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        File.SetLastWriteTimeUtc(newer, new DateTime(2025, 6, 1, 0, 0, 0, DateTimeKind.Utc));

        // پوشهٔ دادهٔ واقعی کاربر (LocalApplicationData/Manticore/data) هم نامزد است؛
        // روی این ماشین ممکن است signatures.json تازه‌تری داشته باشد و برنده شود.
        var local = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
        var localDb = Path.Combine(local, "signatures.json");
        var localStamp = File.Exists(localDb) ? File.GetLastWriteTimeUtc(localDb) : DateTime.MinValue;

        var picked = Program.FindDataDir(baseDir);
        Assert.Equal(localStamp > new DateTime(2025, 6, 1, 0, 0, 0, DateTimeKind.Utc) ? local : siblingData, picked);
    }

    [Fact]
    public void FindDataDir_FallsBackToBaseDataWhenNothingExists()
    {
        var baseDir = Path.Combine(_root, "empty-bin");
        Directory.CreateDirectory(baseDir);
        var picked = Program.FindDataDir(baseDir);
        // اگر کاربر پوشهٔ دادهٔ محلی دارد، همان انتخاب می‌شود؛ وگرنه baseDir/data.
        var local = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
        var expected = Directory.Exists(local) ? local : Path.Combine(baseDir, "data");
        Assert.Equal(expected, picked);
    }

    [Fact]
    public void FindDataDir_KeepsFirstCandidateWhenStampsEqual()
    {
        var baseDir = Path.Combine(_root, "bin2");
        var dataUnder = Path.Combine(baseDir, "data");
        var siblingData = Path.Combine(_root, "data");
        Directory.CreateDirectory(dataUnder);
        Directory.CreateDirectory(siblingData);
        File.WriteAllText(Path.Combine(dataUnder, "signatures.json"), "{}");
        File.WriteAllText(Path.Combine(siblingData, "signatures.json"), "{}");
        var stamp = new DateTime(2025, 3, 3, 0, 0, 0, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(Path.Combine(dataUnder, "signatures.json"), stamp);
        File.SetLastWriteTimeUtc(Path.Combine(siblingData, "signatures.json"), stamp);

        // ترتیب نامزدها: local → baseDir/data → ../data → "data"؛ با تساوی زمان،
        // اولی که وجود دارد می‌ماند. اگر پوشهٔ دادهٔ محلی کاربر قدیمی‌تر یا مساوی باشد،
        // همان اول برنده است.
        var local = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
        var localDb = Path.Combine(local, "signatures.json");
        var localStamp = File.Exists(localDb) ? File.GetLastWriteTimeUtc(localDb) : DateTime.MinValue;
        var picked = Program.FindDataDir(baseDir);
        if (Directory.Exists(local) && localStamp >= stamp)
            Assert.Equal(local, picked);
        else
            Assert.Equal(dataUnder, picked);
    }


    [Fact]
    public void FindDataDir_IgnoresDataFolderInWorkingDirectory()
    {
        // پچ امنیتی: نامزد نسبی «data» (پوشهٔ کاری) حذف شد. پوشهٔ کاری جاری
        // (_root) را یک پوشهٔ data با signatures.json بسیار تازه می‌دهیم؛ چون
        // نامزد sibling هم ../data از baseDir است، baseDir را دو سطح پایین‌تر
        // می‌بریم تا _root/data هیچ‌کدام از نامزدهای مطلق نباشد و فقط از راه
        // نامزد نسبیِ حذف‌شده قابل انتخاب بود.
        var baseDir = Path.Combine(_root, "nested", "bin3");
        Directory.CreateDirectory(baseDir);
        var cwdData = Path.Combine(_root, "data");
        Directory.CreateDirectory(cwdData);
        var rogue = Path.Combine(cwdData, "signatures.json");
        File.WriteAllText(rogue, "{}");
        File.SetLastWriteTimeUtc(rogue, new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc));

        var picked = Program.FindDataDir(baseDir);
        Assert.NotEqual(Path.GetFullPath(cwdData), Path.GetFullPath(picked));
        Assert.True(Path.IsPathFullyQualified(picked));
    }

    [Fact]
    public void ScanReport_RejectsMissingValueInsteadOfWritingSwitchName()
    {
        // «--report» بدون مقدار نباید خودِ سوییچ را نام فایل کند؛ باید خطای استفاده
        // بدهد (کد خروج ۱) و فایلی با نام «--report» نسازد.
        var target = Path.Combine(_root, "sample.txt");
        File.WriteAllText(target, "hello");

        var (code, _, stderr) = RunCli("scan", target, "--report");
        Assert.Equal(1, code);
        Assert.Contains("missing report file path", stderr);
        Assert.False(File.Exists(Path.Combine(_root, "--report")));
        Assert.False(File.Exists("--report"));

        var (code2, _, stderr2) = RunCli("scan", target, "--report", "--quick");
        Assert.Equal(1, code2);
        Assert.Contains("missing report file path", stderr2);

        // شکل درست: --report <file> باید فایل را بنویسد.
        var report = Path.Combine(_root, "report.json");
        var (code3, _, _) = RunCli("scan", target, "--report", report);
        Assert.Equal(0, code3);
        Assert.True(File.Exists(report));
        Assert.Contains("manticore.scan-report/1", File.ReadAllText(report));
    }

    private static (int Code, string Stdout, string Stderr) RunCli(params string[] args)
    {
        // CLI کنار اسمبلی تست‌ها کپی می‌شود (مرجع پروژه)، پس همان را با «dotnet» اجرا می‌کنیم.
        var dll = Path.Combine(AppContext.BaseDirectory, "manticore.dll");
        var psi = new ProcessStartInfo("dotnet")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(dll) ?? ".",
        };
        psi.ArgumentList.Add(dll);
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi)!;
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(60000);
        return (proc.ExitCode, stdout, stderr);
    }

    [Fact]
    public void HashFileHex_MatchesInMemoryHash()
    {
        var file = Path.Combine(_root, "blob.bin");
        var bytes = new byte[300_000];
        new Random(1234).NextBytes(bytes);
        File.WriteAllBytes(file, bytes);

        var expected = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        Assert.Equal(expected, Program.HashFileHex(file));
    }

    [Fact]
    public void HashFileHex_IsFastForLargeFile()
    {
        var file = Path.Combine(_root, "large.bin");
        var bytes = new byte[4 * 1024 * 1024];
        new Random(99).NextBytes(bytes);
        File.WriteAllBytes(file, bytes);

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 8; i++) Program.HashFileHex(file);
        sw.Stop();
        _output.WriteLine($"8 hashes of 4 MB: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 4000, $"too slow: {sw.ElapsedMilliseconds} ms");
    }
}
