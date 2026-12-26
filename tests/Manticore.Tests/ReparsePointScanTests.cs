using System.Diagnostics;
using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست‌های واقعی junction و symlink روی ویندوز: هدف اسکنی که خودش یک
/// reparse point است نباید پیمایش شود (پیش‌تر Directory.Exists آن را «پوشه»
/// می‌دید و اسکن از میان لینک وارد پوشهٔ دیگری می‌شد)، فایل symlink هم نباید
/// اسکن شود، و پوشهٔ لینک‌شده درون یک ریشهٔ عادی نباید باز شود.
/// </summary>
public class ReparsePointScanTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-reparse-scan", Guid.NewGuid().ToString("N"));
    public ReparsePointScanTests() => Directory.CreateDirectory(_dir);
    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private const string Eicar = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// <summary>ساخت junction با mklink /J (بدون نیاز به دسترسی مدیر).</summary>
    private static bool TryMakeJunction(string link, string target)
    {
        var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        using var p = Process.Start(psi);
        if (p is null) return false;
        p.WaitForExit(15_000);
        return Directory.Exists(link) && (File.GetAttributes(link) & FileAttributes.ReparsePoint) != 0;
    }

    /// <summary>ساخت symlink فایل/پوشه؛ روی ویندوز به Developer Mode یا ادمین نیاز دارد.</summary>
    private static bool TryMakeSymlink(string link, string target, bool directory)
    {
        var flag = directory ? "/D " : "";
        var psi = new ProcessStartInfo("cmd.exe", $"/c mklink {flag}\"{link}\" \"{target}\"")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        using var p = Process.Start(psi);
        if (p is null) return false;
        p.WaitForExit(15_000);
        var exists = directory ? Directory.Exists(link) : File.Exists(link);
        return exists && (File.GetAttributes(link) & FileAttributes.ReparsePoint) != 0;
    }

    [Fact]
    public async Task ScanAsync_OnAJunctionRoot_ScansNothingAndDoesNotFollowIt()
    {
        if (!OperatingSystem.IsWindows()) return;
        var target = Path.Combine(_dir, "target");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, "malware.exe"), Eicar);

        var link = Path.Combine(_dir, "junction-root");
        if (!TryMakeJunction(link, target)) return;

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = await engine.ScanAsync(link, ScanMode.Custom);

        Assert.Equal(0, report.FilesScanned);
        Assert.Equal(0, report.ThreatsFound);
        Assert.Empty(report.Threats);
    }

    [Fact]
    public async Task ScanAsync_FollowsNormalFiles_ButSkipsAJunctionInsideTheRoot()
    {
        if (!OperatingSystem.IsWindows()) return;
        var target = Path.Combine(_dir, "outside-target");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, "hidden.exe"), Eicar);

        var root = Path.Combine(_dir, "root");
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "clean.txt"), "hello");
        var innerLink = Path.Combine(root, "link");
        if (!TryMakeJunction(innerLink, target)) return;

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = await engine.ScanAsync(root, ScanMode.Custom);

        Assert.Equal(1, report.FilesScanned);
        Assert.Equal(0, report.ThreatsFound);
        Assert.DoesNotContain(report.Threats, t => t.FilePath.Contains("hidden.exe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task ScanAsync_OnASymlinkedFileTarget_DoesNotScanIt()
    {
        if (!OperatingSystem.IsWindows()) return;
        var real = Path.Combine(_dir, "real.exe");
        File.WriteAllText(real, Eicar);
        var link = Path.Combine(_dir, "link.exe");
        if (!TryMakeSymlink(link, real, directory: false)) return;

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = await engine.ScanAsync(link, ScanMode.Custom);

        Assert.Equal(0, report.FilesScanned);
        Assert.Equal(0, report.ThreatsFound);
    }

    [Fact]
    public async Task ScanAsync_OnASymlinkedDirectoryRoot_ScansNothing()
    {
        if (!OperatingSystem.IsWindows()) return;
        var target = Path.Combine(_dir, "sym-target");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, "x.exe"), Eicar);
        var link = Path.Combine(_dir, "sym-root");
        if (!TryMakeSymlink(link, target, directory: true)) return;

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = await engine.ScanAsync(link, ScanMode.Custom);

        Assert.Equal(0, report.FilesScanned);
        Assert.Empty(report.Threats);
    }

    [Fact]
    public async Task ScanAsync_OnARegularDirectory_StillFindsThreats()
    {
        // رگرسیون: گارد ریشه نباید مسیر عادی را بشکند.
        var root = Path.Combine(_dir, "normal");
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "eicar.com"), Eicar);

        var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
        var report = await engine.ScanAsync(root, ScanMode.Custom);

        Assert.Equal(1, report.FilesScanned);
        Assert.Equal(1, report.ThreatsFound);
        Assert.Contains(report.Threats, t => t.FilePath.EndsWith("eicar.com", StringComparison.OrdinalIgnoreCase));
    }
}
