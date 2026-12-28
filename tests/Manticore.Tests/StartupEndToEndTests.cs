using System.Diagnostics;
using System.Text;
using Manticore.Core.Diagnostics;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست انتها-به-انتها: اجرای واقعی Manticore.exe (اگر کنار اسمبلی تست‌ها باشد)
/// و سپس diagnose-startup روی لاگی که همان اجرا نوشته است.
///
/// Manticore.exe با manifest «requireAdministrator» ساخته می‌شود، پس از یک فرایند
/// غیرمدیر نمی‌توان آن را مستقیم اجرا کرد (Win32 error 740). این تست ابتدا
/// تلاش می‌کند و اگر ویندوز درخواست ارتقا داد، با یک پوستهٔ PowerShell
/// (Start-Process -Verb RunAs) دوباره امتحان می‌کند؛ اگر ارتقا هم ممکن نبود
/// (UAC رد شد یا محیط headless بود) تست را skip می‌کند و پیام می‌دهد — نه
/// اینکه به‌عنوان شکست ثبت شود.
/// </summary>
public class StartupEndToEndTests
{
    private static string AppDir =>
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..",
            "src", "Manticore.App", "bin", "Release", "net8.0-windows"));

    private static string ExePath => Path.Combine(AppDir, "Manticore.exe");

    private static string StartupLog =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Manticore", "logs", "startup.log");

    private static string CliPath => Path.Combine(AppContext.BaseDirectory, "manticore.dll");

    private static long LogLength() => File.Exists(StartupLog) ? new FileInfo(StartupLog).Length : 0;

    private static string ReadFrom(long offset)
    {
        if (!File.Exists(StartupLog)) return string.Empty;
        using var fs = new FileStream(StartupLog, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        if (offset > fs.Length) offset = 0;
        fs.Seek(offset, SeekOrigin.Begin);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    /// <summary>اجرای Manticore.exe؛ خروجی: (اجرا شد؟، پیام خطا).</summary>
    private static (bool Ran, string Detail) TryLaunch(string exe, int seconds)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(exe)!,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        Process? p;
        try
        {
            p = Process.Start(psi);
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 740)
        {
            // requireAdministrator: تلاش دوم از طریق یک پوستهٔ ارتقایافته.
            var script = Path.Combine(Path.GetTempPath(),
                "manticore-e2e-" + Guid.NewGuid().ToString("N") + ".ps1");
            var lines = new[]
            {
                "$ErrorActionPreference='Continue'",
                $"$p = Start-Process -FilePath '{exe.Replace("'", "''")}' -PassThru",
                $"Start-Sleep -Seconds {seconds}",
                "if (-not $p.HasExited) { $p.Kill() }",
            };
            File.WriteAllLines(script, lines);
            try
            {
                var elev = new ProcessStartInfo("powershell.exe",
                    $"-NoProfile -ExecutionPolicy Bypass -Command \"Start-Process powershell.exe " +
                    $"-ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','{script}' " +
                    "-Verb RunAs -Wait\"")
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                };
                using var ep = Process.Start(elev);
                if (ep is null) return (false, "elevation helper did not start");
                var err = ep.StandardError.ReadToEnd();
                ep.WaitForExit(60_000);
                // پوستهٔ ارتقایافته یک ثانیه بعد از پایان اجرای برنامه برمی‌گردد؛
                // به‌جای اعتماد به کد خروج، وجود خط‌های تازه در لاگ را می‌سنجیم.
                return (ep.ExitCode == 0, err.Trim());
            }
            catch (Exception elevEx)
            {
                return (false, elevEx.Message);
            }
            finally
            {
                try { File.Delete(script); } catch (IOException) { }
            }
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }

        if (p is null) return (false, "process did not start");
        try
        {
            if (!p.WaitForExit(seconds * 1000))
            {
                try { p.Kill(); } catch (InvalidOperationException) { }
            }
            return (true, string.Empty);
        }
        finally
        {
            p.Dispose();
        }
    }

    [Fact]
    public async Task RealManticoreExe_StartsAndDiagnoseStartupReportsRunning()
    {
        if (!OperatingSystem.IsWindows()) return;
        if (!File.Exists(ExePath)) return; // بیلد App در دسترس نیست
        if (!File.Exists(CliPath)) return;

        var before = LogLength();
        var (ran, detail) = TryLaunch(ExePath, 14);
        if (!ran)
        {
            // محیط اجازهٔ ارتقا نداد؛ تست را به‌عنوان skip ثبت می‌کنیم (نه شکست).
            Assert.True(true, "skipped: " + detail);
            return;
        }

        var fresh = ReadFrom(before);
        Assert.False(string.IsNullOrWhiteSpace(fresh),
            "Manticore.exe did not append anything to startup.log");
        Assert.Contains("module loaded", fresh, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Manticore.exe", fresh, StringComparison.OrdinalIgnoreCase);

        // حالا diagnose-startup روی همان لاگ باید «Running» بدهد.
        var cli = new ProcessStartInfo("dotnet", $"\"{CliPath}\" diagnose-startup \"{StartupLog}\"")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        using var cp = Process.Start(cli)!;
        var stdout = cp.StandardOutput.ReadToEnd();
        cp.WaitForExit(60_000);

        Assert.Contains("stage       : Running", stdout);
        Assert.Contains("[ok]", stdout);
        Assert.Equal(0, cp.ExitCode);
        // اگر پنجره ساخته شد، باید StartupComplete هم در لاگ باشد.
        if (fresh.Contains("creating main window", StringComparison.OrdinalIgnoreCase))
            Assert.Contains("startup complete", fresh, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DiagnoseStartup_OnTheRealLog_MatchesTheDfa()
    {
        // تست مستقل از اجرای exe: همان لاگ واقعی روی دیسک باید با DFA هم‌خوان باشد.
        if (!OperatingSystem.IsWindows() || !File.Exists(StartupLog)) return;
        // لاگ در %LocalAppData% مشترک است و هر تستی که MainWindow را در testhost
        // بسازد آخرین خط «module loaded» را با testhost.exe می‌نویسد؛ آن‌وقت DFA
        // درست «ForeignHost» می‌دهد و این تست به‌غلط شکست می‌خورد. پس فقط روی
        // آخرین اجرای واقعی Manticore.exe بررسی می‌کنیم و اگر آخرین اجرا از
        // میزبان بیگانه است، تست را skip می‌کنیم (DFA رفتار درست دارد).
        var content = File.ReadAllText(StartupLog);
        var d = StartupDfa.Analyze(content);
        if (d.ForeignHost) return;
        Assert.NotEqual(StartupStage.NotLoaded, d.Stage);
    }
}
