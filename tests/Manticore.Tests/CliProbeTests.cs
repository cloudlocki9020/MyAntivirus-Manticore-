using System.Diagnostics;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// دستور <c>manticore probe</c>: گزارش لایه‌های کرنل با کد خروجی معنادار.
///   - بدون مدیر و بدون شکست  → ۰
///   - بدون مدیر و با شکست     → ۳ (یعنی «برای تست کامل باید مدیر باشی»)
///   - با مدیر و با شکست      → ۲
/// این تست‌ها روی ویندوز اجرا می‌شوند؛ روی لینوکس skip.
/// </summary>
public class CliProbeTests
{
    private static string CliPath => Path.Combine(AppContext.BaseDirectory, "manticore.dll");

    private static (int ExitCode, string StdOut, string StdErr) RunProbe(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        psi.ArgumentList.Add(CliPath);
        psi.ArgumentList.Add("probe");
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var process = Process.Start(psi);
        Assert.NotNull(process);
        var stdout = process!.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(120_000), "probe command timed out");
        return (process.ExitCode, stdout, stderr);
    }

    [Fact]
    public void ProbeAmsi_IsOkAndExitsZero()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (code, stdout, stderr) = RunProbe("amsi");
        Assert.True(code == 0, $"exit={code}\n{stdout}\n{stderr}");
        Assert.Contains("[ok] AMSI", stdout);
        Assert.Contains("[i] admin:", stdout);
        Assert.Contains("[i] summary:", stdout);
    }

    [Fact]
    public void ProbeJson_HasSchemaAndResults()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (code, stdout, stderr) = RunProbe("amsi", "--json");
        Assert.True(code == 0, $"exit={code}\n{stdout}\n{stderr}");
        var start = stdout.IndexOf('{');
        Assert.True(start >= 0, "no JSON object in output:\n" + stdout);
        var json = stdout[start..];
        Assert.Contains("\"schema\": \"manticore.probe/1\"", json);
        Assert.Contains("\"Layer\": \"amsi\"", json);
        Assert.Contains("\"Status\": \"ok\"", json);
        Assert.Contains("\"admin\":", json);
    }

    [Fact]
    public void ProbeWfp_ExitsThreeWhenUnelevated()
    {
        if (!OperatingSystem.IsWindows()) return;
        // اگر این تست روی یک نشست مدیر اجرا شود، رفتار انتظار متفاوت است.
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var isAdmin = new System.Security.Principal.WindowsPrincipal(identity)
            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        if (isAdmin) return;

        var (code, stdout, stderr) = RunProbe("wfp");
        Assert.True(code == 3, $"exit={code} (expected 3 = needs elevation)\n{stdout}\n{stderr}");
        Assert.Contains("[i] running unelevated", stdout);
    }

    [Fact]
    public void ProbeUnknownLayer_StillReportsSummary()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (code, stdout, stderr) = RunProbe("no-such-layer");
        // هیچ لایه‌ای انتخاب نمی‌شود، پس نه شکستی هست نه موفقیتی: ۰.
        Assert.True(code == 0, $"exit={code}\n{stdout}\n{stderr}");
        Assert.Contains("[i] summary:", stdout);
    }
}
