using System.Diagnostics;
using Xunit;

namespace Manticore.Tests;

/// <summary>تست CLI دستور cloud-report: usage و نبود کلید (بدون هیچ تماس شبکه‌ای).</summary>
public class CliCloudReportTests
{
    private static (int Exit, string Out, string Err) Run(params string[] args)
    {
        var dll = typeof(Manticore.Cli.ProbeCommand).Assembly.Location;
        var psi = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(dll);
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment.Remove("MANTICORE_CLOUD_API_KEY");
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit(30_000);
        return (p.ExitCode, stdout, stderr);
    }

    [Fact]
    public void MissingArgs_PrintsUsageAndExitsOne()
    {
        var (exit, _, err) = Run("cloud-report");
        Assert.Equal(1, exit);
        Assert.Contains("usage: manticore cloud-report", err);
    }

    [Fact]
    public void WithoutApiKey_FailsBeforeAnyNetworkCall()
    {
        var (exit, _, err) = Run("cloud-report", new string('a', 64), "fp");
        Assert.Equal(2, exit);
        Assert.Contains("MANTICORE_CLOUD_API_KEY", err);
    }

    [Fact]
    public void UnknownKind_IsRejected()
    {
        var (exit, _, err) = Run("cloud-report", new string('a', 64), "nonsense");
        Assert.Equal(1, exit);
        Assert.Contains("unknown report kind", err);
    }
}
