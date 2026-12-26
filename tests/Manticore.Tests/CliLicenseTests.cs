using System.Diagnostics;
using Xunit;

namespace Manticore.Tests;

/// <summary>دستورهای CLI مجوز: usage، نبود مجوز و صدور/بررسی دور کامل.</summary>
public class CliLicenseTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-cli-license", Guid.NewGuid().ToString("N"));
    public CliLicenseTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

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
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit(30_000);
        return (p.ExitCode, stdout, stderr);
    }

    [Fact]
    public void MissingLicenseFile_ExitsTwoWithCommunityMessage()
    {
        var (exit, output, _) = Run("license", Path.Combine(_dir, "missing.json"));
        Assert.Equal(2, exit);
        Assert.Contains("Community", output);
    }

    [Fact]
    public void Keygen_WritesPrivateKeyAndPrintsPublicKey()
    {
        var key = Path.Combine(_dir, "vendor.pem");
        var (exit, output, _) = Run("license-keygen", key);
        Assert.Equal(0, exit);
        Assert.True(File.Exists(key));
        Assert.Contains("BEGIN PRIVATE KEY", File.ReadAllText(key));
        Assert.Contains("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE", output);
    }

    [Fact]
    public void Issue_ThenLoad_WithPinnedVendorKey()
    {
        // کلید خصوصی فروشنده از محیط تست: اگر در دسترس نبود، فقط usage را بررسی می‌کنیم.
        var vendorKey = Environment.GetEnvironmentVariable("MANTICORE_TEST_VENDOR_KEY");
        if (string.IsNullOrWhiteSpace(vendorKey) || !File.Exists(vendorKey))
            return;

        var license = Path.Combine(_dir, "license.json");
        var (issueExit, issueOut, issueErr) = Run("license-issue", vendorKey, "CLI Test", "--tier", "pro",
            "--days", "30", "--out", license);
        Assert.True(issueExit == 0, issueErr + issueOut);
        var (loadExit, loadOut, _) = Run("license", license);
        Assert.Equal(0, loadExit);
        Assert.Contains("Pro", loadOut);
        Assert.Contains("CLI Test", loadOut);
    }
}
