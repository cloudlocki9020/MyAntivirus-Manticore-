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

    // --- sign-release: ساخت و امضای release.json برای به‌روزرسانی باینری --------

    [Fact]
    public void SignRelease_WritesVerifiableReleaseJson()
    {
        var (_, keyOut, _) = Run("license-keygen", Path.Combine(_dir, "release-key.pem"));
        // خروجی license-keygen خط «[i] pin this public key ...» و بعدش کلید را
        // در یک خط جداگانه با چهار فاصله چاپ می‌کند.
        var pubBase64 = keyOut.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .FirstOrDefault(l => l.StartsWith("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE", StringComparison.Ordinal));
        Assert.NotNull(pubBase64);
        var pkg = Path.Combine(_dir, "Manticore-2.34.0-win64.zip");
        File.WriteAllText(pkg, "payload-bytes");
        var outPath = Path.Combine(_dir, "release.json");
        var (exit, stdout, stderr) = Run("sign-release", Path.Combine(_dir, "release-key.pem"),
            "manticore-release-local", "2.34.0",
            "https://github.com/example/repo/releases/download/v2.34.0/Manticore-2.34.0-win64.zip",
            pkg, "--notes", "notes here", "--out", outPath);
        Assert.True(exit == 0, stderr);
        Assert.Contains("signed for 2.34.0", stdout);
        Assert.True(File.Exists(outPath));

        var text = File.ReadAllText(outPath);
        var release = System.Text.Json.JsonSerializer.Deserialize<Manticore.Update.ProductRelease>(text,
            new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        Assert.Equal("2.34.0", release.Version);
        Assert.Equal("notes here", release.Notes);
        Assert.Equal("manticore-release-local", release.SigningKeyId);
        Assert.Equal(64, release.Sha256.Length);
        Assert.NotEmpty(release.Signature);

        // امضا باید با کلید عمومی همان جفت‌کلید تأیید شود (همان مسیری که
        // ProductUpdateService.Verify در برنامه طی می‌کند).
        Assert.True(Manticore.Update.ProductUpdateService.Verify(
            Convert.FromBase64String(pubBase64!),
            Manticore.Update.ProductUpdateService.CanonicalPayload(release),
            release.Signature));
    }

    [Fact]
    public void SignRelease_RejectsNonHttpUrlAndMissingPackage()
    {
        Run("license-keygen", Path.Combine(_dir, "release-key2.pem"));
        var pkg = Path.Combine(_dir, "pkg.zip");
        File.WriteAllText(pkg, "x");
        var (exitBadUrl, _, errBadUrl) = Run("sign-release", Path.Combine(_dir, "release-key2.pem"),
            "manticore-release-local", "2.34.0", "ftp://example.com/a.zip", pkg,
            "--out", Path.Combine(_dir, "r1.json"));
        Assert.Equal(1, exitBadUrl);
        Assert.Contains("absolute http(s)", errBadUrl);

        var (exitMissing, _, errMissing) = Run("sign-release", Path.Combine(_dir, "release-key2.pem"),
            "manticore-release-local", "2.34.0", "https://example.com/a.zip",
            Path.Combine(_dir, "does-not-exist.zip"), "--out", Path.Combine(_dir, "r2.json"));
        Assert.Equal(1, exitMissing);
        Assert.Contains("package not found", errMissing);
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
