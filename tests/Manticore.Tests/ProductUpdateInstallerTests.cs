using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>نصب بستهٔ به‌روزرسانی: استخراج امن، بررسی هش، جایگزینی و بازگشت.</summary>
public class ProductUpdateInstallerTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "manticore-installer", Guid.NewGuid().ToString("N"));

    public ProductUpdateInstallerTests() => Directory.CreateDirectory(_root);
    public void Dispose() { try { Directory.Delete(_root, true); } catch (IOException) { } }

    private string MakeZip(string name, params (string Path, string Content)[] entries)
    {
        var zip = Path.Combine(_root, name);
        using var archive = ZipFile.Open(zip, ZipArchiveMode.Create);
        foreach (var (path, content) in entries)
        {
            var e = archive.CreateEntry(path);
            using var w = new StreamWriter(e.Open(), Encoding.UTF8);
            w.Write(content);
        }
        return zip;
    }

    private static ProductRelease ReleaseFor(string zip, string version = "2.34.0")
    {
        using var fs = File.OpenRead(zip);
        return new ProductRelease
        {
            Version = version,
            Url = "https://updates.manticore.security/Manticore-" + version + "-win64.zip",
            Sha256 = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant(),
        };
    }

    [Fact]
    public void Install_ReplacesFilesAndKeepsBackup()
    {
        var install = Path.Combine(_root, "install");
        Directory.CreateDirectory(install);
        File.WriteAllText(Path.Combine(install, "Manticore.exe"), "old");
        File.WriteAllText(Path.Combine(install, "keep.txt"), "keep");

        var zip = MakeZip("pkg.zip", ("Manticore.exe", "new"), ("sub/data.json", "{}"));
        var release = ReleaseFor(zip);
        var installer = new ProductUpdateInstaller(install, _ => true) { ExpectedSignerSubject = null };
        var result = installer.Install(release, zip);

        Assert.True(result.Success, result.Message);
        Assert.Equal("new", File.ReadAllText(Path.Combine(install, "Manticore.exe")));
        Assert.Equal("{}", File.ReadAllText(Path.Combine(install, "sub", "data.json")));
        Assert.Equal("keep", File.ReadAllText(Path.Combine(install, "keep.txt")));
        Assert.True(Directory.GetDirectories(_root, "install.backup-*").Length == 1);
    }

    [Fact]
    public void RollbackToBackup_RestoresPreviousInstallation()
    {
        var install = Path.Combine(_root, "install-rb");
        Directory.CreateDirectory(install);
        File.WriteAllText(Path.Combine(install, "Manticore.exe"), "old");
        File.WriteAllText(Path.Combine(install, "release.json"), "{\"version\":\"2.33.0\"}");

        var zip = MakeZip("pkg-rb.zip", ("Manticore.exe", "new"), ("release.json", "{\"version\":\"2.34.0\"}"));
        var installer = new ProductUpdateInstaller(install, _ => true) { ExpectedSignerSubject = null };
        var installed = installer.Install(ReleaseFor(zip), zip);
        Assert.True(installed.Success, installed.Message);
        Assert.Equal("new", File.ReadAllText(Path.Combine(install, "Manticore.exe")));
        Assert.Equal("2.34.0", installer.ReadInstalledVersion());

        var rolledBack = installer.RollbackToBackup();
        Assert.True(rolledBack.Success, rolledBack.Message);
        Assert.Equal("old", File.ReadAllText(Path.Combine(install, "Manticore.exe")));
        Assert.Equal("2.33.0", installer.ReadInstalledVersion());
    }

    [Fact]
    public void RollbackToBackup_WithoutBackup_Fails()
    {
        var install = Path.Combine(_root, "install-rb2");
        Directory.CreateDirectory(install);
        var result = new ProductUpdateInstaller(install).RollbackToBackup();
        Assert.False(result.Success);
        Assert.Contains("no backup", result.Message);
    }

    [Fact]
    public void Install_RejectsHashMismatch()
    {
        var install = Path.Combine(_root, "install2");
        var zip = MakeZip("pkg2.zip", ("Manticore.exe", "new"));
        var release = ReleaseFor(zip);
        release.Sha256 = new string('0', 64);

        var result = new ProductUpdateInstaller(install) { ExpectedSignerSubject = null }.Install(release, zip);
        Assert.False(result.Success);
        Assert.Contains("hash mismatch", result.Message);
        Assert.False(Directory.Exists(install));
    }

    [Fact]
    public void Install_RejectsZipSlipEntry()
    {
        var install = Path.Combine(_root, "install3");
        var zip = MakeZip("pkg3.zip", ("../evil.txt", "boom"), ("ok.txt", "ok"));
        var release = ReleaseFor(zip);

        var result = new ProductUpdateInstaller(install) { ExpectedSignerSubject = null }.Install(release, zip);
        Assert.False(result.Success);
        Assert.Contains("escapes destination", result.Message);
        Assert.False(File.Exists(Path.Combine(_root, "evil.txt")));
    }

    [Fact]
    public void DryRun_DoesNotTouchInstallDirectory()
    {
        var install = Path.Combine(_root, "install4");
        var zip = MakeZip("pkg4.zip", ("a.txt", "a"));
        var result = new ProductUpdateInstaller(install) { ExpectedSignerSubject = null }.Install(ReleaseFor(zip), zip, dryRun: true);
        Assert.True(result.Success);
        Assert.Contains("dry run", result.Message);
        Assert.False(Directory.Exists(install));
    }

    [Fact]
    public void Install_RejectsZipBombByExpansionLimit()
    {
        // ورودی‌ای که اعلام حجمش کم است ولی واقعاً باد می‌شود (deflate) باید رد شود.
        var install = Path.Combine(_root, "install-bomb");
        var zip = Path.Combine(_root, "bomb.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            var entry = archive.CreateEntry("big.bin", CompressionLevel.Optimal);
            using var s = entry.Open();
            var chunk = new byte[1024 * 1024];
            for (var i = 0; i < 40; i++) s.Write(chunk);
        }
        // سقف نسبت را با نوشتن بایتی که خیلی خوب فشرده می‌شود می‌شکند.
        var result = new ProductUpdateInstaller(install) { ExpectedSignerSubject = null }.Install(ReleaseFor(zip), zip);
        Assert.False(result.Success);
        Assert.Contains("compression ratio", result.Message);
        Assert.False(Directory.Exists(install));
    }

    [Fact]
    public void Install_RejectsUnsignedExecutable()
    {
        var install = Path.Combine(_root, "install-sig");
        var zip = MakeZip("pkg-sig.zip", ("Manticore.exe", "new"));
        // تأییدکنندهٔ امضا همیشه false: بسته باید رد شود.
        var installer = new ProductUpdateInstaller(install, _ => false);
        var result = installer.Install(ReleaseFor(zip), zip);
        Assert.False(result.Success);
        Assert.Contains("unsigned", result.Message);
        Assert.False(File.Exists(Path.Combine(install, "Manticore.exe")));
    }

    [Fact]
    public void Install_AcceptsSignedExecutable_AndSkipsDataFiles()
    {
        var install = Path.Combine(_root, "install-sig2");
        var zip = MakeZip("pkg-sig2.zip", ("Manticore.exe", "new"), ("data/signatures.json", "{}"));
        var checkedPaths = new List<string>();
        var installer = new ProductUpdateInstaller(install, path =>
        {
            checkedPaths.Add(path);
            return true;
        }) { ExpectedSignerSubject = null };
        var result = installer.Install(ReleaseFor(zip), zip);
        Assert.True(result.Success, result.Message);
        Assert.Single(checkedPaths);
        Assert.EndsWith("Manticore.exe", checkedPaths[0], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Install_RejectsExecutableSignedByUnexpectedPublisher()
    {
        var install = Path.Combine(_root, "install-signer");
        var zip = MakeZip("pkg-signer.zip", ("Manticore.exe", "new"));
        var installer = new ProductUpdateInstaller(install, _ => true,
            _ => "CN=Someone Else Ltd, O=Elsewhere");
        installer.ExpectedSignerSubject = "CN=Manticore Security";
        var result = installer.Install(ReleaseFor(zip), zip);
        Assert.False(result.Success);
        Assert.Contains("unexpected publisher", result.Message);
        Assert.False(File.Exists(Path.Combine(install, "Manticore.exe")));
    }

    [Fact]
    public void Install_AcceptsExecutableSignedByExpectedPublisher()
    {
        var install = Path.Combine(_root, "install-signer2");
        var zip = MakeZip("pkg-signer2.zip", ("Manticore.exe", "new"));
        var installer = new ProductUpdateInstaller(install, _ => true,
            _ => "CN=Manticore Security, O=Manticore");
        installer.ExpectedSignerSubject = "CN=Manticore Security";
        var result = installer.Install(ReleaseFor(zip), zip);
        Assert.True(result.Success, result.Message);
    }

    [Fact]
    public void Install_RejectsPayloadWhoseSignerIsNotThePinnedPublisherByDefault()
    {
        // بدون تنظیم MANTICORE_SIGNER_SUBJECT هم ناشر پیش‌فرض pin شده است؛ بستهٔ
        // امضاشده با گواهی شخص ثالث نباید پذیرفته شود.
        var install = Path.Combine(_root, "install-signer-default");
        var zip = MakeZip("pkg-signer-default.zip", ("Manticore.exe", "new"));
        var installer = new ProductUpdateInstaller(install, _ => true,
            _ => "CN=Someone Else Ltd, O=Elsewhere");
        var pinned = installer.ExpectedSignerSubject;
        Assert.False(string.IsNullOrWhiteSpace(pinned));
        Assert.Contains(pinned, "CN=Manticore Security Suite, O=Manticore");
        var result = installer.Install(ReleaseFor(zip), zip);
        Assert.False(result.Success);
        Assert.Contains("unexpected publisher", result.Message);
        Assert.False(File.Exists(Path.Combine(install, "Manticore.exe")));
    }

    [Fact]
    public void Install_AcceptsPayloadSignedByDefaultPinnedPublisher()
    {
        var install = Path.Combine(_root, "install-signer-default2");
        var zip = MakeZip("pkg-signer-default2.zip", ("Manticore.exe", "new"));
        var installer = new ProductUpdateInstaller(install, _ => true,
            _ => "CN=Manticore Security Suite, O=Manticore");
        var result = installer.Install(ReleaseFor(zip), zip);
        Assert.True(result.Success, result.Message);
    }

    [Fact]
    public void ReadInstalledVersion_ReadsReleaseJson()
    {
        var install = Path.Combine(_root, "install5");
        Directory.CreateDirectory(install);
        File.WriteAllText(Path.Combine(install, "release.json"), "{\"version\":\"2.33.0\"}");
        Assert.Equal("2.33.0", new ProductUpdateInstaller(install).ReadInstalledVersion());
    }
}
