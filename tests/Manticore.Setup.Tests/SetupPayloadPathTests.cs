using System.IO;
using Manticore.Setup;
using Xunit;

namespace Manticore.Setup.Tests;

/// <summary>
/// تست‌های مسیر و پاک‌سازی نصاب (PR-19): مسیر نسبی payload، فهرست پوشه‌های
/// داده‌ای که حذف می‌شوند، و رفتار manifest نبود/خالی.
/// </summary>
public sealed class SetupPayloadPathTests : IDisposable
{
    private readonly string _root =
        Path.Combine(Path.GetTempPath(), "manticore-setup-path-" + Guid.NewGuid().ToString("N"));

    public SetupPayloadPathTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    [Fact]
    public void UserDataFolders_IncludesTheMachineScopedFolder()
    {
        var folders = InstallerEngine.UserDataFolders().ToList();
        var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Assert.Contains(Path.Combine(common, "Manticore"), folders);
        Assert.Contains(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore"), folders);
    }

    [Fact]
    public void ReadHashManifest_MissingFile_ReturnsEmpty()
    {
        var map = InstallerEngine.ReadHashManifest(Path.Combine(_root, "does-not-exist.txt"));
        Assert.Empty(map);
    }

    [Fact]
    public void VerifyPayloadIntegrity_EmptyManifest_ReportsNoManifest()
    {
        var payload = Path.Combine(_root, "payload");
        Directory.CreateDirectory(payload);
        File.WriteAllText(Path.Combine(payload, "Manticore.exe"), "x");

        var manifest = Path.Combine(payload, InstallerEngine.HashManifestName);
        File.WriteAllText(manifest, "# only comments\n");

        var result = InstallerEngine.VerifyPayloadIntegrity(payload, manifest);
        Assert.False(result.HasManifest);
        Assert.Equal(0, result.Verified);
    }

    [Fact]
    public void RelativeUnder_NormalizesMixedSeparators()
    {
        var root = Path.Combine(_root, "payload");
        var file = Path.Combine(root, "cli", "manticore.exe");
        var rel = InstallerEngine.RelativeUnder(file, root + Path.DirectorySeparatorChar);
        Assert.Equal(Path.Combine("cli", "manticore.exe"), rel);
    }

    [Fact]
    public void HashFileSha256_IsStableForTheSameContent()
    {
        var file = Path.Combine(_root, "same.txt");
        File.WriteAllText(file, "manticore");
        var a = InstallerEngine.HashFileSha256(file);
        var b = InstallerEngine.HashFileSha256(file);
        Assert.Equal(a, b);
        Assert.Equal(64, a.Length);
    }
}
