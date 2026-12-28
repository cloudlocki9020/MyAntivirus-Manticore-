using System.IO;
using Xunit;

namespace Manticore.App.Tests;

/// <summary>
/// پچ امنیتی مورد ۲: مسیر بارگذاری پایگاه امضا از دیسک نباید پوشهٔ کاری
/// («data» نسبی) را نامزد بداند و هر پایگاه بدون manifest امضاشده باید در
/// VerifyDatabaseOnDisk رد شود. این تست‌ها رفتار ثابتِ داده‌های مسیر را
/// می‌سنجند، نه UI.
/// </summary>
public class DatabaseSignatureGateTests
{
    [Fact]
    public void DataDirCandidates_DoesNotIncludeWorkingDirectoryData()
    {
        var candidates = MainWindow.DataDirCandidates();
        Assert.DoesNotContain("data", candidates);
        // هیچ نامزد نسبی دیگری هم نباید باشد؛ همه باید مسیر مطلق باشند.
        foreach (var c in candidates)
            Assert.True(Path.IsPathFullyQualified(c), $"candidate is not absolute: {c}");
    }

    [Fact]
    public void DataDirCandidates_IncludesInstallAndPerUserData()
    {
        var candidates = MainWindow.DataDirCandidates();
        Assert.Contains(Path.Combine(AppContext.BaseDirectory, "data"), candidates);
        Assert.Contains(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data"),
            candidates);
    }

    [Fact]
    public void VerifyDatabaseOnDisk_RejectsUnsignedDatabaseDroppedInWritableFolder()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-app-gate-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var db = Path.Combine(dir, "signatures.json");
            File.WriteAllText(db, "{\"Version\":\"9.9.9\",\"Entries\":[]}");
            // بدون manifest.json امضاشده → پایگاه باید رد شود.
            Assert.False(Manticore.Update.SignatureUpdateService.VerifyDatabaseOnDisk(db));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }
}
