using Manticore.Core;
using Manticore.Core.Settings;
using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// «ریکاوری از خرابی»: تنظیمات و پایگاه امضا باید از فایل خراب/ناقص با نسخه‌ی
/// پشتیبان یا پیش‌فرض سالم برگردند، نه اینکه برنامه با استثنا بمیرد.
/// </summary>
public class CrashRecoveryTests
{
    private static string TempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-rec-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public void Settings_LoadFromCorruptFile_FallsBackToDefaults()
    {
        var dir = TempDir();
        try
        {
            var path = Path.Combine(dir, "settings.json");
            File.WriteAllText(path, "{ this is not json !!!");
            var settings = SettingsStore.Load(path);
            Assert.NotNull(settings);
            Assert.Equal("normal", settings.ProtectionMode);
            Assert.True(settings.StartWithWindows);
            Assert.Empty(settings.ExtraUpdateSources);
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void Settings_SaveIsAtomic_AndSurvivesReload()
    {
        var dir = TempDir();
        try
        {
            var path = Path.Combine(dir, "settings.json");
            var settings = new ManticoreSettings
            {
                ProtectionMode = "full",
                Exclusions = new List<string> { @"C:\Temp" },
                ExtraUpdateSources = new List<string> { "https://mirror.example.org/data" },
            };
            Assert.True(SettingsStore.Save(path, settings));
            Assert.False(File.Exists(path + ".tmp"));
            var loaded = SettingsStore.Load(path);
            Assert.Equal("full", loaded.ProtectionMode);
            Assert.Single(loaded.Exclusions);
            Assert.Single(loaded.ExtraUpdateSources);
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void SignatureDatabase_LoadFromCorruptFile_ThrowsTypedError()
    {
        var dir = TempDir();
        try
        {
            var file = Path.Combine(dir, "signatures.json");
            File.WriteAllText(file, "{ broken");
            // خرابی باید استثنای قابل‌گرفتن (نه AccessViolation/StackOverflow) بدهد تا
            // MainWindow بتواند به نسخه‌ی پشتیبان برگردد و برنامه زنده بماند.
            Assert.ThrowsAny<Exception>(() => SignatureDatabase.LoadFromFile(file));
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void SignatureDatabase_LoadFromMissingFile_ThrowsFileNotFound()
    {
        var dir = TempDir();
        try
        {
            Assert.Throws<FileNotFoundException>(() =>
                SignatureDatabase.LoadFromFile(Path.Combine(dir, "nope.json")));
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void Settings_Normalize_DropsBlankExtraSourcesAndDuplicates()
    {
        var settings = new ManticoreSettings
        {
            ExtraUpdateSources = new List<string> { "", "  ", "https://a.example.org/data", "https://a.example.org/data ", "https://b.example.org/data" }
        }.Normalize();
        Assert.Equal(2, settings.ExtraUpdateSources.Count);
        Assert.Equal("https://a.example.org/data", settings.ExtraUpdateSources[0]);
    }
}
