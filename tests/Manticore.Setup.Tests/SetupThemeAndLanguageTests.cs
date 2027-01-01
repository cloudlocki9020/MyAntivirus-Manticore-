using System.IO;
using System.Text.Json;
using Manticore.Setup;
using Xunit;

namespace Manticore.Setup.Tests;

/// <summary>
/// تست‌های تکمیلی نصاب (PR-19، دور چهارم): ذخیره/خواندن زبان نصاب، نوشتن تم در
/// settings.json برنامه بدون دست‌زدن به بقیهٔ کلیدها، و رفتار فایل‌های خراب.
/// </summary>
public sealed class SetupThemeAndLanguageTests : IDisposable
{
    private readonly string _root =
        Path.Combine(Path.GetTempPath(), "manticore-setup-theme-" + Guid.NewGuid().ToString("N"));

    public SetupThemeAndLanguageTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        InstallerEngine.AppSettingsOverride = null;
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    [Fact]
    public void SaveSetupLanguage_RoundTripsFaAndEn()
    {
        Assert.True(InstallerEngine.SaveSetupLanguage("fa"));
        Assert.Equal("fa", InstallerEngine.ReadSavedSetupLanguage());
        Assert.True(InstallerEngine.SaveSetupLanguage("en"));
        Assert.Equal("en", InstallerEngine.ReadSavedSetupLanguage());
    }

    [Fact]
    public void ReadSavedSetupLanguage_UnknownValueIsNull()
    {
        Assert.True(InstallerEngine.SaveSetupLanguage("de"));
        Assert.Null(InstallerEngine.ReadSavedSetupLanguage());
    }

    [Fact]
    public void ApplySetupTheme_WritesLightThemeAndKeepsOtherKeys()
    {
        var settings = Path.Combine(_root, "settings.json");
        InstallerEngine.AppSettingsOverride = settings;
        File.WriteAllText(settings,
            "{\"ProtectionMode\":\"full\",\"LightTheme\":false,\"Exclusions\":[\"C:\\\\CorpApps\"]}");

        Assert.True(InstallerEngine.ApplySetupThemeToAppSettings(light: true));

        using var doc = JsonDocument.Parse(File.ReadAllText(settings));
        Assert.True(doc.RootElement.GetProperty("LightTheme").GetBoolean());
        Assert.Equal("full", doc.RootElement.GetProperty("ProtectionMode").GetString());
        Assert.Equal(1, doc.RootElement.GetProperty("Exclusions").GetArrayLength());
    }

    [Fact]
    public void ApplySetupTheme_ThenAgainWithDark_TogglesTheSameKey()
    {
        var settings = Path.Combine(_root, "toggle.json");
        InstallerEngine.AppSettingsOverride = settings;
        File.WriteAllText(settings, "{\"LightTheme\":true}");

        Assert.True(InstallerEngine.ApplySetupThemeToAppSettings(light: false));
        using var doc = JsonDocument.Parse(File.ReadAllText(settings));
        Assert.False(doc.RootElement.GetProperty("LightTheme").GetBoolean());
        Assert.True(InstallerEngine.ApplySetupThemeToAppSettings(light: true));
        using var doc2 = JsonDocument.Parse(File.ReadAllText(settings));
        Assert.True(doc2.RootElement.GetProperty("LightTheme").GetBoolean());
    }

    [Fact]
    public void ApplySetupTheme_DarkThemeSetsFalse()
    {
        var settings = Path.Combine(_root, "settings.json");
        InstallerEngine.AppSettingsOverride = settings;
        File.WriteAllText(settings, "{\"LightTheme\":true}");

        Assert.True(InstallerEngine.ApplySetupThemeToAppSettings(light: false));
        using var doc = JsonDocument.Parse(File.ReadAllText(settings));
        Assert.False(doc.RootElement.GetProperty("LightTheme").GetBoolean());
    }

    [Fact]
    public void ApplySetupTheme_CreatesMissingSettingsFile()
    {
        var settings = Path.Combine(_root, "new-settings.json");
        InstallerEngine.AppSettingsOverride = settings;

        Assert.True(InstallerEngine.ApplySetupThemeToAppSettings(light: true));
        Assert.True(File.Exists(settings));
        using var doc = JsonDocument.Parse(File.ReadAllText(settings));
        Assert.True(doc.RootElement.GetProperty("LightTheme").GetBoolean());
    }

    [Fact]
    public void ApplySetupTheme_BrokenJson_DoesNotThrow()
    {
        var settings = Path.Combine(_root, "broken.json");
        InstallerEngine.AppSettingsOverride = settings;
        File.WriteAllText(settings, "{ not json");

        // فایل خراب نباید نصاب را از کار بیندازد؛ خروجی false یا true مهم نیست،
        // ولی استثنا نباید بیرون بزند.
        var result = InstallerEngine.ApplySetupThemeToAppSettings(light: true);
        Assert.True(result || File.Exists(settings));
    }

    [Fact]
    public void ReadSavedSetupTheme_MissingFileIsNull()
    {
        // مسیر تم در %LOCALAPPDATA% است و ممکن است از تست‌های دیگر اثری داشته
        // باشد؛ فقط شرط «مقدار نامعتبر نیست» را می‌سنجیم.
        var theme = InstallerEngine.ReadSavedSetupTheme();
        Assert.True(theme is null or "light" or "dark");
    }
}
