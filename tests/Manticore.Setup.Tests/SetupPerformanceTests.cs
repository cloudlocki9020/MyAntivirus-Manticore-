using System.Diagnostics;
using System.IO;
using System.Text;
using Manticore.Setup;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Setup.Tests;

/// <summary>
/// تست‌های عملکردی و رگرسیون نصاب: مسیر نسبی بسته، کش نسخهٔ محصول،
/// ترجمهٔ پیام‌های موتور و نوشتن تم روی settings.json برنامه.
/// </summary>
public sealed class SetupPerformanceTests : IDisposable
{
    private readonly ITestOutputHelper _output;
    private readonly string _root;

    public SetupPerformanceTests(ITestOutputHelper output)
    {
        _output = output;
        _root = Path.Combine(Path.GetTempPath(), "manticore-setup-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
    }

    public void Dispose()
    {
        InstallerEngine.AppSettingsOverride = null;
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    [Fact]
    public void RelativeUnder_StripsRootAndSeparator()
    {
        var root = Path.Combine(_root, "payload");
        Assert.Equal(Path.Combine("bin", "app.exe"),
            InstallerEngine.RelativeUnder(Path.Combine(root, "bin", "app.exe"), root));
        Assert.Equal("app.exe", InstallerEngine.RelativeUnder(Path.Combine(root, "app.exe"), root));
        // ریشه با جداکنندهٔ انتهایی
        Assert.Equal(Path.Combine("sub", "x.dll"),
            InstallerEngine.RelativeUnder(Path.Combine(root, "sub", "x.dll"), root + Path.DirectorySeparatorChar));
    }

    [Fact]
    public void RelativeUnder_DoesNotConfuseSiblingPrefix()
    {
        // «C:\abc» نباید «C:\abcd\x» را به‌عنوان زیرریشه بگیرد.
        var root = Path.Combine(_root, "abc");
        var other = Path.Combine(_root, "abcd", "x.dll");
        Assert.Equal("x.dll", InstallerEngine.RelativeUnder(other, root));
    }

    [Fact]
    public void RelativeUnder_FallsBackToFileNameWhenOutside()
    {
        var root = Path.Combine(_root, "payload");
        var other = Path.Combine(_root, "elsewhere", "y.txt");
        Assert.Equal("y.txt", InstallerEngine.RelativeUnder(other, root));
    }

    [Fact]
    public void ProductVersion_IsCachedAndStable()
    {
        InstallerEngine.ResetProductVersionCache();
        var first = InstallerEngine.ProductVersion();
        Assert.False(string.IsNullOrWhiteSpace(first));
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 10000; i++) InstallerEngine.ProductVersion();
        sw.Stop();
        _output.WriteLine($"10000 cached ProductVersion calls: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 500, $"too slow: {sw.ElapsedMilliseconds} ms");
        Assert.Equal(first, InstallerEngine.ProductVersion());
    }

    [Fact]
    public void ApplySetupTheme_WritesLightThemeAndKeepsOtherKeys()
    {
        var settings = Path.Combine(_root, "settings.json");
        File.WriteAllText(settings, "{\"LightTheme\": false, \"Exclusions\": [\"C:\\\\Temp\"], \"Level\": \"full\"}",
            new UTF8Encoding(false));
        InstallerEngine.AppSettingsOverride = settings;

        Assert.True(InstallerEngine.ApplySetupThemeToAppSettings(light: true));
        var text = File.ReadAllText(settings);
        Assert.Contains("\"LightTheme\": true", text);
        Assert.Contains("Exclusions", text);
        Assert.Contains("\"Level\": \"full\"", text);

        Assert.True(InstallerEngine.ApplySetupThemeToAppSettings(light: false));
        Assert.Contains("\"LightTheme\": false", File.ReadAllText(settings));
    }

    [Fact]
    public void ApplySetupTheme_CreatesMissingSettingsFile()
    {
        var settings = Path.Combine(_root, "fresh", "settings.json");
        InstallerEngine.AppSettingsOverride = settings;
        Assert.True(InstallerEngine.ApplySetupThemeToAppSettings(light: true));
        Assert.True(File.Exists(settings));
        Assert.Contains("\"LightTheme\": true", File.ReadAllText(settings));
    }

    [Fact]
    public void ApplySetupTheme_IsFast()
    {
        var settings = Path.Combine(_root, "bench", "settings.json");
        InstallerEngine.AppSettingsOverride = settings;
        InstallerEngine.ApplySetupThemeToAppSettings(light: true);

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 200; i++) InstallerEngine.ApplySetupThemeToAppSettings(light: i % 2 == 0);
        sw.Stop();
        _output.WriteLine($"200 theme writes: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 4000, $"too slow: {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void SetupLanguages_TranslateEngineMessages()
    {
        SetupLanguages.Current = SetupLanguage.Persian;
        Assert.Equal("در حال آماده‌سازی…", SetupLanguages.LocalizeEngineMessage("Preparing…"));
        Assert.Equal("در حال کپی فایل‌ها… 120/657",
            SetupLanguages.LocalizeEngineMessage("Copying files… 120/657"));
        Assert.Equal("نصب کامل شد.", SetupLanguages.LocalizeEngineMessage("Installation complete."));
        Assert.Equal("Manticore Security Suite حذف شد.", SetupLanguages.LocalizeEngineMessage("Manticore Security Suite was removed."));

        SetupLanguages.Current = SetupLanguage.English;
        Assert.Equal("Preparing…", SetupLanguages.LocalizeEngineMessage("Preparing…"));
        Assert.Equal("Manticore Setup", SetupLanguages.T("Window.Install.Title"));
        SetupLanguages.Current = SetupLanguage.Persian;
    }

    [Fact]
    public void SetupLanguages_DetectHonoursForcedLanguage()
    {
        // Detect رشتهٔ خام «--lang=fa» را نمی‌شناسد؛ پنجره‌ها ابتدا پیشوند «--lang» را
        // با TrimStart('=', ':') می‌برند و بعد همین مقدار را می‌دهند.
        Assert.Equal(SetupLanguage.English, SetupLanguages.Detect("en"));
        Assert.Equal(SetupLanguage.Persian, SetupLanguages.Detect("fa"));
        Assert.Equal(SetupLanguage.English, SetupLanguages.Detect("EN"));
        Assert.Equal(SetupLanguage.Persian, SetupLanguages.Detect("fa-IR"));
    }

    [Fact]
    public void FindSwitch_ReturnsFirstMatchingArgument()
    {
        var args = new[] { "setup.exe", "--lang=en", "--theme=light" };
        Assert.Equal("--lang=en", InstallWindow.FindSwitch(args, "--lang"));
        Assert.Equal("--theme=light", InstallWindow.FindSwitch(args, "--theme"));
        Assert.Null(InstallWindow.FindSwitch(args, "--settings-file"));
    }


    [Fact]
    public void IsCliPayloadFile_MatchesOnlyCliFolder()
    {
        var root = Path.Combine(_root, "payload");
        Assert.True(InstallerEngine.IsCliPayloadFile(Path.Combine(root, "cli", "manticore.exe"), root));
        Assert.True(InstallerEngine.IsCliPayloadFile(Path.Combine(root, "cli", "sub", "x.dll"), root));
        Assert.True(InstallerEngine.IsCliPayloadFile(Path.Combine(root, "CLI", "manticore.exe"), root));
        // پوشه‌های با پیشوند مشابه نباید اشتباه گرفته شوند
        Assert.False(InstallerEngine.IsCliPayloadFile(Path.Combine(root, "client", "x.dll"), root));
        Assert.False(InstallerEngine.IsCliPayloadFile(Path.Combine(root, "cli2", "x.dll"), root));
        Assert.False(InstallerEngine.IsCliPayloadFile(Path.Combine(root, "Manticore.exe"), root));
        Assert.False(InstallerEngine.IsCliPayloadFile(Path.Combine(root, "cli"), root));
    }

    [Fact]
    public void ProductVersion_StillReadsAssemblyVersion()
    {
        InstallerEngine.ResetProductVersionCache();
        Assert.Matches(@"^\d+\.\d+", InstallerEngine.ProductVersion());
    }

    // ---------------------------------------------------------------------
    // یکپارچگی بستهٔ نصب (SHA256SUMS.txt)
    // ---------------------------------------------------------------------

    [Fact]
    public void ReadHashManifest_ParsesSha256SumFormat()
    {
        var manifest = Path.Combine(_root, "SHA256SUMS.txt");
        var hash = new string('a', 64);
        File.WriteAllText(manifest,
            "# comment\n" + hash + "  Manticore.exe\n" + hash + "  cli/manticore.exe\n" + "garbage line\n");
        var map = InstallerEngine.ReadHashManifest(manifest);
        Assert.Equal(2, map.Count);
        Assert.Equal(hash, map["Manticore.exe"]);
        Assert.Equal(hash, map["cli/manticore.exe"]);
    }

    [Fact]
    public void ReadHashManifest_IgnoresTraversalAndShortHashes()
    {
        var manifest = Path.Combine(_root, "SHA256SUMS.txt");
        File.WriteAllText(manifest,
            new string('a', 64) + "  ../escape.dll\n" + "abc  short.exe\n" + new string('b', 64) + "  ok.dll\n");
        var map = InstallerEngine.ReadHashManifest(manifest);
        Assert.Single(map);
        Assert.True(map.ContainsKey("ok.dll"));
    }

    [Fact]
    public void VerifyPayloadIntegrity_AcceptsMatchingHashes()
    {
        var payload = Path.Combine(_root, "payload");
        Directory.CreateDirectory(payload);
        var exe = Path.Combine(payload, "Manticore.exe");
        File.WriteAllText(exe, "binary-content");
        var manifest = Path.Combine(payload, InstallerEngine.HashManifestName);
        File.WriteAllText(manifest,
            InstallerEngine.HashFileSha256(exe) + "  Manticore.exe\n");

        var result = InstallerEngine.VerifyPayloadIntegrity(payload, manifest);
        Assert.True(result.HasManifest);
        Assert.Equal(1, result.Verified);
        Assert.Empty(result.Mismatched);
    }

    [Fact]
    public void VerifyPayloadIntegrity_ReportsTamperedFile()
    {
        var payload = Path.Combine(_root, "payload");
        Directory.CreateDirectory(payload);
        var exe = Path.Combine(payload, "Manticore.exe");
        File.WriteAllText(exe, "original");
        var manifest = Path.Combine(payload, InstallerEngine.HashManifestName);
        File.WriteAllText(manifest,
            InstallerEngine.HashFileSha256(exe) + "  Manticore.exe\n");
        // دست‌کاری پس از ساخت مانیفست
        File.WriteAllText(exe, "tampered");

        var result = InstallerEngine.VerifyPayloadIntegrity(payload, manifest);
        Assert.True(result.HasManifest);
        Assert.Equal(0, result.Verified);
        Assert.Single(result.Mismatched);
        Assert.Equal("Manticore.exe", result.Mismatched[0]);
    }

    [Fact]
    public void VerifyPayloadIntegrity_WithoutManifestIsNotAFailure()
    {
        var payload = Path.Combine(_root, "payload");
        Directory.CreateDirectory(payload);
        File.WriteAllText(Path.Combine(payload, "Manticore.exe"), "x");
        var result = InstallerEngine.VerifyPayloadIntegrity(payload, Path.Combine(payload, InstallerEngine.HashManifestName));
        Assert.False(result.HasManifest);
        Assert.Empty(result.Mismatched);
    }

    [Fact]
    public void VerifyPayloadIntegrity_ExtraUnlistedFileIsReportedSeparately()
    {
        var payload = Path.Combine(_root, "payload");
        Directory.CreateDirectory(payload);
        var exe = Path.Combine(payload, "Manticore.exe");
        File.WriteAllText(exe, "a");
        var manifest = Path.Combine(payload, InstallerEngine.HashManifestName);
        File.WriteAllText(manifest, InstallerEngine.HashFileSha256(exe) + "  Manticore.exe\n");
        File.WriteAllText(Path.Combine(payload, "extra.dll"), "b");

        var result = InstallerEngine.VerifyPayloadIntegrity(payload, manifest);
        Assert.Empty(result.Mismatched);
        Assert.Single(result.MissingFromManifest);
        Assert.Equal("extra.dll", result.MissingFromManifest[0]);
    }

    [Fact]
    public void PayloadFiles_ThrowsReadableErrorWhenPayloadMissing()
    {
        // در محیط تست، Manticore.exe کنار اسمبلی تست نیست.
        if (File.Exists(Path.Combine(InstallerEngine.PayloadDirectory, "Manticore.exe"))) return;
        var ex = Assert.Throws<FileNotFoundException>(() => InstallerEngine.PayloadFiles());
        Assert.Contains("Installation payload not found", ex.Message);
    }
}
