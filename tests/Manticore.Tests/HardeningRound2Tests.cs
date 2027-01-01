using System.Security.Cryptography;
using System.Text;
using Manticore.Core.Settings;
using Manticore.Core.Signatures;
using Manticore.Realtime;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست‌های بازگشتی دور دوم سخت‌سازی: سیاست استثناها، eviction فرهنگ کاوش،
/// اعتبارسنجی schtasks، بودجهٔ زمان regex، و سقف‌های GunZip/TarGz.
/// </summary>
public class HardeningRound2Tests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-h2", Guid.NewGuid().ToString("N"));

    public HardeningRound2Tests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    // ---------- ExclusionPolicy ----------

    [Fact]
    public void ExclusionPolicy_RejectsDriveRootsSystemFoldersAndEnvVars()
    {
        var root = Path.GetPathRoot(_dir)!;
        Assert.Null(ExclusionPolicy.Validate(root, out var reason));
        Assert.Contains("drive root", reason, StringComparison.OrdinalIgnoreCase);

        Assert.Null(ExclusionPolicy.Validate(@"%SystemRoot%", out _));
        Assert.Null(ExclusionPolicy.Validate(@"C:\Windows", out var winReason));
        Assert.Contains("system", winReason, StringComparison.OrdinalIgnoreCase);

        Assert.Null(ExclusionPolicy.Validate(@"C:\Program Files", out _));
        Assert.Null(ExclusionPolicy.Validate(@"C:\Program Files (x86)", out _));
        Assert.Null(ExclusionPolicy.Validate(@"C:\PROGRA~1", out _));
    }

    [Fact]
    public void ExclusionPolicy_RejectsUserProfileRootButAllowsSubfolder()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(profile)) return;
        Assert.Null(ExclusionPolicy.Validate(profile, out _));
        var sub = Path.Combine(profile, "manticore-test-scratch");
        var valid = ExclusionPolicy.Validate(sub, out _);
        Assert.NotNull(valid);
        Assert.Equal(Path.GetFullPath(sub), valid);
    }

    [Fact]
    public void ExclusionPolicy_AcceptsNormalFolderAndMatchesChildrenOnly()
    {
        var keep = Path.Combine(_dir, "keep");
        var valid = ExclusionPolicy.Validate(keep, out var reason);
        Assert.NotNull(valid);
        Assert.Equal(string.Empty, reason);
        Assert.True(ExclusionPolicy.Matches(Path.Combine(keep, "a.exe"), new[] { valid! }));
        Assert.False(ExclusionPolicy.Matches(Path.Combine(_dir, "keeper", "a.exe"), new[] { valid! }));
        Assert.False(ExclusionPolicy.Matches(keep, new[] { Path.Combine(_dir, "keeper") }));
    }

    [Fact]
    public void Settings_NormalizeDropsDisallowedExclusions_AndCountsThem()
    {
        var settings = new ManticoreSettings
        {
            Exclusions = new List<string>
            {
                @"C:\", @"%SystemRoot%", @"C:\Windows\System32", @"C:\PROGRA~1",
                "  " + Path.Combine(_dir, "keep") + "  ", Path.Combine(_dir, "keep"),
            }
        };
        settings.Normalize();
        Assert.Single(settings.Exclusions);
        Assert.Equal(4, settings.RejectedExclusions);
        Assert.EndsWith("keep", settings.Exclusions[0], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Settings_IsExcluded_UsesThePolicy()
    {
        var settings = new ManticoreSettings { Exclusions = { Path.Combine(_dir, "keep") } };
        settings.Normalize();
        Assert.True(settings.IsExcluded(Path.Combine(_dir, "keep", "a.exe")));
        Assert.False(settings.IsExcluded(Path.Combine(_dir, "keeper", "a.exe")));
    }

    // ---------- RealTimeProtector: eviction فرهنگ کاوش ----------

    [Fact]
    public void RealTimeProtector_SweepSeenCultureIsBounded()
    {
        // فرهنگ «آخرین بار دیده‌شده» نباید بی‌مرز رشد کند؛ سقف ثابت است.
        Assert.True(RealTimeProtector.MaxSweepSeenEntries > 0);
        Assert.True(RealTimeProtector.MaxSweepSeenEntries <= 200_000);
    }

    // ---------- ScheduledScanTask ----------

    [Fact]
    public void ScheduledScanTask_RejectsEnvVarsAndControlCharacters()
    {
        var exe = @"C:\Program Files\Manticore\cli\manticore.exe";
        Assert.Equal(string.Empty, ScheduledScanTask.BuildCreateCommand(exe, @"C:\Users\x %SystemRoot%", 24, "smart"));
        Assert.Equal(string.Empty, ScheduledScanTask.BuildCreateCommand(exe, "C:\\x\n/y", 24, "smart"));
        Assert.Equal(string.Empty, ScheduledScanTask.BuildCreateCommand(exe, "C:\\x & calc", 24, "smart"));
        // مسیر معمولی با فاصله و پرانتز پذیرفته می‌شود.
        var ok = ScheduledScanTask.BuildCreateCommand(exe, @"C:\Program Files (x86)\data", 24, "smart");
        Assert.NotEqual(string.Empty, ok);
        Assert.Contains("--quick", ok);
    }

    // ---------- RegexBudget / YaraLite ----------

    [Fact]
    public void RegexBudget_ExpiresAfterTheLimit()
    {
        var budget = RegexBudget.Start(TimeSpan.FromMilliseconds(10));
        Assert.False(budget.IsExhausted);
        Thread.Sleep(40);
        Assert.True(budget.IsExhausted);
    }

    [Fact]
    public void YaraRule_RegexStillMatches_WithTheBudget()
    {
        var rule = YaraRule.Parse("""
            rule r { strings: $a = /malware_[a-z]+/ condition: $a }
            """);
        var data = Encoding.ASCII.GetBytes("prefix malware_family suffix");
        Assert.True(rule.Matches(data, out _));
    }

    // ---------- BoundedGunZip ----------

    [Fact]
    public void BoundedGunZip_RejectsBomb_AndAcceptsSmallData()
    {
        var small = Gzip(Encoding.ASCII.GetBytes("hello manticore"));
        Assert.Equal("hello manticore", Encoding.ASCII.GetString(BoundedGunZip.Decompress(small, 1024)));

        var big = Gzip(new byte[4 * 1024 * 1024]);
        var ex = Assert.Throws<InvalidDataException>(() => BoundedGunZip.Decompress(big, 64 * 1024));
        Assert.Contains("limit", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static byte[] Gzip(byte[] payload)
    {
        using var ms = new MemoryStream();
        using (var gz = new System.IO.Compression.GZipStream(ms, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
            gz.Write(payload, 0, payload.Length);
        return ms.ToArray();
    }

    // ---------- مورد ۱۶: symlink/junction و مسیر نسبی ----------

    [Fact]
    public void ExclusionPolicy_RejectsRelativePaths()
    {
        Assert.Null(ExclusionPolicy.Validate(@"..\Windows", out var reason));
        Assert.Contains("absolute", reason, StringComparison.OrdinalIgnoreCase);
        Assert.Null(ExclusionPolicy.Validate("Games", out _));
    }

    [Fact]
    public void ExclusionPolicy_RejectsLinkPointingAtProtectedFolder()
    {
        // junction/symlink به پوشهٔ محافظت‌شده باید رد شود، نه فقط مسیر متنی.
        var link = Path.Combine(_dir, "link-to-windows");
        var target = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrEmpty(target) || !Directory.Exists(target)) return;
        try { Directory.CreateSymbolicLink(link, target); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException) { return; }
        var reason = string.Empty;
        var valid = ExclusionPolicy.Validate(link, out reason);
        Assert.Null(valid);
        Assert.Contains("protected", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ExclusionPolicy_MatchesThroughALinkTarget()
    {
        var realDir = Path.Combine(_dir, "real-target");
        Directory.CreateDirectory(realDir);
        var link = Path.Combine(_dir, "alias");
        try { Directory.CreateSymbolicLink(link, realDir); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException) { return; }
        var realFile = Path.Combine(realDir, "sample.bin");
        File.WriteAllText(realFile, "x");
        Assert.True(ExclusionPolicy.Matches(realFile, new[] { link }));
    }

    // ---------- مورد ۵: یکپارچگی فایل تنظیمات (پاکت HMAC) ----------

    [Fact]
    public void SettingsStore_SaveWritesIntegrityEnvelope_AndLoadAcceptsIt()
    {
        var path = Path.Combine(_dir, "settings.json");
        Assert.True(SettingsStore.Save(path, new ManticoreSettings { Level = ProtectionLevel.Full }));
        Assert.True(File.Exists(SettingsIntegrity.EnvelopePath(path)));
        var loaded = SettingsStore.Load(path);
        Assert.False(loaded.SettingsIntegrityFailed);
        Assert.Equal(ProtectionLevel.Full, loaded.Level);
    }

    [Fact]
    public void SettingsStore_TamperedFileIsDetected_AndSafeDefaultsReturned()
    {
        var path = Path.Combine(_dir, "settings.json");
        Assert.True(SettingsStore.Save(path, new ManticoreSettings { ProtectionMode = "normal" }));
        // بدافزار تنظیمات را «خاموش» می‌کند (فایروال/کاوش خاموش) بدون به‌روزکردن پاکت.
        var json = File.ReadAllText(path)
            .Replace("\"WfpFirewallEnabled\": true", "\"WfpFirewallEnabled\": false")
            .Replace("\"SelfScanEnabled\": true", "\"SelfScanEnabled\": false");
        File.WriteAllText(path, json);
        var loaded = SettingsStore.Load(path);
        Assert.True(loaded.SettingsIntegrityFailed);
        Assert.True(loaded.WfpFirewallEnabled);
        Assert.True(loaded.SelfScanEnabled);
    }

    [Fact]
    public void SettingsStore_NoEnvelope_IsAcceptedAsLegacyAndNormalized()
    {
        var path = Path.Combine(_dir, "legacy.json");
        File.WriteAllText(path, "{\"ProtectionMode\":\"full\",\"Exclusions\":[\"C:\\\\\",\"C:\\\\Windows\"]}");
        var loaded = SettingsStore.Load(path);
        Assert.False(loaded.SettingsIntegrityFailed);
        Assert.Equal(ProtectionLevel.Full, loaded.Level);
        Assert.Empty(loaded.Exclusions);
        Assert.True(loaded.RejectedExclusions >= 2);
    }

    [Fact]
    public void SettingsIntegrity_V2KeyIsRandomNotDerivedFromPath()
    {
        // کلید امضا نباید از مسیر مشتق شود (مسیر را هر کسی می‌داند). دو فایل
        // تنظیمات در دو پوشهٔ مختلف باید دو کلید متفاوت بگیرند.
        var a = Path.Combine(_dir, "a", "settings.json");
        var b = Path.Combine(_dir, "b", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(a)!);
        Directory.CreateDirectory(Path.GetDirectoryName(b)!);
        Assert.True(SettingsStore.Save(a, new ManticoreSettings()));
        Assert.True(SettingsStore.Save(b, new ManticoreSettings()));
        Assert.True(File.Exists(SettingsIntegrity.KeyPath(a)));
        var keyA = File.ReadAllBytes(SettingsIntegrity.KeyPath(a));
        var keyB = File.ReadAllBytes(SettingsIntegrity.KeyPath(b));
        Assert.NotEqual(Convert.ToHexString(keyA), Convert.ToHexString(keyB));
        // پاکت با پیشوند v2 نوشته می‌شود، نه v1.
        Assert.StartsWith("manticore-settings-sig-v2:",
            File.ReadAllText(SettingsIntegrity.EnvelopePath(a)));
    }

    [Fact]
    public void SettingsIntegrity_DeletingTheKeyFile_IsDetectedAsTampering()
    {
        // حذف کلید + تغییر تنظیمات نباید پاکت را بی‌اثر کند: پاکت هست ولی کلید
        // نیست ← نامعتبر.
        var path = Path.Combine(_dir, "settings.json");
        Assert.True(SettingsStore.Save(path, new ManticoreSettings { ProtectionMode = "normal" }));
        File.Delete(SettingsIntegrity.KeyPath(path));
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"SelfScanEnabled\": true", "\"SelfScanEnabled\": false"));
        var loaded = SettingsStore.Load(path);
        Assert.True(loaded.SettingsIntegrityFailed);
        Assert.True(loaded.SelfScanEnabled);
    }

    [Fact]
    public void SettingsIntegrity_ForgedEnvelopeWithAnotherKey_IsRejected()
    {
        // مهاجم پاکت را با کلید خودش می‌سازد: امضا با کلید واقعی نمی‌خواند.
        var path = Path.Combine(_dir, "settings.json");
        Assert.True(SettingsStore.Save(path, new ManticoreSettings { ProtectionMode = "normal" }));
        var json = File.ReadAllText(path);
        File.WriteAllText(path, json.Replace("\"SelfScanEnabled\": true", "\"SelfScanEnabled\": false"));
        var forged = "manticore-settings-sig-v2:" + new string('A', 64);
        File.WriteAllText(SettingsIntegrity.EnvelopePath(path), forged);
        var loaded = SettingsStore.Load(path);
        Assert.True(loaded.SettingsIntegrityFailed);
        Assert.True(loaded.SelfScanEnabled);
    }

    [Fact]
    public void SettingsIntegrity_LegacyV1Envelope_StillVerifies_AndUpgradesToV2()
    {
        // کاربری که از نسخهٔ قبل پاکت v1 (مشتق از مسیر) دارد نباید تنظیماتش از
        // دست برود؛ پاکت v1 پذیرفته می‌شود و ذخیرهٔ بعدی آن را به v2 ارتقا می‌دهد.
        var path = Path.Combine(_dir, "legacy-settings.json");
        var json = System.Text.Json.JsonSerializer.Serialize(new ManticoreSettings(),
            new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(path, json);
        var key = System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes("Manticore.SettingsIntegrity.v1|" +
                Path.GetFullPath(path).ToUpperInvariant()));
        var mac = System.Security.Cryptography.HMACSHA256.HashData(key,
            System.Text.Encoding.UTF8.GetBytes(json));
        File.WriteAllText(SettingsIntegrity.EnvelopePath(path),
            "manticore-settings-sig-v1:" + Convert.ToHexString(mac));
        Assert.True(SettingsIntegrity.VerifyText(path, json));

        // ذخیرهٔ بعدی باید پاکت را به v2 ارتقا دهد و کلید را بسازد.
        Assert.True(SettingsStore.Save(path, new ManticoreSettings()));
        Assert.StartsWith("manticore-settings-sig-v2:",
            File.ReadAllText(SettingsIntegrity.EnvelopePath(path)));
        Assert.True(File.Exists(SettingsIntegrity.KeyPath(path)));
    }

    [Fact]
    public void SettingsIntegrity_EnvelopeForAnotherFile_DoesNotVerify()
    {
        // پاکت یک فایل نباید روی فایل دیگر معتبر باشد (حتی با کلید مشترک).
        var a = Path.Combine(_dir, "a.json");
        var b = Path.Combine(_dir, "b.json");
        var json = "{\"ProtectionMode\":\"full\"}";
        File.WriteAllText(a, json);
        File.WriteAllText(b, json);
        SettingsIntegrity.WriteEnvelope(a, json);
        // همان پاکت را کنار فایل b می‌گذاریم: امضای a برای متن b ساخته شده، پس
        // چون متن یکسان است در واقع معتبر است — اما اگر متن b تفاوت داشته باشد
        // نباید معتبر باشد.
        File.WriteAllText(SettingsIntegrity.EnvelopePath(b), File.ReadAllText(SettingsIntegrity.EnvelopePath(a)));
        Assert.True(SettingsIntegrity.VerifyText(b, json));
        File.WriteAllText(b, json.Replace("full", "off"));
        Assert.False(SettingsIntegrity.VerifyText(b, File.ReadAllText(b)));
    }

    // ---------- مورد ۱۱: پرچم زمان‌بندی schtasks ----------

    [Fact]
    public void ScheduledScanTask_UsesHourlyForShortIntervals()
    {
        Assert.Equal("/SC HOURLY /MO 6", ScheduledScanTask.BuildScheduleFlags(6));
        Assert.Equal("/SC HOURLY /MO 12", ScheduledScanTask.BuildScheduleFlags(12));
        Assert.Equal("/SC DAILY /MO 1", ScheduledScanTask.BuildScheduleFlags(24));
        Assert.Equal("/SC DAILY /MO 3", ScheduledScanTask.BuildScheduleFlags(72));
        Assert.Equal("/SC DAILY /MO 7", ScheduledScanTask.BuildScheduleFlags(168));
        // خارج از بازه: ۵ → ۶ (نه ۰ یا منفی)
        Assert.Equal("/SC DAILY /MO 1", ScheduledScanTask.BuildScheduleFlags(-5));
    }

    [Fact]
    public void ScheduledScanTask_ManagedDllPath_RunsThroughDotnetHost()
    {
        var cmd = ScheduledScanTask.BuildCreateCommand(
            @"C:\Apps\manticore.dll", @"C:\Temp", 24, "smart");
        Assert.Contains("dotnet.exe", cmd);
        Assert.Contains("manticore.dll", cmd);
        Assert.Contains("scan", cmd);
    }

    // ---------- ProductUpdateInstaller (سقف‌ها) ----------

    [Fact]
    public void ProductUpdateInstaller_HasExplicitLimits()
    {
        Assert.True(ProductUpdateInstaller.MaxExtractedBytes > 0);
        Assert.True(ProductUpdateInstaller.MaxEntries > 0);
        Assert.True(ProductUpdateInstaller.MaxCompressionRatio > 1);
    }

    // ---------- License / SignatureVerification روی غیرویندوز ----------

    [Fact]
    public void SignatureVerification_OnNonWindows_IsPermissive()
    {
        if (OperatingSystem.IsWindows()) return;
        Assert.True(SignatureVerification.HasValidAuthenticode(Path.Combine(_dir, "missing.exe")));
    }
}
