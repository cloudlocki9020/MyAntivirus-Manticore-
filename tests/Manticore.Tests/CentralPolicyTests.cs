using Manticore.Core.Policy;
using Manticore.Core.Settings;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// سیاست مرکزی (قابلیت <c>central-policy</c> سطح Enterprise): فایل
/// <c>central-policy.json</c> مقادیر را روی تنظیمات محلی قفل می‌کند، مسیرهای
/// مستثنا را اضافه می‌کند و گزارش دستگاه بدون افشای مسیر/محتوا ساخته می‌شود.
/// </summary>
public class CentralPolicyTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-central", Guid.NewGuid().ToString("N"));
    public CentralPolicyTests() => Directory.CreateDirectory(_dir);
    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private const string PolicyJson = """
    {
      "v": 1,
      "name": "Baseline 2026",
      "organization": "Acme Corp",
      "protection_mode": "full",
      "edr_auto_response_enabled": true,
      "tls_inspection_enabled": true,
      "self_scan_interval_hours": 12,
      "cloud_lookup_enabled": true,
      "cloud_lookup_url": "https://cloud.acme.example",
      "exclusions": ["D:\\Acme\\Agent"],
      "extra_update_sources": ["https://updates.acme.example/manticore"]
    }
    """;

    [Fact]
    public void LoadFromJson_LocksValuesOnSettings()
    {
        var policy = CentralPolicy.LoadFromJson(PolicyJson);
        Assert.True(policy.IsLoaded);
        Assert.Equal("Baseline 2026", policy.Name);
        Assert.Equal("Acme Corp", policy.Organization);

        var settings = new ManticoreSettings { ProtectionMode = "normal", EdrAutoResponseEnabled = false };
        policy.Apply(settings);

        Assert.Equal("full", settings.ProtectionMode);
        Assert.True(settings.EdrAutoResponseEnabled);
        Assert.True(settings.TlsInspectionEnabled);
        Assert.True(settings.CloudLookupEnabled);
        Assert.Equal("https://cloud.acme.example", settings.CloudLookupUrl);
        Assert.Equal(12, settings.SelfScanIntervalHours);
        Assert.Contains("D:\\Acme\\Agent", settings.Exclusions);
        Assert.Contains("https://updates.acme.example/manticore", settings.ExtraUpdateSources);
    }

    [Fact]
    public void Apply_KeepsLocalExclusions_AndAddsPolicyOnes()
    {
        var policy = CentralPolicy.LoadFromJson(PolicyJson);
        var settings = new ManticoreSettings();
        settings.Exclusions.Add("C:\\Users\\alice\\Projects");
        policy.Apply(settings);
        Assert.Contains("D:\\Acme\\Agent", settings.Exclusions);
        Assert.Contains("C:\\Users\\alice\\Projects", settings.Exclusions);
    }

    [Fact]
    public void EmptyPolicy_ChangesNothing()
    {
        var settings = new ManticoreSettings { ProtectionMode = "silent", EdrAutoResponseEnabled = true };
        var before = settings.ProtectionMode;
        CentralPolicy.Empty.Apply(settings);
        Assert.Equal(before, settings.ProtectionMode);
        Assert.True(settings.EdrAutoResponseEnabled);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    public void InvalidPolicyJson_IsIgnored(string json)
    {
        var policy = CentralPolicy.LoadFromJson(json);
        Assert.False(policy.IsLoaded);
    }

    [Fact]
    public void EmptyJsonPolicy_LoadsButChangesNothing()
    {
        var policy = CentralPolicy.LoadFromJson("{}");
        Assert.True(policy.IsLoaded);
        Assert.Null(policy.ProtectionMode);
        var settings = new ManticoreSettings { ProtectionMode = "silent" };
        policy.Apply(settings);
        Assert.Equal("silent", settings.ProtectionMode);
    }

    [Fact]
    public void InvalidProtectionMode_DoesNotLockSettings()
    {
        var policy = CentralPolicy.LoadFromJson("""{"name":"x","protection_mode":"paranoid"}""");
        Assert.Null(policy.ProtectionMode);
        var settings = new ManticoreSettings { ProtectionMode = "silent" };
        policy.Apply(settings);
        Assert.Equal("silent", settings.ProtectionMode);
    }

    [Fact]
    public void DangerousExclusion_InPolicy_IsRejected()
    {
        var policy = CentralPolicy.LoadFromJson("""{"name":"x","exclusions":["C:\\","C:\\Windows","%APPDATA%"]}""");
        Assert.Empty(policy.Exclusions);
    }

    [Fact]
    public void LoadFromFile_MissingFile_IsEmpty_AndDataDirApplyReportsFalse()
    {
        var policy = CentralPolicy.LoadFromFile(Path.Combine(_dir, "nope.json"));
        Assert.False(policy.IsLoaded);
        var settings = new ManticoreSettings();
        Assert.False(CentralPolicy.ApplyFromDataDir(_dir, settings, out _));
    }

    [Fact]
    public void ApplyFromDataDir_ReadsPolicyFile_AndApplies()
    {
        File.WriteAllText(CentralPolicy.PolicyPathFor(_dir), PolicyJson);
        var settings = new ManticoreSettings();
        Assert.True(CentralPolicy.ApplyFromDataDir(_dir, settings, out var policy));
        Assert.True(policy.IsLoaded);
        Assert.Equal("full", settings.ProtectionMode);
        Assert.Equal("Acme Corp", policy.Organization);
    }

    [Fact]
    public void Report_ContainsCountsOnly_NotPaths()
    {
        var settings = new ManticoreSettings();
        settings.Exclusions.Add("C:\\Users\\alice\\Secret Folder");
        var policy = CentralPolicy.LoadFromJson(PolicyJson);
        policy.Apply(settings);
        var report = CentralReport.Build(settings, policy, "mcd1-abc", "alice", "2.34.0",
            "MAN-1", "Enterprise", true, null, new[] { "central-policy", "sso" });
        var json = report.ToJson();
        Assert.Contains("\"machine_id\": \"mcd1-abc\"", json);
        Assert.Contains("\"policy_applied\": true", json);
        Assert.Contains("\"policy_organization\": \"Acme Corp\"", json);
        Assert.DoesNotContain("Secret Folder", json);
        Assert.DoesNotContain("Program Files", json);
        Assert.Equal(2, report.ExclusionsCount);
    }

    [Fact]
    public void Report_RoundTripsThroughJson()
    {
        var report = CentralReport.Build(new ManticoreSettings(), null, "mcd1-abc", "alice", "2.34.0",
            "", "Community", false, null, null);
        var back = CentralReport.FromJson(report.ToJson());
        Assert.NotNull(back);
        Assert.Equal("mcd1-abc", back!.MachineId);
        Assert.False(back.PolicyApplied);
        Assert.Equal("Community", back.LicenseTier);
    }

    [Fact]
    public void Report_InvalidJson_ReturnsNull()
    {
        Assert.Null(CentralReport.FromJson("not json"));
        Assert.Null(CentralReport.FromJson(""));
    }
}
