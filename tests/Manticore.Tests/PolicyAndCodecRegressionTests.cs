using System.Text;
using System.Text.Json;
using Manticore.Core.Diagnostics;
using Manticore.Core.Policy;
using Manticore.Core.Settings;
using Manticore.Core.Signatures;
using Manticore.Core.ThreatManagement;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// رگرسیون‌های پراکنده (PR-19، دور سوم): سیاست مرکزی، سیاست مستثنا، زمان‌بندی
/// اسکن خودکار، سیاست منابع به‌روزرسانی، کدک اینتل، و شمارنده‌های لاگ.
/// همه بدون شبکه و بدون رجیستری — روی CI لینوکس هم باید سبز باشند.
/// </summary>
public class PolicyAndCodecRegressionTests : IDisposable
{
    private readonly string _dir =
        Path.Combine(Path.GetTempPath(), "manticore-policy-codec-" + Guid.NewGuid().ToString("N"));

    public PolicyAndCodecRegressionTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    // ── سیاست مرکزی ──────────────────────────────────────────────────────

    [Fact]
    public void CentralPolicy_EmptyChangesNothing()
    {
        var settings = new ManticoreSettings { ProtectionMode = "balanced" };
        CentralPolicy.Empty.Apply(settings);
        Assert.Equal("balanced", settings.ProtectionMode);
    }

    [Fact]
    public void CentralPolicy_NullSettings_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => CentralPolicy.Empty.Apply(null!));
    }

    [Fact]
    public void CentralPolicy_PolicyExclusionsComeBeforeLocalOnes()
    {
        var settings = new ManticoreSettings { Exclusions = new List<string> { @"C:\Local" } };
        var policy = CentralPolicy.LoadFromJson(
            "{\"v\":1,\"exclusions\":[\"C:\\\\CorpApps\"]}");
        policy.Apply(settings);
        Assert.Equal(@"C:\CorpApps", settings.Exclusions[0]);
        Assert.Contains(@"C:\Local", settings.Exclusions);
    }

    [Fact]
    public void CentralPolicy_UnknownProtectionMode_IsDroppedNotGuessed()
    {
        var policy = CentralPolicy.LoadFromJson("{\"v\":1,\"protection_mode\":\"turbo\"}");
        Assert.Null(policy.ProtectionMode);
        var settings = new ManticoreSettings { ProtectionMode = "balanced" };
        policy.Apply(settings);
        Assert.Equal("balanced", settings.ProtectionMode);
    }

    [Fact]
    public void CentralPolicy_ExtraUpdateSources_AreTrimmedAndDeduplicated()
    {
        var policy = CentralPolicy.LoadFromJson(
            "{\"v\":1,\"extra_update_sources\":[\"  https://a.example.org/data  \",\"\",\"https://A.example.org/data\"]}");
        Assert.Single(policy.ExtraUpdateSources);
        Assert.Equal("https://a.example.org/data", policy.ExtraUpdateSources[0]);
    }

    [Fact]
    public void CentralPolicy_SelfScanInterval_IsNormalizedToAllowedValue()
    {
        var policy = CentralPolicy.LoadFromJson("{\"v\":1,\"self_scan_interval_hours\":50}");
        Assert.Equal(72, policy.SelfScanIntervalHours);
        var other = CentralPolicy.LoadFromJson("{\"v\":1,\"self_scan_interval_hours\":7}");
        Assert.Equal(6, other.SelfScanIntervalHours);
    }

    // ── سیاست مستثنا ────────────────────────────────────────────────────

    [Fact]
    public void ExclusionPolicy_MatchesDoesNotCrossSiblingPrefix()
    {
        Assert.True(ExclusionPolicy.Matches(@"C:\keep\file.exe", new[] { @"C:\keep" }));
        Assert.False(ExclusionPolicy.Matches(@"C:\keeper\file.exe", new[] { @"C:\keep" }));
    }

    [Fact]
    public void ExclusionPolicy_ValidateRejectsRelativePaths()
    {
        Assert.Null(ExclusionPolicy.Validate("relative\\path.exe", out var reason));
        Assert.Equal("path must be absolute", reason);
    }

    [Fact]
    public void ExclusionPolicy_SanitizeDropsInvalidAndCountsThem()
    {
        // C:\CorpApps مجاز است؛ C:\Windows (پوشهٔ سیستمی)، مسیر نسبی و رشتهٔ خالی رد می‌شوند.
        var list = ExclusionPolicy.Sanitize(
            new[] { @"C:\CorpApps", @"C:\Windows", "relative", "" }, out var rejected);
        Assert.Single(list);
        Assert.Equal(3, rejected);
        Assert.Equal(@"C:\CorpApps", list[0]);
    }

    [Fact]
    public void ExclusionPolicy_SanitizeDeduplicatesCaseInsensitively_WithoutCountingAsRejected()
    {
        var list = ExclusionPolicy.Sanitize(
            new[] { @"C:\CorpApps", @"c:\corpapps" }, out var rejected);
        Assert.Single(list);
        Assert.Equal(0, rejected);
    }

    [Fact]
    public void ExclusionPolicy_MaxExclusions_IsAppliedBySanitize()
    {
        var many = Enumerable.Range(0, ExclusionPolicy.MaxExclusions + 10)
            .Select(i => $@"C:\Apps\app{i}")
            .ToArray();
        var list = ExclusionPolicy.Sanitize(many, out _);
        Assert.True(list.Count <= ExclusionPolicy.MaxExclusions);
        Assert.Equal(ExclusionPolicy.MaxExclusions, list.Count);
    }

    // ── زمان‌بندی اسکن خودکار ────────────────────────────────────────────

    [Fact]
    public void SelfScanPolicy_DisabledIsNeverDue()
    {
        var now = new DateTime(2027, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        Assert.False(SelfScanPolicy.IsDue(false, now.AddDays(-100), 6, now));
        Assert.Null(SelfScanPolicy.NextRunUtc(false, null, 6, now));
    }

    [Fact]
    public void SelfScanPolicy_NextRunIsExactlyOneIntervalAfterLastRun()
    {
        var last = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        Assert.Equal(last.AddHours(24), SelfScanPolicy.NextRunUtc(true, last, 24, last.AddMinutes(5)));
    }

    [Fact]
    public void SelfScanPolicy_NormalizeInterval_BucketsOutOfRangeValues()
    {
        Assert.Equal(6, SelfScanPolicy.NormalizeInterval(1));
        Assert.Equal(12, SelfScanPolicy.NormalizeInterval(10));
        Assert.Equal(168, SelfScanPolicy.NormalizeInterval(10_000));
        Assert.Equal(24, SelfScanPolicy.NormalizeInterval(-5));
    }

    [Fact]
    public void SelfScanPolicy_NormalizeScanType_DefaultsToSmart()
    {
        Assert.Equal("full", SelfScanPolicy.NormalizeScanType("FULL"));
        Assert.Equal("smart", SelfScanPolicy.NormalizeScanType("deep"));
        Assert.Equal("smart", SelfScanPolicy.NormalizeScanType(null));
    }

    // ── سیاست منابع به‌روزرسانی ─────────────────────────────────────────

    [Fact]
    public void UpdatePolicy_AllowsTheProjectUpdateHost()
    {
        var policy = new UpdatePolicy();
        policy.Validate(new Uri("https://updates.manticore.security/data/manifest.json"));
        policy.Validate(new Uri("https://raw.githubusercontent.com/cloudlocki9020/MyAntivirus-Manticore-/main/data"));
    }

    [Fact]
    public void UpdatePolicy_RejectsCredentialsInUrlAndNonDefaultPort()
    {
        var policy = new UpdatePolicy();
        Assert.Throws<InvalidDataException>(() =>
            policy.Validate(new Uri("https://user:pass@github.com/data")));
        Assert.Throws<InvalidDataException>(() =>
            policy.Validate(new Uri("https://github.com:8443/data")));
    }

    [Fact]
    public void UpdatePolicy_RejectsRelativeUri()
    {
        var policy = new UpdatePolicy();
        Assert.Throws<InvalidDataException>(() => policy.Validate(new Uri("/data/manifest.json", UriKind.Relative)));
    }

    // ── کدک اینتل ───────────────────────────────────────────────────────

    [Fact]
    public void ThreatIntelCodec_RoundTripsAnEmptyStore()
    {
        var store = new ThreatIntelStore();
        var bytes = ThreatIntelCodec.ToBytes(store);
        Assert.True(ThreatIntelCodec.IsCompact(bytes));
        var loaded = ThreatIntelCodec.LoadFromBytes(bytes);
        Assert.Empty(loaded.Network);
        Assert.Empty(loaded.Vulnerabilities);
    }

    [Fact]
    public void ThreatIntelCodec_RejectsForeignMagic()
    {
        var bytes = Encoding.UTF8.GetBytes("NOTMCI1-body");
        Assert.False(ThreatIntelCodec.IsCompact(bytes));
        Assert.Throws<InvalidDataException>(() => ThreatIntelCodec.LoadFromBytes(bytes));
    }

    [Fact]
    public void ThreatIntelCodec_IsCompactFile_SniffsTheMagicBytes_NotTheExtension()
    {
        // نوشتن در فایل با پسوند .mci → ماجیک MCI1 → فشرده.
        var compact = Path.Combine(_dir, "threat-intel.mci");
        File.WriteAllBytes(compact, ThreatIntelCodec.ToBytes(new ThreatIntelStore()));
        Assert.True(ThreatIntelCodec.IsCompactFile(compact));
        // فایل JSON با همان پسوند → ماجیک ندارد → فشرده نیست (اسم پسوند مهم نیست).
        var fake = Path.Combine(_dir, "fake.mci");
        File.WriteAllText(fake, "{\"version\":\"1\"}");
        Assert.False(ThreatIntelCodec.IsCompactFile(fake));
        // فایل ناموجود → false، نه استثنا.
        Assert.False(ThreatIntelCodec.IsCompactFile(Path.Combine(_dir, "missing.mci")));
    }

    // ── کلید هش فشرده ───────────────────────────────────────────────────

    [Fact]
    public void Hash24_TryParse_AcceptsUpperAndLowerHex()
    {
        var hex = new string('a', 64);
        Assert.True(Hash24.TryParse(hex, 64, out var lower));
        Assert.True(Hash24.TryParse(hex.ToUpperInvariant(), 64, out var upper));
        Assert.Equal(lower, upper);
    }

    [Fact]
    public void Hash24_TryParse_RejectsWrongLengthAndNonHex()
    {
        Assert.False(Hash24.TryParse(new string('a', 63), 64, out _));
        Assert.False(Hash24.TryParse(new string('z', 64), 64, out _));
        Assert.False(Hash24.TryParse(null, 64, out _));
    }

    // ── موتور ناهنجاری رفتاری (بدون شبکه/رجیستری) ──────────────────────

    [Fact]
    public void BehavioralEngine_ResetClearsFindingsState()
    {
        var engine = new BehavioralAnomalyEngine();
        var evt = new BehavioralEvent
        {
            Timestamp = DateTimeOffset.UtcNow,
            Type = BehavioralEventType.DnsQuery,
            ProcessName = "evil.exe",
            RemoteHost = "xqkzjvbwplmntrfg.dfghjkqwrtyps.example",
        };
        Assert.NotEmpty(engine.Record(evt));
        engine.Reset();
        // پس از Reset، همان رویداد باید از نو کشف شود (وضعیت قبلی نمانده).
        var again = engine.Record(new BehavioralEvent
        {
            Timestamp = DateTimeOffset.UtcNow,
            Type = BehavioralEventType.DnsQuery,
            ProcessName = "evil.exe",
            RemoteHost = "xqkzjvbwplmntrfg.dfghjkqwrtyps.example",
        });
        Assert.NotEmpty(again);
    }

    [Fact]
    public void BehavioralEngine_BenignEvent_ProducesNoFinding()
    {
        var engine = new BehavioralAnomalyEngine();
        var evt = new BehavioralEvent
        {
            Timestamp = DateTimeOffset.UtcNow,
            Type = BehavioralEventType.FileWrite,
            ProcessName = "notepad.exe",
            ProcessId = 1234,
            FilePath = @"C:\Users\public\notes.txt",
            IsSigned = true,
        };
        Assert.Empty(engine.Record(evt));
    }

    [Fact]
    public void BehavioralEngine_ObserveSnapshot_BeforeWarmup_DoesNotAlert()
    {
        var engine = new BehavioralAnomalyEngine();
        var snapshot = new SystemMetricSnapshot
        {
            Timestamp = DateTimeOffset.UtcNow,
            Metrics = new Dictionary<SystemMetricKind, double> { [SystemMetricKind.CpuPercent] = 3.0 },
        };
        // گرم‌کردن (۸ نمونه) لازم است؛ اولین نمونه نباید هشدار بدهد.
        Assert.Empty(engine.ObserveSnapshot(snapshot));
    }

    // ── لاگ عملیاتی ─────────────────────────────────────────────────────

    [Fact]
    public void AppLog_SwallowIncrementsErrorCount_AndWarnIncrementsWarningCount()
    {
        AppLog.ResetForTests();
        AppLog.Swallow("test.swallow", new IOException("boom"));
        AppLog.Warn("test.warn", "something");
        Assert.Equal(1, AppLog.ErrorCount);
        Assert.Equal(1, AppLog.WarningCount);
        AppLog.ResetForTests();
        Assert.Equal(0, AppLog.ErrorCount);
        Assert.Equal(0, AppLog.WarningCount);
    }

    [Fact]
    public void AppLog_SinkIsCalledAndNeverThrowsBack()
    {
        AppLog.ResetForTests();
        var seen = new List<string>();
        AppLog.Sink = (level, source, _) => seen.Add(level + ":" + source);
        AppLog.Warn("test.sink", "msg");
        Assert.Single(seen);
        Assert.Equal("warn:test.sink", seen[0]);

        // Sink خراب نباید از AppLog بیرون بزند.
        AppLog.Sink = (_, _, _) => throw new InvalidOperationException("sink failed");
        AppLog.Warn("test.sink2", "msg");
        AppLog.ResetForTests();
    }
}
