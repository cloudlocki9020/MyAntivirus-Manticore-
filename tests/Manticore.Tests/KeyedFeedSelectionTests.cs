using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// انتخاب فیدهای کلیددار برای خط لولهٔ شبانه: <c>feed-ids --keyed</c> همهٔ
/// فیدهای نیازمند کلید را می‌دهد و <c>--keyed-ready</c> فقط آن‌هایی را که رازشان
/// در محیط هست. این دو باید همیشه با <see cref="ThreatFeedSources.All"/> هم‌خوان بمانند.
/// </summary>
public class KeyedFeedSelectionTests
{
    [Fact]
    public void KeyedIds_AreExactlyTheSourcesThatRequireAKey()
    {
        var keyed = ThreatFeedSources.All.Where(s => s.RequiresAuthKey).Select(s => s.Id).ToList();
        Assert.NotEmpty(keyed);
        Assert.Contains("threatfox-export", keyed);
        Assert.Contains("otx-pulses", keyed);
        // فیدهای عمومی نباید در فهرست کلیددارها بیایند
        Assert.DoesNotContain("cisa-kev", keyed);
        Assert.DoesNotContain("feodo-tracker-public", keyed);
        Assert.Equal(keyed.Count, keyed.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void KeyedReady_IsEmptyWhenNoSecretIsSet()
    {
        var prevAbuse = Environment.GetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv);
        var prevOtx = Environment.GetEnvironmentVariable("MANTICORE_OTX_API_KEY");
        try
        {
            Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, null);
            Environment.SetEnvironmentVariable("MANTICORE_OTX_API_KEY", null);
            var missing = ThreatFeedUpdater.SourcesMissingAuthKey(ThreatFeedSources.All)
                .Select(s => s.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var ready = ThreatFeedSources.All
                .Where(s => s.RequiresAuthKey && !missing.Contains(s.Id)).Select(s => s.Id).ToList();
            Assert.Empty(ready);
        }
        finally
        {
            Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, prevAbuse);
            Environment.SetEnvironmentVariable("MANTICORE_OTX_API_KEY", prevOtx);
        }
    }

    [Fact]
    public void KeyedReady_IncludesAbuseChFeedsWhenTheirKeyIsSet()
    {
        var prevAbuse = Environment.GetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv);
        var prevOtx = Environment.GetEnvironmentVariable("MANTICORE_OTX_API_KEY");
        try
        {
            Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, "test-auth-key");
            Environment.SetEnvironmentVariable("MANTICORE_OTX_API_KEY", null);
            var missing = ThreatFeedUpdater.SourcesMissingAuthKey(ThreatFeedSources.All)
                .Select(s => s.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var ready = ThreatFeedSources.All
                .Where(s => s.RequiresAuthKey && !missing.Contains(s.Id)).Select(s => s.Id).ToList();
            Assert.Contains("threatfox-export", ready);
            Assert.Contains("feodo-tracker", ready);
            Assert.Contains("sslbl-ip", ready);
            // OTX کلید خودش را دارد و نباید با کلید abuse.ch فعال شود
            Assert.DoesNotContain("otx-pulses", ready);
        }
        finally
        {
            Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, prevAbuse);
            Environment.SetEnvironmentVariable("MANTICORE_OTX_API_KEY", prevOtx);
        }
    }
}
