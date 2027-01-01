using Manticore.Update;
using Xunit;

namespace Manticore.App.Tests;

/// <summary>
/// گیت قابلیت‌های مجوزدار (PR-19): <see cref="LicenseService.HasFeature"/> و
/// سقف نشست، همان چیزی که <c>MainWindow.IsFeatureLicensed</c> و
/// <c>ApplyLicenseLimits</c> به آن تکیه دارند. اگر این‌ها بشکنند، یک مجوز
/// Community می‌تواند بازرسی TLS و پاسخ خودکار EDR را باز کند.
/// </summary>
public class LicenseFeatureGateTests
{
    private static LicenseStatus Status(string tier, params string[] features) =>
        new(true, "ok", Enum.Parse<LicenseTier>(tier, ignoreCase: true),
            new LicensePayload
            {
                LicenseId = "MAN-1",
                Holder = "Test",
                Tier = tier,
                Seats = 1,
                Features = features.ToList(),
            },
            "test-key", null);

    [Fact]
    public void InvalidOrNullStatus_LicensesNoFeature()
    {
        Assert.False(LicenseService.HasFeature(null, LicenseService.FeatureNames.TlsInspection));
        Assert.False(LicenseService.HasFeature(
            LicenseStatus.Invalid("no license"), LicenseService.FeatureNames.EdrAutoResponse));
    }

    [Fact]
    public void CommunityStatus_DoesNotLicenseProFeatures()
    {
        var community = Status("community", "core-protection", "signature-updates");
        Assert.False(LicenseService.HasFeature(community, LicenseService.FeatureNames.TlsInspection));
        Assert.False(LicenseService.HasFeature(community, LicenseService.FeatureNames.EdrAutoResponse));
        Assert.True(LicenseService.HasFeature(community, LicenseService.FeatureNames.SignatureUpdates));
    }

    [Fact]
    public void ProStatus_LicensesTlsAndEdr()
    {
        var pro = Status("pro", "core-protection", "tls-inspection", "edr-auto-response");
        Assert.True(LicenseService.HasFeature(pro, LicenseService.FeatureNames.TlsInspection));
        Assert.True(LicenseService.HasFeature(pro, LicenseService.FeatureNames.EdrAutoResponse));
    }

    [Fact]
    public void EmptyFeatureList_OrWildcard_GrantsEveryFeature()
    {
        // رفتار موجود LicenseStatus.HasFeature: فهرست خالی یا «*» یعنی «همهٔ
        // قابلیت‌ها»؛ تست این رفتار را قفل می‌کند تا تغییر ناخواسته‌اش پیدا شود.
        var all = Status("enterprise");
        Assert.True(LicenseService.HasFeature(all, LicenseService.FeatureNames.CentralPolicy));
        var wildcard = Status("pro", "*");
        Assert.True(LicenseService.HasFeature(wildcard, LicenseService.FeatureNames.TlsInspection));
    }

    [Fact]
    public void MaxSeats_MatchThePublishedTiers()
    {
        Assert.Equal(1, LicenseService.MaxSeatsFor(LicenseTier.Community));
        Assert.Equal(5, LicenseService.MaxSeatsFor(LicenseTier.Pro));
        Assert.Equal(250, LicenseService.MaxSeatsFor(LicenseTier.Enterprise));
    }

    [Fact]
    public void SeatCountAboveTheTierCeiling_IsRejected()
    {
        var overPro = Status("pro", "tls-inspection");
        overPro.Payload!.Seats = 6;
        Assert.False(LicenseService.IsSeatCountValid(overPro));

        var atPro = Status("pro", "tls-inspection");
        atPro.Payload!.Seats = 5;
        Assert.True(LicenseService.IsSeatCountValid(atPro));
    }

    [Fact]
    public void ZeroOrNegativeSeats_AreRejected()
    {
        var zero = Status("pro");
        zero.Payload!.Seats = 0;
        Assert.False(LicenseService.IsSeatCountValid(zero));
    }

    [Fact]
    public void EnterpriseOnlyFeature_IsNotLicensedForPro()
    {
        var pro = Status("pro", "tls-inspection", "edr-auto-response");
        Assert.False(LicenseService.HasFeature(pro, LicenseService.FeatureNames.CentralPolicy));
    }
}
