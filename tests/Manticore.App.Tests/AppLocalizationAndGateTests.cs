using System.IO;
using Manticore.App;
using Xunit;

namespace Manticore.App.Tests;

/// <summary>
/// تست‌های تکمیلی UI (PR-19، دور چهارم): ترجمهٔ پیام‌های خطای به‌روزرسانی
/// (شاخه‌هایی که در AppUiPerformanceTests پوشش داده نشده‌اند) و گیت دادهٔ
/// نصب در <see cref="MainWindow"/>.
/// </summary>
public class AppLocalizationAndGateTests
{
    public AppLocalizationAndGateTests() => Loc.Set("fa");

    [Fact]
    public void DescribeUpdateMessage_HandlesMalformedHashAndKeyMessages()
    {
        Assert.Equal("هش پایگاه‌داده در مانیفست نامعتبر است؛ به‌روزرسانی رد شد.",
            Loc.DescribeUpdateMessage("Update manifest has a malformed database hash; rejected."));
        Assert.Equal("کلید امضای ناشناخته است؛ به‌روزرسانی رد شد.",
            Loc.DescribeUpdateMessage("Unknown signing key abc"));
        Assert.Equal("امضای مانیفست نامعتبر است؛ به‌روزرسانی رد شد.",
            Loc.DescribeUpdateMessage("Manifest signature invalid; update rejected."));
        Assert.Equal("بستهٔ امضا خالی است؛ به‌روزرسانی رد شد.",
            Loc.DescribeUpdateMessage("Signature pack has no entries; update rejected."));
    }

    [Fact]
    public void DescribeUpdateMessage_HandlesRollbackFailureAndRestoreFailure()
    {
        Assert.Equal("بازگردانی ناموفق بود: نسخهٔ پشتیبان خالی است؛ بازگردانی انجام نشد.",
            Loc.DescribeUpdateMessage("Rollback failed: Backup is empty; rollback refused."));
        var both = Loc.DescribeUpdateMessage(
            "Update failed: Signature hash mismatch. Backup restore also failed: Backup is empty; rollback refused.");
        Assert.Contains("به‌روزرسانی ناموفق بود", both);
        Assert.Contains("بازگردانی پشتیبان هم ناموفق بود", both);
    }

    [Fact]
    public void DescribeUpdateMessage_TranslatesHttpStatusAndHostErrors()
    {
        Assert.Contains("HTTP 404", Loc.DescribeUpdateMessage("update source returned HTTP 404"));
        Assert.Equal("سرور به‌روزرسانی پاسخ HTTP 500 داد",
            Loc.DescribeUpdateMessage("update source returned HTTP 500"));
        Assert.Equal("میزبان منبع به‌روزرسانی مجاز نیست",
            Loc.DescribeUpdateMessage("update host 'evil.example' is not in the allow-list"));
        Assert.Equal("منبع به‌روزرسانی به میزبان دیگری هدایت شد؛ رد شد",
            Loc.DescribeUpdateMessage("update source redirected to https://evil.example"));
    }

    [Fact]
    public void DescribeUpdateMessage_TranslatesNetworkFailures()
    {
        Assert.Equal("اتصال به سرور به‌روزرسانی برقرار نشد؛ اتصال اینترنت را بررسی کنید",
            Loc.DescribeUpdateMessage("No such host is known"));
        Assert.Equal("زمان اتصال به سرور به‌روزرسانی تمام شد",
            Loc.DescribeUpdateMessage("The operation timed out"));
    }

    [Fact]
    public void DescribeUpdateMessage_UnknownMessageIsPassedThrough()
    {
        Assert.Equal("some brand new failure text", Loc.DescribeUpdateMessage("some brand new failure text"));
        Assert.Equal("", Loc.DescribeUpdateMessage(""));
    }

    [Fact]
    public void StaticEn_HasNoDuplicateOrEmptyEntries()
    {
        // جدول ترجمهٔ انگلیسی باید کلید و مقدار ناتهی داشته باشد (PR-7).
        Assert.NotEmpty(Loc.StaticEn);
        foreach (var (key, value) in Loc.StaticEn)
        {
            Assert.False(string.IsNullOrWhiteSpace(key), "empty key in StaticEn");
            Assert.False(string.IsNullOrWhiteSpace(value), $"empty value for '{key}'");
        }
    }

    [Fact]
    public void T_ReturnsEnglishOnlyWhenLanguageIsEnglish()
    {
        Loc.Set("fa");
        Assert.Equal("فارسی", Loc.T("فارسی", "English"));
        Loc.Set("en");
        Assert.Equal("English", Loc.T("فارسی", "English"));
        Assert.Equal("en", Loc.Language);
        Loc.Set(null);
        Assert.Equal("fa", Loc.Language);
    }

    [Fact]
    public void Plural_UsesSingularOnlyForOne()
    {
        Assert.Equal("one", Loc.Plural(1, "one", "many"));
        Assert.Equal("many", Loc.Plural(0, "one", "many"));
        Assert.Equal("many", Loc.Plural(2, "one", "many"));
    }

    [Fact]
    public void DataDirCandidates_AreDistinctAndNonEmpty()
    {
        var candidates = MainWindow.DataDirCandidates().ToList();
        Assert.NotEmpty(candidates);
        Assert.Equal(candidates.Count, candidates.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void VerifyDatabaseOnDisk_MissingFile_IsFalse()
    {
        Assert.False(Manticore.Update.SignatureUpdateService.VerifyDatabaseOnDisk(
            Path.Combine(Path.GetTempPath(), "manticore-no-such-db-" + Guid.NewGuid().ToString("N") + ".json")));
    }
}
