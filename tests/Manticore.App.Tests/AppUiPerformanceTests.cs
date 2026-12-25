using System.Diagnostics;
using System.Text;
using Manticore.App;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.App.Tests;

/// <summary>
/// تست‌های عملکردی و رگرسیون بخش UI (Manticore.App): تبدیل ارقام فارسی،
/// توصیف پیام‌های به‌روزرسانی و پیام‌های زبان. این کلاس‌ها استاتیک‌اند و
/// به پنجره یا Dispatcher نیاز ندارند.
/// </summary>
public sealed class AppUiPerformanceTests
{
    private readonly ITestOutputHelper _output;

    public AppUiPerformanceTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void ToPersianDigits_ReplacesEveryDigit()
    {
        Assert.Equal("۱۲۳۴۵۶۷۸۹۰", Loc.ToPersianDigits("1234567890"));
        Assert.Equal("اسکن ۴۲ فایل در ۳ ثانیه", Loc.ToPersianDigits("اسکن 42 فایل در 3 ثانیه"));
    }

    [Fact]
    public void ToPersianDigits_ReturnsSameInstanceWhenNoDigits()
    {
        const string text = "بدون هیچ رقمی";
        var result = Loc.ToPersianDigits(text);
        Assert.Same(text, result);
    }

    [Fact]
    public void ToPersianDigits_KeepsFormattingAndSigns()
    {
        Assert.Equal("v۲.۳۱.۰", Loc.ToPersianDigits("v2.31.0"));
        Assert.Equal("-۱۲.۵%", Loc.ToPersianDigits("-12.5%"));
        Assert.Equal("", Loc.ToPersianDigits(""));
    }

    [Fact]
    public void Num_RespectsLanguage()
    {
        Loc.Set("fa");
        Assert.Equal("۴۲", Loc.Num(42));
        Assert.Equal("۳.۵", Loc.Num(3.5, "0.0"));
        Loc.Set("en");
        Assert.Equal("42", Loc.Num(42));
        Loc.Set("fa");
    }

    [Fact]
    public void DescribeUpdateMessage_TranslatesKnownMessages()
    {
        Loc.Set("fa");
        Assert.Equal("به v2.32.0 به‌روزرسانی شد", Loc.DescribeUpdateMessage("Updated to v2.32.0"));
        Assert.Equal("مانیفست به‌روزرسانی امضا نشده است؛ به‌روزرسانی رد شد.",
            Loc.DescribeUpdateMessage("Update manifest is not signed; rejected."));
        Assert.Equal("پروتکل منبع به‌روزرسانی «ftp» مجاز نیست",
            Loc.DescribeUpdateMessage("update source scheme 'ftp' is not allowed"));
        Assert.Equal("به v2.30.0 بازگردانده شد", Loc.DescribeUpdateMessage("Rolled back to v2.30.0"));
    }

    [Fact]
    public void DescribeUpdateMessage_PassesThroughInEnglish()
    {
        Loc.Set("en");
        Assert.Equal("Updated to v2.32.0", Loc.DescribeUpdateMessage("Updated to v2.32.0"));
        Loc.Set("fa");
    }

    [Fact]
    public void DescribeUpdateMessage_IsFast()
    {
        Loc.Set("fa");
        var messages = new[]
        {
            "Updated to v2.32.0",
            "Update manifest is not signed; rejected.",
            "update source scheme 'ftp' is not allowed",
            "update source returned HTTP 404",
            "Update failed: Signature hash mismatch. Rolled back to v2.30.0",
        };
        foreach (var m in messages) Loc.DescribeUpdateMessage(m);

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 4000; i++)
            Loc.DescribeUpdateMessage(messages[i % messages.Length]);
        sw.Stop();
        _output.WriteLine($"4000 update message descriptions: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 2000, $"too slow: {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ToPersianDigits_IsFastOnLargeInput()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < 200; i++) sb.Append("امضا ").Append(i).Append(" تهدید، ");
        var text = sb.ToString();

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 3000; i++) Loc.ToPersianDigits(text);
        sw.Stop();
        _output.WriteLine($"3000 conversions of {text.Length} chars: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 3000, $"too slow: {sw.ElapsedMilliseconds} ms");
    }
}
