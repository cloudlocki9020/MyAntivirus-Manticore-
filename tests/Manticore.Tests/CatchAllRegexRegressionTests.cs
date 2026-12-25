using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// رگرسیون باگ واقعی: قاعدهٔ <c>yara-rules.domain</c> با رگکس
/// <c>/([\w\.-]+)/ wide ascii</c> روی هر فایل متنی سالمی (حتی «hello»)
/// تشخیص می‌داد و خروجی CLI کد ۲ برمی‌گرداند.
/// </summary>
public class CatchAllRegexRegressionTests
{
    [Fact]
    public void CatchAllRegex_IsRejectedAtParseTime()
    {
        Assert.Throws<FormatException>(() =>
            YaraRule.Parse("rule domain { strings: $domain_regex = /([\\w\\.-]+)/ wide ascii condition: $domain_regex }"));
    }

    [Fact]
    public void CatchAllRegex_DoesNotFireOnCleanText()
    {
        var db = new SignatureDatabase { Version = "catchall" };
        db.Entries.Add(new SignatureEntry
        {
            Name = "yara-rules.domain",
            Rule = "rule domain { strings: $domain_regex = /([\\w\\.-]+)/ wide ascii condition: $domain_regex }"
        });
        db.RebuildIndex();
        var data = System.Text.Encoding.ASCII.GetBytes("hello world\n");
        Assert.Null(db.MatchRules(data, Array.Empty<byte>()));
    }

    [Fact]
    public void SpecificRegex_StillMatches()
    {
        var rule = YaraRule.Parse("rule R { strings: $a = /eval\\(\\s*base64_decode/ condition: $a }");
        Assert.NotNull(rule);
        var data = System.Text.Encoding.ASCII.GetBytes("xx eval( base64_decode( yy");
        Assert.True(rule!.Matches(data, out _));
    }

    [Fact]
    public void LiteralHeavyRegex_IsNotTreatedAsCatchAll()
    {
        // رگکس با رشتهٔ لفظی معنادار (۳+ حرف/رقم پشت سر هم) باید بماند.
        Assert.False(YaraRule.IsCatchAllRegex("malware-[0-9]+"));
        Assert.True(YaraRule.IsCatchAllRegex("([\\w\\.-]+)"));
    }
}
