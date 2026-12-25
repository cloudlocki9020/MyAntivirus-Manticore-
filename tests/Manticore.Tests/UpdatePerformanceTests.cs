using System.Diagnostics;
using System.Text;
using Manticore.Update;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های پروژهٔ به‌روزرسانی: الگوهای ایستا، Sanitize با مسیر سریع،
/// پارس CSV بدون LINQ، جداکننده‌های ثابت و بافرهای ArrayPool.
/// </summary>
public class UpdatePerformanceTests
{
    private readonly ITestOutputHelper _output;
    public UpdatePerformanceTests(ITestOutputHelper output) => _output = output;

    private static string BuildCsv(int rows)
    {
        var sb = new StringBuilder();
        sb.Append("sha256_hash,md5_hash,sha1_hash,imphash,signature,tags,file_name\n");
        for (var i = 0; i < rows; i++)
        {
            var sha = (i.ToString("x8") + new string('a', 56));
            sb.Append(sha).Append(",0123456789abcdef0123456789abcdef,da39a3ee5e6b4b0d3255bfef95601890afd80709,")
              .Append("0123456789abcdef0123456789abcdef,")
              .Append("AgentTesla").Append(',')
              .Append("tag1, tag2").Append(',')
              .Append("sample").Append(i).Append(".exe\n");
        }
        return sb.ToString();
    }

    [Fact]
    public void MalwareBazaar_ParsesManyRows_AndKeepsFields()
    {
        var csv = BuildCsv(2000);
        var sw = Stopwatch.StartNew();
        var entries = ThreatFeedImporter.MalwareBazaar(csv);
        sw.Stop();
        _output.WriteLine($"MalwareBazaar 2000 rows: {sw.ElapsedMilliseconds} ms (entries={entries.Count})");
        Assert.Equal(2000, entries.Count);
        Assert.Equal(64, entries[0].Sha256!.Length);
        Assert.Equal("0123456789abcdef0123456789abcdef", entries[0].Md5);
        Assert.Equal("AgentTesla", entries[0].Family);
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void Sanitize_DropsControlCharacters_AndTrims()
    {
        // کاراکتر کنترلی داخل فیلد باید حذف شود (نام تهدید در CSV آلوده)
        var csv = "sha256_hash,md5_hash,sha1_hash,imphash,signature,tags,file_name\n" +
                  new string('b', 64) + ",,,,,Troj\u0001an.Pre\u007Ffix,tag,file.exe\n";
        var entries = ThreatFeedImporter.MalwareBazaar(csv);
        Assert.Single(entries);
        Assert.Equal("Trojan.Prefix", entries[0].Family);
    }

    [Fact]
    public void CsvParser_HandlesQuotesNewlinesAndLimits()
    {
        var rows = ThreatFeedImporter.ParseCsv("a,\"b,c\",\"d\"\"e\"\n1,\"line1\nline2\",3\n");
        Assert.Equal(2, rows.Count);
        Assert.Equal(new[] { "a", "b,c", "d\"e" }, rows[0]);
        Assert.Equal(new[] { "1", "line1\nline2", "3" }, rows[1]);
        Assert.Throws<FormatException>(() => ThreatFeedImporter.ParseCsv("a,\"unterminated"));
        Assert.Throws<FormatException>(() => ThreatFeedImporter.ParseCsv(null!));
    }

    [Fact]
    public void WithFallbacks_DeduplicatesMirrors_AndKeepsOrder()
    {
        var list = SignatureUpdateSources.WithFallbacks(
            SignatureUpdateSources.DefaultPrimary + "/",
            new[] { "https://mirror.example/data", "https://mirror.example/data/" });
        Assert.Equal(SignatureUpdateSources.DefaultPrimary, list[0]);
        Assert.Equal("https://mirror.example/data", list[1]);
        // آینه‌های پیش‌فرض وقتی منبع اصلی همان Primary است اضافه می‌شوند
        Assert.Contains("https://api.github.com/repos/cloudlocki9020/MyAntivirus-Manticore-/contents/data", list);
        Assert.Equal(list.Count, list.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void HostList_ParsesIpsDomainsAndSinkholes()
    {
        var text = string.Join('\n', new[]
        {
            "# comment",
            "",
            "1.2.3.4",
            "5.6.7.8 # trailing comment",
            "0.0.0.0 ads.example.com",
            "127.0.0.1 tracker.example.com",
            "evil.example.com",
            "http://phish.example.org/path",
            "9.9.9.9:8080",
            "not a host!!",
            "; another comment",
        });
        var source = new ThreatFeedSource("test-hostlist", "test", "https://example.invalid/x", ThreatFeedFormat.HostList);
        // ParseHostList خصوصی است؛ از مسیر عمومی Import فید استفاده می‌کنیم که
        // همان پارسر را صدا می‌زند.
        var importer = typeof(ThreatFeedUpdater).GetMethod("ParseHostList",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Assert.NotNull(importer);
        var indicators = ((IEnumerable<NetworkIndicator>)importer!.Invoke(null, new object[] { text, source.Name })!)
            .ToList();
        Assert.Contains(indicators, i => i.Value == "1.2.3.4" && i.Kind == "ip");
        Assert.Contains(indicators, i => i.Value == "5.6.7.8" && i.Kind == "ip");
        Assert.Contains(indicators, i => i.Value == "ads.example.com" && i.Kind == "domain");
        Assert.Contains(indicators, i => i.Value == "tracker.example.com" && i.Kind == "domain");
        Assert.Contains(indicators, i => i.Value == "evil.example.com" && i.Kind == "domain");
        Assert.Contains(indicators, i => i.Value == "phish.example.org" && i.Kind == "domain");
        Assert.Contains(indicators, i => i.Value == "9.9.9.9" && i.Kind == "ip");
        Assert.DoesNotContain(indicators, i => i.Value.Contains(' '));
        Assert.DoesNotContain(indicators, i => i.Value.StartsWith("0.0.0.0") || i.Value.StartsWith("127.0.0.1"));
    }

    [Fact]
    public void StripLeadingComments_SkipsHeaderCommentsOnly()
    {
        var method = typeof(ThreatFeedUpdater).GetMethod("StripLeadingComments",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Assert.NotNull(method);
        string Invoke(string text) => (string)method!.Invoke(null, new object[] { text })!;

        Assert.Equal("a,b\n1,2", Invoke("# comment\n\n# another\r\na,b\n1,2"));
        Assert.Equal("a,b", Invoke("a,b"));
        Assert.Equal(string.Empty, Invoke("# only comments\n# here"));
        Assert.Equal("a\n#inner\nb", Invoke("# lead\na\n#inner\nb"));
    }

    [Fact]
    public void CisaKev_ParsesJson_AndSkipsNonCve()
    {
        var json = """
        {"vulnerabilities":[
          {"cveID":"CVE-2024-1234","vendorProject":"Acme","product":"Widget","vulnerabilityName":"Widget RCE","dateAdded":"2024-05-01","knownRansomwareCampaignUse":"Known"},
          {"cveID":"NOT-A-CVE","vendorProject":"X","product":"Y","vulnerabilityName":"Z","dateAdded":"2024-05-02"},
          {"cveID":"CVE-2023-9999","vendorProject":"","product":"","vulnerabilityName":"","dateAdded":"2023-01-01"}
        ]}
        """;
        var list = ThreatFeedImporter.CisaKev(json);
        Assert.Equal(2, list.Count);
        Assert.Equal("CVE-2024-1234", list[0].Cve);
        Assert.True(list[0].RansomwareUse);
        Assert.Equal("Acme", list[0].Vendor);
        Assert.Equal("CVE-2023-9999", list[1].Cve);
        Assert.Equal("unknown", list[1].Vendor);
        Assert.Equal("CVE-2023-9999", list[1].Name);
        Assert.False(list[1].RansomwareUse);
    }

    [Fact]
    public void SignatureUpdateSources_PrimaryHonoursEnvironmentOverride()
    {
        var previous = Environment.GetEnvironmentVariable("MANTICORE_UPDATE_SOURCE");
        try
        {
            Environment.SetEnvironmentVariable("MANTICORE_UPDATE_SOURCE", "https://mirror.example/updates/");
            Assert.Equal("https://mirror.example/updates", SignatureUpdateSources.Primary);
            Environment.SetEnvironmentVariable("MANTICORE_UPDATE_SOURCE", null);
            Assert.Equal(SignatureUpdateSources.DefaultPrimary, SignatureUpdateSources.Primary);
        }
        finally
        {
            Environment.SetEnvironmentVariable("MANTICORE_UPDATE_SOURCE", previous);
        }
    }
}
