using System.Text;
using Manticore.Core;
using Manticore.Core.Detection;
using Manticore.Core.Models;
using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// لایهٔ KEV: فهرست آسیب‌پذیری‌های «در حال بهره‌برداری واقعی» (CISA KEV) که از
/// threat-intel.json خوانده می‌شود و ارجاع صریح به همان CVE را در محتوای فایل
/// تشخیص می‌دهد.
/// </summary>
public sealed class KevCatalogTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-kev", Guid.NewGuid().ToString("N"));
    public KevCatalogTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private const string KevJson = """
    {
      "Title": "CISA KEV",
      "Vulnerabilities": [
        { "Cve": "CVE-2021-44228", "Vendor": "Apache", "Product": "Log4j2",
          "Name": "Apache Log4j2 Remote Code Execution Vulnerability",
          "DateAdded": "2021-12-10T00:00:00", "RansomwareUse": true, "Source": "CISA KEV" },
        { "Cve": "CVE-2017-0144", "Vendor": "Microsoft", "Product": "Windows",
          "Name": "EternalBlue SMB RCE", "DateAdded": "2022-02-10T00:00:00",
          "RansomwareUse": false, "Source": "CISA KEV" },
        { "Cve": "CVE-2024-9999", "Vendor": "Other", "Product": "Thing",
          "Name": "Not in the exploited list", "Source": "Nuclei Templates" }
      ]
    }
    """;

    [Fact]
    public void FromJson_KeepsOnlyKnownExploitedEntries_AndTracksRansomwareUse()
    {
        var kev = KevCatalog.FromJson(KevJson);
        Assert.Equal(2, kev.Count);
        Assert.True(kev.Contains("CVE-2021-44228"));
        Assert.True(kev.Contains("cve-2017-0144")); // بی‌توجه به بزرگی/کوچکی حروف
        Assert.False(kev.Contains("CVE-2024-9999")); // منبع غیر KEV
        Assert.True(kev.IsRansomware("CVE-2021-44228"));
        Assert.False(kev.IsRansomware("CVE-2017-0144"));
        Assert.Contains("Log4j2", kev.NameOf("CVE-2021-44228"));
    }

    [Fact]
    public void FromJson_LowercaseCisaShape_IsAccepted()
    {
        var json = """
        {"vulnerabilities":[
          {"cveID":"CVE-2023-23397","vendorProject":"Microsoft","product":"Outlook",
           "vulnerabilityName":"Outlook EoP","dateAdded":"2023-03-14",
           "knownRansomwareCampaignUse":"Known"}
        ]}
        """;
        var kev = KevCatalog.FromJson(json);
        Assert.Equal(1, kev.Count);
        Assert.True(kev.IsRansomware("CVE-2023-23397"));
    }

    [Fact]
    public void Match_FindsCveInAsciiAndUtf16Payloads()
    {
        var kev = KevCatalog.FromJson(KevJson);
        var ascii = Encoding.ASCII.GetBytes("exploit for CVE-2017-0144 targeting 10.0.0.5");
        var hit = kev.Match(ascii);
        Assert.NotNull(hit);
        Assert.Equal("CVE-2017-0144", hit!.Value.Cve);
        Assert.False(hit.Value.Ransomware);

        var wide = Encoding.Unicode.GetBytes("payload CVE-2021-44228 ldap lookup");
        var wideHit = kev.Match(wide);
        Assert.NotNull(wideHit);
        Assert.Equal("CVE-2021-44228", wideHit!.Value.Cve);
        Assert.True(wideHit.Value.Ransomware);
    }

    [Fact]
    public void Match_IgnoresUnknownCveAndPlainText()
    {
        var kev = KevCatalog.FromJson(KevJson);
        Assert.Null(kev.Match(Encoding.ASCII.GetBytes("CVE-2099-0001 is not in the catalog")));
        Assert.Null(kev.Match(Encoding.ASCII.GetBytes("quarterly revenue report")));
        Assert.Null(kev.Match(ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void Load_ReadsThreatIntelFileFromDataDir()
    {
        File.WriteAllText(Path.Combine(_dir, "threat-intel.json"), KevJson, Encoding.UTF8);
        var kev = KevCatalog.Load(_dir);
        Assert.Equal(2, kev.Count);
        Assert.True(kev.HasAny);
    }

    [Fact]
    public void Load_MissingFile_IsEmpty()
    {
        Assert.False(KevCatalog.Load(_dir).HasAny);
        Assert.Equal(0, KevCatalog.Empty.Count);
    }

    [Fact]
    public void Engine_DetectsFileReferencingKnownExploitedCve()
    {
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.21.2" });
        engine.ReplaceKev(KevCatalog.FromJson(KevJson));

        var result = engine.ScanBuffer(Encoding.ASCII.GetBytes("dropper for CVE-2021-44228"),
            "cve-payload.txt");

        Assert.True(result.IsThreat);
        Assert.Equal("Exploit.CVE-2021-44228", result.Threat!.ThreatName);
        Assert.Equal(ThreatSeverity.Critical, result.Threat.Severity); // ransomware-use → Critical
        Assert.Equal("manticore-kev", result.Threat.Source);
    }

    [Fact]
    public void Engine_WithoutKevCatalog_LeavesPlainTextClean()
    {
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.21.2" });
        var result = engine.ScanBuffer(Encoding.ASCII.GetBytes("mentions CVE-2017-0144 only"),
            "note.txt");
        Assert.False(result.IsThreat);
    }

    [Fact]
    public void Entries_CarryVendorProductDateAndRansomwareFlag()
    {
        var kev = KevCatalog.FromJson(KevJson);
        var entry = kev.Find("CVE-2021-44228");
        Assert.NotNull(entry);
        Assert.Equal("Apache", entry!.Vendor);
        Assert.Equal("Log4j2", entry.Product);
        Assert.Equal("2021-12-10T00:00:00", entry.DateAdded);
        Assert.True(entry.Ransomware);
        Assert.Equal("CISA KEV", entry.Source);
        Assert.Equal(1, kev.RansomwareCount);
    }

    [Fact]
    public void Newest_SortsByDateAddedDescending_AndCapsTheList()
    {
        var kev = KevCatalog.FromJson(KevJson);
        var newest = kev.Newest(10);
        Assert.Equal(2, newest.Count);
        Assert.Equal("CVE-2017-0144", newest[0].Cve); // 2022-02-10 > 2021-12-10
        Assert.Equal("CVE-2021-44228", newest[1].Cve);
        Assert.Single(kev.Newest(1));
        Assert.Empty(kev.Newest(0));
    }

    [Fact]
    public void Newest_OnRealThreatIntelFeed_IsOrderedAndComplete()
    {
        // فید واقعی همراه مخزن: اگر نبود (بستهٔ سبک)، تست بی‌اثر رد می‌شود.
        var dataDir = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "data");
        var path = Path.Combine(dataDir, "threat-intel.json");
        if (!File.Exists(path)) return;
        var kev = KevCatalog.Load(dataDir);
        Assert.True(kev.Count > 500, $"expected the shipped CISA KEV list, got {kev.Count}");
        Assert.True(kev.RansomwareCount > 0);
        var newest = kev.Newest(50);
        Assert.Equal(50, newest.Count);
        for (var i = 1; i < newest.Count; i++)
            Assert.True(string.CompareOrdinal(newest[i - 1].DateAdded, newest[i].DateAdded) >= 0);
        Assert.True(kev.Contains("CVE-2021-44228"));
    }
}
