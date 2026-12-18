using System.Formats.Tar;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Text;
using Manticore.Core;
using Manticore.Core.Signatures;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

public class ThreatFeedTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-tests", Guid.NewGuid().ToString("N"));
    public ThreatFeedTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private sealed class StubHandler : HttpMessageHandler
    {
        public Func<HttpRequestMessage, HttpResponseMessage> Respond = _ => new HttpResponseMessage(HttpStatusCode.NotFound);
        public List<HttpRequestMessage> Requests { get; } = new();
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request);
            return Task.FromResult(Respond(request));
        }
    }

    private static HttpResponseMessage Text(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "text/plain") };

    private static ThreatFeedSource HostSource(string id, string url) =>
        new(id, id, url, ThreatFeedFormat.HostList);

    [Fact]
    public async Task HostListFeed_ImportsHostsFileDomains_AndSkipsSinkholeIps()
    {
        var handler = new StubHandler
        {
            Respond = _ => Text("# comment\n0.0.0.0 bad.example\n127.0.0.1 also-bad.example\n198.51.100.7\n203.0.113.9 # inline\n")
        };
        var source = HostSource("hosts-test", "https://lists.blocklist.de/lists/all.txt");
        using var http = new HttpClient(handler);
        using var updater = new ThreatFeedUpdater(_dir, http, sources: new[] { source });
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.2.0" });

        var result = await updater.UpdateAsync(engine);

        Assert.True(result.Success);
        Assert.Equal(4, result.NetworkIndicators);
        var intel = File.ReadAllText(Path.Combine(_dir, "threat-intel.json"));
        Assert.Contains("bad.example", intel);
        Assert.Contains("also-bad.example", intel);
        Assert.Contains("198.51.100.7", intel);
        Assert.DoesNotContain("\"127.0.0.1\"", intel);
        Assert.DoesNotContain("\"0.0.0.0\"", intel);
        Assert.Equal("2.2.0+feeds", result.Version);
    }

    [Fact]
    public async Task AbuseChFeed_SendsAuthKeyHeader_AndImportsCsvSignatures()
    {
        var previous = Environment.GetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv);
        Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, "test-auth-key");
        try
        {
            var csv = "\"firstseen_utc\",\"sha256_hash\",\"md5_hash\",\"file_name\",\"signature\",\"tags\"\n" +
                      "\"2026-12-17 10:00:00\",\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"x.exe\",\"AsyncRAT\",\"rat\"\n";
            var handler = new StubHandler { Respond = _ => Text(csv) };
            var source = new ThreatFeedSource("malwarebazaar", "MalwareBazaar", "https://bazaar.abuse.ch/export/csv/recent/",
                ThreatFeedFormat.AbuseChCsv, true);
            using var http = new HttpClient(handler);
            using var updater = new ThreatFeedUpdater(_dir, http, sources: new[] { source });
            var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.2.0" });

            var result = await updater.UpdateAsync(engine);

            Assert.True(result.Success);
            Assert.Equal(1, result.ImportedSignatures);
            var sent = Assert.Single(handler.Requests);
            Assert.True(sent.Headers.TryGetValues("Auth-Key", out var values));
            Assert.Equal("test-auth-key", Assert.Single(values));
            Assert.Contains(engine.Database.Entries, e => e.Sha256 == new string('a', 64));
        }
        finally
        {
            Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, previous);
        }
    }

    [Fact]
    public async Task CidrFeed_ImportsNetworks_AndMergesIntelOnSecondRun()
    {
        var handler = new StubHandler
        {
            Respond = _ => Text("; Spamhaus EDROP\n203.0.113.0/24 ; SBL1\n198.51.100.0/24\n")
        };
        var source = new ThreatFeedSource("edrop", "Spamhaus EDROP", "https://www.spamhaus.org/drop/edrop.txt",
            ThreatFeedFormat.CidrList);
        using var http = new HttpClient(handler);
        using var updater = new ThreatFeedUpdater(_dir, http, sources: new[] { source });
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.2.0" });

        var first = await updater.UpdateAsync(engine);
        var second = await updater.UpdateAsync(engine);

        Assert.True(first.Success && second.Success);
        Assert.Equal(2, first.NetworkIndicators);
        Assert.Equal(2, second.NetworkIndicators);
        var intel = File.ReadAllText(Path.Combine(_dir, "threat-intel.json"));
        Assert.Contains("203.0.113.0/24", intel);
        Assert.Contains("198.51.100.0/24", intel);
    }

    [Fact]
    public void Policy_AllowsNewFeedOriginsAndCdnMirrors()
    {
        var policy = new UpdatePolicy();
        foreach (var url in new[]
                 {
                     "https://lists.blocklist.de/lists/all.txt",
                     "https://cinsscore.com/list/ci-badguys.txt",
                     "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
                     "https://cdn.jsdelivr.net/gh/cloudlocki9020/MyAntivirus-Manticore-@main/data/manifest.json",
                     "https://cdn.statically.io/gh/cloudlocki9020/MyAntivirus-Manticore-/main/data/manifest.json"
                 })
        {
            policy.Validate(new Uri(url));
        }
        Assert.Contains("https://cdn.jsdelivr.net/gh/cloudlocki9020/MyAntivirus-Manticore-@main/data",
            SignatureUpdateSources.Fallbacks);
    }

    [Fact]
    public async Task AutomaticUpdate_UsesPublicFeeds_WhenSignedSourceUnavailable()
    {
        var handler = new StubHandler
        {
            Respond = req => req.RequestUri!.Host == "raw.githubusercontent.com"
                ? Text("missing", HttpStatusCode.NotFound)
                : Text("203.0.113.5\n198.51.100.8\n")
        };
        var sources = new[]
        {
            HostSource("blocklist", "https://lists.blocklist.de/lists/all.txt")
        };
        using var http = new HttpClient(handler);
        using var service = new AutomaticUpdateService(_dir, http, sources: sources,
            verifier: (_, _) => Array.Empty<byte>());
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.2.0" });

        var result = await service.UpdateAsync(SignatureUpdateSources.Primary, engine);

        Assert.True(result.Success);
        Assert.NotNull(result.FeedResult);
        Assert.True(result.FeedResult!.Success);
        Assert.Equal(2, result.FeedResult.NetworkIndicators);
        Assert.Contains("Public feeds updated", result.Message);
        Assert.Equal("2.2.0+feeds", result.Version);
        Assert.True(File.Exists(Path.Combine(_dir, "threat-intel.json")));
    }

    private static byte[] TarGz(params (string Name, string Text)[] files)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
        using (var tar = new TarWriter(gzip, TarEntryFormat.Ustar, leaveOpen: true))
        {
            foreach (var (name, text) in files)
            {
                var entry = new UstarTarEntry(TarEntryType.RegularFile, name)
                {
                    DataStream = new MemoryStream(Encoding.UTF8.GetBytes(text))
                };
                tar.WriteEntry(entry);
            }
        }
        return output.ToArray();
    }

    [Fact]
    public void OpenThreatImporter_ClamAvCvd_ImportsHashesAndNdbRules()
    {
        var archive = TarGz(
            ("daily.hdb", "44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature\n"),
            ("daily.hsb", new string('a', 64) + ":128:Win.Test.SHA\n"),
            ("daily.ndb", "Win.Test.PE:1:*:4D5A9000{2}CC\n"));
        var header = new byte[512];
        Encoding.ASCII.GetBytes("ClamAV-VDB:2.7:1:test").CopyTo(header, 0);
        var cvd = header.Concat(archive).ToArray();

        var entries = OpenThreatImporter.ClamAvCvd(cvd, 50, new List<string>());

        Assert.Equal(3, entries.Count);
        Assert.Contains(entries, e => e.Md5 == "44d88612fea8a8f36de82e1278abb02f");
        Assert.Contains(entries, e => e.Sha256 == new string('a', 64));
        var ndb = Assert.Single(entries, e => e.Rule is not null);
        Assert.Equal("Win.Test.PE", ndb.Family);
        var rule = YaraRule.Parse(ndb.Rule!);
        Assert.True(rule.Matches(new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x11, 0x22, 0xCC }, out _));
        Assert.False(rule.Matches(new byte[] { 0x00, 0x00, 0x90, 0x00, 0x11, 0x22, 0xCC }, out _));
    }

    [Fact]
    public void OpenThreatImporter_ClamAvNdb_ConvertsAlternativesRangesAndOffset()
    {
        var archive = TarGz(("daily.ndb", "Win.Test.Alt:0:16:4D5A(90|CC){2-4}??AA\nWin.Test.Level:0:16:4D5A(90|CC){2-4}??AA:32:64\n"));
        var header = new byte[512];
        Encoding.ASCII.GetBytes("ClamAV-VDB:2.7:1:test").CopyTo(header, 0);
        var cvd = header.Concat(archive).ToArray();

        var entries = OpenThreatImporter.ClamAvCvd(cvd, 50, new List<string>());
        var ndb = Assert.Single(entries, e => e.Rule is not null);
        var rule = YaraRule.Parse(ndb.Rule!);

        var match = new byte[40];
        match[16] = 0x4D; match[17] = 0x5A; match[18] = 0x90;
        match[19] = 0x11; match[20] = 0x22; match[21] = 0x33; match[22] = 0xAA;
        Assert.True(rule.Matches(match, out _));

        var wrongAlternative = (byte[])match.Clone();
        wrongAlternative[18] = 0x91;
        Assert.False(rule.Matches(wrongAlternative, out _));

        var wrongOffset = (byte[])match.Clone();
        wrongOffset[16] = 0; wrongOffset[17] = 0;
        Assert.False(rule.Matches(wrongOffset, out _));

        Assert.False(rule.Matches(new byte[31], out _));
    }

    [Fact]
    public void OpenThreatImporter_ClamAvCvd_RejectsBadHeaderAndTruncatedData()
    {
        Assert.Throws<FormatException>(() => OpenThreatImporter.ClamAvCvd(new byte[600], 10, new List<string>()));
        var badMagic = new byte[600];
        Encoding.ASCII.GetBytes("ClamAV-VDB:bad").CopyTo(badMagic, 0);
        Assert.Throws<FormatException>(() => OpenThreatImporter.ClamAvCvd(badMagic, 10, new List<string>()));
        var badHeader = new byte[600];
        Encoding.ASCII.GetBytes("NotClamAV").CopyTo(badHeader, 0);
        Assert.Throws<FormatException>(() => OpenThreatImporter.ClamAvCvd(badHeader, 10, new List<string>()));
    }

    [Fact]
    public void OpenThreatImporter_YaraArchive_ExtractsRulesWithNextLineBrace()
    {
        var yar = """
            /* comment with rule fake { */
            rule BraceNextLine
            {
              meta:
                family = "Ransomware.Test"
                description = "Ransomware note"
              strings:
                $a = "EvilMarker" ascii
              condition:
                any of them
            }
            rule TaggedRule : portable
            {
              strings:
                $h = { DE AD ?? EF }
              condition:
                any of them
            }
            """;
        var entries = OpenThreatImporter.YaraTarGz(
            TarGz(("pack.yar", yar)), "testpack", 50, new List<string>());

        Assert.Equal(2, entries.Count);
        var brace = Assert.Single(entries, e => e.Name.EndsWith("BraceNextLine"));
        Assert.Equal("Ransomware.Test", brace.Family);
        Assert.Equal("Critical", brace.Severity);
        Assert.True(YaraRule.Parse(brace.Rule!).Matches(Encoding.ASCII.GetBytes("EvilMarker"), out _));
        Assert.Contains(entries, e => e.Name.EndsWith("TaggedRule"));
    }

    [Fact]
    public void OpenThreatImporter_GitHubAdvisories_ParsesCveMetadata()
    {
        var json = """
            [
              {
                "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                "cve_id": "CVE-2026-1234",
                "summary": "Remote code execution",
                "severity": "high",
                "published_at": "2026-12-01T10:00:00Z",
                "cwes": [{ "cwe_id": "CWE-78", "name": "OS Command Injection" }],
                "cvss": { "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 9.8 },
                "vulnerabilities": [{ "package": { "ecosystem": "npm", "name": "example-pkg" } }]
              },
              { "ghsa_id": "GHSA-only", "cve_id": null, "summary": "No CVE", "severity": "moderate" },
              "ignored"
            ]
            """;
        var vulns = OpenThreatImporter.GitHubAdvisories(json);

        Assert.Equal(2, vulns.Count);
        var first = vulns[0];
        Assert.Equal("CVE-2026-1234", first.Cve);
        Assert.Equal("npm", first.Vendor);
        Assert.Equal("example-pkg", first.Product);
        Assert.Equal("Network", first.AttackVector);
        Assert.Equal("CWE-78", first.Cwe);
        Assert.Equal("high", first.Severity);
        Assert.Equal(9.8, first.CvssScore, 3);
        Assert.Equal(new DateTime(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc), first.DateAdded.ToUniversalTime());
        Assert.Equal("GHSA-ONLY", vulns[1].Cve);
    }

    [Fact]
    public async Task HostListFeed_SkipsIPv6Sinkhole_AndKeepsDomain()
    {
        var handler = new StubHandler
        {
            Respond = _ => Text(":: ipv6-sinkhole.example\n::1 loopback.example\n")
        };
        var source = HostSource("hosts-v6", "https://lists.blocklist.de/lists/all.txt");
        using var http = new HttpClient(handler);
        using var updater = new ThreatFeedUpdater(_dir, http, sources: new[] { source });
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.2.0" });

        var result = await updater.UpdateAsync(engine);

        Assert.True(result.Success);
        Assert.Equal(2, result.NetworkIndicators);
        var intel = File.ReadAllText(Path.Combine(_dir, "threat-intel.json"));
        Assert.Contains("ipv6-sinkhole.example", intel);
        Assert.Contains("loopback.example", intel);
    }

    [Fact]
    public async Task OpenFeeds_ClamAvAndAdvisories_AreWiredIntoUpdate()
    {
        var archive = TarGz(("daily.hdb", "44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature\n"));
        var header = new byte[512];
        Encoding.ASCII.GetBytes("ClamAV-VDB:2.7:1:test").CopyTo(header, 0);
        var cvd = header.Concat(archive).ToArray();
        var advisories = """
            [{"ghsa_id":"GHSA-x","cve_id":"CVE-2026-9999","summary":"x","severity":"high",
              "published_at":"2026-12-02T00:00:00Z","cwes":[],"cvss":{"vector_string":"AV:L/AC:L","score":7.5},
              "vulnerabilities":[]}]
            """;
        var handler = new StubHandler
        {
            Respond = req => req.RequestUri!.Host == "database.clamav.net"
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(cvd) }
                : Text(advisories)
        };
        var sources = new[]
        {
            new ThreatFeedSource("clamav-daily", "ClamAV daily", "https://database.clamav.net/daily.cvd",
                ThreatFeedFormat.ClamAvCvd, MaxEntries: 100),
            new ThreatFeedSource("github-advisories", "GitHub Advisories", "https://api.github.com/advisories",
                ThreatFeedFormat.GitHubAdvisoriesJson)
        };
        using var http = new HttpClient(handler);
        using var updater = new ThreatFeedUpdater(_dir, http, sources: sources);
        var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.7.0" });

        var result = await updater.UpdateAsync(engine);

        Assert.True(result.Success);
        Assert.Equal(1, result.ImportedSignatures);
        Assert.Equal(1, result.Vulnerabilities);
        Assert.Contains(engine.Database.Entries, e => e.Md5 == "44d88612fea8a8f36de82e1278abb02f");
        var intel = File.ReadAllText(Path.Combine(_dir, "threat-intel.json"));
        Assert.Contains("CVE-2026-9999", intel);
    }

    [Fact]
    public void SignatureDatabase_Merge_DeduplicatesMd5AndNames()
    {
        var db = new SignatureDatabase
        {
            Version = "1",
            Entries = new List<SignatureEntry> { new() { Name = "A", Md5 = new string('a', 32) } }
        };
        var merged = db.Merge(new[]
        {
            new SignatureEntry { Name = "B", Md5 = new string('a', 32) },
            new SignatureEntry { Name = "A", Md5 = new string('b', 32) },
            new SignatureEntry { Name = "C", Sha256 = new string('c', 64) }
        }, "2");

        Assert.Equal(2, merged.Count);
        Assert.Contains(merged.Entries, e => e.Name == "C");
    }
}
