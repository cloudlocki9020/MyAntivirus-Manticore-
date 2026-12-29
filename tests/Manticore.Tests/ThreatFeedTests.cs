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
    public async Task MalwareBazaarExport_FillsAuthKeyPlaceholder_AndImportsCsvHashes()
    {
        var previous = Environment.GetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv);
        Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, "test-auth-key");
        try
        {
            var hash = new string('c', 64);
            var csv = "\"firstseen_utc\",\"sha256_hash\",\"md5_hash\",\"file_name\",\"signature\",\"tags\"\n" +
                      "\"2026-12-17 10:00:00\",\"" + hash + "\",\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"x.exe\",\"AsyncRAT\",\"rat\"\n";
            var handler = new StubHandler { Respond = _ => Text(csv) };
            var source = ThreatFeedSources.All.Single(s => s.Id == "malwarebazaar-hourly");
            using var http = new HttpClient(handler);
            using var updater = new ThreatFeedUpdater(_dir, http, sources: new[] { source });
            var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.2.0" });

            var result = await updater.UpdateAsync(engine);

            Assert.True(result.Success, string.Join("; ", result.Warnings));
            Assert.Equal(1, result.ImportedSignatures);
            var sent = Assert.Single(handler.Requests);
            Assert.Equal("mb-api.abuse.ch", sent.RequestUri!.Host);
            // Uri.AbsoluteUri جای‌گذار را درصد-کدگذاری برمی‌گرداند؛ پس هم مسیر
            // unescape‌شده را بررسی می‌کنیم و هم اینکه دیگر جای‌گذاری باقی نمانده.
            Assert.Contains("/v2/files/exports/test-auth-key/recent.csv",
                Uri.UnescapeDataString(sent.RequestUri.AbsoluteUri));
            Assert.DoesNotContain("{auth-key}", sent.RequestUri.AbsoluteUri);
            Assert.DoesNotContain("%7Bauth-key%7D", sent.RequestUri.AbsoluteUri, StringComparison.OrdinalIgnoreCase);
            Assert.True(sent.Headers.TryGetValues("Auth-Key", out var values));
            Assert.Equal("test-auth-key", Assert.Single(values));
            Assert.Contains(engine.Database.Entries, e => e.Sha256 == hash);
        }
        finally
        {
            Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, previous);
        }
    }

    [Fact]
    public async Task MalwareBazaarExport_WithoutKey_ReportsMissingKeyHint()
    {
        var previous = Environment.GetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv);
        Environment.SetEnvironmentVariable(ThreatFeedSources.AbuseChAuthKeyEnv, null);
        try
        {
            var handler = new StubHandler { Respond = _ => Text("", HttpStatusCode.Forbidden) };
            var source = ThreatFeedSources.All.Single(s => s.Id == "malwarebazaar-hourly");
            using var http = new HttpClient(handler);
            using var updater = new ThreatFeedUpdater(_dir, http, sources: new[] { source });
            var engine = new ManticoreEngine(new SignatureDatabase { Version = "2.2.0" });

            var result = await updater.UpdateAsync(engine);

            var warning = Assert.Single(result.Warnings);
            Assert.Contains("MANTICORE_ABUSECH_AUTH_KEY", warning);
            Assert.DoesNotContain("{auth-key}", string.Join("; ", result.Warnings));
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

    [Fact]
    public void EsetIocTarGz_ImportsHashesAndYaraRules()
    {
        var archive = TarGz(
            ("turla/samples.sha256", new string('a', 64) + "\n" + new string('a', 64) + "\n"),
            ("turla/samples.sha1", new string('c', 40) + "\n"),
            ("turla/samples.md5", new string('b', 32) + "\n"),
            ("rules/turla.yar", """
                rule TurlaMarker {
                  meta:
                    family = "Turla"
                    description = "Turla test rule"
                  strings:
                    $a = "TurlaMarker"
                  condition:
                    all of them
                }
                """));

        var (entries, network) = OpenThreatImporter.EsetIocTarGz(archive, 100, new List<string>());

        Assert.Equal(3, entries.Count);
        Assert.Contains(entries, e => e.Sha256 == new string('a', 64) && e.Vendor == "ESET");
        Assert.Contains(entries, e => e.Md5 == new string('b', 32) && e.Vendor == "ESET");
        var rule = Assert.Single(entries, e => e.Rule is not null);
        Assert.Equal("ESET", rule.Vendor);
        Assert.Equal("Turla", rule.Family);
        Assert.Empty(network);
    }

    [Fact]
    public void SophosIocTarGz_ParsesDefangedCsvIndicators()
    {
        var archive = TarGz(
            ("2025 Lumma Stealer.csv",
                "\uFEFFIndicator_type,Data,Note\n" +
                "url,hxxps[://]evil[.]example/new[.]txt ,payload\n" +
                "domain,snail-r1ced[.]cyou,c2\n" +
                "ip,104.21.84[.]251,c2\n" +
                "sha256,SHA256: " + new string('d', 64) + ",sample\n" +
                "sha1,SHA1: " + new string('c', 40) + ",sample\n" +
                "filename,AutoIt3.exe,skip\n" +
                "Description,desc,https://example.com\n"));

        var (entries, network) = OpenThreatImporter.SophosIocTarGz(archive, 100, new List<string>());

        var entry = Assert.Single(entries);
        Assert.Equal(new string('d', 64), entry.Sha256);
        Assert.Equal("Lumma Stealer", entry.Family);
        Assert.Equal("Sophos", entry.Vendor);
        Assert.Equal(3, network.Count);
        Assert.Contains(network, n => n.Kind == "domain" && n.Value == "evil.example" && n.Family == "Lumma Stealer");
        Assert.Contains(network, n => n.Kind == "domain" && n.Value == "snail-r1ced.cyou");
        Assert.Contains(network, n => n.Kind == "ip" && n.Value == "104.21.84.251");
    }

    [Fact]
    public void BitdefenderIocTarGz_SkipsLegitimateRows_AndImportsIndicators()
    {
        var archive = TarGz(
            ("2026_12-nemesiis.csv",
                "indicator_type,nature,hash_type,data,additional_data,description\n" +
                "file,malicious,sha256," + new string('e', 64) + ",C:\\Users\\Public\\kcinst32.dll,bad\n" +
                "file,legitimate,sha256," + new string('f', 64) + ",C:\\Windows\\ok.dll,good\n" +
                "ip,malicious,,203.0.113[.]5,,c2\n" +
                "domain,malicious,,evil[.]example,,\n" +
                "url,malicious,,hxxps[:]//mal[.]example/x.bin,,\n" +
                "source,malicious,,report,,\n"),
            ("campaign/samples.md5", new string('9', 32) + "\n"));

        var (entries, network) = OpenThreatImporter.BitdefenderIocTarGz(archive, 100, new List<string>());

        Assert.Equal(2, entries.Count);
        Assert.Contains(entries, e => e.Sha256 == new string('e', 64) && e.Vendor == "Bitdefender");
        Assert.Contains(entries, e => e.Md5 == new string('9', 32));
        Assert.DoesNotContain(entries, e => e.Sha256 == new string('f', 64));
        Assert.Equal(3, network.Count);
        Assert.Contains(network, n => n.Kind == "ip" && n.Value == "203.0.113.5");
        Assert.Contains(network, n => n.Kind == "domain" && n.Value == "evil.example");
        Assert.Contains(network, n => n.Kind == "domain" && n.Value == "mal.example");
    }

    [Fact]
    public void GenDigitalIocTarGz_ImportsHashesAndNetworkHosts()
    {
        var archive = TarGz(
            ("Camp/samples.sha256", new string('1', 64) + "\n"),
            ("Camp/network.txt", "assltextile.com/Su34M.jpg\nftp.akmokykla[.]lt\n# comment\n\n"));

        var (entries, network) = OpenThreatImporter.GenDigitalIocTarGz(archive, 100, new List<string>());

        var entry = Assert.Single(entries);
        Assert.Equal(new string('1', 64), entry.Sha256);
        Assert.Equal("Avast/AVG", entry.Vendor);
        Assert.Equal(2, network.Count);
        Assert.Contains(network, n => n.Kind == "domain" && n.Value == "assltextile.com");
        Assert.Contains(network, n => n.Kind == "domain" && n.Value == "ftp.akmokykla.lt");
    }

    [Fact]
    public void VendorIocImporters_RejectNonGzipArchives()
    {
        var bad = new byte[32];
        var warnings = new List<string>();
        Assert.Throws<FormatException>(() => OpenThreatImporter.EsetIocTarGz(bad, 10, warnings));
        Assert.Throws<FormatException>(() => OpenThreatImporter.SophosIocTarGz(bad, 10, warnings));
        Assert.Throws<FormatException>(() => OpenThreatImporter.BitdefenderIocTarGz(bad, 10, warnings));
        Assert.Throws<FormatException>(() => OpenThreatImporter.GenDigitalIocTarGz(bad, 10, warnings));
    }

    [Fact]
    public void ThreatFeedSources_IncludeVendorOpenIocFeeds()
    {
        var ids = ThreatFeedSources.All.Select(s => s.Id).ToHashSet();
        Assert.Contains("eset-malware-ioc", ids);
        Assert.Contains("sophoslabs-iocs", ids);
        Assert.Contains("bitdefender-malware-ioc", ids);
        Assert.Contains("gen-digital-ioc", ids);
        Assert.Contains("intezer-yara", ids);
        foreach (var source in ThreatFeedSources.All.Where(s => s.Id is "eset-malware-ioc" or "sophoslabs-iocs"
                     or "bitdefender-malware-ioc" or "gen-digital-ioc" or "intezer-yara"))
        {
            Assert.StartsWith("https://codeload.github.com/", source.Url);
            Assert.True(source.MaxEntries > 0);
        }
    }

    [Fact]
    public void ThreatFeedSources_IncludeExploitAndDarkWebIntelFeeds_AndPassPolicy()
    {
        var wanted = new[]
        {
            "mitre-attack-stix", "exploitdb", "nuclei-cves", "chaitin-xray-pocs", "ransomwatch-groups"
        };
        var ids = ThreatFeedSources.All.Select(s => s.Id).ToHashSet();
        var policy = new UpdatePolicy();
        foreach (var id in wanted)
        {
            var source = ThreatFeedSources.All.Single(s => s.Id == id);
            Assert.True(source.MaxEntries > 0);
            policy.Validate(new Uri(source.Url));
        }
        Assert.Contains("gitlab.com", policy.AllowedHosts);
    }

    [Fact]
    public void MitreAttackStix_ExtractsCvesFromTechniques()
    {
        const string json = """
            {"type":"bundle","objects":[
              {"type":"attack-pattern","name":"Exploit Public-Facing Application",
               "description":"CVE-2021-44228 is abused by ransomware operators",
               "created":"2021-01-01T00:00:00.000Z",
               "external_references":[{"source_name":"cve","external_id":"CVE-2021-44228"}]}
            ]}
            """;
        var warnings = new List<string>();

        var vulns = OpenThreatImporter.MitreAttackStix(json, 100, warnings);

        Assert.Single(vulns);
        Assert.Equal("CVE-2021-44228", vulns[0].Cve);
        Assert.Equal("MITRE ATT&CK", vulns[0].Source);
        Assert.True(vulns[0].RansomwareUse);
        Assert.Empty(warnings);
    }

    [Fact]
    public void ExploitDbCsv_ImportsCveTaggedExploits()
    {
        const string csv =
            "\"id\",\"file\",\"description\",\"date_published\",\"author\",\"type\",\"platform\",\"date_added\",\"date_updated\",\"verified\",\"codes\",\"tags\",\"alias\",\"screenshot_url\",\"application_url\",\"source_url\"\n" +
            "1,\"exploits/webapps/1234.py\",\"Test App RCE\",\"2019-05-01\",\"a\",\"webapps\",\"php\",\"2019-05-02\",\"2019-05-02\",\"1\",\"CVE-2019-12345;OSVDB-1\",\"\",\"\",\"\",\"\",\"\"\n";

        var vulns = OpenThreatImporter.ExploitDbCsv(csv, 100, new List<string>());

        Assert.Single(vulns);
        Assert.Equal("CVE-2019-12345", vulns[0].Cve);
        Assert.Equal("Test App RCE", vulns[0].Name);
        Assert.Equal("Exploit-DB", vulns[0].Source);
    }

    [Fact]
    public void NucleiCvesJson_ParsesJsonLinesAndSkipsMalformed()
    {
        const string jsonl =
            "{\"ID\":\"CVE-2023-1111\",\"Info\":{\"Name\":\"Example RCE\",\"Severity\":\"high\",\"Classification\":{\"CWEID\":[\"CWE-78\"],\"CVSSScore\":9.8}}}\n" +
            "not-json\n" +
            "{\"ID\":\"not-a-cve\",\"Info\":{\"Name\":\"ignored\"}}\n";

        var warnings = new List<string>();
        var vulns = OpenThreatImporter.NucleiCvesJson(jsonl, 100, warnings);

        Assert.Single(vulns);
        Assert.Equal("CVE-2023-1111", vulns[0].Cve);
        Assert.Equal("high", vulns[0].Severity);
        Assert.Equal("CWE-78", vulns[0].Cwe);
        Assert.Equal(9.8, vulns[0].CvssScore);
        Assert.NotEmpty(warnings);
    }

    [Fact]
    public void ChaitinXrayPocTarGz_ExtractsCvesFromPocTemplates()
    {
        var archive = TarGz(("xray-master/pocs/poc-yaml-test-cve-2022-2222.yml",
            "name: poc-yaml-test-cve-2022-2222\nrules:\n  r0:\n    request:\n      path: /\n"));

        var vulns = OpenThreatImporter.ChaitinXrayPocTarGz(archive, 100, new List<string>());

        Assert.Single(vulns);
        Assert.Equal("CVE-2022-2222", vulns[0].Cve);
        Assert.Equal("Chaitin xray", vulns[0].Vendor);
    }

    [Fact]
    public void RansomwatchGroupsJson_ImportsLeakSiteHosts_AndSkipsMarketplace()
    {
        const string json = """
            [
              {"name":"lockbit","meta":"ransomware","locations":[
                 {"fqdn":"lockbitapt2d73krlbewgv27tquljgxr33xbwwsp6rkyqey44v5pyad.onion"},
                 {"fqdn":"lockbit.example"}]},
              {"name":"marketo","meta":"marketplace - not a ransomware group","locations":[
                 {"fqdn":"marketplace.example"}]}
            ]
            """;

        var network = OpenThreatImporter.RansomwatchGroupsJson(json, 100, new List<string>());

        Assert.Equal(2, network.Count);
        Assert.Contains(network, n => n.Value.EndsWith(".onion") && n.Kind == "domain" && n.Family == "lockbit");
        Assert.Contains(network, n => n.Value == "lockbit.example");
        Assert.DoesNotContain(network, n => n.Value == "marketplace.example");
        Assert.All(network, n => Assert.Equal("RansomWatch", n.Source));
    }

    [Fact]
    public void ThreatFeedSources_AllUrlsPassPolicy_WithUniqueIds()
    {
        var policy = new UpdatePolicy();
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cappedFormats = new HashSet<ThreatFeedFormat>
        {
            ThreatFeedFormat.ClamAvCvd, ThreatFeedFormat.YaraTarGz, ThreatFeedFormat.EsetIocTarGz,
            ThreatFeedFormat.SophosIocTarGz, ThreatFeedFormat.BitdefenderIocTarGz, ThreatFeedFormat.GenDigitalIocTarGz,
            ThreatFeedFormat.WithSecureIocTarGz, ThreatFeedFormat.Unit42IocTarGz, ThreatFeedFormat.MandiantIocTarGz,
            ThreatFeedFormat.OtxPulsesJson, ThreatFeedFormat.MitreAttackStixJson, ThreatFeedFormat.ExploitDbCsv,
            ThreatFeedFormat.NucleiCvesJson, ThreatFeedFormat.ChaitinXrayPocTarGz, ThreatFeedFormat.RansomwatchGroupsJson,
            ThreatFeedFormat.TalosIocTarGz
        };
        foreach (var source in ThreatFeedSources.All)
        {
            Assert.True(ids.Add(source.Id), $"duplicate feed id: {source.Id}");
            Assert.False(string.IsNullOrWhiteSpace(source.Name));
            if (cappedFormats.Contains(source.Format))
                Assert.True(source.MaxEntries > 0, $"invalid MaxEntries for {source.Id}");
            policy.Validate(new Uri(source.Url));
        }
        Assert.True(ThreatFeedSources.All.Count >= 40);
    }
}
