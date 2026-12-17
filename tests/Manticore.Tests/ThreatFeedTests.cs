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
}
