using System.Net;
using System.Net.Http;
using System.Text;
using Manticore.Core;
using Manticore.Core.Signatures;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// رگرسیون‌های به‌روزرسانی فید: خرابی یک فید (تایم‌اوت/سوکت) نباید کل به‌روزرسانی را
/// از کار بیندازد و نباید پایگاه امضاهای موجود کوچک‌تر شود.
/// </summary>
public class FeedUpdateRegressionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-feedreg", Guid.NewGuid().ToString("N"));
    public FeedUpdateRegressionTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private sealed class StubHandler : HttpMessageHandler
    {
        public Func<HttpRequestMessage, HttpResponseMessage> Respond = _ => new HttpResponseMessage(HttpStatusCode.NotFound);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(Respond(request));
    }

    private static HttpResponseMessage Text(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "text/plain") };

    [Fact]
    public async Task Update_DoesNotShrinkDatabase_WhenAllFeedsFail()
    {
        var db = new SignatureDatabase
        {
            Version = "2.21.0",
            Entries = Enumerable.Range(0, 5).Select(i => new SignatureEntry
            {
                Name = "base" + i,
                Sha256 = new string('a', 63) + i.ToString(),
                Severity = "High"
            }).ToList()
        };
        db.SaveToFile(Path.Combine(_dir, "signatures.json"));
        var engine = new ManticoreEngine(db);

        var handler = new StubHandler { Respond = _ => throw new HttpRequestException("offline") };
        using var updater = new ThreatFeedUpdater(_dir, new HttpClient(handler),
            sources: new[] { new ThreatFeedSource("dead", "dead feed", "https://example.com/feed.txt", ThreatFeedFormat.HostList) });
        var result = await updater.UpdateAsync(engine);

        Assert.False(result.Success);
        Assert.Equal(5, result.TotalSignatures);
        var onDisk = SignatureDatabase.LoadFromFile(Path.Combine(_dir, "signatures.json"));
        Assert.Equal(5, onDisk.Entries.Count);
    }

    [Fact]
    public async Task Update_OneTimedOutFeed_DoesNotAbortTheWholeRun()
    {
        var db = new SignatureDatabase
        {
            Version = "2.21.0",
            Entries = new List<SignatureEntry> { new() { Name = "base", Sha256 = new string('b', 64), Severity = "High" } }
        };
        var engine = new ManticoreEngine(db);

        var handler = new StubHandler
        {
            Respond = req => req.RequestUri!.AbsolutePath.Contains("slow")
                ? throw new TaskCanceledException("timed out")
                : Text("0.0.0.0 good.example\n")
        };
        using var updater = new ThreatFeedUpdater(_dir, new HttpClient(handler), sources: new[]
        {
            new ThreatFeedSource("slow", "slow feed", "https://lists.blocklist.de/lists/slow.txt", ThreatFeedFormat.HostList),
            new ThreatFeedSource("good", "good feed", "https://lists.blocklist.de/lists/good.txt", ThreatFeedFormat.HostList)
        });
        var result = await updater.UpdateAsync(engine);

        Assert.True(result.Success, $"slow={result.Sources.FirstOrDefault(s => s.Id == "slow")?.Message}; good={result.Sources.FirstOrDefault(s => s.Id == "good")?.Message}");
        Assert.Contains(result.Sources, s => s.Id == "slow" && !s.Success);
        Assert.Contains(result.Sources, s => s.Id == "good" && s.Success);
        Assert.Contains(result.Sources.Where(s => s.Id == "good"), s => s.Indicators > 0);
    }
}
