using Manticore.Core;

namespace Manticore.Update;

public sealed record AutomaticUpdateResult(
    bool Success,
    string Message,
    string Version,
    int TotalSignatures,
    int AddedSignatures,
    UpdateResult? SignedResult,
    ThreatFeedUpdateResult? FeedResult);

public sealed class AutomaticUpdateService : IDisposable
{
    private readonly HttpClient? _http;
    private readonly string _dataDir;
    private readonly UpdatePolicy _policy;
    private readonly IReadOnlyList<ThreatFeedSource>? _sources;
    private readonly Func<string, string?, byte[]?>? _verifier;

    public AutomaticUpdateService(string dataDir, HttpClient? http = null,
        UpdatePolicy? policy = null, IReadOnlyList<ThreatFeedSource>? sources = null,
        Func<string, string?, byte[]?>? verifier = null)
    {
        Directory.CreateDirectory(dataDir);
        _dataDir = dataDir;
        _policy = policy ?? new UpdatePolicy();
        _sources = sources;
        _verifier = verifier;
        // Services build their own handlers (signature updates need raw bytes; feeds
        // accept compressed payloads), so the caller's client is only shared in tests.
        _http = http;
    }

    public async Task<AutomaticUpdateResult> UpdateAsync(string source, ManticoreEngine engine,
        bool allowFallback = true, CancellationToken ct = default)
    {
        if (engine is null) throw new ArgumentNullException(nameof(engine));
        var before = engine.SignatureCount;
        UpdateResult signed;
        using (var signedService = new SignatureUpdateService(_dataDir, _http, _verifier, _policy))
        {
            signed = allowFallback
                ? await signedService.UpdateWithFallbackAsync(source, engine, ct).ConfigureAwait(false)
                : await signedService.UpdateAsync(source, engine, ct).ConfigureAwait(false);
        }

        ThreatFeedUpdateResult? feeds = null;
        var feedError = string.Empty;
        try
        {
            using var feedUpdater = new ThreatFeedUpdater(_dataDir, _http, _policy, _sources);
            feeds = await feedUpdater.UpdateAsync(engine, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            feedError = ex.Message;
        }

        engine.ReplaceIntel(Manticore.Core.Detection.ThreatIntelIndex.Load(_dataDir));
        var after = engine.SignatureCount;
        var added = Math.Max(0, after - before);
        var feedsOk = feeds?.Success == true;
        var success = signed.Success || feedsOk;
        var version = engine.Database.Version;
        string message;
        if (signed.Success && feedsOk)
            message = $"{signed.Message}; +{feeds!.ImportedSignatures} signatures from {feeds.Sources.Count(s => s.Success)} public feeds ({after} total)";
        else if (signed.Success && feeds is not null && feeds.Warnings.Count > 0)
            message = $"{signed.Message}; public feeds partly updated ({after} total)";
        else if (signed.Success)
            message = $"{signed.Message}; public feeds unavailable ({after} total)";
        else if (feedsOk)
            message = $"Public feeds updated (+{feeds!.ImportedSignatures} signatures, {after} total); signed source failed: {signed.Message}";
        else
            message = $"No update source succeeded. Signed: {signed.Message}; Feeds: {(feeds is null ? feedError : feeds.Message)}";

        return new AutomaticUpdateResult(success, message, version, after, added, signed, feeds);
    }

    public void Dispose()
    {
    }
}
