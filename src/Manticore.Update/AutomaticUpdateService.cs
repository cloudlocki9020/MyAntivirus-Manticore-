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
    private readonly IReadOnlyList<string> _extraSources;

    /// <summary>
    /// ذخیره‌سازی فشرده (پایگاه .mcd و اینتل .mci) برای هر دو مرحلهٔ
    /// به‌روزرسانی. پیش‌فرض خاموش است؛ اگر پوشهٔ داده از قبل پایگاه فشرده
    /// داشته باشد، خودِ سرویس‌ها قالب فشرده را ادامه می‌دهند.
    /// </summary>
    public bool CompactStorage { get; init; }

    /// <summary>
    /// امضاهای فید عمومی را در پایگاه اصلی ادغام کن (پیش‌فرض: فقط کش فید).
    /// برای خط لولهٔ انتشار که پایگاه را امضا می‌کند مفید است.
    /// </summary>
    public bool MergeFeedIntoDatabase { get; init; }

    /// <summary>
    /// فقط این فیدها (با شناسه) اجرا شوند؛ خالی یعنی همهٔ فیدها. خط لولهٔ
    /// شبانهٔ انتشار از این گزینه برای جداکردن فیدهای بدون‌کلید استفاده می‌کند.
    /// </summary>
    public IReadOnlyList<string>? OnlyFeedIds { get; init; }

    public AutomaticUpdateService(string dataDir, HttpClient? http = null,
        UpdatePolicy? policy = null, IReadOnlyList<ThreatFeedSource>? sources = null,
        Func<string, string?, byte[]?>? verifier = null, IReadOnlyList<string>? extraSources = null)
    {
        Directory.CreateDirectory(dataDir);
        _dataDir = dataDir;
        _policy = policy ?? new UpdatePolicy();
        _sources = sources;
        _verifier = verifier;
        _extraSources = extraSources ?? Array.Empty<string>();
        // Services build their own handlers (signature updates need raw bytes; feeds
        // accept compressed payloads), so the caller's client is only shared in tests.
        _http = http;
    }

    public async Task<AutomaticUpdateResult> UpdateAsync(string source, ManticoreEngine engine,
        bool allowFallback = true, CancellationToken ct = default)
    {
        if (engine is null) throw new ArgumentNullException(nameof(engine));
        var before = engine.SignatureCount;
        var beforeDbCount = engine.Database.Entries.Count;
        UpdateResult signed;
        using (var signedService = new SignatureUpdateService(_dataDir, _http, _verifier, _policy))
        {
            signed = allowFallback
                ? await signedService.UpdateWithFallbackAsync(source, engine, ct, _extraSources).ConfigureAwait(false)
                : await signedService.UpdateAsync(source, engine, ct).ConfigureAwait(false);
        }

        ThreatFeedUpdateResult? feeds = null;
        var feedError = string.Empty;
        try
        {
            using var feedUpdater = new ThreatFeedUpdater(_dataDir, _http, _policy, _sources)
            {
                CompactStorage = CompactStorage,
                MergeFeedIntoDatabase = MergeFeedIntoDatabase,
                OnlySourceIds = OnlyFeedIds
            };
            feeds = await feedUpdater.UpdateAsync(engine, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException
            or InvalidOperationException or UnauthorizedAccessException or System.Text.Json.JsonException
            or InvalidDataException)
        {
            // شکست فید نباید به‌روزرسانی امضا را متوقف کند؛ پیام برای UI نگه داشته می‌شود.
            Manticore.Core.Diagnostics.AppLog.Swallow("AutomaticUpdateService.Feed", ex);
            feedError = ex.Message;
        }

        engine.ReplaceIntel(Manticore.Core.Detection.ThreatIntelIndex.Load(_dataDir));
        engine.ReplaceKev(Manticore.Core.Detection.KevCatalog.Load(_dataDir));
        var after = engine.SignatureCount;
        // برای گزارش به کاربر، «افزوده» یعنی امضاهایی که در پایان در پایگاه هستند
        // و قبلاً نبودند — نه اختلاف لحظه‌ای که تحت تأثیر جای‌گزینی پایگاه قرار می‌گیرد.
        var added = Math.Max(0, engine.Database.Entries.Count - beforeDbCount);
        var feedsOk = feeds?.Success == true;
        var version = engine.Database.Version;
        // «به‌روزرسانی موفق» فقط وقتی که پایگاه امضاها واقعاً به نسخه‌ای جدیدتر
        // (یا دست‌کم همان نسخه‌ی معتبر) رسیده باشد. اگر منبع امضا با نسخه‌ای
        // قدیمی‌تر از نصب‌شده جواب دهد (مثلاً v2.15.0 در برابر v2.19.0) این
        // «مشکل به‌روزرسانی» است و نباید به‌عنوان موفقیت به کاربر نشان داده شود.
        var signedStale = signed is { Success: false } && signed.Message.Contains("older than installed", StringComparison.OrdinalIgnoreCase);
        if (signedStale)
            version = engine.Database.Version;
        var success = signed.Success || feedsOk;
        string message;
        if (signedStale)
            message = $"Signed update source offers an older database ({signed.Message}); feeds: {(feedsOk ? $"{feeds!.ImportedSignatures} indicators imported" : feeds?.Message ?? feedError)}";
        else if (signed.Success && feedsOk)
        {
            // شمارش دستی به‌جای Sources.Count(predicate) (بدون بسته‌بندی LINQ در مسیر گزارش).
            var okFeedCount = 0;
            foreach (var feedOutcome in feeds!.Sources) if (feedOutcome.Success) okFeedCount++;
            message = $"{signed.Message}; +{added} signatures from {okFeedCount} public feeds ({after} total)";
        }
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
        // هیچ منبعی برای آزادسازی نیست؛ کلاینت Http (در صورت وجود) متعلق به فراخوان است.
    }
}
