using Manticore.Core.Models;

namespace Manticore.Core.Engines;

/// <summary>هویت فایل برای پرس‌وجو در موتورهای دیگر؛ فقط هش ارسال می‌شود، نه محتوا.</summary>
public sealed record FileIdentity(string Sha256, long Size, string? FileName = null, string? Path = null);

/// <summary>رأی یک موتور بیرونی (یا محلی) درباره‌ی یک فایل.</summary>
public sealed record VendorVerdict(
    string Vendor,
    bool Detected,
    string? MalwareName = null,
    string Source = "external",
    int Weight = 1)
{
    public override string ToString() => $"{Vendor}:{(Detected ? MalwareName ?? "malicious" : "clean")}";
}

public interface IVendorEngine
{
    string Name { get; }
    Task<VendorVerdict?> CheckAsync(FileIdentity identity, CancellationToken ct = default);
}

public sealed record ConsensusResult(
    bool IsThreat,
    bool QuorumMet,
    int Votes,
    ThreatSeverity Severity,
    string ThreatName,
    string Details,
    IReadOnlyList<VendorVerdict> Verdicts,
    IReadOnlyList<string> CorroboratingEngines,
    IReadOnlyList<string> Errors)
{
    public static ConsensusResult Clean => new(false, false, 0, ThreatSeverity.Low,
        string.Empty, string.Empty, Array.Empty<VendorVerdict>(), Array.Empty<string>(), Array.Empty<string>());
}

/// <summary>
/// رأی‌گیری چندموتوره: تشخیص فقط وقتی «تأییدشده» است که حد نصاب موتورها هم‌نظر باشند.
/// یک موتور تنها هرگز به‌تنهایی باعث قرنطینه نمی‌شود.
/// </summary>
public sealed class MultiEngineConsensus
{
    private readonly IVendorEngine[] _engines;
    private readonly int _quorum;
    private readonly TimeSpan _timeout;

    public MultiEngineConsensus(IEnumerable<IVendorEngine> engines, int quorum = 2, TimeSpan? timeout = null)
    {
        _engines = engines?.ToArray() ?? Array.Empty<IVendorEngine>();
        if (_engines.Length == 0) throw new ArgumentException("at least one engine is required", nameof(engines));
        _quorum = Math.Clamp(quorum, 1, _engines.Length);
        _timeout = timeout ?? TimeSpan.FromSeconds(20);
    }

    public int Quorum => _quorum;

    public async Task<ConsensusResult> EvaluateAsync(FileIdentity identity, CancellationToken ct = default)
    {
        if (identity is null) throw new ArgumentNullException(nameof(identity));
        var verdicts = new List<VendorVerdict>();
        var errors = new List<string>();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(_timeout);
        // همهٔ موتورها با هم پرسیده می‌شوند؛ اما اگر یکی از موتورهای بیرونی تا سقف
        // زمان (پیش‌فرض ۲۰ ثانیه) جواب ندهد، Task.WhenAll کل رأی‌گیری را معطل می‌کند
        // حتی وقتی رأی‌های دیگر رسیده‌اند. حالا تا پایان مهلت جمع می‌کنیم و هر موتوری
        // که نرسید «timeout» ثبت می‌شود و بقیهٔ نتیجه از دست نمی‌رود.
        var pending = _engines.Select(engine => QuerySafe(engine, identity, timeoutCts.Token)).ToList();
        var completed = new List<(VendorVerdict? Verdict, string? Error)>();
        while (pending.Count > 0)
        {
            var done = await Task.WhenAny(pending).ConfigureAwait(false);
            pending.Remove(done);
            completed.Add(await done.ConfigureAwait(false));
            if (timeoutCts.IsCancellationRequested) break;
        }
        foreach (var (verdict, error) in completed)
        {
            if (verdict is not null) verdicts.Add(verdict);
            if (error is not null) errors.Add(error);
        }
        foreach (var _ in pending) errors.Add("a vendor engine did not answer before the consensus timeout");

        var detected = verdicts.Where(v => v.Detected).ToArray();
        var votes = detected.Sum(v => Math.Max(1, v.Weight));
        var quorumMet = votes >= _quorum;
        if (!quorumMet)
            return new ConsensusResult(false, false, votes, ThreatSeverity.Low, string.Empty,
                detected.Length == 0 ? "No vendor flagged the file." : "Below consensus quorum; advisory only.",
                verdicts, detected.Select(v => v.Vendor).ToArray(), errors);

        var severity = votes switch
        {
            >= 5 => ThreatSeverity.Critical,
            >= 3 => ThreatSeverity.High,
            _ => ThreatSeverity.Medium
        };
        var name = detected.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v.MalwareName))?.MalwareName
                   ?? "MultiEngine.Malware";
        var details = "Consensus " + detected.Length + "/" + verdicts.Count + " engines: "
                      + string.Join(", ", detected.Select(v => $"{v.Vendor} ({v.MalwareName ?? "malicious"})"));
        return new ConsensusResult(true, true, votes, severity,
            name.StartsWith("MultiEngine.", StringComparison.Ordinal) ? name : $"MultiEngine.{name}",
            details, verdicts, detected.Select(v => v.Vendor).ToArray(), errors);
    }

    private static async Task<(VendorVerdict? Verdict, string? Error)> QuerySafe(
        IVendorEngine engine, FileIdentity identity, CancellationToken ct)
    {
        try
        {
            return (await engine.CheckAsync(identity, ct).ConfigureAwait(false), null);
        }
        catch (OperationCanceledException)
        {
            return (null, $"{engine.Name}: timed out");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or System.Text.Json.JsonException)
        {
            return (null, $"{engine.Name}: {ex.GetType().Name}");
        }
    }
}

/// <summary>آداپتور موتور محلی Manticore برای شرکت در رأی‌گیری.</summary>
public sealed class LocalManticoreEngine : IVendorEngine
{
    private readonly ManticoreEngine _engine;
    public LocalManticoreEngine(ManticoreEngine engine) => _engine = engine ?? throw new ArgumentNullException(nameof(engine));
    public string Name => "Manticore";

    public Task<VendorVerdict?> CheckAsync(FileIdentity identity, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(identity.Path) || !File.Exists(identity.Path))
            return Task.FromResult<VendorVerdict?>(null);
        var result = _engine.ScanFile(identity.Path, ct);
        var detected = result.Threat is { DetectionType: not DetectionType.Heuristic };
        return Task.FromResult<VendorVerdict?>(new VendorVerdict(Name, detected,
            result.Threat?.ThreatName, "local", Weight: 2));
    }
}
