using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Manticore.Core.Signatures;

namespace Manticore.Update;

public sealed record UpdateResult(bool Success, string Message, string? NewVersion = null, int NewCount = 0);

public sealed class SignatureManifest
{
    [JsonPropertyName("version")] public string Version { get; set; } = "";
    [JsonPropertyName("published_at")] public DateTime PublishedAt { get; set; }
    [JsonPropertyName("database_sha256")] public string DatabaseSha256 { get; set; } = "";
    [JsonPropertyName("signature")] public string SignatureBase64 { get; set; } = "";
    [JsonPropertyName("signing_key_id")] public string SigningKeyId { get; set; } = "";
    /// <summary>
    /// ۲ یعنی امضا روی نسخه+هش+تاریخ؛ ۳ همان چهار فیلد به‌اضافهٔ <c>ml_model_sha256</c>
    /// (وزن‌های مدل ML هم امضا می‌شوند)؛ غایب یعنی فقط هش (سازگاری قدیمی).
    /// </summary>
    [JsonPropertyName("manifest_version")] public int ManifestVersion { get; set; }
    [JsonPropertyName("entry_count")] public int EntryCount { get; set; }
    /// <summary>
    /// هش SHA-256 فایل مدل ML (<c>ml-model.json</c>) در صورت وجود. در
    /// <c>manifest_version</c> ۳ به‌عنوان فیلد پنجم وارد payload امضا می‌شود؛ در
    /// v2 فقط برای تشخیص دست‌کاری وزن‌های مدل پس از انتشار ثبت می‌شود.
    /// </summary>
    [JsonPropertyName("ml_model_sha256")] public string? MlModelSha256 { get; set; }
}

/// <summary>
/// سیاست دریافت به‌روزرسانی: فقط HTTPS، فقط میزبان‌های فهرست‌شده و با سقف حجم.
/// این سیاست جلوی SSRF (از جمله متادیتای ابری و شبکه‌ی داخلی) را می‌گیرد.
/// </summary>
public sealed class UpdatePolicy
{
    public const int MaxDatabaseBytes = 64 * 1024 * 1024;
    public const int MaxManifestBytes = 1024 * 1024;

    public HashSet<string> AllowedHosts { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        "updates.manticore.security",
        "github.com",
        "objects.githubusercontent.com",
        "raw.githubusercontent.com",
        "api.github.com",
        "codeload.github.com",
        "gitlab.com",
        "database.clamav.net",
        "bazaar.abuse.ch",
        "threatfox.abuse.ch",
        "urlhaus.abuse.ch",
        "feodotracker.abuse.ch",
        "www.cisa.gov",
        "openphish.com",
        "phishing.army",
        "rules.emergingthreats.net",
        "www.spamhaus.org",
        "sslbl.abuse.ch",
        "lists.blocklist.de",
        "cinsscore.com",
        "cdn.jsdelivr.net",
        "cdn.statically.io",
        "www.talosintelligence.com",
        "otx.alienvault.com",
        "datalake.abuse.ch",
        "threatfox-api.abuse.ch",
        "mb-api.abuse.ch"
    };

    public int MaxDatabaseSize { get; init; } = MaxDatabaseBytes;
    public int MaxManifestSize { get; init; } = MaxManifestBytes;
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);
    public bool AllowPlainHttp { get; init; }

    /// <summary>بررسی امن بودن URL؛ همیشه قبل از هر درخواست شبکه اجرا می‌شود.</summary>
    public void Validate(Uri uri)
    {
        if (!uri.IsAbsoluteUri) throw new InvalidDataException("update source must be absolute");
        var schemeOk = uri.Scheme == Uri.UriSchemeHttps || (AllowPlainHttp && uri.Scheme == Uri.UriSchemeHttp);
        if (!schemeOk) throw new InvalidDataException($"update source scheme '{uri.Scheme}' is not allowed");
        if (!string.IsNullOrEmpty(uri.UserInfo)) throw new InvalidDataException("update source must not embed credentials");
        if (!uri.IsDefaultPort && uri.Port != 443 && !(AllowPlainHttp && uri.Port == 80))
            throw new InvalidDataException($"update source port {uri.Port} is not allowed");
        if (IPAddress.TryParse(uri.Host, out _) || uri.Host.Contains(':'))
            throw new InvalidDataException("update source must be a host name, not an IP literal");
        if (!AllowedHosts.Contains(uri.Host))
            throw new InvalidDataException($"update host '{uri.Host}' is not in the allow-list");
    }
}

public static class SignatureUpdateSources
{
    public static string Primary => Environment.GetEnvironmentVariable("MANTICORE_UPDATE_SOURCE") is { Length: > 0 } custom
        ? custom.TrimEnd('/')
        : DefaultPrimary;

    public const string DefaultPrimary = "https://raw.githubusercontent.com/cloudlocki9020/MyAntivirus-Manticore-/main/data";

    /// <summary>
    /// میزبان‌های پشتیبان در صورت خرابی آینه‌ی اصلی. آدرس را می‌توان با متغیر محیطی
    /// MANTICORE_UPDATE_SOURCE به یک میزبان خودِ کاربر/سازمان عوض کرد تا به مبدأ
    /// یک شخص وابسته نباشد.
    /// </summary>
    public static readonly IReadOnlyList<string> Fallbacks = new[]
    {
        "https://api.github.com/repos/cloudlocki9020/MyAntivirus-Manticore-/contents/data",
        "https://github.com/cloudlocki9020/MyAntivirus-Manticore-/raw/main/data",
        "https://cdn.jsdelivr.net/gh/cloudlocki9020/MyAntivirus-Manticore-@main/data",
        "https://cdn.statically.io/gh/cloudlocki9020/MyAntivirus-Manticore-/main/data",
        "https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/latest/download"
    };

    /// <summary>
    /// ترتیب تلاش: منبع داده‌شده، سپس منابع اضافی کاربر (ExtraUpdateSources)، سپس
    /// آینه‌های پیش‌فرض — به‌علاوه هر آینه‌ای که با متغیر محیطی
    /// MANTICORE_UPDATE_MIRRORS (با کاما جدا شده) تعریف شود.
    /// </summary>
    public static IReadOnlyList<string> WithFallbacks(string source, IEnumerable<string>? extraSources = null)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string? candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate)) return;
            var normalized = candidate.Trim().TrimEnd('/');
            if (normalized.Length == 0) return;
            // HashSet به‌جای list.Any(...) که برای هر منبع کل فهرست را خطی می‌گشت.
            if (!seen.Add(normalized)) return;
            list.Add(normalized);
        }

        Add(source);
        foreach (var extra in extraSources ?? Array.Empty<string>()) Add(extra);
        var envMirrors = Environment.GetEnvironmentVariable("MANTICORE_UPDATE_MIRRORS");
        if (!string.IsNullOrWhiteSpace(envMirrors))
            foreach (var mirror in envMirrors.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                Add(mirror);
        if (list.Any(candidate => string.Equals(candidate, Primary, StringComparison.OrdinalIgnoreCase)))
            foreach (var fallback in Fallbacks) Add(fallback);
        return list;
    }
}

public sealed class SignatureUpdateService : IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly string _dbPath;
    private readonly string _backupPath;
    private readonly string _dataDir;
    private readonly Func<string, string?, byte[]?> _verify;
    private readonly UpdatePolicy _policy;

    public SignatureUpdateService(string dataDir = "data", HttpClient? http = null,
        Func<string, string?, byte[]?>? verifier = null, UpdatePolicy? policy = null)
    {
        Directory.CreateDirectory(dataDir);
        _dataDir = dataDir;
        // اگر پوشهٔ داده پایگاه فشرده (.mcd) دارد، به‌روزرسانی امضاشده همان‌جا
        // ادامه می‌یابد تا قالب فشرده با JSON جایگزین نشود. در نبود هر دو،
        // مسیر پیش‌فرض signatures.json است (رفتار قبلی).
        var compactPath = Path.Combine(dataDir, "signatures.mcd");
        _dbPath = File.Exists(compactPath) ? compactPath : Path.Combine(dataDir, "signatures.json");
        _backupPath = Path.Combine(dataDir, "signatures.json.bak");
        _policy = policy ?? new UpdatePolicy();
        if (http is null)
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(10),
                AutomaticDecompression = DecompressionMethods.None
            };
            _http = new HttpClient(handler) { Timeout = _policy.Timeout };
            _ownsHttp = true;
        }
        else
        {
            _http = http;
        }
        _verify = verifier ?? DefaultVerifier;
    }

    public string CurrentVersion { get; private set; } = "";
    public DateTime? LastUpdate { get; private set; }

    private static readonly JsonSerializerOptions ManifestJsonOptions = new()
    {
        MaxDepth = 16,
        PropertyNameCaseInsensitive = true
    };

    public async Task<UpdateResult> UpdateAsync(string source, Manticore.Core.ManticoreEngine engine, CancellationToken ct = default)
    {
        var dbReplaced = false;
        var manifestReplaced = false;
        try
        {
            var dbBytes = await FetchAsync(source, "signatures.json", _policy.MaxDatabaseSize, ct);
            var manifestBytes = await FetchAsync(source, "manifest.json", _policy.MaxManifestSize, ct);

                var manifest = JsonSerializer.Deserialize<SignatureManifest>(manifestBytes, ManifestJsonOptions)
                           ?? throw new InvalidDataException("Invalid update manifest");
            if (string.IsNullOrEmpty(manifest.SigningKeyId) || string.IsNullOrEmpty(manifest.SignatureBase64))
                return new UpdateResult(false, "Update manifest is not signed; rejected.");
            if (string.IsNullOrWhiteSpace(manifest.Version))
                return new UpdateResult(false, "Update manifest has no version; rejected.");
            if (!IsHex(manifest.DatabaseSha256, 64))
                return new UpdateResult(false, "Update manifest has a malformed database hash; rejected.");
            if (manifest.ManifestVersion is not (0 or 2 or 3))
                return new UpdateResult(false, $"Unsupported manifest format v{manifest.ManifestVersion}; rejected.");

            var actualHash = Convert.ToHexString(SHA256.HashData(dbBytes)).ToLowerInvariant();
            if (!string.Equals(actualHash, manifest.DatabaseSha256, StringComparison.OrdinalIgnoreCase))
                return new UpdateResult(false, $"Signature hash mismatch (manifest {manifest.DatabaseSha256[..12]}…, actual {actualHash[..12]}…).");

            if (_verify(manifest.SigningKeyId, _dataDir) is not { Length: > 0 } key)
                return new UpdateResult(false, $"Unknown signing key '{manifest.SigningKeyId}'; rejected.");

            var signedPayload = manifest.ManifestVersion >= 2
                ? CanonicalPayload(manifest)
                : Encoding.UTF8.GetBytes(manifest.DatabaseSha256);
            if (!VerifySignature(key, signedPayload, manifest.SignatureBase64))
                return new UpdateResult(false, "Manifest signature invalid; update rejected.");

            var currentVersion = string.IsNullOrWhiteSpace(engine.Database.Version)
                ? CurrentVersion : engine.Database.Version;
            // نسخهٔ «+feeds» نشان می‌دهد پایگاه فعلی امضاهای فید عمومی را هم دارد.
            // مقایسه با نسخهٔ خامِ manifest باید روی بخش امضاشده انجام شود، وگرنه
            // «2.21.0+feeds» همیشه از «2.21.0» جدیدتر به نظر می‌رسد و هر بستهٔ
            // امضاشدهٔ بعدی رد می‌شود (مشکل «نسخهٔ قدیمی»).
            var installedBase = currentVersion.Split('+')[0];
            if (CompareVersions(manifest.Version, installedBase) is < 0)
                return new UpdateResult(false,
                    $"Update rejected: offered version {manifest.Version} is older than installed {installedBase} (downgrade/replay protection).");
            // نسخهٔ «+feeds» یعنی پایگاه محلی از فیدهای عمومی پر شده است. اگر منبع
            // امضاشده همان نسخهٔ پایه را بدهد ولی امضاهای کمتری داشته باشد، جایگزینی
            // آن پایگاه را کوچک می‌کند؛ در این حالت فقط پایگاه را بزرگ‌تر می‌کنیم.
            var sameBaseWithFeeds = currentVersion.Contains('+', StringComparison.Ordinal)
                                    && CompareVersions(manifest.Version, installedBase) == 0;

            // بستهٔ امضاشده هم می‌تواند JSON باشد و هم قالب فشردهٔ MCD3.
            var db = Manticore.Core.Signatures.CompactDb.IsCompact(dbBytes)
                ? Manticore.Core.Signatures.CompactDb.LoadFromBytes(dbBytes)
                : SignatureDatabase.Parse(Encoding.UTF8.GetString(dbBytes));
            if (db.Entries.Count == 0)
                return new UpdateResult(false, "Signature pack has no entries; update rejected.");
            if (manifest.EntryCount > 0 && manifest.EntryCount != db.Entries.Count)
                return new UpdateResult(false, "Signature count mismatch between manifest and database; rejected.");

            if (sameBaseWithFeeds && db.Entries.Count < engine.Database.Entries.Count)
            {
                // پایگاه محلی از فیدهای عمومی پر است و بستهٔ امضاشده همان نسخهٔ پایه را
                // با امضاهای کمتر می‌دهد؛ به‌جای کوچک‌کردن، امضاهای بسته را روی
                // پایگاه فعلی ادغام می‌کنیم تا چیزی از دست نرود.
                var mergedDb = engine.Database.Merge(db.Entries, manifest.Version);
                engine.ReplaceDatabase(mergedDb);
                LastUpdate = DateTime.UtcNow;
                CurrentVersion = manifest.Version;
                return new UpdateResult(true, $"Merged signed v{manifest.Version} into the feed-enriched database", manifest.Version, mergedDb.Count);
            }

            // نسخهٔ پشتیبان باید فقط یک فایل معمولی باشد؛ اگر کسی آن را به
            // reparse point (symlink/junction) تبدیل کرده باشد، File.Copy به
            // هدف پیوند می‌نویسد. پیش از هر نوشتن، نوع فایل بررسی می‌شود.
            if (File.Exists(_backupPath) && IsReparsePoint(_backupPath))
                return new UpdateResult(false, "Update rejected: backup file is a reparse point.");
            if (File.Exists(_dbPath) && IsReparsePoint(_dbPath))
                return new UpdateResult(false, "Update rejected: database file is a reparse point.");
            var manifestTarget = Path.Combine(_dataDir, "manifest.json");
            if (File.Exists(manifestTarget) && IsReparsePoint(manifestTarget))
                return new UpdateResult(false, "Update rejected: manifest file is a reparse point.");
            if (File.Exists(_dbPath)) File.Copy(_dbPath, _backupPath, overwrite: true);
            var tmp = _dbPath + ".tmp";
            await File.WriteAllBytesAsync(tmp, dbBytes, ct);
            File.Move(tmp, _dbPath, overwrite: true);
            // manifest امضاشده کنار پایگاه نوشته می‌شود تا LoadEngine هنگام
            // بارگذاری بعدی بتواند هش و امضای پایگاه روی دیسک را بررسی کند.
            // (پیش‌تر manifest ذخیره نمی‌شد و پایگاه به‌روزرسانی‌شده در بارگذاری
            // بعدی «بی‌امضا» شناخته می‌شد.)
            var manifestTmp = _dbPath + ".manifest.tmp";
            await File.WriteAllBytesAsync(manifestTmp, manifestBytes, ct);
            File.Move(manifestTmp, manifestTarget, overwrite: true);
            manifestReplaced = true;
            dbReplaced = true;

            engine.ReplaceDatabase(db);
            LastUpdate = DateTime.UtcNow;
            CurrentVersion = manifest.Version;
            return new UpdateResult(true, $"Updated to v{manifest.Version}", manifest.Version, db.Count);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException
                                       or JsonException or InvalidDataException or FormatException
                                       or CryptographicException or ArgumentException or NotSupportedException)
        {
            if (dbReplaced && File.Exists(_backupPath))
            {
                try
                {
                    if (IsReparsePoint(_backupPath) || IsReparsePoint(_dbPath))
                        return new UpdateResult(false, $"Update failed: {ex.Message}. Rollback refused: database or backup is a reparse point.");
                    var restored = SignatureDatabase.LoadFromFile(_backupPath);
                    File.Copy(_backupPath, _dbPath, overwrite: true);
                    if (manifestReplaced)
                    {
                        // manifest قدیمی/همگام با پایگاه جدید را بردار تا پایگاه
                        // برگردانده‌شده به‌عنوان «بی‌امضا» رد نشود.
                        try { File.Delete(Path.Combine(_dataDir, "manifest.json")); }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                    }
                    engine.ReplaceDatabase(restored);
                    return new UpdateResult(false, $"Update failed: {ex.Message}. Rolled back to v{restored.Version}.");
                }
                catch (Exception restoreError) when (restoreError is IOException or UnauthorizedAccessException
                    or JsonException or InvalidDataException)
                {
                    return new UpdateResult(false, $"Update failed: {ex.Message}. Backup restore also failed: {restoreError.Message}");
                }
            }
            return new UpdateResult(false, $"Update failed: {ex.Message}.");
        }
    }

    public async Task<UpdateResult> UpdateWithFallbackAsync(string source, Manticore.Core.ManticoreEngine engine,
        CancellationToken ct = default, IEnumerable<string>? extraSources = null)
    {
        UpdateResult? firstFailure = null;
        var tried = 0;
        var failures = new List<string>();
        foreach (var candidate in SignatureUpdateSources.WithFallbacks(source, extraSources))
        {
            ct.ThrowIfCancellationRequested();
            tried++;
            var result = await UpdateAsync(candidate, engine, ct).ConfigureAwait(false);
            if (result.Success)
            {
                // اگر منبع اول شکست خورده، کاربر باید بداند کدام آینه جواب داد.
                return tried > 1
                    ? new UpdateResult(true, $"{result.Message} (via {ShortSource(candidate)} after {tried - 1} failed source(s))",
                        result.NewVersion, result.NewCount)
                    : result;
            }
            failures.Add($"{ShortSource(candidate)}: {result.Message}");
            firstFailure ??= result;
        }
        return failures.Count == 0
            ? new UpdateResult(false, "No update source configured.")
            : new UpdateResult(false, $"No source succeeded ({failures.Count} tried). {string.Join(" | ", failures.Take(4))}");
    }

    private static string ShortSource(string source)
    {
        try
        {
            if (Uri.TryCreate(source, UriKind.Absolute, out var uri)) return uri.Host;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException) { }
        return source;
    }

    /// <summary>بازگشت به نسخه‌ی قبلی؛ نسخه‌ی بازگشتی قبل از فعال‌شدن اعتبارسنجی می‌شود.</summary>
    public UpdateResult Rollback(Manticore.Core.ManticoreEngine? engine = null)
    {
        if (!File.Exists(_backupPath)) return new UpdateResult(false, "No backup available to roll back.");
        try
        {
            if (IsReparsePoint(_backupPath) || IsReparsePoint(_dbPath))
                return new UpdateResult(false, "Rollback refused: database or backup is a reparse point.");
            var db = SignatureDatabase.LoadFromFile(_backupPath);
            if (db.Entries.Count == 0) return new UpdateResult(false, "Backup is empty; rollback refused.");
            File.Copy(_backupPath, _dbPath, overwrite: true);
            engine?.ReplaceDatabase(db);
            return new UpdateResult(true, $"Rolled back to v{db.Version}", db.Version, db.Count);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return new UpdateResult(false, $"Rollback failed: {ex.Message}");
        }
    }

    /// <summary>
    /// payload امضا برای <c>manifest_version</c> ۲ و ۳.
    /// <para>
    /// v3 همان چهار فیلد v2 را دارد به‌اضافهٔ <c>ml_model_sha256</c>؛ یعنی وزن‌های
    /// مدل ML هم زیر امضا می‌روند. پیش از این هش مدل فقط کنار مانیفست نوشته
    /// می‌شد و کسی که مانیفست امضاشدهٔ قدیمی را داشت می‌توانست <c>ml-model.json</c>
    /// را با همان هش اعلام‌شده عوض کند بدون آنکه امضا بشکند. مانیفست‌های v2 و
    /// v0 (قدیمی) دست‌نخورده پذیرفته می‌شوند تا مشتری‌های موجود نشکنند.
    /// </para>
    /// </summary>
    public static byte[] CanonicalPayload(SignatureManifest manifest)
    {
        var fields = new List<string>(5)
        {
            manifest.Version,
            manifest.DatabaseSha256.ToLowerInvariant(),
            manifest.PublishedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            manifest.EntryCount.ToString(CultureInfo.InvariantCulture)
        };
        if (manifest.ManifestVersion >= 3)
            fields.Add((manifest.MlModelSha256 ?? string.Empty).ToLowerInvariant());
        return Encoding.UTF8.GetBytes(string.Join('\n', fields));
    }

    /// <summary>
    /// کلیدهای امضای مجاز — در خود برنامه pin شده‌اند تا افزودن یک فایل کلید
    /// تازه به پوشهٔ داده (که کاربر یا بدافزار می‌تواند بنویسد) نتواند مسیر
    /// به‌روزرسانی را ربوده کند. کلیدهای منتشرشده در data/keys باید با این
    /// فهرست یکی باشند؛ تست PinKeyAllowlist_MatchesShippedKeys این را بررسی می‌کند.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> PinnedKeys =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["manticore-master-2026q4"] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWb+q1KqYHD2uvY6jLQ13zf6RQW3ztPP4JvjKhLn4N7ruZUPD+NNAtEswlPeFU60VsrY1eIAEZQTDfjo31LBvhA==",
            ["manticore-master-2026q4v2"] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEssio6evNLGk8Tv5FBwfieQDI/1p26Od9fRSnn43wCTZUjaHMpQCPdSlQpQCDlWUQrAoIGaDxW006Td4+89rdFA==",
            ["manticore-master-2026q4v3"] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEg4kiYk/6tvRaRhuqyD1rSCA+oJQMfU35iD8sIZezyalRlfViRiQt0L+P405l+7j1URg2jNH2Nt+owBOL1G0D+A==",
            ["manticore-release-2026q4"] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7umhRKJq5xovrcYVH1Tfua9pkYgTtdpAVSsZZGHpygWtHpL8HCkEnS3XOUIlNin/cDqF57ukJM8IxgDleMlvLw==",
            ["manticore-release-local"] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEa3bozyVYKR0XsQgHs4/1YK1eoGwnJ6zIBVqGz+IfqeZNguzpXBocJMSAHkrB7V6A6Ocfxqe6ucSGBBtf+sPVtg==",
            ["manticore-release-2027q1"] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqb0pLzRi8BMdoNbDbp8rIH5PE1KRKwY8VvAnH9CcKTlEkukOvLIe4AZs1PkHVnfQzC4wiAXYsI58FwX5P8iYfw==",
            ["manticore-license-2027q1"] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+xRtcnIgca/Mfd3iljYlrs8w/dZD3jmVX20GzIxmF+Ip9qxfwZQ3qNPjH6UHlRUb/+esCNPIry1H/mu0+Qm9Bw=="
        };

    private static byte[]? DefaultVerifier(string keyId, string? dataDir)
    {
        // کلید pin‌شده در خود برنامه همیشه برنده است. کلید تزریق‌شده در پوشهٔ داده
        // هرگز پذیرفته نمی‌شود: پوشهٔ داده قابل‌نوشتن است و مهاجم می‌توانست با
        // نوشتن کلید خودش و امضای manifest، پایگاه امضا را جعل کند.
        // keyId خالی: پیش‌تر manifest بدون امضا/کلید هم با کلید pin‌شدهٔ اول تطبیق
        // می‌یافت؛ حالا صریحاً رد می‌شود (defense-in-depth؛ UpdateAsync خودش هم
        // manifest بی‌امضا را رد می‌کند).
        if (string.IsNullOrWhiteSpace(keyId)) return null;
        // فقط کلید pin‌شدهٔ داخل باینری پذیرفته می‌شود. پیش‌تر وقتی keyId در
        // PinnedKeys نبود، کلید از متغیر محیطی MANTICORE_SIGNING_PUBKEY خوانده
        // می‌شد و هر کسی که می‌توانست متغیر محیطی فرایند را ست کند (لانچر،
        // اسکریپت، سرویس) با کلید خودش manifest و پایگاه امضای جعلی را
        // می‌پذیراند. این مسیر حذف شد؛ هیچ fallback دیگری وجود ندارد.
        return PinnedKeys.TryGetValue(keyId, out var pinned)
            ? Convert.FromBase64String(pinned)
            : null;
    }

    /// <summary>
    /// بررسی هش فایل مدل ML در برابر <c>ml_model_sha256</c> مانیفست همان پوشه.
    /// <para>
    /// تا پیش از این هیچ کدی هش مدل را بررسی نمی‌کرد: فیلد <c>ml_model_sha256</c>
    /// فقط در <c>sign-manifest</c> نوشته می‌شد و یک فایل <c>ml-model.json</c>
    /// دست‌کاری‌شده بدون هیچ اعتراضی بارگذاری می‌شد. اگر مانیفست این فیلد را نداشته
    /// باشد (مانیفست‌های قدیمی) مدل رد نمی‌شود، چون آن‌ها پیش از افزوده‌شدن این
    /// بررسی امضا شده‌اند؛ ولی اگر فیلد هست و نمی‌خواند، <c>false</c>.
    /// </para>
    /// </summary>
    public static bool VerifyMlModelOnDisk(string modelPath, string? manifestPath = null)
    {
        if (string.IsNullOrWhiteSpace(modelPath) || !File.Exists(modelPath)) return false;
        manifestPath ??= Path.Combine(Path.GetDirectoryName(Path.GetFullPath(modelPath)) ?? ".", "manifest.json");
        if (!File.Exists(manifestPath)) return true; // بدون مانیفست هیچ ادعایی دربارهٔ هش مدل نیست
        try
        {
            var manifest = JsonSerializer.Deserialize<SignatureManifest>(
                File.ReadAllBytes(manifestPath), ManifestJsonOptions);
            if (manifest is null || string.IsNullOrWhiteSpace(manifest.MlModelSha256)) return true;
            if (!IsHex(manifest.MlModelSha256, 64)) return false;
            string actual;
            using (var stream = new FileStream(modelPath, FileMode.Open, FileAccess.Read, FileShare.Read,
                       bufferSize: 81920, FileOptions.SequentialScan))
            {
                actual = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
            }
            return string.Equals(actual, manifest.MlModelSha256, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException
            or InvalidDataException or FormatException or NotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>
    /// بررسی امضای یک پایگاه امضای موجود روی دیسک در برابر manifest.json همان
    /// پوشه: هش SHA-256 فایل پایگاه با <c>database_sha256</c> و امضای manifest با
    /// کلید pin‌شده مقایسه می‌شود. اگر هر کدام ناسازگار باشند، <c>false</c>.
    /// مسیر «بارگذاری از دیسک» در برنامه (MainWindow.LoadEngine) پیش از پذیرش
    /// پایگاه، این را صدا می‌زند تا پایگاهی که در پوشهٔ کاری/دادهٔ قابل‌نوشتن
    /// گذاشته شده و امضا ندارد پایگاه سالم همراه باینری را کنار نزند.
    /// </summary>
    public static bool VerifyDatabaseOnDisk(string databasePath, string? manifestPath = null) =>
        VerifyDatabaseOnDisk(databasePath, manifestPath, pinnedKeyOverride: null);

    /// <summary>
    /// همان بررسی، ولی کلید عمومی داده‌شده به‌جای کلیدهای pin‌شده به کار می‌رود.
    /// فقط برای تست‌ها (InternalsVisibleTo)؛ در مسیر محصول <c>null</c> است.
    /// </summary>
    internal static bool VerifyDatabaseOnDisk(string databasePath, string? manifestPath, byte[]? pinnedKeyOverride)
    {
        if (string.IsNullOrWhiteSpace(databasePath) || !File.Exists(databasePath)) return false;
        manifestPath ??= Path.Combine(Path.GetDirectoryName(Path.GetFullPath(databasePath)) ?? ".", "manifest.json");
        if (!File.Exists(manifestPath)) return false;
        try
        {
            var manifest = JsonSerializer.Deserialize<SignatureManifest>(
                File.ReadAllBytes(manifestPath), ManifestJsonOptions);
            if (manifest is null) return false;
            if (string.IsNullOrWhiteSpace(manifest.Version)
                || string.IsNullOrWhiteSpace(manifest.SigningKeyId)
                || string.IsNullOrWhiteSpace(manifest.SignatureBase64)
                || !IsHex(manifest.DatabaseSha256, 64))
                return false;
            if (manifest.ManifestVersion is not (0 or 2 or 3)) return false;

            var key = pinnedKeyOverride is { Length: > 0 }
                ? pinnedKeyOverride
                : DefaultVerifier(manifest.SigningKeyId, null);
            if (key is not { Length: > 0 }) return false;

            var payload = manifest.ManifestVersion >= 2
                ? CanonicalPayload(manifest)
                : Encoding.UTF8.GetBytes(manifest.DatabaseSha256);
            if (!VerifySignature(key, payload, manifest.SignatureBase64)) return false;

            string actualHash;
            using (var stream = new FileStream(databasePath, FileMode.Open, FileAccess.Read, FileShare.Read,
                       bufferSize: 81920, FileOptions.SequentialScan))
            {
                actualHash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
            }
            if (!string.Equals(actualHash, manifest.DatabaseSha256, StringComparison.OrdinalIgnoreCase))
                return false;

            // نسخه و تعداد ورودی هم باید با خودِ پایگاه بخواند (وگرنه manifest
            // معتبرِ یک پایگاه دیگر با این فایل جفت شده است).
            var db = SignatureDatabase.LoadFromFile(databasePath);
            if (!string.Equals(db.Version, manifest.Version, StringComparison.Ordinal)) return false;
            if (manifest.EntryCount > 0 && db.Entries.Count != manifest.EntryCount) return false;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException
            or InvalidDataException or FormatException or CryptographicException
            or NotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    private static bool VerifySignature(byte[] subjectPublicKeyInfo, byte[] payload, string signatureBase64)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
            var sig = Convert.FromBase64String(signatureBase64);
            return ecdsa.VerifyData(payload, sig, HashAlgorithmName.SHA256)
                || ecdsa.VerifyData(payload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return false;
        }
    }

    private static int? CompareVersions(string offered, string current)
    {
        if (string.IsNullOrWhiteSpace(offered) || string.IsNullOrWhiteSpace(current)) return null;
        var left = NumericVersionCore(offered).Split('.');
        var right = NumericVersionCore(current).Split('.');
        var length = Math.Max(left.Length, right.Length);
        for (var i = 0; i < length; i++)
        {
            var a = i < left.Length ? left[i] : "0";
            var b = i < right.Length ? right[i] : "0";
            if (!int.TryParse(a, out var na) || !int.TryParse(b, out var nb)) return null;
            if (na != nb) return na.CompareTo(nb);
        }
        return 0;
    }

    private static string NumericVersionCore(string version)
    {
        var trimmed = version.Trim().TrimStart('v', 'V');
        // IndexOfAny با span: قبلاً در هر مقایسهٔ نسخه یک char[] تازه ساخته می‌شد.
        var cut = trimmed.AsSpan().IndexOfAny('+', '-');
        return cut >= 0 ? trimmed[..cut] : trimmed;
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool IsHex(string? value, int length)
    {
        if (value is null || value.Length != length) return false;
        // حلقه به‌جای All(Uri.IsHexDigit): بدون delegate و بدون شمارش LINQ.
        foreach (var c in value)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    /// <summary>
    /// دریافت فایل از منبع؛ منبع محلی باید مسیر دایرکتوری باشد و منبع شبکه فقط
    /// از میزبان‌های مجاز و با سقف حجم خوانده می‌شود.
    /// </summary>
    private async Task<byte[]> FetchAsync(string source, string fileName, int maxBytes, CancellationToken ct)
    {
        if (source.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            var baseUri = new Uri(source.EndsWith(Uri.SchemeDelimiter, StringComparison.Ordinal) ? source : source + "/");
            _policy.Validate(baseUri);
            var target = new Uri(baseUri, fileName);

            for (var hop = 0; ; hop++)
            {
                _policy.Validate(target);
                using var request = new HttpRequestMessage(HttpMethod.Get, target);
                request.Headers.TryAddWithoutValidation("User-Agent", "Manticore-Updater");
                if (string.Equals(target.Host, "api.github.com", StringComparison.OrdinalIgnoreCase))
                    request.Headers.TryAddWithoutValidation("Accept", "application/vnd.github.raw+json");
                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
                {
                    var location = response.Headers.Location
                                   ?? throw new HttpRequestException("update source returned a redirect without a location");
                    if (hop >= 5)
                        throw new HttpRequestException("update source redirected too many times");
                    target = location.IsAbsoluteUri ? location : new Uri(target, location);
                    continue;
                }
                if (!response.IsSuccessStatusCode)
                {
                    if (response.StatusCode == HttpStatusCode.NotFound)
                        throw new HttpRequestException("update source returned HTTP 404 (file not found; if the GitHub repository is private, make it public or choose a local update folder)");
                    throw new HttpRequestException($"update source returned HTTP {(int)response.StatusCode}");
                }
                var finalUri = response.RequestMessage?.RequestUri;
                if (finalUri is not null && finalUri != target)
                {
                    _policy.Validate(finalUri);
                    target = finalUri;
                }
                var declared = response.Content.Headers.ContentLength;
                if (declared is > 0 && declared > maxBytes)
                    throw new InvalidDataException($"update payload exceeds {maxBytes} bytes");

                await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                return await ReadLimitedAsync(stream, maxBytes, ct).ConfigureAwait(false);
            }
        }

        var path = Path.GetFullPath(source);
        if (Directory.Exists(path)) path = Path.GetFullPath(Path.Combine(path, fileName));
        return await ReadLimitedFromFileAsync(path, maxBytes, ct).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadLimitedAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        using var buffer = new MemoryStream(capacity: Math.Min(maxBytes, 1024 * 1024));
        // بافر موقت از ArrayPool (قبلاً هر بار ۱۶KB تازه تخصیص می‌یافت).
        var chunk = System.Buffers.ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            int read;
            while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > maxBytes)
                    throw new InvalidDataException($"update payload exceeds {maxBytes} bytes");
                buffer.Write(chunk, 0, read);
            }
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(chunk);
        }
        return buffer.ToArray();
    }

    private static async Task<byte[]> ReadLimitedFromFileAsync(string path, int maxBytes, CancellationToken ct)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("update payload not found", path);
        if (info.Length > maxBytes) throw new InvalidDataException($"update payload exceeds {maxBytes} bytes");
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return await ReadLimitedAsync(stream, maxBytes, ct).ConfigureAwait(false);
    }

    private int _disposedFlag;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        if (_ownsHttp) _http.Dispose();
    }
}
