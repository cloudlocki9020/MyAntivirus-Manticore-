using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Manticore.Update;

/// <summary>سطح مجوز محصول. ترتیب عددی = سطح دسترسی.</summary>
public enum LicenseTier
{
    Unknown = 0,
    Community = 1,
    Pro = 2,
    Enterprise = 3,
}

/// <summary>
/// بار دادهٔ مجوز (payload) که توسط فروشنده امضا می‌شود. این کلاس همان چیزی است
/// که در فایل مجوز به‌صورت Base64 ذخیره و با کلید عمومی همراه محصول بررسی می‌شود.
/// </summary>
public sealed class LicensePayload
{
    [JsonPropertyName("v")] public int Version { get; set; } = 1;
    [JsonPropertyName("id")] public string LicenseId { get; set; } = "";
    [JsonPropertyName("tier")] public string Tier { get; set; } = "pro";
    [JsonPropertyName("holder")] public string Holder { get; set; } = "";
    [JsonPropertyName("email")] public string Email { get; set; } = "";
    [JsonPropertyName("seats")] public int Seats { get; set; } = 1;
    [JsonPropertyName("issued_at")] public DateTime IssuedAt { get; set; }
    [JsonPropertyName("expires_at")] public DateTime? ExpiresAt { get; set; }
    [JsonPropertyName("features")] public List<string> Features { get; set; } = new();
    [JsonPropertyName("notes")] public string Notes { get; set; } = "";
    /// <summary>
    /// اثر انگشت «دستگاه + کاربر» که مجوز به آن گره خورده است (اختیاری).
    /// خالی/null یعنی مجوز دستگاه‌آزاد است و هر کاربری می‌تواند استفاده کند.
    /// </summary>
    [JsonPropertyName("device")] public string? DeviceFingerprint { get; set; }
    /// <summary>شناسهٔ خوانا (غیرقابل‌برگشت) دستگاه صادرکنندهٔ مجوز؛ فقط برای پشتیبانی.</summary>
    [JsonPropertyName("machine")] public string? MachineId { get; set; }
}

/// <summary>فایل مجوز روی دیسک: payload (Base64 از JSON) + امضای ECDSA P-256 + شناسهٔ کلید.</summary>
public sealed class LicenseFile
{
    [JsonPropertyName("payload")] public string Payload { get; set; } = "";
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
    [JsonPropertyName("key_id")] public string KeyId { get; set; } = "";
}

public sealed record LicenseStatus(
    bool Valid,
    string Message,
    LicenseTier Tier,
    LicensePayload? Payload,
    string KeyId,
    DateTime? ExpiresAt,
    bool DeviceMismatch = false)
{
    public static LicenseStatus Invalid(string message, string keyId = "", bool deviceMismatch = false) =>
        new(false, message, LicenseTier.Community, null, keyId, null, deviceMismatch);

    /// <summary>امضا معتبر است ولی مجوز به دستگاه/کاربر دیگری گره خورده است.</summary>
    public bool IsDeviceBound => Payload is not null && !string.IsNullOrWhiteSpace(Payload.DeviceFingerprint);

    public bool HasFeature(string feature) =>
        Payload is not null && (Payload.Features.Count == 0 ||
            Payload.Features.Any(f => string.Equals(f, feature, StringComparison.OrdinalIgnoreCase)) ||
            Payload.Features.Any(f => f == "*"));
}

/// <summary>
/// بررسی و صدور مجوز آفلاین. امضا با ECDSA P-256 روی SHA-256 از payload خام
/// (رشتهٔ Base64) انجام می‌شود؛ کلید عمومی pin‌شده در خود برنامه است تا فایل
/// مجوز جعلی یا کلید تزریق‌شده در پوشهٔ داده پذیرفته نشود.
/// </summary>
public static class LicenseService
{
    /// <summary>
    /// کلید عمومی فروشنده (SubjectPublicKeyInfo، Base64). با
    /// <c>manticore license-keygen</c> ساخته و اینجا pin می‌شود.
    /// </summary>
    /// <remarks>
    /// <para>
    /// کلید <c>manticore-license-2027q1</c> (چرخش PR-2): کلید عمومی فروشنده
    /// جایگزین شد و کلید عمومی‌اش در <c>data/keys/manticore-license-2027q1.pub</c>
    /// هم منتشر می‌شود. کلید خصوصی <b>در مخزن نیست</b> (فایل محلی
    /// <c>vendor-license-key-2027q1.pem</c> بیرون مخزن) و پیش از انتشار تجاری
    /// باید به گاوصندوق/HSM منتقل شود.
    /// </para>
    /// <para>
    /// کلید قبلی (<c>manticore-release-local</c>) <b>بازنشسته</b> شد: مجوزهای
    /// صادرشده با آن دیگر پذیرفته نمی‌شوند (کلید عمومی قدیمی هیچ‌وقت با کلید
    /// خصوصیِ واقعی جفت نبود). برای مجوزهای در گردش، با کلید تازه دوباره صادر
    /// کنید: <c>manticore license-issue &lt;private.pem&gt; &lt;holder&gt;</c>.
    /// </para>
    /// </remarks>
    public const string VendorPublicKeyBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+xRtcnIgca/Mfd3iljYlrs8w/dZD3jmVX20GzIxmF+Ip9qxfwZQ3qNPjH6UHlRUb/+esCNPIry1H/mu0+Qm9Bw==";

    /// <summary>شناسهٔ کلید فروشنده که در فایل مجوز می‌نشیند (<c>key_id</c>).</summary>
    public const string VendorKeyId = "manticore-license-2027q1";

    /// <summary>
    /// کلیدهای فروشندهٔ <b>بازنشسته</b> که دیگر برای صدور مجوز پذیرفته نمی‌شوند.
    /// نگه‌داشتن این فهرست برای پیام خطای روشن است: مجوزی که با کلید قدیمی
    /// امضا شده «کلید ناشناخته» نمی‌گیرد، بلکه پیام «این کلید بازنشسته شده،
    /// مجوز را با کلید تازه دوباره صادر کنید» می‌گیرد.
    /// </summary>
    public static readonly IReadOnlyList<string> RetiredVendorKeyIds = new[]
    {
        "manticore-release-local",
    };

    /// <summary>حداکثر نشست (seat) مجاز برای هر سطح.</summary>
    public static int MaxSeatsFor(LicenseTier tier) => tier switch
    {
        LicenseTier.Community => 1,
        LicenseTier.Pro => 5,
        LicenseTier.Enterprise => 250,
        _ => 1,
    };

    /// <summary>قابلیت‌های هر سطح؛ در مجوز صادرشده با features مشخص می‌شود.</summary>
    public static IReadOnlyList<string> FeaturesFor(LicenseTier tier) => tier switch
    {
        LicenseTier.Community => new[] { "core-protection", "signature-updates" },
        LicenseTier.Pro => new[] { "core-protection", "signature-updates", "edr-auto-response", "tls-inspection", "priority-updates", "email-support" },
        LicenseTier.Enterprise => new[] { "core-protection", "signature-updates", "edr-auto-response", "tls-inspection", "priority-updates", "email-support", "multi-seat", "central-policy", "sso", "sla-24h" },
        _ => new[] { "core-protection" },
    };

    /// <summary>
    /// مسیر ماشین‌محور مجوز: <c>%PROGRAMDATA%\Manticore\license.json</c>.
    /// <para>
    /// پیش‌تر مسیر <c>%LOCALAPPDATA%</c> بود: مجوز در پروفایل کاربر می‌نشست و
    /// یک نصب «برای همهٔ کاربران» با چند کاربر ویندوز، به تعداد کاربران مجوز
    /// جدا لازم داشت و هر کاربر می‌توانست فایل مجوز دیگری را ببیند. مسیر
    /// PROGRAMDATA برای همهٔ کاربران همان ماشین یکی است (نصب‌کننده هم همان‌جا
    /// می‌نویسد).
    /// </para>
    /// </summary>
    public static string MachineLicensePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Manticore", "license.json");

    /// <summary>مسیر قدیمی (per-user) که برای مهاجرت نرم هنوز خوانده می‌شود.</summary>
    public static string LegacyLicensePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Manticore", "license.json");

    /// <summary>
    /// مسیر پیش‌فرض فایل مجوز برای <b>نوشتن</b>: مسیر ماشین‌محور.
    /// </summary>
    public static string DefaultLicensePath => MachineLicensePath;

    /// <summary>
    /// مسیرهایی که <see cref="Load"/> به‌ترتیب اولویت می‌خواند: اول
    /// <see cref="MachineLicensePath"/>، بعد <see cref="LegacyLicensePath"/>.
    /// این‌طور نصب‌های قدیمی که مجوز در پروفایل کاربر دارند بی‌صدا Community
    /// نمی‌شوند.
    /// </summary>
    public static IReadOnlyList<string> CandidateLicensePaths =>
        new[] { MachineLicensePath, LegacyLicensePath };

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static LicenseStatus Load(string? path = null)
    {
        if (path is null)
        {
            // اول مسیر ماشین‌محور، بعد مسیر قدیمی per-user (مهاجرت نرم).
            foreach (var candidate in CandidateLicensePaths)
            {
                if (File.Exists(candidate)) { path = candidate; break; }
            }
            path ??= DefaultLicensePath;
        }
        if (!File.Exists(path))
            return LicenseStatus.Invalid("no license file — running as Community (free tier).");
        try
        {
            var file = JsonSerializer.Deserialize<LicenseFile>(File.ReadAllText(path), JsonOptions);
            if (file is null || string.IsNullOrWhiteSpace(file.Payload) || string.IsNullOrWhiteSpace(file.Signature))
                return LicenseStatus.Invalid("license file is malformed.");
            return Verify(file, DateTime.UtcNow);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return LicenseStatus.Invalid("license file cannot be read: " + ex.Message);
        }
    }

    /// <summary>
    /// متن JSON مجوز را می‌خواند. برای مسیر «وارد کردن مجوز» در UI لازم است:
    /// کاربر فایلی را انتخاب می‌کند که هنوز در مسیر پیش‌فرض نیست و باید پیش از
    /// نوشتن اعتبارسنجی شود.
    /// </summary>
    public static LicenseFile? Deserialize(string text)
    {
        try
        {
            var file = JsonSerializer.Deserialize<LicenseFile>(text, JsonOptions);
            if (file is null || string.IsNullOrWhiteSpace(file.Payload) || string.IsNullOrWhiteSpace(file.Signature))
                return null;
            return file;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>بررسی امضا و اعتبار زمانی یک مجوز خوانده‌شده.</summary>
    public static LicenseStatus Verify(LicenseFile file, DateTime utcNow, string? vendorKeyBase64 = null) =>
        Verify(file, utcNow, vendorKeyBase64, DeviceIdentity.Current());

    /// <summary>
    /// بررسی کامل مجوز: امضا، انقضا و (اگر مجوز به دستگاه گره خورده باشد) تطبیق
    /// هویت دستگاه/کاربر جاری. ترتیب بررسی‌ها طوری است که مهاجم از پیام خطا
    /// نتواند «دستگاه فرق دارد» را به‌عنوان پیش‌نمایش مجوز معتبر ببیند: انقضا و
    /// امضا اول بررسی می‌شوند.
    /// </summary>
    public static LicenseStatus Verify(LicenseFile file, DateTime utcNow, string? vendorKeyBase64,
        DeviceIdentity? device)
    {
        var keyB64 = vendorKeyBase64 ?? VendorPublicKeyBase64;
        if (string.IsNullOrWhiteSpace(file.KeyId) ||
            !string.Equals(file.KeyId, VendorKeyId, StringComparison.OrdinalIgnoreCase))
        {
            // کلید بازنشسته پیام جداگانه می‌گیرد تا مشتری بداند مجوز باید با کلید
            // تازه دوباره صادر شود، نه اینکه فایل خراب است.
            if (!string.IsNullOrWhiteSpace(file.KeyId) &&
                RetiredVendorKeyIds.Any(k => string.Equals(k, file.KeyId, StringComparison.OrdinalIgnoreCase)))
                return LicenseStatus.Invalid(
                    $"license key '{file.KeyId}' is retired; re-issue the license with the current vendor key '{VendorKeyId}'.",
                    file.KeyId);
            return LicenseStatus.Invalid($"unknown license key '{file.KeyId}'.", file.KeyId);
        }

        byte[] payloadBytes;
        try { payloadBytes = Convert.FromBase64String(file.Payload); }
        catch (FormatException) { return LicenseStatus.Invalid("license payload is not valid Base64.", file.KeyId); }

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(keyB64), out _);
            var sig = Convert.FromBase64String(file.Signature);
            // امضا روی رشتهٔ Base64 (همان چیزی که در فایل است) زده می‌شود؛
            // سازگاری با هر دو قالب امضا (IEEE P1363 و DER) هم بررسی می‌شود.
            var signed = Encoding.UTF8.GetBytes(file.Payload);
            var ok = ecdsa.VerifyData(signed, sig, HashAlgorithmName.SHA256) ||
                     ecdsa.VerifyData(signed, sig, HashAlgorithmName.SHA256,
                         DSASignatureFormat.Rfc3279DerSequence);
            if (!ok) return LicenseStatus.Invalid("license signature is invalid.", file.KeyId);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return LicenseStatus.Invalid("license signature cannot be verified: " + ex.Message, file.KeyId);
        }

        LicensePayload? payload;
        try { payload = JsonSerializer.Deserialize<LicensePayload>(payloadBytes, JsonOptions); }
        catch (JsonException) { return LicenseStatus.Invalid("license payload is not valid JSON.", file.KeyId); }
        if (payload is null || string.IsNullOrWhiteSpace(payload.LicenseId))
            return LicenseStatus.Invalid("license payload has no id.", file.KeyId);

        var tier = ParseTier(payload.Tier);
        if (tier == LicenseTier.Unknown)
            return LicenseStatus.Invalid($"unknown license tier '{payload.Tier}'.", file.KeyId);

        if (payload.ExpiresAt is { } expires && expires.ToUniversalTime() < utcNow.ToUniversalTime())
            return new LicenseStatus(false, $"license expired on {expires:yyyy-MM-dd}.", tier, payload, file.KeyId, expires);

        // گره‌زدن به دستگاه/کاربر: مجوزی که device دارد فقط روی همان دستگاه و با
        // همان نام کاربری معتبر است؛ کپی‌کردن license.json روی ماشین دیگر رد می‌شود.
        // سقف نشست (seat) هم بخشی از اعتبار مجوز است: payload امضاشده است ولی
        // فروشنده/ابزار صدور ممکن است مقداری بیش از سقف سطح بنویسد. Community
        // بیش از ۱ و Pro بیش از ۵ نشست پذیرفته نمی‌شود.
        var maxSeats = MaxSeatsFor(tier);
        if (payload.Seats < 1 || payload.Seats > maxSeats)
            return LicenseStatus.Invalid(
                $"license seats ({payload.Seats}) is outside the {tier} range (1..{maxSeats}).",
                file.KeyId);

        if (!string.IsNullOrWhiteSpace(payload.DeviceFingerprint))
        {
            var me = device ?? DeviceIdentity.Current();
            if (!me.Matches(payload.DeviceFingerprint))
                return LicenseStatus.Invalid(
                    $"license is bound to another device/user (this device: {me.MachineId}, user: {me.UserName}).",
                    file.KeyId, deviceMismatch: true);
        }

        return new LicenseStatus(true, $"licensed to {payload.Holder} ({tier}).", tier, payload, file.KeyId, payload.ExpiresAt);
    }

    public static LicenseTier ParseTier(string? tier) => tier?.Trim().ToLowerInvariant() switch
    {
        "community" => LicenseTier.Community,
        "pro" => LicenseTier.Pro,
        "enterprise" => LicenseTier.Enterprise,
        _ => LicenseTier.Unknown,
    };

    /// <summary>صدور مجوز امضاشده (فقط برای فروشنده/ابزار داخلی — کلید خصوصی لازم است).</summary>
    public static LicenseFile Issue(LicensePayload payload, string privateKeyPem, string? keyId = null)
    {
        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions
        {
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });
        var payloadB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(privateKeyPem);
        var sig = ecdsa.SignData(Encoding.UTF8.GetBytes(payloadB64), HashAlgorithmName.SHA256);
        return new LicenseFile
        {
            Payload = payloadB64,
            Signature = Convert.ToBase64String(sig),
            KeyId = keyId ?? VendorKeyId,
        };
    }

    public static string Serialize(LicenseFile file) => JsonSerializer.Serialize(file, JsonOptions);

    /// <summary>ساخت یک جفت‌کلید تازه (PEM خصوصی + Base64 عمومی SubjectPublicKeyInfo).</summary>
    public static (string PrivateKeyPem, string PublicKeyBase64) GenerateKeyPair()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportPkcs8PrivateKeyPem();
        var pub = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        return (pem, pub);
    }

    // ─── اعمال سیاست سطح (seats، فاصلهٔ به‌روزرسانی، قابلیت‌ها) ────────────────

    /// <summary>قابلیت‌هایی که مجوز باید داشته باشد تا یک پرچم کاربری «روشن» بماند.</summary>
    public static class FeatureNames
    {
        public const string CoreProtection = "core-protection";
        public const string SignatureUpdates = "signature-updates";
        public const string EdrAutoResponse = "edr-auto-response";
        public const string TlsInspection = "tls-inspection";
        public const string PriorityUpdates = "priority-updates";
        public const string EmailSupport = "email-support";
        public const string MultiSeat = "multi-seat";
        public const string CentralPolicy = "central-policy";
        public const string Sso = "sso";
        public const string Sla24h = "sla-24h";
    }

    /// <summary>فاصلهٔ پیش‌فرض بررسی خودکار به‌روزرسانی (سطح Community/Pro).</summary>
    public const int StandardUpdateIntervalHours = 6;

    /// <summary>فاصلهٔ بررسی به‌روزرسانی برای مجوزهایی که <c>priority-updates</c> دارند.</summary>
    public const int PriorityUpdateIntervalHours = 1;

    /// <summary>
    /// فاصلهٔ بررسی خودکار به‌روزرسانی امضا برای این مجوز. Community و Pro هر ۶ ساعت؛
    /// Enterprise (یا هر مجوزی با قابلیت <c>priority-updates</c>) هر ۱ ساعت. مقدار
    /// پیش‌فرض ثابت ۶ ساعته است تا نبود مجوز هرگز رفتار را سریع‌تر نکند.
    /// </summary>
    public static int UpdateIntervalHours(LicenseStatus? status)
    {
        if (status is not { Valid: true } s) return StandardUpdateIntervalHours;
        return s.HasFeature(FeatureNames.PriorityUpdates) ? PriorityUpdateIntervalHours : StandardUpdateIntervalHours;
    }

    /// <summary>آیا مجوزِ داده‌شده قابلیت مشخص‌شده را دارد؟ (برای بررسی یک‌خطی در UI)</summary>
    public static bool HasFeature(LicenseStatus? status, string feature) =>
        status is { Valid: true } s && s.HasFeature(feature);

    /// <summary>
    /// آیا تعداد نشست (seat) مجوز معتبر است؟ مجوزی که <c>seats</c> آن از سقف سطح
    /// بیشتر باشد ناسازگار است: فروشنده می‌تواند در payload مقدار دلخواه بگذارد، پس
    /// سقف را خودِ برنامه اعمال می‌کند (Community 1، Pro 5، Enterprise 250).
    /// مقدار ۰ یا منفی هم نامعتبر است.
    /// </summary>
    public static bool IsSeatCountValid(LicenseStatus? status)
    {
        if (status is not { Valid: true } s || s.Payload is not { } p) return false;
        var max = MaxSeatsFor(s.Tier);
        return p.Seats >= 1 && p.Seats <= max;
    }

    /// <summary>
    /// سقف مؤثر نشست‌ها برای نمایش/اعمال: اگر payload مقدار نامعتبر داشت، به سقف
    /// سطح برمی‌گردد تا عدد دلخواهِ مجوز به کاربر نشان داده نشود.
    /// </summary>
    public static int EffectiveSeats(LicenseStatus? status)
    {
        if (status is not { Valid: true } s || s.Payload is not { } p) return MaxSeatsFor(LicenseTier.Community);
        return Math.Clamp(p.Seats, 1, MaxSeatsFor(s.Tier));
    }
}
