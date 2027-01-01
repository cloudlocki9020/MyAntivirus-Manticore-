using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Manticore.Core.Diagnostics;

namespace Manticore.Update;

/// <summary>
/// رکورد نشست (seat lease) که در پوشهٔ داده ذخیره می‌شود: هر نصب/دستگاه با مجوزِ
/// چندنشستی، سهم خود را از <c>seats</c> می‌گیرد. رکورد با همان کلید فروشنده امضا
/// می‌شود تا نشست‌های دیگر (دستگاه‌های هم‌کار) قابل‌جعل نباشند و نتوان با دست‌کاری
/// فایل، سقف را بالا برد.
/// </summary>
public sealed class SeatLease
{
    [JsonPropertyName("v")] public int Version { get; set; } = 1;
    /// <summary>شناسهٔ مجوزی که این نشست به آن تعلق دارد.</summary>
    [JsonPropertyName("license")] public string LicenseId { get; set; } = "";
    /// <summary>شناسهٔ کوتاه دستگاه (mcd1-...) — پایدار و غیرقابل‌برگشت.</summary>
    [JsonPropertyName("machine")] public string MachineId { get; set; } = "";
    /// <summary>اثر انگشت «دستگاه + کاربر» برای تطبیق ثابت‌زمان.</summary>
    [JsonPropertyName("fingerprint")] public string Fingerprint { get; set; } = "";
    [JsonPropertyName("holder")] public string Holder { get; set; } = "";
    [JsonPropertyName("claimed_at")] public DateTime ClaimedAt { get; set; }
    /// <summary>آخرین باری که این نشست «زنده» اعلام شد (heartbeat).</summary>
    [JsonPropertyName("last_seen")] public DateTime LastSeen { get; set; }
    [JsonPropertyName("expires_at")] public DateTime? ExpiresAt { get; set; }
}

/// <summary>فایل نشست روی دیسک: payload (Base64 از JSON) + امضای ECDSA + شناسهٔ کلید.</summary>
public sealed class SeatLeaseFile
{
    [JsonPropertyName("payload")] public string Payload { get; set; } = "";
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
    [JsonPropertyName("key_id")] public string KeyId { get; set; } = "";
}

/// <summary>نتیجهٔ رزرو نشست: آیا مجاز است و چند نشست از سقف مصرف شده.</summary>
public sealed record SeatReservation(
    bool Allowed,
    string Message,
    int Used,
    int Seats,
    bool AlreadyHeld = false);

/// <summary>
/// شمارش و رزرو نشست‌های هم‌زمان مجوز (multi-seat).
/// <para>
/// مدل: هر دستگاه/نصب یک فایل نشست در <c>%LOCALAPPDATA%\Manticore\seats</c> می‌گذارد.
/// نشست‌ها با کلید فروشنده امضا می‌شوند (همان کلید مجوز) و تاریخ <c>last_seen</c>
/// دارند؛ نشستی که مدت <see cref="LeaseLifetime"/> زنده‌علامت نداده باشد «کهنه»
/// شمرده می‌شود و سهمش آزاد می‌شود (مثل کراش/خاموشی ناگهانی).
/// </para>
/// <para>
/// برای مجوز بدون قابلیت <c>multi-seat</c>، سقف واقعی ۱ است: نشست دوم همان
/// دستگاه هم رد می‌شود مگر اینکه همان دستگاه از قبل نشست داشته باشد (بازکردن دوباره
/// برنامه نشست جدید نمی‌گیرد).
/// </para>
/// </summary>
public static class SeatLeaseService
{
    /// <summary>مدت اعتبار یک نشست بدون heartbeat (۶ ساعت).</summary>
    public static readonly TimeSpan LeaseLifetime = TimeSpan.FromHours(6);

    /// <summary>
    /// کلید عمومی‌ای که در تست‌ها (نه در اجرای واقعی) به‌جای کلید pin‌شده بررسی
    /// امضای نشست را انجام می‌دهد. در محصول همیشه <c>null</c> است تا فقط کلید
    /// فروشنده پذیرفته شود.
    /// </summary>
    internal static string? VendorKeyForTests { get; set; }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>پوشهٔ پیش‌فرض نشست‌ها: %LOCALAPPDATA%\Manticore\seats</summary>
    public static string DefaultSeatDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Manticore", "seats");

    /// <summary>فایل نشست این دستگاه/کاربر.</summary>
    public static string LeasePathFor(string seatDir, string machineId, string fingerprint) =>
        Path.Combine(seatDir, SafeName(machineId) + "-" + SafeName(fingerprint) + ".seat.json");

    private static string SafeName(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
            sb.Append(char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '_');
        return sb.Length == 0 ? "unknown" : sb.ToString();
    }

    /// <summary>
    /// رزرو نشست برای دستگاه جاری. سقف مؤثر از <see cref="LicenseService.EffectiveSeats"/>
    /// می‌آید و برای مجوز بدون <c>multi-seat</c> به ۱ محدود می‌شود.
    /// <para>
    /// این تابع فایل نشست این دستگاه را (در صورت موفقیت) می‌نویسد/به‌روز می‌کند.
    /// </para>
    /// </summary>
    public static SeatReservation Reserve(LicenseStatus? status, string? seatDir = null,
        DeviceIdentity? device = null, DateTime? utcNow = null, string? privateKeyPem = null)
    {
        if (status is not { Valid: true } s || s.Payload is not { } payload)
            return new SeatReservation(false, "no valid license — seat reservation needs a license.", 0, 0);

        var now = (utcNow ?? DateTime.UtcNow).ToUniversalTime();
        var me = device ?? DeviceIdentity.Current();
        var seats = LicenseService.EffectiveSeats(s);
        // بدون قابلیت multi-seat فقط یک نشست؛ سقف سطح در EffectiveSeats اعمال شده است.
        var multi = LicenseService.HasFeature(s, LicenseService.FeatureNames.MultiSeat);
        if (!multi) seats = Math.Min(seats, 1);
        if (seats < 1) seats = 1;

        var dir = seatDir ?? DefaultSeatDir;
        var live = LiveLeases(dir, payload.LicenseId, now, out var unreadable);
        var mine = LeasePathFor(dir, me.MachineId, me.Fingerprint);

        // نشست این دستگاه اگر زنده است، دوباره شمرده نمی‌شود (بازکردن دوبارهٔ برنامه
        // نباید سهم جدید بگیرد).
        var alreadyHeld = live.Any(l => string.Equals(l.MachineId, me.MachineId, StringComparison.Ordinal)
                                        && string.Equals(l.Fingerprint, me.Fingerprint, StringComparison.Ordinal));
        var others = live.Count(l => !(string.Equals(l.MachineId, me.MachineId, StringComparison.Ordinal)
                                       && string.Equals(l.Fingerprint, me.Fingerprint, StringComparison.Ordinal)));

        if (!alreadyHeld && others >= seats)
            return new SeatReservation(false,
                $"seat limit reached: {others}/{seats} seats are in use by other devices" +
                (unreadable > 0 ? $" ({unreadable} unreadable lease file(s) ignored)" : "") + ".",
                others, seats);

        var used = alreadyHeld ? others + 1 : others + 1;
        if (privateKeyPem is { Length: > 0 })
        {
            try
            {
                Directory.CreateDirectory(dir);
                var lease = new SeatLease
                {
                    LicenseId = payload.LicenseId,
                    MachineId = me.MachineId,
                    Fingerprint = me.Fingerprint,
                    Holder = payload.Holder,
                    ClaimedAt = alreadyHeld ? live.FirstOrDefault(l =>
                        string.Equals(l.MachineId, me.MachineId, StringComparison.Ordinal))?.ClaimedAt ?? now : now,
                    LastSeen = now,
                    ExpiresAt = payload.ExpiresAt,
                };
                var file = Sign(lease, privateKeyPem);
                File.WriteAllText(mine, JsonSerializer.Serialize(file, JsonOptions));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
            {
                AppLog.Swallow("SeatLease.Reserve", ex);
                return new SeatReservation(false, "seat lease could not be written: " + ex.Message, used, seats, alreadyHeld);
            }
        }

        return new SeatReservation(true,
            alreadyHeld
                ? $"seat held by this device ({used}/{seats})."
                : $"seat reserved ({used}/{seats}).",
            used, seats, alreadyHeld);
    }

    /// <summary>
    /// نشست‌های زندهٔ یک مجوز در پوشهٔ داده‌شده. فایل‌های نامعتبر/بی‌امضا/منقضی و
    /// کهنه (بدون heartbeat در بازهٔ <see cref="LeaseLifetime"/>) شمرده نمی‌شوند.
    /// </summary>
    public static IReadOnlyList<SeatLease> LiveLeases(string seatDir, string licenseId, DateTime utcNow,
        out int unreadable)
    {
        unreadable = 0;
        var result = new List<SeatLease>();
        if (!Directory.Exists(seatDir)) return result;
        IEnumerable<string> files;
        try { files = Directory.EnumerateFiles(seatDir, "*.seat.json"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLog.Swallow("SeatLease.Enumerate", ex);
            return result;
        }
        foreach (var path in files)
        {
            try
            {
                var file = JsonSerializer.Deserialize<SeatLeaseFile>(File.ReadAllText(path), JsonOptions);
                if (file is null || string.IsNullOrWhiteSpace(file.Payload) || string.IsNullOrWhiteSpace(file.Signature))
                {
                    unreadable++;
                    continue;
                }
                var lease = ReadVerified(file, VendorKeyForTests);
                if (lease is null || !string.Equals(lease.LicenseId, licenseId, StringComparison.Ordinal))
                {
                    unreadable++;
                    continue;
                }
                if (utcNow - lease.LastSeen.ToUniversalTime() > LeaseLifetime) continue;
                result.Add(lease);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                AppLog.Swallow("SeatLease.Read", ex);
                unreadable++;
            }
        }
        return result;
    }

    /// <summary>امضای رکورد نشست با کلید خصوصی فروشنده (همان کلید مجوز).</summary>
    public static SeatLeaseFile Sign(SeatLease lease, string privateKeyPem, string? keyId = null)
    {
        var json = JsonSerializer.Serialize(lease, new JsonSerializerOptions
        {
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });
        var payloadB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(privateKeyPem);
        var sig = ecdsa.SignData(Encoding.UTF8.GetBytes(payloadB64), HashAlgorithmName.SHA256);
        return new SeatLeaseFile
        {
            Payload = payloadB64,
            Signature = Convert.ToBase64String(sig),
            KeyId = keyId ?? LicenseService.VendorKeyId,
        };
    }

    /// <summary>
    /// آخرین پیام خطای <see cref="ReadVerified(SeatLeaseFile, string?)"/> برای
    /// رکوردی که رد شد (کلید بازنشسته، امضای نامعتبر، JSON خراب). برای
    /// <c>LiveLeases</c> که فقط می‌شمارد لازم نیست؛ برای گزارش «چرا این نشست
    /// شمرده نشد» به‌کار می‌آید.
    /// </summary>
    [ThreadStatic] private static string? _lastReadError;

    /// <summary>
    /// آخرین پیام خطای <see cref="ReadVerified(SeatLeaseFile, string?)"/> برای
    /// رکوردی که رد شد. <c>[ThreadStatic]</c> است تا نخ‌های موازی تست/سرویس
    /// پیام هم را بازنویسی نکنند.
    /// </summary>
    public static string? LastReadError => _lastReadError;

    /// <summary>
    /// خواندن و بررسی امضای یک رکورد نشست با کلید pin‌شدهٔ فروشنده. رکورد بی‌امضا
    /// یا با امضای نامعتبر <c>null</c> برمی‌گرداند (نشست شمرده نمی‌شود).
    /// <para>
    /// کلید بازنشسته (همان <see cref="LicenseService.RetiredVendorKeyIds"/>) پیام
    /// روشن می‌گیرد و در <see cref="LastReadError"/> ثبت می‌شود تا مشتری بداند
    /// نشست باید با کلید تازه دوباره امضا شود، نه اینکه فایل خراب است.
    /// </para>
    /// </summary>
    public static SeatLease? ReadVerified(SeatLeaseFile file, string? vendorKeyBase64 = null)
    {
        _lastReadError = null;
        if (string.IsNullOrWhiteSpace(file.KeyId))
        {
            _lastReadError = "seat lease has no key_id.";
            return null;
        }
        if (!string.Equals(file.KeyId, LicenseService.VendorKeyId, StringComparison.OrdinalIgnoreCase))
        {
            // همان تمایزی که LicenseService.Verify می‌گذارد: کلید بازنشسته ≠ کلید ناشناخته.
            if (LicenseService.RetiredVendorKeyIds.Any(k =>
                    string.Equals(k, file.KeyId, StringComparison.OrdinalIgnoreCase)))
            {
                _lastReadError =
                    $"seat lease key '{file.KeyId}' is retired; re-sign the lease with the current vendor key '{LicenseService.VendorKeyId}'.";
                // هشدار، نه خطا: رد کردن کلید بازنشسته رفتار مورد انتظار است و
                // نباید شمارندهٔ خطای AppLog را بالا ببرد (تست‌ها به آن تکیه دارند).
                AppLog.Warn("SeatLease.Verify", _lastReadError);
            }
            else
            {
                _lastReadError = $"unknown seat lease key '{file.KeyId}'.";
            }
            return null;
        }
        try
        {
            var keyB64 = vendorKeyBase64 ?? LicenseService.VendorPublicKeyBase64;
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(keyB64), out _);
            var sig = Convert.FromBase64String(file.Signature);
            var signed = Encoding.UTF8.GetBytes(file.Payload);
            var ok = ecdsa.VerifyData(signed, sig, HashAlgorithmName.SHA256) ||
                     ecdsa.VerifyData(signed, sig, HashAlgorithmName.SHA256,
                         DSASignatureFormat.Rfc3279DerSequence);
            if (!ok)
            {
                _lastReadError = "seat lease signature is not valid.";
                return null;
            }
            var lease = JsonSerializer.Deserialize<SeatLease>(
                Convert.FromBase64String(file.Payload), JsonOptions);
            if (lease is null || string.IsNullOrWhiteSpace(lease.LicenseId))
            {
                _lastReadError = "seat lease payload has no license id.";
                return null;
            }
            return lease;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or JsonException)
        {
            AppLog.Swallow("SeatLease.Verify", ex);
            _lastReadError = "seat lease is malformed: " + ex.Message;
            return null;
        }
    }

    /// <summary>به‌روزرسانی heartbeat نشست این دستگاه (برای برنامه‌ای که مدت‌ها باز است).</summary>
    public static bool Renew(LicenseStatus? status, string privateKeyPem, string? seatDir = null,
        DeviceIdentity? device = null, DateTime? utcNow = null)
    {
        if (status is not { Valid: true } s || s.Payload is not { } payload) return false;
        var me = device ?? DeviceIdentity.Current();
        var dir = seatDir ?? DefaultSeatDir;
        var path = LeasePathFor(dir, me.MachineId, me.Fingerprint);
        if (!File.Exists(path)) return false;
        var now = (utcNow ?? DateTime.UtcNow).ToUniversalTime();
        var lease = new SeatLease
        {
            LicenseId = payload.LicenseId,
            MachineId = me.MachineId,
            Fingerprint = me.Fingerprint,
            Holder = payload.Holder,
            ClaimedAt = now,
            LastSeen = now,
            ExpiresAt = payload.ExpiresAt,
        };
        try
        {
            var file = Sign(lease, privateKeyPem);
            File.WriteAllText(path, JsonSerializer.Serialize(file, JsonOptions));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            AppLog.Swallow("SeatLease.Renew", ex);
            return false;
        }
    }

    /// <summary>آزاد کردن نشست این دستگاه (هنگام خروج تمیز برنامه).</summary>
    public static bool Release(LicenseStatus? status, string? seatDir = null, DeviceIdentity? device = null)
    {
        if (status is not { Valid: true } s || s.Payload is not { } payload) return false;
        var me = device ?? DeviceIdentity.Current();
        var path = LeasePathFor(seatDir ?? DefaultSeatDir, me.MachineId, me.Fingerprint);
        try
        {
            if (!File.Exists(path)) return false;
            // فقط فایلی که مال همین دستگاه است حذف می‌شود؛ نام فایل از هویت جاری ساخته شده.
            File.Delete(path);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLog.Swallow("SeatLease.Release", ex);
            return false;
        }
    }
}
