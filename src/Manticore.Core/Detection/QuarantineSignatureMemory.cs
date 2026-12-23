using Manticore.Core.Signatures;

namespace Manticore.Core.Detection;

/// <summary>
/// «حافظه‌ی ایمنی»: هر نمونه‌ای که قرنطینه می‌شود، هش‌هایش (SHA-256/SHA-1/MD5) به
/// پایگاه امضاهای محلی اضافه می‌شود تا اگر همان فایل دوباره ظاهر شد، بدون
/// تکیه بر هوریستیک در همان لحظه مسدود شود.
/// </summary>
public static class QuarantineSignatureMemory
{
    public const int MaxMemoryEntries = 20_000;

    /// <summary>
    /// امضای محلی از یک فایل قرنطینه‌شده می‌سازد. نام پایدار است تا ادغام‌های
    /// بعدی ردیف تکراری نسازند.
    /// </summary>
    public static SignatureEntry? FromHashes(string? sha256, string? sha1, string? md5, string threatName, string severity = "High")
    {
        if (string.IsNullOrWhiteSpace(sha256) || !IsHex(sha256, 64)) return null;
        var hash = sha256.Trim().ToLowerInvariant();
        return new SignatureEntry
        {
            Name = $"Manticore.Quarantine.{hash[..12]}",
            Sha256 = hash,
            Sha1 = IsHex(sha1, 40) ? sha1!.Trim().ToLowerInvariant() : null,
            Md5 = IsHex(md5, 32) ? md5!.Trim().ToLowerInvariant() : null,
            Severity = string.IsNullOrWhiteSpace(severity) ? "High" : severity,
            Confidence = 85,
            Vendor = "Manticore",
            Family = string.IsNullOrWhiteSpace(threatName) ? "Quarantined" : threatName,
            Description = "Local memory of a quarantined sample" + (string.IsNullOrWhiteSpace(threatName) ? "" : ": " + threatName)
        };
    }

    /// <summary>ادغام امن امضاهای محلی در پایگاه؛ ورودی‌های تکراری حذف می‌شوند.</summary>
    public static SignatureDatabase MergeInto(SignatureDatabase existing, IEnumerable<SignatureEntry> local, string version)
    {
        if (existing is null) throw new ArgumentNullException(nameof(existing));
        return existing.Merge(local ?? Array.Empty<SignatureEntry>(), version, SignatureDatabase.MaxEntries);
    }

    private static bool IsHex(string? value, int length) =>
        value is not null && value.Trim().Length == length && value.Trim().All(Uri.IsHexDigit);
}
