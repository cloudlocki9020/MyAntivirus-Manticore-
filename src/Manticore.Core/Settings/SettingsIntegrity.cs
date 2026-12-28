using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Manticore.Core.Settings;

/// <summary>
/// پاکت یکپارچگی برای فایل تنظیمات (<c>settings.json.sig</c>).
///
/// چرا: تنظیمات محافظت (سطح حفاظت، خاموش‌کردن فایروال/مینی‌فیلتر، استثناها) دادهٔ
/// امنیتی است. یک بدافزار بدون دسترسی ادمین هم می‌تواند فایل تنظیمات کاربر را
/// ویرایش کند و «محافظت را خاموش» کند بی‌آنکه کاربر بفهمد. این کلاس هش و HMAC
/// فایل را در پاکت کنارش می‌نویسد و در بارگذاری بررسی می‌کند.
///
/// محدودیت آگاهانه: کلید HMAC داخل باینری است، پس این امضا «اثبات هویت» نیست؛
/// نقش آن تشخیص دست‌کاری و اعلان آشکار است، نه جلوگیری از کسی که کد را دوباره
/// کامپایل کند. حذف پاکت هم مسیر «خواندن با Normalize» را باز می‌کند، پس برای
/// همان حالت هم ورودی‌ها در <see cref="ExclusionPolicy"/> اعتبارسنجی می‌شوند.
/// </summary>
public static class SettingsIntegrity
{
    public const string EnvelopeSuffix = ".sig";
    private const string EnvelopeVersion = "mcs1";

    /// <summary>کلید HMAC داخلی (روی همهٔ نصب‌ها یکی است؛ فقط برای تشخیص تغییر).</summary>
    private static readonly byte[] EnvelopeKey = Encoding.UTF8.GetBytes(
        "manticore-settings-integrity-v1|7f0a4d9e2b6c8a13|local-envelope");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
    };

    private sealed class Envelope
    {
        public string V { get; set; } = EnvelopeVersion;
        public string Sha256 { get; set; } = "";
        public string Hmac { get; set; } = "";
    }

    public static string EnvelopePath(string settingsPath) => settingsPath + EnvelopeSuffix;

    private static string Sha256Hex(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    private static string HmacHex(string text) =>
        Convert.ToHexString(HMACSHA256.HashData(EnvelopeKey, Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    /// <summary>نوشتن پاکت برای متن تنظیمات (پس از ذخیرهٔ اتمیک فایل اصلی).</summary>
    public static void WriteEnvelope(string settingsPath, string settingsJson)
    {
        try
        {
            var envelope = new Envelope { Sha256 = Sha256Hex(settingsJson), Hmac = HmacHex(settingsJson) };
            var path = EnvelopePath(settingsPath);
            var temp = path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(envelope, JsonOptions));
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("SettingsIntegrity.Write", ex);
        }
    }

    /// <summary>
    /// آیا این متن با پاکت کنارش می‌خواند؟ اگر پاکتی وجود نداشته باشد <c>true</c>
    /// (فایل قدیمی/دستی؛ اعتبارسنجی مسیرها در Normalize انجام می‌شود). اگر پاکت
    /// باشد ولی هش یا HMAC نخواند <c>false</c> (فایل تغییر کرده است).
    /// </summary>
    public static bool VerifyText(string settingsPath, string settingsJson)
    {
        try
        {
            var path = EnvelopePath(settingsPath);
            if (!File.Exists(path)) return true;
            var envelope = JsonSerializer.Deserialize<Envelope>(File.ReadAllText(path), JsonOptions);
            if (envelope is null || !string.Equals(envelope.V, EnvelopeVersion, StringComparison.Ordinal))
                return false;
            var sha = Sha256Hex(settingsJson);
            var hmac = HmacHex(settingsJson);
            return CryptographicOperations.FixedTimeEquals(
                       Encoding.UTF8.GetBytes(sha), Encoding.UTF8.GetBytes(envelope.Sha256.ToLowerInvariant()))
                   && CryptographicOperations.FixedTimeEquals(
                       Encoding.UTF8.GetBytes(hmac), Encoding.UTF8.GetBytes(envelope.Hmac.ToLowerInvariant()));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException
                                       or NotSupportedException or ArgumentException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("SettingsIntegrity.Verify", ex);
            return false;
        }
    }

    /// <summary>حذف پاکت (برای بازگشت به حالت «تنظیمات دستی» در تست/عیب‌یابی).</summary>
    public static void DeleteEnvelope(string settingsPath)
    {
        try
        {
            var path = EnvelopePath(settingsPath);
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("SettingsIntegrity.Delete", ex);
        }
    }
}
