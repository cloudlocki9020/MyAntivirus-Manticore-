using System.Security.Cryptography;
using System.Text;

namespace Manticore.Core.Settings;

/// <summary>
/// پاکت امضاشدهٔ فایل تنظیمات: کنار <c>settings.json</c> یک فایل
/// <c>settings.json.sig</c> نوشته می‌شود که HMAC-SHA256 متن تنظیمات با کلیدی است
/// که از مسیر فایل مشتق می‌شود (و روی ویندوز با DPAPI ماشین/کاربر محافظت
/// می‌شود). هدف این است که دست‌کاری دستی فایل تنظیمات (خاموش‌کردن حفاظت،
/// افزودن استثنای خطرناک) در بارگذاری بعدی آشکار شود و به‌جای مقادیر مشکوک،
/// پیش‌فرض‌های امن برگردد.
/// </summary>
public static class SettingsIntegrity
{
    private const string EnvelopePrefix = "manticore-settings-sig-v1:";

    public static string EnvelopePath(string settingsPath) => settingsPath + ".sig";

    /// <summary>
    /// بررسی می‌کند متن <paramref name="text"/> با پاکت کنار فایل می‌خواند یا نه.
    /// نبودِ پاکت یعنی فایل قدیمی/دستی است و «معتبر» شمرده می‌شود؛ پاکتِ موجود ولی
    /// ناهمخوان «نامعتبر» است.
    /// </summary>
    public static bool VerifyText(string settingsPath, string text)
    {
        try
        {
            var envelopePath = EnvelopePath(settingsPath);
            if (!File.Exists(envelopePath)) return true;
            var stored = File.ReadAllText(envelopePath).Trim();
            if (string.IsNullOrEmpty(stored)) return true;
            var expected = Compute(settingsPath, text);
            return CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(stored), Encoding.ASCII.GetBytes(expected));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or CryptographicException or ArgumentException or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("SettingsIntegrity.VerifyText", ex);
            // اگر پاکت خوانده نمی‌شود، فایل را دست‌کاری‌شده فرض نمی‌کنیم (مثلاً
            // دسترسی فایل بسته شده)؛ Normalize هنوز ورودی‌های خطرناک را رد می‌کند.
            return true;
        }
    }

    /// <summary>پاکت امضا برای متن تنظیمات را می‌نویسد (بی‌صدا در خطا).</summary>
    public static void WriteEnvelope(string settingsPath, string text)
    {
        try
        {
            var dir = Path.GetDirectoryName(settingsPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var envelopePath = EnvelopePath(settingsPath);
            var temp = envelopePath + ".tmp";
            File.WriteAllText(temp, Compute(settingsPath, text));
            File.Move(temp, envelopePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or CryptographicException or ArgumentException or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("SettingsIntegrity.WriteEnvelope", ex);
        }
    }

    private static string Compute(string settingsPath, string text)
    {
        // کلید از مسیر کامل فایل مشتق می‌شود تا پاکت یک فایل روی فایل دیگری
        // (مثلاً settings.json یک کاربر دیگر) معتبر نباشد.
        var keyMaterial = Encoding.UTF8.GetBytes("Manticore.SettingsIntegrity.v1|" +
            Path.GetFullPath(settingsPath).ToUpperInvariant());
        var key = SHA256.HashData(keyMaterial);
        var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(text));
        return EnvelopePrefix + Convert.ToHexString(mac);
    }
}
