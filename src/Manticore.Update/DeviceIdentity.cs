using System.Security.Cryptography;
using System.Text;
using Manticore.Core.Diagnostics;

namespace Manticore.Update;

/// <summary>
/// هویت دستگاهی که یک مجوز به آن گره زده می‌شود.
/// <para>
/// شناسه از «منبع سخت‌افزاری/سیستمی پایدار» ساخته می‌شود (نه از نام کاربر یا مسیر
/// پوشه که با یک کپی سادهٔ فایل جابه‌جا می‌شوند) و با SHA-256 هش می‌شود تا هیچ
/// مقدار خامی از سیستم در فایل مجوز دیده نشود.
/// </para>
/// </summary>
public sealed class DeviceIdentity
{
    /// <summary>پیشوند نسخه‌دار شناسه؛ اگر روزی الگوریتم عوض شد نسخه بالا می‌رود.</summary>
    public const string IdPrefix = "mcd1-";

    public string MachineId { get; }
    public string UserName { get; }

    public DeviceIdentity(string machineId, string userName)
    {
        MachineId = machineId;
        UserName = userName;
    }

    /// <summary>هویت واقعی این دستگاه/کاربر.</summary>
    public static DeviceIdentity Current() => new(CurrentMachineId(), SafeUserName());

    /// <summary>هویت آزمایشی (برای تست‌ها).</summary>
    public static DeviceIdentity ForTests(string machineId, string userName = "tester") =>
        new(machineId, userName);

    private static string SafeUserName()
    {
        try { return Environment.UserName; }
        catch (Exception ex) when (ex is InvalidOperationException or PlatformNotSupportedException)
        {
            AppLog.Swallow("DeviceIdentity.UserName", ex);
            return "unknown";
        }
    }

    /// <summary>
    /// شناسهٔ ماشین: روی ویندوز از <c>MachineGuid</c> رجیستری (HKLM\SOFTWARE\Microsoft\
    /// Cryptography) خوانده می‌شود؛ اگر در دسترس نبود از نام رایانه + نام دامنه.
    /// هر دو با یک «نمک» هش می‌شوند تا شناسه قابل برگشت نباشد.
    /// </summary>
    public static string CurrentMachineId()
    {
        var source = ReadMachineGuid() ?? FallbackSource();
        return IdPrefix + ShortHash(source);
    }

    private static string? ReadMachineGuid()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Cryptography", writable: false);
            if (key?.GetValue("MachineGuid") is string guid && !string.IsNullOrWhiteSpace(guid))
                return "guid:" + guid.Trim().ToLowerInvariant();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
                                       or IOException or PlatformNotSupportedException)
        {
            AppLog.Swallow("DeviceIdentity.MachineGuid", ex);
        }
        return null;
    }

    private static string FallbackSource()
    {
        var name = Environment.MachineName ?? "unknown";
        var user = Environment.UserDomainName ?? string.Empty;
        return "host:" + name.ToLowerInvariant() + "\\" + user.ToLowerInvariant();
    }

    /// <summary>هش کوتاه و پایدار (۱۶ بایت اول SHA-256، Base64Url بدون padding).</summary>
    private static string ShortHash(string value)
    {
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes("manticore-device-v1|" + value));
        return Convert.ToBase64String(digest, 0, 16)
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    /// <summary>
    /// اثر انگشت «دستگاه + کاربر» که در payload مجوز نوشته می‌شود. اگر مجوز به
    /// دستگاه گره خورده باشد، روی رایانه/کاربر دیگر امضایش معتبر است ولی تطبیق
    /// شناسه رد می‌شود.
    /// </summary>
    public string Fingerprint => ShortHash(MachineId + "|" + UserName.ToLowerInvariant());

    /// <summary>آیا این هویت با اثر انگشت داده‌شده یکی است؟ (مقایسهٔ ثابت‌زمان)</summary>
    public bool Matches(string? fingerprint)
    {
        if (string.IsNullOrWhiteSpace(fingerprint)) return false;
        var a = Encoding.UTF8.GetBytes(Fingerprint);
        var b = Encoding.UTF8.GetBytes(fingerprint.Trim());
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}
