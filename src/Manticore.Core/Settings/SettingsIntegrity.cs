using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Manticore.Core.Settings;

/// <summary>
/// پاکت امضاشدهٔ فایل تنظیمات: کنار <c>settings.json</c> یک فایل
/// <c>settings.json.sig</c> نوشته می‌شود که HMAC-SHA256 متن تنظیمات است.
///
/// <para>
/// کلید امضا دیگر از مسیر فایل مشتق نمی‌شود (مسیر را هر کسی می‌داند، پس هر کسی
/// می‌توانست پاکت بسازد). کلید یک راز تصادفی ۳۲ بایتی است که:
/// </para>
/// <list type="bullet">
/// <item>روی ویندوز با DPAPI (<c>CryptProtectData</c>، محدودهٔ کاربر جاری) ذخیره
/// می‌شود تا فقط همان کاربر همان ماشین بتواند آن را بخواند؛</item>
/// <item>روی سیستم‌های دیگر (و در تست‌ها) به‌صورت خام در فایل با مجوز محدود
/// ذخیره می‌شود.</item>
/// </list>
/// <para>
/// اگر بدافزار فایل تنظیمات را عوض کند و پاکت را هم عوض کند، بدون خواندن کلید
/// نمی‌تواند پاکت درست بسازد (HMAC)؛ اگر کلید را حذف کند، حذف کلید در بارگذاری
/// بعدی به‌عنوان «دست‌کاری» دیده می‌شود چون پاکت هست ولی کلید نیست.
/// </para>
/// </summary>
public static class SettingsIntegrity
{
    private const string EnvelopePrefix = "manticore-settings-sig-v2:";
    private const string LegacyPrefix = "manticore-settings-sig-v1:";
    private const string KeyFileName = "settings.key";
    private const int KeySizeBytes = 32;

    /// <summary>متن دلخواه برای DPAPI تا کلید فقط برای همین کاربرد باز شود.</summary>
    private const string DpapiDescription = "Manticore settings integrity key";

    public static string EnvelopePath(string settingsPath) => settingsPath + ".sig";

    /// <summary>
    /// مسیر فایل کلید امضا: کنار فایل تنظیمات، با نام <c>settings.key</c> (در همان
    /// پوشه‌ای که تنظیمات کاربر است، پس با جابه‌جایی پوشهٔ پروفایل جابه‌جا می‌شود).
    /// </summary>
    public static string KeyPath(string settingsPath)
    {
        var dir = Path.GetDirectoryName(settingsPath);
        return string.IsNullOrEmpty(dir)
            ? KeyFileName
            : Path.Combine(dir, KeyFileName);
    }

    /// <summary>تست‌ها می‌توانند مسیر کلید را عوض کنند (یا کلید ثابت بدهند).</summary>
    internal static string? KeyPathOverrideForTests { get; set; }

    private static string ResolveKeyPath(string settingsPath) =>
        KeyPathOverrideForTests ?? KeyPath(settingsPath);

    /// <summary>
    /// بررسی می‌کند متن <paramref name="text"/> با پاکت کنار فایل می‌خواند یا نه.
    /// <list type="bullet">
    /// <item>نبودِ پاکت یعنی فایل قدیمی/دستی است و «معتبر» شمرده می‌شود (سازگاری
    /// با نسخه‌های قبل و تنظیمات دستی).</item>
    /// <item>پاکتِ موجود ولی ناهمخوان «نامعتبر» است.</item>
    /// <item>پاکت هست ولی کلید نیست: «نامعتبر» (کسی کلید را حذف کرده تا امضا
    /// بی‌اثر شود).</item>
    /// <item>پاکت قدیمی v1 (مشتق از مسیر) هنوز پذیرفته می‌شود تا ارتقا کاربر را
    /// از تنظیماتش محروم نکند؛ در اولین <see cref="WriteEnvelope"/> به v2 ارتقا
    /// می‌یابد.</item>
    /// </list>
    /// </summary>
    public static bool VerifyText(string settingsPath, string text)
    {
        try
        {
            var envelopePath = EnvelopePath(settingsPath);
            if (!File.Exists(envelopePath)) return true;
            var stored = File.ReadAllText(envelopePath).Trim();
            if (string.IsNullOrEmpty(stored)) return true;

            if (stored.StartsWith(LegacyPrefix, StringComparison.Ordinal))
                return FixedEquals(stored, ComputeLegacy(settingsPath, text));

            if (!stored.StartsWith(EnvelopePrefix, StringComparison.Ordinal)) return false;

            var key = ReadKey(settingsPath, createIfMissing: false);
            if (key is null) return false;
            var expected = ComputeV2(key, text);
            return FixedEquals(stored, expected);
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

    /// <summary>
    /// پاکت امضا برای متن تنظیمات را می‌نویسد (بی‌صدا در خطا). اگر کلید نباشد
    /// ساخته می‌شود. پاکت قدیمی v1 در اولین نوشتن به v2 ارتقا می‌یابد.
    /// </summary>
    public static void WriteEnvelope(string settingsPath, string text)
    {
        try
        {
            var dir = Path.GetDirectoryName(settingsPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var key = ReadKey(settingsPath, createIfMissing: true);
            if (key is null) return;
            var envelopePath = EnvelopePath(settingsPath);
            var temp = envelopePath + ".tmp";
            File.WriteAllText(temp, ComputeV2(key, text));
            File.Move(temp, envelopePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or CryptographicException or ArgumentException or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("SettingsIntegrity.WriteEnvelope", ex);
        }
    }

    /// <summary>
    /// کلید امضای این فایل تنظیمات را می‌خواند. اگر نبود و
    /// <paramref name="createIfMissing"/> باشد، کلید تازه می‌سازد و ذخیره می‌کند.
    /// </summary>
    private static byte[]? ReadKey(string settingsPath, bool createIfMissing)
    {
        var keyPath = ResolveKeyPath(settingsPath);
        if (File.Exists(keyPath))
        {
            try
            {
                var raw = File.ReadAllBytes(keyPath);
                var unwrapped = OperatingSystem.IsWindows() && raw.Length > 0 && raw[0] == 0x01
                    ? Dpapi.Unprotect(raw[1..])
                    : raw;
                if (unwrapped.Length == KeySizeBytes) return unwrapped;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or CryptographicException
                or IOException or UnauthorizedAccessException)
            {
                // کلید خراب یا متعلق به کاربر/ماشین دیگری است: مثل نبودِ کلید
                // رفتار می‌کنیم (پاکت بی‌اعتبار می‌شود، نه اینکه بارگذاری استثنا دهد).
                Manticore.Core.Diagnostics.AppLog.Swallow("SettingsIntegrity.ReadKey", ex);
            }
            // کلید خراب/کوتاه: مثل نبودِ کلید رفتار می‌کنیم.
            if (!createIfMissing) return null;
        }
        if (!createIfMissing) return null;

        var key = RandomNumberGenerator.GetBytes(KeySizeBytes);
        var dir = Path.GetDirectoryName(keyPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var toWrite = OperatingSystem.IsWindows() ? Prepend(Dpapi.Protect(key)) : key;
        // FileMode.CreateNew: اگر دو نمونه هم‌زمان کلید بسازند، یکی برنده می‌شود و
        // دیگری همان کلید برنده را می‌خواند (نه اینکه کلید اول را بازنویسی کند و
        // پاکت‌های قبلی را بی‌اعتبار سازد).
        try
        {
            using var fs = new FileStream(keyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            fs.Write(toWrite);
            fs.Flush();
            return key;
        }
        catch (IOException)
        {
            try
            {
                var raw = File.ReadAllBytes(keyPath);
                var unwrapped = OperatingSystem.IsWindows() && raw.Length > 0 && raw[0] == 0x01
                    ? Dpapi.Unprotect(raw[1..])
                    : raw;
                return unwrapped.Length == KeySizeBytes ? unwrapped : null;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or CryptographicException
                or IOException or UnauthorizedAccessException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("SettingsIntegrity.ReadKey", ex);
                return null;
            }
        }
    }

    private static byte[] Prepend(byte[] data)
    {
        var result = new byte[data.Length + 1];
        result[0] = 0x01; // نشانگر «DPAPI»
        data.CopyTo(result, 1);
        return result;
    }

    private static bool FixedEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(a), Encoding.ASCII.GetBytes(b));

    private static string ComputeV2(byte[] key, string text)
    {
        var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(text));
        return EnvelopePrefix + Convert.ToHexString(mac);
    }

    /// <summary>
    /// مسیر قدیمی (v1): کلید از مسیر کامل فایل مشتق می‌شد. فقط برای پذیرش
    /// پاکت‌های قبلی نگه داشته شده؛ برای نوشتن استفاده نمی‌شود.
    /// </summary>
    private static string ComputeLegacy(string settingsPath, string text)
    {
        var keyMaterial = Encoding.UTF8.GetBytes("Manticore.SettingsIntegrity.v1|" +
            Path.GetFullPath(settingsPath).ToUpperInvariant());
        var key = SHA256.HashData(keyMaterial);
        var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(text));
        return LegacyPrefix + Convert.ToHexString(mac);
    }

    /// <summary>DPAPI بومی ویندوز (crypt32) بدون وابستگی خارجی.</summary>
    private static class Dpapi
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob { public int cbData; public IntPtr pbData; }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description,
            IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob dataOut);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptProtectData(ref DataBlob dataIn, string? description,
            IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob dataOut);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr handle);

        public static byte[] Protect(byte[] data)
        {
            var input = new DataBlob { cbData = data.Length };
            input.pbData = Marshal.AllocHGlobal(data.Length);
            Marshal.Copy(data, 0, input.pbData, data.Length);
            var output = new DataBlob();
            try
            {
                const int cryptProtectUiForbidden = 0x1;
                if (!CryptProtectData(ref input, DpapiDescription, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                        cryptProtectUiForbidden, ref output))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                var result = new byte[output.cbData];
                Marshal.Copy(output.pbData, result, 0, output.cbData);
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(input.pbData);
                if (output.pbData != IntPtr.Zero) LocalFree(output.pbData);
            }
        }

        public static byte[] Unprotect(byte[] data)
        {
            var input = new DataBlob { cbData = data.Length };
            input.pbData = Marshal.AllocHGlobal(data.Length);
            Marshal.Copy(data, 0, input.pbData, data.Length);
            var output = new DataBlob();
            try
            {
                if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, ref output))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                var result = new byte[output.cbData];
                Marshal.Copy(output.pbData, result, 0, output.cbData);
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(input.pbData);
                if (output.pbData != IntPtr.Zero) LocalFree(output.pbData);
            }
        }
    }
}
