using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Manticore.Update;

/// <summary>
/// هویت پایدار «دستگاه + کاربر» برای گره‌زدن مجوز به یک رایانه.
/// <para>
/// <see cref="MachineId"/> یک شناسهٔ خوانا با پیشوند نسخه‌دار (<c>mcd1-…</c>) است که از
/// شناسهٔ ماشین ویندوز (MachineGuid) یا روی سیستم‌های دیگر از نام میزبان مشتق می‌شود.
/// <see cref="Fingerprint"/> هش SHA-256 از «شناسهٔ دستگاه + نام کاربر» است و هیچ‌کدام را
/// به‌صورت خام لو نمی‌دهد؛ مجوز با <c>--device &lt;fingerprint&gt;</c> به آن گره می‌خورد.
/// </para>
/// </summary>
public sealed record DeviceIdentity(string MachineId, string UserName, string Fingerprint)
{
    public const string IdPrefix = "mcd1-";

    /// <summary>نمونهٔ ساختگی برای تست‌ها (بدون خواندن شناسهٔ واقعی سیستم).</summary>
    public static DeviceIdentity ForTests(string machineId, string userName) =>
        new(machineId, userName, ComputeFingerprint(machineId, userName));

    public static DeviceIdentity Current() => new(CurrentMachineId(), Environment.UserName ?? string.Empty,
        ComputeFingerprint(CurrentMachineId(), Environment.UserName ?? string.Empty));

    public bool Matches(string? fingerprint) =>
        !string.IsNullOrWhiteSpace(fingerprint) &&
        CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Fingerprint.Trim().ToLowerInvariant()),
            Encoding.ASCII.GetBytes(fingerprint.Trim().ToLowerInvariant()));

    private static string ComputeFingerprint(string machineId, string userName)
    {
        var material = Encoding.UTF8.GetBytes("Manticore.DeviceIdentity.v1|" +
            machineId.Trim().ToLowerInvariant() + "|" + userName.Trim().ToLowerInvariant());
        return Convert.ToHexString(SHA256.HashData(material)).ToLowerInvariant();
    }

    private static string CurrentMachineId()
    {
        var raw = OperatingSystem.IsWindows() ? TryReadWindowsMachineGuid() : null;
        if (string.IsNullOrWhiteSpace(raw)) raw = Environment.MachineName;
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw!.Trim().ToLowerInvariant())))
            .ToLowerInvariant();
        return IdPrefix + hash[..16];
    }

    /// <summary>
    /// MachineGuid از رجیستری ویندوز (HKLM\SOFTWARE\Microsoft\Cryptography). اگر خوانده
    /// نشود null برمی‌گردد و نام میزبان جای آن استفاده می‌شود.
    /// </summary>
    private static string? TryReadWindowsMachineGuid()
    {
        const string subKey = @"SOFTWARE\Microsoft\Cryptography";
        var size = 256;
        var buffer = new StringBuilder(size);
        try
        {
            var status = RegGetValueW(HKEY_LOCAL_MACHINE, subKey, "MachineGuid",
                RRF_RT_REG_SZ, IntPtr.Zero, buffer, ref size);
            if (status != 0) return null;
            var value = buffer.ToString().Trim();
            return value.Length == 0 ? null : value;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
    }

    private static readonly IntPtr HKEY_LOCAL_MACHINE = new(-2147483646);
    private const int RRF_RT_REG_SZ = 0x00000002;

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegGetValueW(IntPtr hkey, string lpSubKey, string lpValue,
        int dwFlags, IntPtr pdwType, StringBuilder pvData, ref int pcbData);
}
