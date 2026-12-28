using System.Buffers.Binary;
using System.Text;

namespace Manticore.Realtime.Kernel;

public enum MinifilterMessageType : ushort
{
    Ping = 1,
    FilePreCreate = 2,
    FilePreWrite = 3,
    FilePreDelete = 4,
    FilePreRename = 5,
    Response = 0x8000
}

public sealed record MinifilterMessage(
    MinifilterMessageType Type,
    uint ProcessId,
    ushort Flags,
    string Path);

public sealed record MinifilterDecision(bool Allow, string Reason)
{
    public static MinifilterDecision AllowAll { get; } = new(true, string.Empty);
}

/// <summary>
/// Framing used between the Manticore kernel minifilter driver and this
/// user-mode client. The wire format is intentionally simple and stable:
///   0..3   magic "MCFI" (0x4D434649)
///   4..5   protocol version (1)
///   6..7   message type
///   8..9   flags
///   10..11 path length in bytes (UTF-16LE, even)
///   12..15 process id
///   16..   UTF-16LE path
/// </summary>
public static class MinifilterProtocol
{
    public const uint Magic = 0x4D434649;
    public const ushort Version = 1;
    public const int HeaderSize = 16;
    public const int MaxPathBytes = 32 * 1024;
    public const string DefaultPortName = "\\ManticoreMinifilterPort";
    public const ushort FlagBlock = 0x0001;
    /// <summary>
    /// بیت «پاسخ احراز هویت‌شده» در پیام پاسخ. درایور فقط وقتی عملیاتی را
    /// مسدود می‌کند که این بیت هم ست باشد؛ پس یک کلاینت جعلی که کوکی اتصال را
    /// ندارد نمی‌تواند با فرستادن پاسخ دست‌ساز فایل‌ها را برای کل سیستم قفل کند.
    /// </summary>
    public const ushort FlagAuthenticated = 0x0004;
    /// <summary>طول کوکی اتصال (بایت) که کلاینت هنگام اتصال به پورت می‌فرستد.</summary>
    public const int ConnectCookieBytes = 32;
    /// <summary>نام فایل کوکی اتصال در پوشهٔ محافظت‌شدهٔ دادهٔ برنامه.</summary>
    public const string ConnectCookieFileName = "minifilter.cookie";

    public static byte[] Serialize(MinifilterMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var path = message.Path ?? string.Empty;
        var maxChars = MaxPathBytes / 2;
        if (path.Length > maxChars) path = path[..maxChars];
        // رمزگذاری مستقیم درون بافر خروجی: قبلاً یک byte[] میانی از Encoding.Unicode.GetBytes
        // ساخته و بعد کپی می‌شد (دو تخصیص برای هر پیام).
        var pathBytes = path.Length * 2;
        var buffer = new byte[HeaderSize + pathBytes];
        var span = buffer.AsSpan();
        BinaryPrimitives.WriteUInt32LittleEndian(span[..4], Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(4, 2), Version);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(6, 2), (ushort)message.Type);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(8, 2), message.Flags);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(10, 2), (ushort)pathBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(12, 4), message.ProcessId);
        if (path.Length > 0) Encoding.Unicode.GetBytes(path, span.Slice(HeaderSize));
        return buffer;
    }

    public static byte[] SerializeDecisionResponse(MinifilterDecision decision, string reason = "")
    {
        var flags = decision.Allow ? (ushort)0 : FlagBlock;
        return Serialize(new MinifilterMessage(MinifilterMessageType.Response, 0, flags, reason ?? string.Empty));
    }

    /// <summary>
    /// پاسخ تصمیم با بیت <see cref="FlagAuthenticated"/>: همان پاسخ عادی ولی
    /// به‌عنوان «از کلاینت احراز هویت‌شده». درایور فقط این پاسخ‌ها را برای
    /// مسدودکردن قبول می‌کند.
    /// </summary>
    public static byte[] SerializeAuthenticatedDecisionResponse(MinifilterDecision decision, string reason = "")
    {
        var flags = (ushort)(FlagAuthenticated | (decision.Allow ? 0 : FlagBlock));
        return Serialize(new MinifilterMessage(MinifilterMessageType.Response, 0, flags, reason ?? string.Empty));
    }

    public static bool TryParse(ReadOnlySpan<byte> data, out MinifilterMessage? message, out string error)
    {
        message = null;
        error = string.Empty;
        if (data.Length < HeaderSize)
        {
            error = "Minifilter message is shorter than the header.";
            return false;
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(data[..4]) != Magic)
        {
            error = "Invalid minifilter message magic.";
            return false;
        }
        var version = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(4, 2));
        if (version != Version)
        {
            error = "Unsupported minifilter protocol version.";
            return false;
        }
        var type = (MinifilterMessageType)BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(6, 2));
        var flags = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(8, 2));
        var pathLength = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(10, 2));
        var pid = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(12, 4));
        if (pathLength > MaxPathBytes || (pathLength & 1) != 0)
        {
            error = "Invalid minifilter path length.";
            return false;
        }
        if (data.Length < HeaderSize + pathLength)
        {
            error = "Minifilter message payload is truncated.";
            return false;
        }
        var path = pathLength == 0 ? string.Empty : Encoding.Unicode.GetString(data.Slice(HeaderSize, pathLength));
        message = new MinifilterMessage(type, pid, flags, path);
        return true;
    }

    /// <summary>
    /// Default file policy evaluated on file create/write/delete events before
    /// a blocked operation is returned to the kernel driver.
    /// </summary>
    public static MinifilterDecision Evaluate(MinifilterMessage message, IReadOnlyCollection<string>? blockedExtensions = null)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.Type == MinifilterMessageType.Ping)
            return MinifilterDecision.AllowAll;

        var path = message.Path ?? string.Empty;
        if (string.IsNullOrWhiteSpace(path))
            return MinifilterDecision.AllowAll;

        // Never allow writes into the Manticore install/program data directories
        // from low-privilege processes (self-defense) when flagged by driver.
        if ((message.Flags & 0x0002) != 0 && path.Contains("Manticore", StringComparison.OrdinalIgnoreCase))
            return new MinifilterDecision(false, "Protected Manticore path modification");

        if (blockedExtensions is { Count: > 0 })
        {
            // استخراج پسوند بدون Path.GetExtension (که روی هر پیام یک زیررشته تخصیص می‌دهد):
            // جست‌وجوی آخرین '.' بعد از آخرین جداکنندهٔ مسیر.
            var extension = ExtractExtension(path);
            if (extension.Length > 0)
            {
                foreach (var blocked in blockedExtensions)
                {
                    if (string.IsNullOrWhiteSpace(blocked)) continue;
                    var normalized = blocked.StartsWith('.') ? blocked : "." + blocked;
                    if (extension.Equals(normalized.AsSpan(), StringComparison.OrdinalIgnoreCase))
                        return new MinifilterDecision(false, $"Blocked extension {normalized}");
                }
            }
        }

        return MinifilterDecision.AllowAll;
    }

    /// <summary>
    /// پسوند فایل با نقطهٔ پیشوند، بدون تخصیص (معادل Path.GetExtension).
    /// </summary>
    private static ReadOnlySpan<char> ExtractExtension(string path)
    {
        var span = path.AsSpan();
        var separator = span.LastIndexOfAny('\\', '/');
        var dot = span.LastIndexOf('.');
        if (dot < 0 || dot <= separator) return ReadOnlySpan<char>.Empty;
        return span.Slice(dot);
    }
}
