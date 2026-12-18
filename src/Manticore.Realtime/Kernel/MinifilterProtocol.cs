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

    public static byte[] Serialize(MinifilterMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var path = message.Path ?? string.Empty;
        if (path.Length * 2 > MaxPathBytes) path = path[..(MaxPathBytes / 2)];
        var pathBytes = Encoding.Unicode.GetBytes(path);
        var buffer = new byte[HeaderSize + pathBytes.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0, 4), Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(4, 2), Version);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(6, 2), (ushort)message.Type);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(8, 2), message.Flags);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(10, 2), (ushort)pathBytes.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(12, 4), message.ProcessId);
        pathBytes.CopyTo(buffer.AsSpan(HeaderSize));
        return buffer;
    }

    public static byte[] SerializeDecisionResponse(MinifilterDecision decision, string reason = "")
    {
        var flags = decision.Allow ? (ushort)0 : FlagBlock;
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
            error = $"Unsupported minifilter protocol version {version}.";
            return false;
        }
        var type = (MinifilterMessageType)BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(6, 2));
        var flags = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(8, 2));
        var pathLength = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(10, 2));
        var pid = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(12, 4));
        if (pathLength > MaxPathBytes || pathLength % 2 != 0)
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
            var extension = Path.GetExtension(path);
            if (!string.IsNullOrEmpty(extension))
            {
                foreach (var blocked in blockedExtensions)
                {
                    if (string.IsNullOrWhiteSpace(blocked)) continue;
                    var normalized = blocked.StartsWith('.') ? blocked : "." + blocked;
                    if (string.Equals(extension, normalized, StringComparison.OrdinalIgnoreCase))
                        return new MinifilterDecision(false, $"Blocked extension {normalized}");
                }
            }
        }

        return MinifilterDecision.AllowAll;
    }
}
