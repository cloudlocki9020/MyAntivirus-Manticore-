using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace Manticore.Realtime.Etw;

public enum EtwEventKind
{
    Unknown,
    ProcessCreate,
    ProcessTerminate,
    ImageLoad,
    DnsQuery,
    TcpConnect,
    TcpSend,
    TcpReceive
}

public sealed record EtwEvent(
    long TimestampTicks,
    EtwEventKind Kind,
    int ProcessId,
    string ProcessName,
    string Details,
    IReadOnlyDictionary<string, string> Fields);

public static class EtwProviders
{
    public static readonly Guid KernelProcess = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");
    public static readonly Guid KernelNetwork = new("7dd42a49-5329-4832-8dfd-43d979153a88");
    public static readonly Guid KernelFile = new("edd08927-9cc4-4e65-b970-c2560fb5c289");
    public static readonly Guid DnsClient = new("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");

    public static IReadOnlyList<(string Name, Guid ProviderId)> DefaultProviders { get; } = new[]
    {
        ("Microsoft-Windows-Kernel-Process", KernelProcess),
        ("Microsoft-Windows-Kernel-Network", KernelNetwork),
        ("Microsoft-Windows-Kernel-File", KernelFile),
        ("Microsoft-Windows-DNS-Client", DnsClient)
    };
}

public static class EtwEventIds
{
    // Microsoft-Windows-Kernel-Process
    public const int ProcessStart = 1;
    public const int ProcessStop = 2;
    public const int ImageLoad = 5;

    // Microsoft-Windows-Kernel-Network TCP/UDP task ids
    public const int TcpSend = 10;
    public const int TcpReceive = 11;
    public const int TcpConnect = 12;
    public const int TcpAccept = 14;
    public const int TcpDisconnect = 15;

    // Microsoft-Windows-DNS-Client
    public const int DnsQuery = 3008;
    public const int DnsResponse = 3006;
}

/// <summary>
/// Decodes ETW event payloads produced by the kernel providers enabled by
/// <see cref="EtwSession"/>. Kept separate from the P/Invoke session so the
/// decoding logic can be verified on any platform with synthetic payloads.
/// </summary>
public static class EtwEventDecoder
{
    public static EtwEvent? Decode(
        Guid providerId,
        int eventId,
        ReadOnlySpan<byte> payload,
        int fallbackProcessId = 0,
        long timestampTicks = 0)
    {
        if (providerId == EtwProviders.KernelProcess)
        {
            if (eventId is EtwEventIds.ProcessStart or EtwEventIds.ProcessStop)
            {
                var (pid, parent, image) = DecodeProcessEvent(payload, fallbackProcessId);
                var kind = eventId == EtwEventIds.ProcessStart ? EtwEventKind.ProcessCreate : EtwEventKind.ProcessTerminate;
                if (string.IsNullOrEmpty(image) && pid == 0) return null;
                var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["ProcessId"] = pid.ToString(),
                    ["ParentProcessId"] = parent.ToString(),
                    ["ImageName"] = image
                };
                return new EtwEvent(timestampTicks, kind, pid, SimpleFileName(image), image, fields);
            }
            if (eventId == EtwEventIds.ImageLoad)
            {
                var pid = payload.Length >= 8 ? (int)BinaryPrimitives.ReadUInt32LittleEndian(payload) : fallbackProcessId;
                var image = ExtractUtf16(payload.Length > 8 ? payload[8..] : payload);
                if (string.IsNullOrEmpty(image)) return null;
                var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["ProcessId"] = pid.ToString(),
                    ["ImageName"] = image
                };
                return new EtwEvent(timestampTicks, EtwEventKind.ImageLoad, pid, SimpleFileName(image), image, fields);
            }
            return null;
        }

        if (providerId == EtwProviders.KernelNetwork)
        {
            if (payload.Length < 20) return null;
            var pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(payload);
            var destAddr = BinaryPrimitives.ReadUInt32LittleEndian(payload[8..]);
            var srcAddr = BinaryPrimitives.ReadUInt32LittleEndian(payload[12..]);
            var destPort = BinaryPrimitives.ReadUInt16LittleEndian(payload[16..]);
            var srcPort = BinaryPrimitives.ReadUInt16LittleEndian(payload[18..]);
            // Kernel-Network stores ports in network byte order.
            destPort = BinaryPrimitives.ReverseEndianness(destPort);
            srcPort = BinaryPrimitives.ReverseEndianness(srcPort);
            if (destAddr == 0 && srcAddr == 0) return null;

            // TcpSend/TcpReceive برای «هر بستهٔ شبکه» یک رویداد می‌دهند (هزاران در ثانیه)
            // و هیچ مصرف‌کننده‌ای از آن‌ها استفاده نمی‌کند؛ فقط اتصال جدید (TcpConnect)
            // را نگه می‌داریم تا CPU/GC بی‌دلیل مصرف نشود.
            var kind = eventId switch
            {
                EtwEventIds.TcpConnect => EtwEventKind.TcpConnect,
                _ => EtwEventKind.Unknown
            };
            if (kind == EtwEventKind.Unknown) return null;

            // قالب‌بندی IPv4 مستقیم از عدد (قبلاً BitConverter.GetBytes + new IPAddress + ToString
            // برای هر دو سرآیند، در هر اتصال).
            var destination = FormatIpv4(destAddr);
            var source = FormatIpv4(srcAddr);
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["ProcessId"] = pid.ToString(),
                ["SourceAddress"] = source,
                ["SourcePort"] = srcPort.ToString(),
                ["DestinationAddress"] = destination,
                ["DestinationPort"] = destPort.ToString()
            };
            return new EtwEvent(timestampTicks, kind, pid, string.Empty,
                $"{source}:{srcPort} -> {destination}:{destPort}", fields);
        }

        if (providerId == EtwProviders.DnsClient)
        {
            if (eventId is not (EtwEventIds.DnsQuery or EtwEventIds.DnsResponse)) return null;
            var queryName = ExtractUtf16(payload);
            if (string.IsNullOrWhiteSpace(queryName)) return null;
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["QueryName"] = queryName
            };
            return new EtwEvent(timestampTicks, EtwEventKind.DnsQuery, fallbackProcessId, string.Empty, queryName, fields);
        }

        // Kernel-File در هر خواندن/نوشتنِ کل سیستم یک رویداد می‌سازد؛ اگر آن را به
        // لایهٔ بالاتر بفرستیم، صدها هزار شیء EtwEvent + Dictionary در ثانیه ساخته
        // می‌شود و CPU/GC را می‌خورد بی‌آنکه هیچ مصرف‌کننده‌ای از آن‌ها استفاده کند
        // (رویدادهای Unknown در MainWindow نادیده گرفته می‌شوند). پس اینجا رهایش می‌کنیم.
        if (providerId == EtwProviders.KernelFile) return null;

        return null;
    }

    /// <summary>
    /// IPv4 ذخیره‌شده در ETW به ترتیب بایت شبکه است (عدد little-endian)؛
    /// بایت‌های آن از کم‌ارزش به پر‌ارزش، آدرس نقطه‌ای می‌دهند.
    /// </summary>
    private static string FormatIpv4(uint value)
    {
        Span<char> buffer = stackalloc char[15];
        var length = 0;
        for (var i = 0; i < 4; i++)
        {
            if (i > 0) buffer[length++] = '.';
            var octet = (byte)(value >> (i * 8));
            if (octet >= 100)
            {
                buffer[length++] = (char)('0' + octet / 100);
                buffer[length++] = (char)('0' + octet / 10 % 10);
                buffer[length++] = (char)('0' + octet % 10);
            }
            else if (octet >= 10)
            {
                buffer[length++] = (char)('0' + octet / 10);
                buffer[length++] = (char)('0' + octet % 10);
            }
            else
            {
                buffer[length++] = (char)('0' + octet);
            }
        }
        return new string(buffer[..length]);
    }

    private static (int Pid, int ParentPid, string Image) DecodeProcessEvent(ReadOnlySpan<byte> payload, int fallbackPid)
    {
        // Microsoft-Windows-Kernel-Process ProcessStart payload begins with
        // ProcessID (UInt32), ParentProcessID (UInt32), SessionID (UInt32) and
        // a null-terminated Unicode image name.
        if (payload.Length < 4) return (fallbackPid, 0, string.Empty);
        var pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(payload);
        var parent = payload.Length >= 8 ? (int)BinaryPrimitives.ReadUInt32LittleEndian(payload[4..]) : 0;
        var textStart = payload.Length >= 12 ? 12 : 8;
        var image = payload.Length > textStart ? ExtractUtf16(payload[textStart..]) : string.Empty;
        if (string.IsNullOrEmpty(image) && payload.Length > 8) image = ExtractUtf16(payload[8..]);
        return (pid, parent, image);
    }

    private static string SimpleFileName(string path)
    {
        // قبلاً در هر رویداد یک آرایهٔ دوروِضوی تخصیص می‌یافت؛ اکنون بدون تخصیص.
        var index = path.LastIndexOf('\\');
        var forward = path.LastIndexOf('/');
        if (forward > index) index = forward;
        return index >= 0 && index + 1 < path.Length ? path[(index + 1)..] : path;
    }

    private static string ExtractUtf16(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2) return string.Empty;
        var count = 0;
        while (count + 1 < data.Length)
        {
            if (data[count] == 0 && data[count + 1] == 0) break;
            count += 2;
        }
        if (count == 0) return string.Empty;
        var text = Encoding.Unicode.GetString(data[..count]);
        // بررسی کاراکترهای قابل‌چاپ با حلقه (قبلاً text.All(...) با delegate).
        var printable = true;
        foreach (var ch in text)
        {
            if (ch >= 32 || ch is '\t' or '\r' or '\n') continue;
            printable = false;
            break;
        }
        if (printable) return text.Trim();
        // Fall back to UTF-8 if the payload was not UTF-16.
        var end = 0;
        while (end < data.Length && data[end] != 0) end++;
        return Encoding.UTF8.GetString(data[..end]).Trim();
    }
}
