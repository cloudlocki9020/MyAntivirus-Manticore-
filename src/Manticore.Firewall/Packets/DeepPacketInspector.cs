using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;
using Manticore.Core.Models;

namespace Manticore.Firewall.Packets;

public sealed record InspectionFinding(
    string Code,
    string Title,
    ThreatSeverity Severity,
    string Details);

public sealed record InspectionResult(
    IReadOnlyList<InspectionFinding> Findings,
    string? DnsQuery = null,
    string? HttpHost = null,
    string? HttpPath = null,
    string? TlsSni = null)
{
    public bool HasBlockingFinding
    {
        get
        {
            // بدون LINQ: این خاصیت در مسیر هر بستهٔ مجاز خوانده می‌شود.
            var findings = Findings;
            for (var i = 0; i < findings.Count; i++)
                if (findings[i].Severity >= ThreatSeverity.High) return true;
            return false;
        }
    }
    public static InspectionResult Empty { get; } = new(Array.Empty<InspectionFinding>());
}

/// <summary>
/// Application-layer inspection for plaintext DNS, HTTP, TLS ClientHello SNI,
/// cleartext credential protocols and generic exploit/shellcode payload
/// signatures. It never executes payload data; parsing is bounds-checked and
/// capped at 16 KiB per packet.
/// </summary>
public static class DeepPacketInspector
{
    private const int MaxInspectBytes = 16 * 1024;

    private static readonly Regex HttpSqlInjection = new(
        @"(union(\s+all)?\s+select|'\s*or\s+'?1'?\s*=\s*'?1|\bwaitfor\s+delay\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|xp_cmdshell|information_schema\.tables|into\s+outfile)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex HttpTraversal = new(
        @"(\.\./|\.\.\\|%2e%2e(%2f|%5c|/|\\)|%252e%252e)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex HttpCommandInjection = new(
        @"(;\s*(cmd|powershell|pwsh|bash|sh|nc|curl|wget)(\.exe)?\b|\|\s*(cmd|powershell|bash|sh)\b|`[^`]+`|\$\([^)]+\)|\$\{jndi:)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex WebshellMarker = new(
        @"(eval\s*\(\s*\$_(post|request|get)|assert\s*\(\s*\$_(post|request)|runtime\.getruntime\(\)\.exec|system\s*\(\s*\$_|passthru\s*\(|shell_exec\s*\()",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex GenericShellPayload = new(
        @"(/bin/(ba)?sh\s+-i\s+>&\s*/dev/tcp/|nc(\.exe)?\s+-e\s+(/bin/)?(ba)?sh|mknod\s+/tmp/|powershell(\.exe)?\s+(-\S+\s+)*-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,})",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static InspectionResult Inspect(DecodedPacket packet, IReadOnlyCollection<string>? blockedDomains = null)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (packet.Payload.Length == 0 && packet.Protocol is not (PacketProtocol.Icmp or PacketProtocol.IcmpV6))
            return InspectionResult.Empty;

        var findings = new List<InspectionFinding>();
        var payload = packet.Payload.Length > MaxInspectBytes ? packet.Payload.AsSpan(0, MaxInspectBytes) : packet.Payload.AsSpan();
        string? dnsQuery = null, httpHost = null, httpPath = null, sni = null;

        var isDns = packet.Protocol == PacketProtocol.Udp && (packet.DestinationPort == 53 || packet.SourcePort == 53)
                    || packet.Protocol == PacketProtocol.Tcp && (packet.DestinationPort == 53 || packet.SourcePort == 53);
        if (isDns && payload.Length >= 12)
        {
            InspectDns(payload, packet.Protocol == PacketProtocol.Tcp, blockedDomains, findings, out dnsQuery);
        }

        var isHttp = packet.Protocol == PacketProtocol.Tcp &&
                     (packet.DestinationPort is 80 or 8080 or 8000 or 8888 or 8001 || packet.SourcePort is 80 or 8080 or 8000 or 8888 or 8001);
        if (isHttp && LooksLikeHttp(payload))
        {
            InspectHttp(payload, blockedDomains, findings, out httpHost, out httpPath);
        }

        if (packet.Protocol == PacketProtocol.Tcp && payload.Length >= 5 && payload[0] == 0x16 && payload[1] == 0x03)
        {
            var parsedSni = TryParseTlsSni(payload, out var malformed);
            if (parsedSni is not null)
            {
                sni = parsedSni;
                if (IsDomainBlocked(sni, blockedDomains))
                    findings.Add(new InspectionFinding("Dpi.BlockedSni", "TLS SNI matches blocked domain", ThreatSeverity.High, $"sni={sni}"));
                if (LooksLikeDga(sni))
                    findings.Add(new InspectionFinding("Dpi.SuspiciousSni", "TLS SNI has algorithmically generated pattern", ThreatSeverity.Medium, $"sni={sni}"));
            }
            else if (malformed)
            {
                findings.Add(new InspectionFinding("Dpi.MalformedTls", "Malformed TLS ClientHello", ThreatSeverity.Medium,
                    $"source={packet.SourceAddress}:{packet.SourcePort}, dest={packet.DestinationAddress}:{packet.DestinationPort}"));
            }
        }

        if (packet.Protocol == PacketProtocol.Tcp && packet.DestinationPort == 21 && payload.Length > 0)
        {
            var text = Encoding.Latin1.GetString(payload);
            if (Regex.IsMatch(text, @"(?im)^\s*PASS\s+\S+"))
                findings.Add(new InspectionFinding("Dpi.CleartextCredentials", "FTP password sent in cleartext", ThreatSeverity.Medium,
                    $"source={packet.SourceAddress}:{packet.SourcePort}, dest={packet.DestinationAddress}:{packet.DestinationPort}"));
        }
        if (packet.Protocol == PacketProtocol.Tcp && packet.DestinationPort == 23 && payload.Length > 0)
        {
            findings.Add(new InspectionFinding("Dpi.CleartextProtocol", "Telnet session in cleartext", ThreatSeverity.Medium,
                $"dest={packet.DestinationAddress}:{packet.DestinationPort}"));
        }

        InspectGenericPayload(payload, packet, findings);

        return new InspectionResult(findings, dnsQuery, httpHost, httpPath, sni);
    }

    private static readonly byte[][] HttpMethods = new[]
    {
        "GET "u8.ToArray(), "POST "u8.ToArray(), "PUT "u8.ToArray(), "HEAD "u8.ToArray(),
        "DELETE "u8.ToArray(), "OPTIONS "u8.ToArray(), "PATCH "u8.ToArray(), "CONNECT "u8.ToArray()
    };

    private static bool LooksLikeHttp(ReadOnlySpan<byte> payload)
    {
        // پیش‌محاسبه: قبلاً در هر بستهٔ HTTP یک آرایهٔ رشته و ۸ بار GetBytes ساخته می‌شد.
        foreach (var method in HttpMethods)
            if (payload.Length >= method.Length && payload[..method.Length].SequenceEqual(method))
                return true;
        return false;
    }

    private static void InspectHttp(ReadOnlySpan<byte> payload, IReadOnlyCollection<string>? blockedDomains,
        List<InspectionFinding> findings, out string? host, out string? path)
    {
        host = null;
        path = null;
        var text = Encoding.Latin1.GetString(payload);
        var headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        var headerPart = headerEnd >= 0 ? text[..headerEnd] : text;
        var lines = headerPart.Split("\r\n");
        if (lines.Length == 0) return;
        var requestLine = lines[0].Split(' ');
        if (requestLine.Length >= 2) path = requestLine[1];
        for (var i = 1; i < lines.Length; i++)
        {
            if (lines[i].StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
            {
                host = lines[i][5..].Trim();
                break;
            }
        }

        var lower = text.ToLowerInvariant();
        if (lower.Contains("${jndi:", StringComparison.Ordinal))
            findings.Add(new InspectionFinding("Dpi.HttpLog4Shell", "Log4Shell JNDI injection attempt", ThreatSeverity.Critical,
                $"host={host ?? "?"}, path={Short(path)}"));
        if (lower.Contains("() { :;", StringComparison.Ordinal) || lower.Contains("() { :;};", StringComparison.Ordinal))
            findings.Add(new InspectionFinding("Dpi.HttpShellshock", "Shellshock payload in HTTP headers", ThreatSeverity.Critical,
                $"host={host ?? "?"}, path={Short(path)}"));
        if (path is not null && HttpTraversal.IsMatch(path))
            findings.Add(new InspectionFinding("Dpi.HttpPathTraversal", "HTTP path traversal attempt", ThreatSeverity.High,
                $"host={host ?? "?"}, path={Short(path)}"));
        if (HttpSqlInjection.IsMatch(path ?? string.Empty) || HttpSqlInjection.IsMatch(lower))
            findings.Add(new InspectionFinding("Dpi.HttpSqlInjection", "SQL injection pattern in HTTP request", ThreatSeverity.High,
                $"host={host ?? "?"}, path={Short(path)}"));
        if (HttpCommandInjection.IsMatch(path ?? string.Empty))
            findings.Add(new InspectionFinding("Dpi.HttpCommandInjection", "Command injection pattern in HTTP request", ThreatSeverity.High,
                $"host={host ?? "?"}, path={Short(path)}"));
        if (WebshellMarker.IsMatch(text))
            findings.Add(new InspectionFinding("Dpi.HttpWebshell", "Webshell code in HTTP payload", ThreatSeverity.Critical,
                $"host={host ?? "?"}, path={Short(path)}"));
        if (headerPart.Contains("Authorization: Basic", StringComparison.OrdinalIgnoreCase))
            findings.Add(new InspectionFinding("Dpi.CleartextCredentials", "HTTP Basic credentials sent in cleartext", ThreatSeverity.Medium,
                $"host={host ?? "?"}"));
        if (IsDomainBlocked(host, blockedDomains))
            findings.Add(new InspectionFinding("Dpi.BlockedDomain", "HTTP Host matches blocked domain", ThreatSeverity.High,
                $"host={host}"));
    }

    private static void InspectDns(ReadOnlySpan<byte> payload, bool tcp, IReadOnlyCollection<string>? blockedDomains,
        List<InspectionFinding> findings, out string? firstQuery)
    {
        firstQuery = null;
        ReadOnlySpan<byte> message = payload;
        if (tcp)
        {
            if (payload.Length < 14) return;
            var declared = BinaryPrimitives.ReadUInt16BigEndian(payload[..2]);
            if (declared < 12 || declared + 2 > payload.Length) return;
            message = payload.Slice(2, declared);
        }
        if (message.Length < 12) return;
        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(4, 2));
        if (qdCount == 0) return;
        var pos = 12;
        for (var i = 0; i < qdCount && i < 8; i++)
        {
            var name = ReadDnsName(message, ref pos, 0);
            if (name is null)
            {
                findings.Add(new InspectionFinding("Dpi.MalformedDns", "Malformed or compression-loop DNS name", ThreatSeverity.Medium,
                    $"questionIndex={i}"));
                return;
            }
            if (pos + 4 > message.Length)
            {
                findings.Add(new InspectionFinding("Dpi.MalformedDns", "Truncated DNS question", ThreatSeverity.Medium,
                    $"questionIndex={i}"));
                return;
            }
            var qtype = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(pos, 2));
            pos += 4;
            firstQuery ??= name;
            if (name.Length == 0) continue;

            if (IsDomainBlocked(name, blockedDomains))
                findings.Add(new InspectionFinding("Dpi.BlockedDomain", "DNS query matches blocked domain", ThreatSeverity.High,
                    $"query={Short(name)}, type={qtype}"));

            // طولانی‌ترین برچسب با یک پیمایش (بدون Split و Max).
            var longest = 0;
            var labelLen = 0;
            foreach (var ch in name)
            {
                if (ch == '.') { if (labelLen > longest) longest = labelLen; labelLen = 0; }
                else labelLen++;
            }
            if (labelLen > longest) longest = labelLen;
            var entropy = ShannonEntropy(name);
            if (name.Length > 100 || longest > 50 || (longest > 30 && entropy > 4.0))
            {
                findings.Add(new InspectionFinding("Dpi.DnsTunneling", "DNS tunnelling indicator (long/high-entropy label)", ThreatSeverity.High,
                    $"query={Short(name)}, longestLabel={longest}, entropy={entropy:0.00}, type={qtype}"));
            }
            else if (qtype == 16 && entropy > 3.8 && longest > 20)
            {
                findings.Add(new InspectionFinding("Dpi.DnsTunneling", "High-entropy TXT query (DNS tunnel)", ThreatSeverity.High,
                    $"query={Short(name)}, entropy={entropy:0.00}"));
            }
        }
    }

    private static string? ReadDnsName(ReadOnlySpan<byte> message, ref int pos, int depth)
    {
        if (depth > 16 || pos < 0 || pos >= message.Length) return null;
        var labels = new List<string>();
        var cursor = pos;
        var jumped = false;
        var totalLength = 0;
        var visited = new HashSet<int>();
        while (true)
        {
            if (cursor >= message.Length || !visited.Add(cursor)) return null;
            var len = message[cursor];
            if (len == 0)
            {
                cursor++;
                if (!jumped) pos = cursor;
                break;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (cursor + 1 >= message.Length) return null;
                var pointer = ((len & 0x3F) << 8) | message[cursor + 1];
                if (pointer >= message.Length || depth >= 16) return null;
                if (!jumped) pos = cursor + 2;
                jumped = true;
                cursor = pointer;
                depth++;
                continue;
            }
            if ((len & 0xC0) != 0) return null;
            if (len > 63 || cursor + 1 + len > message.Length) return null;
            totalLength += len + 1;
            if (totalLength > 253) return null;
            labels.Add(Encoding.ASCII.GetString(message.Slice(cursor + 1, len)));
            cursor += 1 + len;
            if (!jumped) pos = cursor;
        }
        return string.Join('.', labels);
    }

    private static string? TryParseTlsSni(ReadOnlySpan<byte> payload, out bool malformed)
    {
        malformed = false;
        if (payload.Length < 5 + 4) return null;
        var recordLength = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(3, 2));
        if (recordLength < 4 || 5 + recordLength > payload.Length)
        {
            malformed = true;
            return null;
        }
        var record = payload.Slice(5, recordLength);
        if (record[0] != 1)
        {
            malformed = true;
            return null;
        }
        var handshakeLength = (record[1] << 16) | (record[2] << 8) | record[3];
        if (handshakeLength + 4 > record.Length)
        {
            malformed = true;
            return null;
        }
        var hello = record.Slice(4, handshakeLength);
        var pos = 2 + 32;
        if (pos >= hello.Length) { malformed = true; return null; }
        var sessionLen = hello[pos++];
        pos += sessionLen;
        if (pos + 2 > hello.Length) { malformed = true; return null; }
        var cipherLen = BinaryPrimitives.ReadUInt16BigEndian(hello.Slice(pos, 2));
        pos += 2 + cipherLen;
        if (pos + 1 > hello.Length) { malformed = true; return null; }
        var compressionLen = hello[pos++];
        pos += compressionLen;
        if (pos == hello.Length) return null;
        if (pos + 2 > hello.Length) { malformed = true; return null; }
        var extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(hello.Slice(pos, 2));
        pos += 2;
        var extEnd = Math.Min(hello.Length, pos + extensionsLen);
        while (pos + 4 <= extEnd)
        {
            var type = BinaryPrimitives.ReadUInt16BigEndian(hello.Slice(pos, 2));
            var len = BinaryPrimitives.ReadUInt16BigEndian(hello.Slice(pos + 2, 2));
            pos += 4;
            if (pos + len > extEnd) { malformed = true; return null; }
            if (type == 0 && len >= 5)
            {
                var ext = hello.Slice(pos, len);
                var listLen = BinaryPrimitives.ReadUInt16BigEndian(ext[..2]);
                if (listLen + 2 > ext.Length || listLen < 3) { malformed = true; return null; }
                var p = 2;
                while (p + 3 <= ext.Length && p < listLen + 2)
                {
                    var nameType = ext[p];
                    var nameLen = BinaryPrimitives.ReadUInt16BigEndian(ext.Slice(p + 1, 2));
                    p += 3;
                    if (p + nameLen > ext.Length || nameLen == 0 || nameLen > 255) { malformed = true; return null; }
                    if (nameType == 0)
                        return Encoding.ASCII.GetString(ext.Slice(p, nameLen));
                    p += nameLen;
                }
            }
            pos += len;
        }
        return null;
    }

    private static void InspectGenericPayload(ReadOnlySpan<byte> payload, DecodedPacket packet, List<InspectionFinding> findings)
    {
        if (payload.Length == 0) return;
        var text = Encoding.Latin1.GetString(payload);
        if (text.Contains("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE", StringComparison.Ordinal))
        {
            findings.Add(new InspectionFinding("Dpi.MalwarePayload", "EICAR malware test string in network payload", ThreatSeverity.Critical,
                $"dest={packet.DestinationAddress}:{packet.DestinationPort}"));
        }
        if (GenericShellPayload.IsMatch(text))
        {
            findings.Add(new InspectionFinding("Dpi.ReverseShell", "Reverse shell / encoded shell payload in traffic", ThreatSeverity.High,
                $"dest={packet.DestinationAddress}:{packet.DestinationPort}"));
        }
    }

    public static bool IsDomainBlocked(string? host, IReadOnlyCollection<string>? blockedDomains)
    {
        if (string.IsNullOrWhiteSpace(host) || blockedDomains is null || blockedDomains.Count == 0) return false;
        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        // Strip port and trailing dot from HTTP Host values.
        var colon = normalized.LastIndexOf(':');
        if (colon > 0 && normalized.IndexOf(']') < colon) normalized = normalized[..colon];
        if (normalized.Length == 0) return false;
        // مسیر سریع: وقتی فهرست یک HashSet<string> است (که اکنون هست) هر دامنه
        // و هر زیردامنه با یک درج O(1) بررسی می‌شود؛ قبلاً یک حلقهٔ خطی روی
        // ده‌ها هزار دامنه به ازای هر بستهٔ TLS/HTTP/DNS بود.
        if (blockedDomains is HashSet<string> set)
            return IsDomainBlockedFast(normalized, set);
        foreach (var raw in blockedDomains)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var blocked = raw.Trim().TrimStart('.').TrimEnd('.').ToLowerInvariant();
            if (blocked.Length == 0) continue;
            if (normalized.Equals(blocked, StringComparison.Ordinal) ||
                normalized.EndsWith("." + blocked, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static bool IsDomainBlockedFast(string normalized, HashSet<string> blocked)
    {
        // net8.0: GetAlternateLookup در دسترس نیست، پس به‌جای ساختن رشتهٔ suffix
        // برای هر برچسب، هش FNV-1a 64 زیردامنه‌ها در یک گذر محاسبه و با هش‌های
        // از پیش محاسبه‌شدهٔ فهرست مقایسه می‌شود؛ برخورد (که نادر است) با
        // Contains رشته‌ای تأیید می‌شود. نتیجه دقیقاً مثل قبل است.
        if (blocked.Contains(normalized)) return true;
        var hashes = GetDomainHashes(blocked);
        var span = normalized.AsSpan();
        var at = span.IndexOf('.');
        while (at >= 0 && at + 1 < span.Length)
        {
            var suffix = span[(at + 1)..];
            if (hashes.Contains(Fnv64(suffix)) && blocked.Contains(suffix.ToString())) return true;
            at = span[(at + 1)..].IndexOf('.') is var next && next >= 0 ? at + 1 + next : -1;
        }
        return false;
    }

    // هش‌های فهرست دامنه‌ها فقط وقتی فهرست عوض شود بازسازی می‌شود (مقایسهٔ تعداد
    // به‌عنوان نشانهٔ ارزانِ تغییر؛ فهرست پس از بارگذاری خوراک ثابت است).
    [ThreadStatic] private static HashSet<string>? _hashedFor;
    [ThreadStatic] private static int _hashedCount;
    [ThreadStatic] private static HashSet<ulong>? _domainHashes;

    private static HashSet<ulong> GetDomainHashes(HashSet<string> blocked)
    {
        if (ReferenceEquals(_hashedFor, blocked) && _hashedCount == blocked.Count && _domainHashes is not null)
            return _domainHashes;
        var set = new HashSet<ulong>(blocked.Count);
        foreach (var d in blocked) set.Add(Fnv64(d.AsSpan()));
        _hashedFor = blocked;
        _hashedCount = blocked.Count;
        _domainHashes = set;
        return set;
    }

    private static ulong Fnv64(ReadOnlySpan<char> value)
    {
        ulong hash = 1469598103934665603UL;
        foreach (var ch in value)
        {
            hash ^= ch;
            hash *= 1099511628211UL;
        }
        return hash;
    }

    private static bool LooksLikeDga(string host)
    {
        // برچسب یکی مانده به آخر بدون Split و بدون LINQ:
        var end = host.LastIndexOf('.');
        if (end <= 0) return false;
        var start = end > 1 ? host.LastIndexOf('.', end - 1) : -1;
        var label = start >= 0 ? host.AsSpan(start + 1, end - start - 1) : host.AsSpan(0, end);
        if (label.Length < 12) return false;
        var entropy = ShannonEntropy(label);
        var vowels = 0;
        foreach (var c in label)
            if (c is 'a' or 'e' or 'i' or 'o' or 'u' or 'A' or 'E' or 'I' or 'O' or 'U') vowels++;
        return entropy >= 3.7 && (double)vowels / label.Length < 0.2;
    }

    private static double ShannonEntropy(ReadOnlySpan<char> value)
    {
        if (value.Length == 0) return 0;
        Span<int> counts = stackalloc int[128];
        var other = 0;
        foreach (var c in value)
        {
            if (c < 128) counts[c]++;
            else other++;
        }
        double entropy = 0;
        var total = value.Length;
        for (var i = 0; i < 128; i++)
        {
            var count = counts[i];
            if (count == 0) continue;
            var p = (double)count / total;
            entropy -= p * Math.Log2(p);
        }
        if (other > 0)
        {
            var p = (double)other / total;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static double ShannonEntropyString(string value)
    {
        if (value.Length == 0) return 0;
        // ASCII (نام DNS/برچسب): جدول ۱۲۸تایی روی stack به‌جای Dictionary<char,int>
        // که برای هر نام یک درج و پیمایش تخصیص‌دار داشت.
        Span<int> counts = stackalloc int[128];
        var other = 0;
        foreach (var c in value)
        {
            if (c < 128) counts[c]++;
            else other++;
        }
        double entropy = 0;
        var total = value.Length;
        for (var i = 0; i < 128; i++)
        {
            var count = counts[i];
            if (count == 0) continue;
            var p = (double)count / total;
            entropy -= p * Math.Log2(p);
        }
        if (other > 0)
        {
            var p = (double)other / total;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static string Short(string? value) => value is null ? string.Empty : value.Length <= 160 ? value : value[..160] + "…";
}
