using System.Buffers.Binary;
using System.Net;

namespace Manticore.Firewall.Packets;

/// <summary>
/// Bounds-checked Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP decoder. Malformed,
/// truncated or checksum-invalid packets are rejected instead of being
/// passed to higher layers, which is the first line of defence against
/// parser-differential evasion.
/// </summary>
public static class PacketParser
{
    public static bool TryParse(ReadOnlySpan<byte> frame, out DecodedPacket? packet, out string error,
        bool linkLayer = true, bool verifyIpv4Checksum = true)
    {
        packet = null;
        error = string.Empty;
        try
        {
            var offset = 0;
            if (linkLayer)
            {
                if (frame.Length < 14)
                {
                    error = "Frame shorter than Ethernet header.";
                    return false;
                }
                var etherType = (frame[12] << 8) | frame[13];
                offset = 14;
                var vlanDepth = 0;
                while (etherType is 0x8100 or 0x88A8)
                {
                    if (++vlanDepth > 2 || frame.Length < offset + 4)
                    {
                        error = "Truncated or deeply nested VLAN tag.";
                        return false;
                    }
                    etherType = (frame[offset + 2] << 8) | frame[offset + 3];
                    offset += 4;
                }
                if (etherType != 0x0800 && etherType != 0x86DD)
                {
                    error = $"Unsupported EtherType 0x{etherType:X4}.";
                    return false;
                }
                var ip = frame[offset..];
                if (etherType == 0x0800) return TryParseIpv4(ip, verifyIpv4Checksum, out packet, out error);
                return TryParseIpv6(ip, out packet, out error);
            }

            if (frame.Length == 0)
            {
                error = "Empty packet.";
                return false;
            }
            var version = frame[0] >> 4;
            if (version == 4) return TryParseIpv4(frame, verifyIpv4Checksum, out packet, out error);
            if (version == 6) return TryParseIpv6(frame, out packet, out error);
            error = $"Unsupported IP version {version}.";
            return false;
        }
        catch (ArgumentOutOfRangeException)
        {
            error = "Packet header exceeded captured length.";
            return false;
        }
    }

    private static bool TryParseIpv4(ReadOnlySpan<byte> data, bool verifyChecksum,
        out DecodedPacket? packet, out string error)
    {
        packet = null;
        error = string.Empty;
        if (data.Length < 20)
        {
            error = "Truncated IPv4 header.";
            return false;
        }
        if ((data[0] >> 4) != 4)
        {
            error = "Invalid IPv4 version nibble.";
            return false;
        }
        var ihl = (data[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > data.Length)
        {
            error = "Invalid IPv4 header length.";
            return false;
        }
        var totalLength = (data[2] << 8) | data[3];
        if (totalLength < ihl || totalLength > data.Length)
        {
            error = "IPv4 total length is inconsistent with captured bytes.";
            return false;
        }
        if (verifyChecksum && !ChecksumValid(data[..ihl]))
        {
            error = "IPv4 header checksum is invalid.";
            return false;
        }
        var frag = (data[6] << 8) | data[7];
        var hasMore = (frag & 0x2000) != 0;
        var offsetBytes = (frag & 0x1FFF) * 8;
        var isFragmented = hasMore || offsetBytes != 0;
        var src = FormatIpv4(data.Slice(12, 4));
        var dst = FormatIpv4(data.Slice(16, 4));
        var protocolNumber = data[9];
        var ipPayload = data[ihl..totalLength];

        if (offsetBytes != 0)
        {
            packet = new DecodedPacket
            {
                IpVersion = 4,
                SourceAddress = src,
                DestinationAddress = dst,
                Protocol = MapProtocol(protocolNumber),
                IpProtocolNumber = protocolNumber,
                Ttl = data[8],
                TotalLength = totalLength,
                IsFragmented = true,
                HasMoreFragments = hasMore,
                FragmentOffset = offsetBytes,
                IsNonInitialFragment = true,
                Payload = ipPayload.ToArray()
            };
            return true;
        }

        if (!TryParseTransport(ipPayload, protocolNumber, src, dst, data[8], totalLength,
                isFragmented, hasMore, offsetBytes, false, out packet, out error))
            return false;
        return true;
    }

    private static bool TryParseIpv6(ReadOnlySpan<byte> data, out DecodedPacket? packet, out string error)
    {
        packet = null;
        error = string.Empty;
        if (data.Length < 40)
        {
            error = "Truncated IPv6 header.";
            return false;
        }
        if ((data[0] >> 4) != 6)
        {
            error = "Invalid IPv6 version nibble.";
            return false;
        }
        var payloadLength = (data[4] << 8) | data[5];
        if (payloadLength == 0)
        {
            error = "IPv6 jumbograms are not supported by the inspector.";
            return false;
        }
        if (40 + payloadLength > data.Length)
        {
            error = "IPv6 payload length is inconsistent with captured bytes.";
            return false;
        }
        var src = FormatIpv6(data.Slice(8, 16));
        var dst = FormatIpv6(data.Slice(24, 16));
        var next = data[6];
        var ttl = data[7];
        var cursor = 40;
        var end = 40 + payloadLength;
        var isFragmented = false;
        var more = false;
        var fragOffset = 0;
        var nonInitial = false;

        for (var depth = 0; depth < 8; depth++)
        {
            if (next is 0 or 43 or 60)
            {
                if (cursor + 2 > end)
                {
                    error = "Truncated IPv6 extension header.";
                    return false;
                }
                var extLen = (data[cursor + 1] + 1) * 8;
                if (cursor + extLen > end)
                {
                    error = "IPv6 extension header length exceeds payload.";
                    return false;
                }
                next = data[cursor];
                cursor += extLen;
            }
            else if (next == 44)
            {
                if (cursor + 8 > end)
                {
                    error = "Truncated IPv6 fragment header.";
                    return false;
                }
                var fragField = (data[cursor + 2] << 8) | data[cursor + 3];
                more = (fragField & 0x0001) != 0;
                fragOffset = fragField & 0xFFF8;
                isFragmented = more || fragOffset != 0;
                nonInitial = fragOffset != 0;
                next = data[cursor];
                cursor += 8;
            }
            else if (next == 51)
            {
                if (cursor + 2 > end)
                {
                    error = "Truncated IPv6 AH header.";
                    return false;
                }
                var extLen = (data[cursor + 1] + 2) * 4;
                if (cursor + extLen > end)
                {
                    error = "IPv6 AH header length exceeds payload.";
                    return false;
                }
                next = data[cursor];
                cursor += extLen;
            }
            else
            {
                break;
            }
        }

        if (next == 50)
        {
            packet = new DecodedPacket
            {
                IpVersion = 6,
                SourceAddress = src,
                DestinationAddress = dst,
                Protocol = PacketProtocol.Other,
                IpProtocolNumber = 50,
                Ttl = ttl,
                TotalLength = 40 + payloadLength,
                IsFragmented = isFragmented,
                HasMoreFragments = more,
                FragmentOffset = fragOffset,
                IsNonInitialFragment = nonInitial,
                Payload = data[cursor..end].ToArray()
            };
            return true;
        }

        if (nonInitial)
        {
            packet = new DecodedPacket
            {
                IpVersion = 6,
                SourceAddress = src,
                DestinationAddress = dst,
                Protocol = MapProtocol(next),
                IpProtocolNumber = next,
                Ttl = ttl,
                TotalLength = 40 + payloadLength,
                IsFragmented = true,
                HasMoreFragments = more,
                FragmentOffset = fragOffset,
                IsNonInitialFragment = true,
                Payload = data[cursor..end].ToArray()
            };
            return true;
        }

        return TryParseTransport(data[cursor..end], next, src, dst, ttl, 40 + payloadLength,
            isFragmented, more, fragOffset, true, out packet, out error);
    }

    private static bool TryParseTransport(ReadOnlySpan<byte> payload, byte protocolNumber,
        string src, string dst, byte ttl, int totalLength, bool isFragmented, bool more,
        int fragOffset, bool ipv6, out DecodedPacket? packet, out string error)
    {
        packet = null;
        error = string.Empty;
        var protocol = MapProtocol(protocolNumber);
        if (protocol == PacketProtocol.Tcp)
        {
            if (payload.Length < 20)
            {
                error = "Truncated TCP header.";
                return false;
            }
            var dataOffset = (payload[12] >> 4) * 4;
            if (dataOffset < 20 || dataOffset > payload.Length)
            {
                error = "Invalid TCP data offset.";
                return false;
            }
            var flags = (TcpFlags)payload[13];
            if (flags == TcpFlags.None)
            {
                error = "TCP packet has no flags set.";
                return false;
            }
            packet = new DecodedPacket
            {
                IpVersion = ipv6 ? 6 : 4,
                SourceAddress = src,
                DestinationAddress = dst,
                Protocol = PacketProtocol.Tcp,
                IpProtocolNumber = protocolNumber,
                Ttl = ttl,
                TotalLength = totalLength,
                SourcePort = (payload[0] << 8) | payload[1],
                DestinationPort = (payload[2] << 8) | payload[3],
                SequenceNumber = (uint)((payload[4] << 24) | (payload[5] << 16) | (payload[6] << 8) | payload[7]),
                AcknowledgmentNumber = (uint)((payload[8] << 24) | (payload[9] << 16) | (payload[10] << 8) | payload[11]),
                TcpFlags = flags,
                WindowSize = (ushort)((payload[14] << 8) | payload[15]),
                IsFragmented = isFragmented,
                HasMoreFragments = more,
                FragmentOffset = fragOffset,
                Payload = payload[dataOffset..].ToArray()
            };
            return true;
        }
        if (protocol == PacketProtocol.Udp)
        {
            if (payload.Length < 8)
            {
                error = "Truncated UDP header.";
                return false;
            }
            var udpLength = (payload[4] << 8) | payload[5];
            if (udpLength < 8 || udpLength > payload.Length)
            {
                error = "Invalid UDP length.";
                return false;
            }
            packet = new DecodedPacket
            {
                IpVersion = ipv6 ? 6 : 4,
                SourceAddress = src,
                DestinationAddress = dst,
                Protocol = PacketProtocol.Udp,
                IpProtocolNumber = protocolNumber,
                Ttl = ttl,
                TotalLength = totalLength,
                SourcePort = (payload[0] << 8) | payload[1],
                DestinationPort = (payload[2] << 8) | payload[3],
                IsFragmented = isFragmented,
                HasMoreFragments = more,
                FragmentOffset = fragOffset,
                Payload = payload.Slice(8, udpLength - 8).ToArray()
            };
            return true;
        }
        if (protocol is PacketProtocol.Icmp or PacketProtocol.IcmpV6)
        {
            if (payload.Length < 4)
            {
                error = "Truncated ICMP header.";
                return false;
            }
            packet = new DecodedPacket
            {
                IpVersion = ipv6 ? 6 : 4,
                SourceAddress = src,
                DestinationAddress = dst,
                Protocol = protocol,
                IpProtocolNumber = protocolNumber,
                Ttl = ttl,
                TotalLength = totalLength,
                IcmpType = payload[0],
                IcmpCode = payload[1],
                IsFragmented = isFragmented,
                HasMoreFragments = more,
                FragmentOffset = fragOffset,
                Payload = payload[4..].ToArray()
            };
            return true;
        }

        packet = new DecodedPacket
        {
            IpVersion = ipv6 ? 6 : 4,
            SourceAddress = src,
            DestinationAddress = dst,
            Protocol = PacketProtocol.Other,
            IpProtocolNumber = protocolNumber,
            Ttl = ttl,
            TotalLength = totalLength,
            IsFragmented = isFragmented,
            HasMoreFragments = more,
            FragmentOffset = fragOffset,
            Payload = payload.ToArray()
        };
        return true;
    }

    /// <summary>
    /// تبدیل چهار بایت IPv4 به رشتهٔ dotted-quad بدون ساخت IPAddress و بدون
    /// تخصیص میانی (IPAddress.ToString هم شیء و هم بافر می‌سازد). این متد در
    /// مسیر هر بستهٔ IPv4 دو بار صدا زده می‌شود.
    /// </summary>
    private static string FormatIpv4(ReadOnlySpan<byte> bytes)
    {
        // حداکثر ۱۵ کاراکتر («255.255.255.255»)
        Span<char> buffer = stackalloc char[15];
        var length = 0;
        for (var i = 0; i < 4; i++)
        {
            if (i > 0) buffer[length++] = '.';
            var value = bytes[i];
            if (value >= 100)
            {
                buffer[length++] = (char)('0' + value / 100);
                buffer[length++] = (char)('0' + value / 10 % 10);
                buffer[length++] = (char)('0' + value % 10);
            }
            else if (value >= 10)
            {
                buffer[length++] = (char)('0' + value / 10);
                buffer[length++] = (char)('0' + value % 10);
            }
            else
            {
                buffer[length++] = (char)('0' + value);
            }
        }
        return new string(buffer[..length]);
    }

    /// <summary>IPv6 با فرم استاندارد IPAddress (استفادهٔ کم‌تر، ولی بدون بازسازی شیء در مسیر داغ).</summary>
    private static string FormatIpv6(ReadOnlySpan<byte> bytes) => new IPAddress(bytes).ToString();

    private static PacketProtocol MapProtocol(byte number) => number switch
    {
        1 => PacketProtocol.Icmp,
        6 => PacketProtocol.Tcp,
        17 => PacketProtocol.Udp,
        58 => PacketProtocol.IcmpV6,
        _ => PacketProtocol.Other
    };

    private static bool ChecksumValid(ReadOnlySpan<byte> header)
    {
        uint sum = 0;
        var i = 0;
        for (; i + 1 < header.Length; i += 2)
            sum += (uint)((header[i] << 8) | header[i + 1]);
        if (i < header.Length) sum += (uint)(header[i] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)sum == 0xFFFF;
    }
}
