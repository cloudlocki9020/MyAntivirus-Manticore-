using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Manticore.Firewall.Tls;

public sealed record TlsClientHelloInfo(
    string? Sni,
    string Ja3,
    string Ja3Hash,
    ushort ClientVersion,
    IReadOnlyList<ushort> CipherSuites,
    IReadOnlyList<ushort> Extensions,
    IReadOnlyList<ushort> SupportedVersions,
    IReadOnlyList<string> AlpnProtocols);

/// <summary>
/// Parses a TLS ClientHello record and computes its JA3 TLS fingerprint.
/// Bounds-checked so malformed or truncated records fail closed with an error.
/// </summary>
public static class TlsClientHelloParser
{
    private const byte HandshakeTypeClientHello = 1;
    private const byte RecordTypeHandshake = 22;
    private const int MaxRecordLength = 18432;

    public static bool TryParse(ReadOnlySpan<byte> record, out TlsClientHelloInfo? info, out string error)
    {
        info = null;
        error = string.Empty;
        if (record.Length < 5 || record[0] != RecordTypeHandshake)
        {
            error = "Not a TLS handshake record.";
            return false;
        }
        var recordLength = (record[3] << 8) | record[4];
        if (recordLength == 0 || recordLength > MaxRecordLength || record.Length < 5 + recordLength)
        {
            error = "TLS record is truncated or exceeds the maximum length.";
            return false;
        }
        var handshake = record.Slice(5, recordLength);
        if (handshake.Length < 4 || handshake[0] != HandshakeTypeClientHello)
        {
            error = "TLS handshake message is not a ClientHello.";
            return false;
        }
        var helloLength = (handshake[1] << 16) | (handshake[2] << 8) | handshake[3];
        if (helloLength < 38 || handshake.Length < 4 + helloLength)
        {
            error = "TLS ClientHello is truncated.";
            return false;
        }
        try
        {
            var body = handshake.Slice(4, helloLength);
            var offset = 0;
            var clientVersion = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset, 2));
            offset += 2 + 32; // version + random

            if (body.Length < offset + 1) { error = "Missing session id."; return false; }
            var sessionIdLength = body[offset];
            offset += 1 + sessionIdLength;
            if (offset + 2 > body.Length) { error = "Missing cipher suites."; return false; }

            var cipherLength = (body[offset] << 8) | body[offset + 1];
            offset += 2;
            if (cipherLength == 0 || cipherLength % 2 != 0 || offset + cipherLength > body.Length)
            {
                error = "Invalid cipher suite list.";
                return false;
            }
            var ciphers = new List<ushort>(cipherLength / 2);
            for (var i = 0; i < cipherLength; i += 2)
                ciphers.Add((ushort)((body[offset + i] << 8) | body[offset + i + 1]));
            offset += cipherLength;

            if (offset + 1 > body.Length) { error = "Missing compression methods."; return false; }
            var compressionLength = body[offset];
            offset += 1 + compressionLength;
            if (offset > body.Length) { error = "Compression methods are truncated."; return false; }

            var extensions = new List<ushort>();
            var groups = new List<ushort>();
            var pointFormats = new List<byte>();
            var supportedVersions = new List<ushort>();
            var alpn = new List<string>();
            string? sni = null;

            if (offset < body.Length)
            {
                if (offset + 2 > body.Length) { error = "Missing extensions length."; return false; }
                var extensionsLength = (body[offset] << 8) | body[offset + 1];
                offset += 2;
                var extensionsEnd = offset + extensionsLength;
                if (extensionsEnd > body.Length)
                {
                    error = "Extension block is truncated.";
                    return false;
                }
                while (offset + 4 <= extensionsEnd)
                {
                    var extensionType = (ushort)((body[offset] << 8) | body[offset + 1]);
                    var extensionLength = (body[offset + 2] << 8) | body[offset + 3];
                    offset += 4;
                    if (offset + extensionLength > extensionsEnd)
                    {
                        error = "Extension payload is truncated.";
                        return false;
                    }
                    var data = body.Slice(offset, extensionLength);
                    offset += extensionLength;
                    extensions.Add(extensionType);

                    switch (extensionType)
                    {
                        case 0x0000: // server_name
                            TryParseSni(data, out sni);
                            break;
                        case 0x000a: // supported_groups
                            ParseUInt16List(data, 2, groups);
                            break;
                        case 0x000b: // ec_point_formats
                            if (data.Length >= 1 && data.Length >= 1 + data[0])
                                for (var i = 0; i < data[0]; i++) pointFormats.Add(data[1 + i]);
                            break;
                        case 0x0010: // ALPN
                            ParseAlpn(data, alpn);
                            break;
                        case 0x002b: // supported_versions
                            ParseUInt16List(data, 1, supportedVersions);
                            break;
                    }
                }
            }

            // حذف GREASE با حلقه: قبلاً سه Where().ToList() و بعد چهار Select().Join() و
            // یک آرایهٔ پنج‌عضوی برای string.Join ساخته می‌شد.
            var cleanCiphers = FilterGrease(ciphers);
            var cleanExtensions = FilterGrease(extensions);
            var cleanGroups = FilterGrease(groups);
            var ja3 = BuildJa3(clientVersion, cleanCiphers, cleanExtensions, cleanGroups, pointFormats);
            var hash = Convert.ToHexString(SHA1.HashData(Encoding.ASCII.GetBytes(ja3))).ToLowerInvariant();

            info = new TlsClientHelloInfo(sni, ja3, hash, clientVersion, cleanCiphers, cleanExtensions, supportedVersions, alpn);
            return true;
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            error = "Malformed TLS ClientHello: " + ex.Message;
            return false;
        }
    }

    private static bool TryParseSni(ReadOnlySpan<byte> data, out string? sni)
    {
        sni = null;
        if (data.Length < 5) return false;
        var listLength = BinaryPrimitives.ReadUInt16BigEndian(data);
        if (listLength + 2 > data.Length) return false;
        var offset = 2;
        while (offset + 3 <= listLength + 2)
        {
            var nameType = data[offset];
            var nameLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 1, 2));
            offset += 3;
            if (offset + nameLength > data.Length) return false;
            if (nameType == 0)
            {
                var name = Encoding.ASCII.GetString(data.Slice(offset, nameLength)).Trim();
                sni = name.ToLowerInvariant();
                return sni.Length > 0;
            }
            offset += nameLength;
        }
        return false;
    }

    private static void ParseUInt16List(ReadOnlySpan<byte> data, int lengthFieldSize, List<ushort> output)
    {
        if (data.Length < lengthFieldSize) return;
        int length = lengthFieldSize == 1 ? data[0] : BinaryPrimitives.ReadUInt16BigEndian(data);
        var offset = lengthFieldSize;
        if (offset + length > data.Length) return;
        var end = offset + length;
        while (offset + 2 <= end)
        {
            output.Add((ushort)((data[offset] << 8) | data[offset + 1]));
            offset += 2;
        }
    }

    private static void ParseAlpn(ReadOnlySpan<byte> data, List<string> output)
    {
        if (data.Length < 2) return;
        var listLength = BinaryPrimitives.ReadUInt16BigEndian(data);
        var offset = 2;
        var end = Math.Min(data.Length, 2 + listLength);
        while (offset < end)
        {
            var length = data[offset];
            offset++;
            if (offset + length > end) break;
            output.Add(Encoding.ASCII.GetString(data.Slice(offset, length)));
            offset += length;
        }
    }

    private static List<ushort> FilterGrease(List<ushort> values)
    {
        var result = new List<ushort>(values.Count);
        foreach (var value in values)
            if (!IsGrease(value)) result.Add(value);
        return result;
    }

    private static string BuildJa3(ushort clientVersion, List<ushort> ciphers, List<ushort> extensions,
        List<ushort> groups, List<byte> pointFormats)
    {
        var sb = new StringBuilder(96);
        sb.Append(clientVersion.ToString(CultureInfo.InvariantCulture));
        sb.Append(',');
        AppendUInt16List(sb, ciphers);
        sb.Append(',');
        AppendUInt16List(sb, extensions);
        sb.Append(',');
        AppendUInt16List(sb, groups);
        sb.Append(',');
        for (var i = 0; i < pointFormats.Count; i++)
        {
            if (i > 0) sb.Append('-');
            sb.Append(pointFormats[i].ToString(CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    private static void AppendUInt16List(StringBuilder sb, List<ushort> values)
    {
        for (var i = 0; i < values.Count; i++)
        {
            if (i > 0) sb.Append('-');
            sb.Append(values[i].ToString(CultureInfo.InvariantCulture));
        }
    }

    public static bool IsGrease(ushort value) => (value & 0x0f0f) == 0x0a0a;
}
