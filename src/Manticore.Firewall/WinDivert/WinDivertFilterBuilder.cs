using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Manticore.Firewall.WinDivert;

/// <summary>
/// Builds and validates WinDivert filter expressions. WinDivert filters are
/// evaluated in kernel mode, so user input is validated strictly (only parsed
/// IP addresses and numeric ports are accepted; free-form text is rejected).
/// </summary>
public static class WinDivertFilterBuilder
{
    public static string BuildBlockAddress(IPAddress address, bool outbound = true)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new NotSupportedException("WinDivert address filters currently support IPv4 only.");
        var direction = outbound ? "outbound" : "inbound";
        var field = outbound ? "ip.DstAddr" : "ip.SrcAddr";
        return $"{direction} and ip and {field} == {address}";
    }

    public static string BuildBlockAddress(string address, bool outbound = true)
    {
        if (!IPAddress.TryParse(address, out var parsed))
            throw new ArgumentException($"Invalid IPv4 address: {address}", nameof(address));
        return BuildBlockAddress(parsed, outbound);
    }

    public static string BuildBlockPort(ushort port, bool outbound = true, bool tcp = true)
    {
        if (port == 0) throw new ArgumentOutOfRangeException(nameof(port), "Port must be between 1 and 65535.");
        var direction = outbound ? "outbound" : "inbound";
        var proto = tcp ? "tcp" : "udp";
        var field = outbound ? $"{proto}.DstPort" : $"{proto}.SrcPort";
        return $"{direction} and ip and {proto} and {field} == {port.ToString(CultureInfo.InvariantCulture)}";
    }

    public static string BuildTlsInspectFilter(ushort tlsPort = 443, bool outbound = true)
    {
        if (tlsPort == 0) throw new ArgumentOutOfRangeException(nameof(tlsPort), "Port must be between 1 and 65535.");
        var direction = outbound ? "outbound" : "inbound";
        var field = outbound ? "tcp.DstPort" : "tcp.SrcPort";
        return $"{direction} and ip and tcp and ({field} == {tlsPort.ToString(CultureInfo.InvariantCulture)} or {field} == 80)";
    }

    public static string BuildBlockSet(IEnumerable<IPAddress> addresses, bool outbound = true)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        var clauses = addresses.Distinct().Select(a => BuildBlockAddress(a, outbound)).ToList();
        if (clauses.Count == 0) throw new ArgumentException("At least one address is required.", nameof(addresses));
        return "(" + string.Join(") or (", clauses) + ")";
    }

    public static bool TryValidate(string? filter, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(filter))
        {
            error = "WinDivert filter is empty.";
            return false;
        }
        if (filter.Length > 2048)
        {
            error = "WinDivert filter is too long.";
            return false;
        }
        foreach (var ch in filter)
        {
            var ok = char.IsLetterOrDigit(ch) || ch is ' ' or '.' or '_' or '=' or '!' or '<' or '>' or '&' or '|' or '(' or ')' or ':' or '-';
            if (!ok)
            {
                error = $"WinDivert filter contains an invalid character: '{ch}'.";
                return false;
            }
        }
        return true;
    }
}
