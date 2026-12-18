using System.Globalization;
using System.Net;

namespace Manticore.Firewall.Wfp;

public enum WfpRuleKind
{
    RemoteAddress,
    RemotePort,
    Application
}

public sealed record WfpRule(
    string Name,
    WfpRuleKind Kind,
    string Value,
    bool Block,
    bool Outbound,
    int Weight = 8);

public static class WfpRuleBuilder
{
    public static readonly Guid SublayerKey = new("3a7f0d9c-6c1e-4f39-9e58-0f4f9a2d7b61");

    public static readonly Guid LayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid LayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid LayerAleAuthRecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid LayerAleAuthRecvAcceptV6 = new("a9027a6b-5d75-4ee1-af30-1a4c5e5cbd1f");

    public static readonly Guid ConditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid ConditionIpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid ConditionAleAppId = new("d78e1e87-8644-4ea5-9437-1d44f3be1f29");

    public static Guid LayerForKey(bool outbound, IPAddress address)
    {
        var v6 = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        return outbound
            ? (v6 ? LayerAleAuthConnectV6 : LayerAleAuthConnectV4)
            : (v6 ? LayerAleAuthRecvAcceptV6 : LayerAleAuthRecvAcceptV4);
    }

    public static WfpRule BlockRemoteAddress(string addressOrCidr, bool outbound = true)
    {
        var normalized = NormalizeAddressOrCidr(addressOrCidr);
        return new WfpRule($"Manticore Block {normalized}", WfpRuleKind.RemoteAddress, normalized, true, outbound, 8);
    }

    public static WfpRule BlockRemotePort(ushort port, bool outbound = true)
    {
        if (port == 0) throw new ArgumentOutOfRangeException(nameof(port), "Port must be between 1 and 65535.");
        return new WfpRule($"Manticore Block Port {port}", WfpRuleKind.RemotePort, port.ToString(CultureInfo.InvariantCulture), true, outbound, 8);
    }

    public static WfpRule BlockApplication(string applicationPath, bool outbound = true)
    {
        if (string.IsNullOrWhiteSpace(applicationPath))
            throw new ArgumentException("Application path is required.", nameof(applicationPath));
        var trimmed = applicationPath.Trim();
        if (trimmed.IndexOfAny(new[] { '\r', '\n', '\0' }) >= 0)
            throw new ArgumentException("Application path contains invalid characters.", nameof(applicationPath));
        return new WfpRule($"Manticore Block App {Path.GetFileName(trimmed)}", WfpRuleKind.Application, trimmed, true, outbound, 8);
    }

    public static string NormalizeAddressOrCidr(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("Address or CIDR is required.", nameof(value));
        var text = value.Trim();
        var slash = text.IndexOf('/');
        var addressPart = slash >= 0 ? text[..slash] : text;
        if (!IPAddress.TryParse(addressPart, out var address))
            throw new ArgumentException($"Invalid IP address: {value}", nameof(value));

        if (slash < 0) return address.ToString();

        if (!int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix))
            throw new ArgumentException($"Invalid CIDR prefix: {value}", nameof(value));
        var max = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        if (prefix < 0 || prefix > max)
            throw new ArgumentOutOfRangeException(nameof(value), $"CIDR prefix must be between 0 and {max}.");

        var bytes = address.GetAddressBytes();
        var fullBytes = prefix / 8;
        var remainder = prefix % 8;
        for (var i = 0; i < bytes.Length; i++)
        {
            if (i < fullBytes) continue;
            if (i == fullBytes && remainder > 0)
            {
                var mask = (byte)(0xFF << (8 - remainder));
                bytes[i] &= mask;
            }
            else
            {
                bytes[i] = 0;
            }
        }
        return new IPAddress(bytes) + "/" + prefix.ToString(CultureInfo.InvariantCulture);
    }

    public static IPAddress? ParseBaseAddress(string addressOrCidr)
    {
        var normalized = NormalizeAddressOrCidr(addressOrCidr);
        var slash = normalized.IndexOf('/');
        var addressPart = slash >= 0 ? normalized[..slash] : normalized;
        return IPAddress.TryParse(addressPart, out var address) ? address : null;
    }
}
