namespace Manticore.Firewall.Packets;

public enum PacketProtocol
{
    Icmp = 1,
    Tcp = 6,
    Udp = 17,
    IcmpV6 = 58,
    Other = 255
}

public enum PacketDirection
{
    Inbound,
    Outbound
}

[Flags]
public enum TcpFlags : byte
{
    None = 0,
    Fin = 0x01,
    Syn = 0x02,
    Rst = 0x04,
    Psh = 0x08,
    Ack = 0x10,
    Urg = 0x20,
    Ece = 0x40,
    Cwr = 0x80
}

public sealed record DecodedPacket
{
    public int IpVersion { get; init; }
    public string SourceAddress { get; init; } = string.Empty;
    public string DestinationAddress { get; init; } = string.Empty;
    public PacketProtocol Protocol { get; init; }
    public byte IpProtocolNumber { get; init; }
    public byte Ttl { get; init; }
    public int TotalLength { get; init; }
    public int SourcePort { get; init; }
    public int DestinationPort { get; init; }
    public bool IsFragmented { get; init; }
    public bool HasMoreFragments { get; init; }
    public int FragmentOffset { get; init; }
    public bool IsNonInitialFragment { get; init; }
    public TcpFlags TcpFlags { get; init; }
    public uint SequenceNumber { get; init; }
    public uint AcknowledgmentNumber { get; init; }
    public ushort WindowSize { get; init; }
    public byte IcmpType { get; init; }
    public byte IcmpCode { get; init; }
    public byte[] Payload { get; init; } = Array.Empty<byte>();
    public bool IsSyn => TcpFlags.HasFlag(TcpFlags.Syn) && !TcpFlags.HasFlag(TcpFlags.Ack);
    public bool IsSynAck => TcpFlags.HasFlag(TcpFlags.Syn) && TcpFlags.HasFlag(TcpFlags.Ack);
    public bool IsAck => TcpFlags.HasFlag(TcpFlags.Ack);
    public bool IsFin => TcpFlags.HasFlag(TcpFlags.Fin);
    public bool IsRst => TcpFlags.HasFlag(TcpFlags.Rst);
}
