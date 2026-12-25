using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Manticore.Core.Models;
using Manticore.Firewall.Packets;

namespace Manticore.Firewall;

public enum FilterVerdict { Allow, Block }
public enum ConnectionState { None, New, Established, Related, Invalid, Closed }

public sealed record FirewallRule(
    string Name,
    PacketDirection Direction,
    FilterVerdict Action,
    PacketProtocol? Protocol = null,
    string? RemoteCidr = null,
    int? RemotePort = null,
    int? LocalPort = null);

public sealed record FilterDecision(
    FilterVerdict Verdict,
    string Reason,
    ConnectionState State,
    FirewallRule? MatchedRule,
    IReadOnlyList<InspectionFinding> Findings)
{
    public bool IsAllowed => Verdict == FilterVerdict.Allow;
    public bool IsBlocked => Verdict == FilterVerdict.Block;
}

public sealed class FirewallPolicy
{
    private static readonly Regex DomainPattern = new(
        @"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private readonly List<Cidr> _blockedAddresses = new();
    // قبلاً List<string> بود و AddBlockedDomains هر بار یک HashSet از کل فهرست
    // می‌ساخت (۵۰ هزار رشته) و Contains خطی بود؛ اکنون یک HashSet است.
    private readonly HashSet<string> _blockedDomains = new(StringComparer.Ordinal);
    private readonly List<FirewallRule> _rules = new();

    public FilterVerdict DefaultInboundAction { get; set; } = FilterVerdict.Block;
    public FilterVerdict DefaultOutboundAction { get; set; } = FilterVerdict.Allow;
    public bool BlockFragmentedPackets { get; set; } = true;
    public bool EnableDeepInspection { get; set; } = true;
    public bool BlockMaliciousPayloads { get; set; } = true;
    public bool RequireTrackedTcpState { get; set; } = true;
    public bool AutoBlockMaliciousAddresses { get; set; } = true;
    public int MaxSynPerSecondPerSource { get; set; } = 50;
    public int MaxUniquePortsPerSource { get; set; } = 15;
    public int MaxIcmpPerSecondPerSource { get; set; } = 20;
    public int MaxConnectionsPerSource { get; set; } = 200;
    public int MaxTotalConnections { get; set; } = 4096;
    public TimeSpan ConnectionIdleTimeout { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan AutoBlockDuration { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan MaliciousAutoBlockDuration { get; set; } = TimeSpan.FromMinutes(5);

    public IReadOnlyList<string> BlockedAddresses => _blockedAddresses.Select(c => c.ToString()).ToList();
    public IReadOnlyList<string> BlockedDomains => _blockedDomains.ToList();
    public int BlockedDomainCount => _blockedDomains.Count;
    // بدون کپی: همان مجموعه‌ای که برای جست‌وجوی O(1) استفاده می‌شود.
    public IReadOnlyCollection<string> BlockedDomainSet => _blockedDomains;
    public IReadOnlyList<FirewallRule> Rules => _rules.ToList();

    /// <summary>
    /// افزودن دسته‌ای دامنه‌های مسدود (مثلاً از خوراک‌های تهدید) با سقف و
    /// اعتبارسنجی؛ دامنه‌های نامعتبر نادیده گرفته می‌شوند و تعداد افزوده‌شده
    /// برگردانده می‌شود.
    /// </summary>
    public int AddBlockedDomains(IEnumerable<string>? domains, int max = 50_000)
    {
        if (domains is null || max <= 0) return 0;
        var added = 0;
        foreach (var raw in domains)
        {
            if (added >= max) break;
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var normalized = raw.Trim().TrimStart('.').TrimEnd('.').ToLowerInvariant();
            if (normalized.Length is 0 or > 253 || !DomainPattern.IsMatch(normalized)) continue;
            if (!_blockedDomains.Add(normalized)) continue;
            added++;
        }
        return added;
    }

    public FirewallPolicy AddBlockedAddress(string cidr)
    {
        if (!Cidr.TryParse(cidr, out var parsed, out var error) || parsed is null)
            throw new ArgumentException($"Invalid IP/CIDR '{cidr}': {error}", nameof(cidr));
        if (!_blockedAddresses.Contains(parsed)) _blockedAddresses.Add(parsed);
        return this;
    }

    public FirewallPolicy AddBlockedDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            throw new ArgumentException("Blocked domain cannot be empty.", nameof(domain));
        var normalized = domain.Trim().TrimStart('.').TrimEnd('.').ToLowerInvariant();
        if (normalized.Length > 253 || !DomainPattern.IsMatch(normalized))
            throw new ArgumentException($"Invalid blocked domain '{domain}'.", nameof(domain));
        _blockedDomains.Add(normalized);
        return this;
    }

    public FirewallPolicy AddRule(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (string.IsNullOrWhiteSpace(rule.Name))
            throw new ArgumentException("Rule name is required.", nameof(rule));
        if (rule.RemotePort is < 0 or > 65535 || rule.LocalPort is < 0 or > 65535)
            throw new ArgumentException("Rule port must be between 0 and 65535.", nameof(rule));
        if (rule.RemoteCidr is not null && !Cidr.TryParse(rule.RemoteCidr, out _, out var error))
            throw new ArgumentException($"Invalid rule remote CIDR '{rule.RemoteCidr}': {error}", nameof(rule));
        _rules.Add(rule);
        return this;
    }

    internal bool IsAddressBlocked(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        // بدون LINQ: این متد برای هر بسته دو بار (مبدأ و مقصد) صدا زده می‌شود.
        var list = _blockedAddresses;
        for (var i = 0; i < list.Count; i++)
            if (list[i].Contains(address)) return true;
        return false;
    }

    internal IReadOnlyCollection<string> BlockedDomainsInternal => _blockedDomains;
    internal IReadOnlyList<FirewallRule> RulesInternal => _rules;
}

internal sealed class Cidr
{
    public byte[] Bytes { get; }
    public int Prefix { get; }
    public AddressFamily Family { get; }
    public string Original { get; }

    private Cidr(byte[] bytes, int prefix, AddressFamily family, string original)
    {
        Bytes = bytes;
        Prefix = prefix;
        Family = family;
        Original = original;
    }

    public static bool TryParse(string? input, out Cidr? cidr, out string error)
    {
        cidr = null;
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(input))
        {
            error = "empty value";
            return false;
        }
        var text = input.Trim();
        var slash = text.IndexOf('/');
        var addressPart = slash >= 0 ? text[..slash] : text;
        var prefixPart = slash >= 0 ? text[(slash + 1)..] : null;
        if (addressPart.Contains('%') || !IPAddress.TryParse(addressPart, out var address))
        {
            error = "not a valid IP address";
            return false;
        }
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var maxPrefix = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = maxPrefix;
        if (prefixPart is not null && (!int.TryParse(prefixPart, out prefix) || prefix < 0 || prefix > maxPrefix))
        {
            error = "prefix length out of range";
            return false;
        }
        var bytes = address.GetAddressBytes();
        if (prefix % 8 != 0)
        {
            var mask = (byte)(0xFF << (8 - prefix % 8));
            bytes[prefix / 8] &= mask;
        }
        for (var i = (prefix + 7) / 8; i < bytes.Length; i++) bytes[i] = 0;
        var normalizedAddress = new IPAddress(bytes);
        var canonical = prefix == maxPrefix ? normalizedAddress.ToString() : $"{normalizedAddress}/{prefix}";
        cidr = new Cidr(bytes, prefix, address.AddressFamily, canonical);
        return true;
    }

    public bool Contains(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily != Family) return false;
        var bytes = address.GetAddressBytes();
        var full = Prefix / 8;
        for (var i = 0; i < full; i++)
            if (bytes[i] != Bytes[i]) return false;
        var rem = Prefix % 8;
        if (rem != 0)
        {
            var mask = (byte)(0xFF << (8 - rem));
            if ((bytes[full] & mask) != (Bytes[full] & mask)) return false;
        }
        return true;
    }

    public override string ToString() => Original;
    public override bool Equals(object? obj) => obj is Cidr other && ToString() == other.ToString();
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Original);
}

/// <summary>
/// Stateful packet filter with TCP handshake validation, connection tracking,
/// SYN-flood and port-scan rate limiting, CIDR/domain blocklists, IP auto-block
/// and deep inspection of allowed payloads. Policies are deny-by-default
/// inbound, allow-by-default outbound (optionally strict outbound deny) and
/// fragmented packets are rejected because they cannot be fully inspected
/// without a defragmenting reassembler.
/// </summary>
public sealed class StatefulPacketFilter
{
    private sealed class ConnectionEntry
    {
        public ConnectionState State;
        public PacketDirection InitiatedFrom;
        public DateTimeOffset LastSeen;
        public string SourceAddress = string.Empty;
        public bool Counted;
    }

    private readonly object _gate = new();
    private readonly Dictionary<ConnectionKeyValue, ConnectionEntry> _connections = new();
    private readonly Dictionary<string, DateTimeOffset> _autoBlocked = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<DateTimeOffset>> _synTimes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (DateTimeOffset WindowStart, HashSet<int> Ports)> _sourcePorts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<DateTimeOffset>> _icmpTimes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _connectionsPerSource = new(StringComparer.Ordinal);

    public FirewallPolicy Policy { get; }

    public StatefulPacketFilter(FirewallPolicy? policy = null)
    {
        Policy = policy ?? new FirewallPolicy();
    }

    public int ActiveConnectionCount
    {
        get { lock (_gate) return _connections.Count; }
    }

    public IReadOnlyCollection<string> AutoBlockedAddresses
    {
        get { lock (_gate) return _autoBlocked.Keys.ToList(); }
    }

    public FilterDecision Evaluate(DecodedPacket packet, PacketDirection direction, DateTimeOffset? timestamp = null)
    {
        ArgumentNullException.ThrowIfNull(packet);
        var now = timestamp ?? DateTimeOffset.UtcNow;
        lock (_gate)
        {
            return EvaluateLocked(packet, direction, now);
        }
    }

    public void Reset()
    {
        lock (_gate)
        {
            _connections.Clear();
            _autoBlocked.Clear();
            _synTimes.Clear();
            _sourcePorts.Clear();
            _icmpTimes.Clear();
            _connectionsPerSource.Clear();
        }
    }

    private FilterDecision EvaluateLocked(DecodedPacket packet, PacketDirection direction, DateTimeOffset now)
    {
        Cleanup(now);
        var findings = new List<InspectionFinding>();
        if (!IPAddress.TryParse(packet.SourceAddress, out var sourceIp) ||
            !IPAddress.TryParse(packet.DestinationAddress, out var destIp))
            return Block("Packet.InvalidAddress", ConnectionState.Invalid, null, findings);

        if (Policy.IsAddressBlocked(sourceIp))
        {
            findings.Add(new InspectionFinding("Network.BlockedAddress", "Source address is blocklisted", ThreatSeverity.High,
                $"source={packet.SourceAddress}"));
            return Block("Blocklist.Source", ConnectionState.Invalid, null, findings);
        }
        if (Policy.IsAddressBlocked(destIp))
        {
            findings.Add(new InspectionFinding("Network.BlockedAddress", "Destination address is blocklisted", ThreatSeverity.High,
                $"destination={packet.DestinationAddress}"));
            return Block("Blocklist.Destination", ConnectionState.Invalid, null, findings);
        }
        if (_autoBlocked.TryGetValue(packet.SourceAddress, out var blockedUntil) && blockedUntil > now)
            return Block("AutoBlock.Source", ConnectionState.Invalid, null, findings);
        if (_autoBlocked.TryGetValue(packet.DestinationAddress, out blockedUntil) && blockedUntil > now)
            return Block("AutoBlock.Destination", ConnectionState.Invalid, null, findings);

        if (packet.IsFragmented && Policy.BlockFragmentedPackets)
        {
            findings.Add(new InspectionFinding("Network.FragmentedPacket", "Fragmented packet rejected (inspection evasion)", ThreatSeverity.Medium,
                $"source={packet.SourceAddress} -> dest={packet.DestinationAddress}, offset={packet.FragmentOffset}"));
            return Block("Packet.Fragmented", ConnectionState.Invalid, null, findings);
        }
        if (packet.IsNonInitialFragment)
            return Block("Packet.NonInitialFragment", ConnectionState.Invalid, null, findings);

        var remoteAddress = direction == PacketDirection.Inbound ? packet.SourceAddress : packet.DestinationAddress;
        var remoteIp = direction == PacketDirection.Inbound ? sourceIp : destIp;

        if (packet.Protocol == PacketProtocol.Tcp && packet.IsSyn)
        {
            if (Policy.MaxSynPerSecondPerSource > 0)
            {
                var q = GetQueue(_synTimes, packet.SourceAddress);
                q.Enqueue(now);
                while (q.Count > 0 && now - q.Peek() > OneSecond) q.Dequeue();
                if (q.Count > Policy.MaxSynPerSecondPerSource)
                {
                    AutoBlock(packet.SourceAddress, now, Policy.AutoBlockDuration);
                    findings.Add(new InspectionFinding("Network.SynFlood", "SYN flood threshold exceeded", ThreatSeverity.High,
                        $"source={packet.SourceAddress}, synPerSecond={q.Count}"));
                    return Block("RateLimit.SynFlood", ConnectionState.Invalid, null, findings);
                }
            }
            if (Policy.MaxUniquePortsPerSource > 0)
            {
                if (!_sourcePorts.TryGetValue(packet.SourceAddress, out var portState) || now - portState.WindowStart > TenSeconds)
                {
                    portState = (now, new HashSet<int>());
                    _sourcePorts[packet.SourceAddress] = portState;
                }
                portState.Ports.Add(packet.DestinationPort);
                if (portState.Ports.Count > Policy.MaxUniquePortsPerSource)
                {
                    AutoBlock(packet.SourceAddress, now, Policy.AutoBlockDuration * 2);
                    findings.Add(new InspectionFinding("Network.PortScan", "Port scan detected (many destination ports in 10s)", ThreatSeverity.High,
                        $"source={packet.SourceAddress}, uniquePorts={portState.Ports.Count}"));
                    return Block("RateLimit.PortScan", ConnectionState.Invalid, null, findings);
                }
            }
        }

        if (packet.Protocol is PacketProtocol.Icmp or PacketProtocol.IcmpV6 && direction == PacketDirection.Inbound)
        {
            if (Policy.MaxIcmpPerSecondPerSource > 0)
            {
                var q = GetQueue(_icmpTimes, packet.SourceAddress);
                q.Enqueue(now);
                while (q.Count > 0 && now - q.Peek() > OneSecond) q.Dequeue();
                if (q.Count > Policy.MaxIcmpPerSecondPerSource)
                {
                    AutoBlock(packet.SourceAddress, now, Policy.AutoBlockDuration);
                    findings.Add(new InspectionFinding("Network.IcmpFlood", "ICMP flood threshold exceeded", ThreatSeverity.Medium,
                        $"source={packet.SourceAddress}, icmpPerSecond={q.Count}"));
                    return Block("RateLimit.IcmpFlood", ConnectionState.Invalid, null, findings);
                }
            }
        }

        var key = new ConnectionKeyValue(packet);
        _connections.TryGetValue(key, out var connection);
        FirewallRule? matchedRule = null;
        ConnectionState state;

        if (packet.Protocol == PacketProtocol.Tcp)
        {
            var stateDecision = EvaluateTcp(packet, direction, key, connection, remoteAddress, remoteIp, now, out matchedRule, out state);
            if (stateDecision is not null)
            {
                if (stateDecision.IsBlocked && stateDecision.Findings.Count == 0)
                    return stateDecision with { Findings = findings };
                if (stateDecision.IsBlocked) return stateDecision;
            }
            if (matchedRule?.Action == FilterVerdict.Block || (matchedRule is null && DefaultAction(direction) == FilterVerdict.Block && state == ConnectionState.None))
            {
                findings.Add(new InspectionFinding("Network.PolicyBlocked", "Connection blocked by firewall policy", ThreatSeverity.Medium,
                    $"rule={matchedRule?.Name ?? "default"}, source={packet.SourceAddress}:{packet.SourcePort}, dest={packet.DestinationAddress}:{packet.DestinationPort}"));
                return Block(matchedRule is null ? "Policy.Default" : $"Policy.Rule:{matchedRule.Name}", state, matchedRule, findings);
            }
        }
        else
        {
            if (packet.Protocol == PacketProtocol.Udp)
            {
                var existing = connection;
                if (direction == PacketDirection.Outbound && existing is null)
                {
                    var rule = MatchRule(packet, direction);
                    if ((rule?.Action ?? DefaultAction(direction)) == FilterVerdict.Block)
                        return Block(rule is null ? "Policy.Default" : $"Policy.Rule:{rule.Name}", ConnectionState.None, rule, findings);
                    if (Policy.MaxTotalConnections > 0 && _connections.Count >= Policy.MaxTotalConnections)
                        return Block("RateLimit.ConnectionTable", ConnectionState.Invalid, rule, findings);
                    if (Policy.MaxConnectionsPerSource > 0 && ConnectionsForSource(packet.SourceAddress) >= Policy.MaxConnectionsPerSource)
                    {
                        findings.Add(new InspectionFinding("Network.ConnectionFlood", "Per-source connection limit exceeded", ThreatSeverity.High,
                            $"source={packet.SourceAddress}"));
                        return Block("RateLimit.Connections", ConnectionState.New, rule, findings);
                    }
                    connection = new ConnectionEntry
                    {
                        State = ConnectionState.Established,
                        InitiatedFrom = direction,
                        LastSeen = now,
                        SourceAddress = packet.SourceAddress,
                        Counted = true
                    };
                    _connections[key] = connection;
                    _connectionsPerSource[packet.SourceAddress] = ConnectionsForSource(packet.SourceAddress) + 1;
                    matchedRule = rule;
                    state = ConnectionState.New;
                }
                else if (existing is not null)
                {
                    existing.LastSeen = now;
                    matchedRule = MatchRule(packet, direction);
                    if (matchedRule?.Action == FilterVerdict.Block)
                        return Block($"Policy.Rule:{matchedRule.Name}", ConnectionState.Established, matchedRule, findings);
                    state = ConnectionState.Established;
                }
                else
                {
                    matchedRule = MatchRule(packet, direction);
                    if ((matchedRule?.Action ?? DefaultAction(direction)) == FilterVerdict.Block)
                        return Block(matchedRule is null ? "Policy.Default" : $"Policy.Rule:{matchedRule.Name}", ConnectionState.None, matchedRule, findings);
                    connection = new ConnectionEntry
                    {
                        State = ConnectionState.Established,
                        InitiatedFrom = direction,
                        LastSeen = now,
                        SourceAddress = packet.SourceAddress,
                        Counted = true
                    };
                    _connections[key] = connection;
                    _connectionsPerSource[packet.SourceAddress] = ConnectionsForSource(packet.SourceAddress) + 1;
                    state = ConnectionState.New;
                }
            }
            else
            {
                matchedRule = MatchRule(packet, direction);
                var ruleAction = matchedRule?.Action ?? DefaultAction(direction);
                if (ruleAction == FilterVerdict.Block)
                    return Block(matchedRule is null ? "Policy.Default" : $"Policy.Rule:{matchedRule.Name}", ConnectionState.None, matchedRule, findings);
                var isReply = connection is not null || (packet.Protocol is PacketProtocol.Icmp or PacketProtocol.IcmpV6 && direction == PacketDirection.Outbound);
                state = isReply && connection is not null ? ConnectionState.Established : ConnectionState.New;
            }
        }

        if (Policy.EnableDeepInspection)
        {
            var inspection = DeepPacketInspector.Inspect(packet, Policy.BlockedDomainsInternal);
            findings.AddRange(inspection.Findings);
            if (inspection.HasBlockingFinding && Policy.BlockMaliciousPayloads)
            {
                if (Policy.AutoBlockMaliciousAddresses)
                    AutoBlock(remoteAddress, now, Policy.MaliciousAutoBlockDuration);
                var top = inspection.Findings.First(f => f.Severity >= ThreatSeverity.High);
                return Block($"Dpi.{top.Code}", state, matchedRule, findings);
            }
        }

        return new FilterDecision(FilterVerdict.Allow, matchedRule is null ? "Policy.DefaultAllow" : $"Policy.Rule:{matchedRule.Name}",
            state, matchedRule, findings);
    }

    private FilterDecision? EvaluateTcp(DecodedPacket packet, PacketDirection direction, ConnectionKeyValue key,
        ConnectionEntry? connection, string remoteAddress, IPAddress remoteIp, DateTimeOffset now,
        out FirewallRule? matchedRule, out ConnectionState state)
    {
        matchedRule = MatchRule(packet, direction);
        state = connection?.State ?? ConnectionState.None;

        if (packet.IsSyn && !packet.IsAck)
        {
            var action = matchedRule?.Action ?? DefaultAction(direction);
            if (action == FilterVerdict.Block)
            {
                if (matchedRule is null && direction == PacketDirection.Outbound && Policy.RequireTrackedTcpState)
                    state = ConnectionState.None;
                return null;
            }
            if (Policy.MaxTotalConnections > 0 && _connections.Count >= Policy.MaxTotalConnections && connection is null)
                return Block("RateLimit.ConnectionTable", ConnectionState.Invalid, matchedRule, new List<InspectionFinding>());
            if (connection is null && Policy.MaxConnectionsPerSource > 0 &&
                ConnectionsForSource(packet.SourceAddress) >= Policy.MaxConnectionsPerSource)
            {
                return Block("RateLimit.Connections", ConnectionState.New, matchedRule, new List<InspectionFinding>
                {
                    new("Network.ConnectionFlood", "Per-source connection limit exceeded", ThreatSeverity.High,
                        $"source={packet.SourceAddress}")
                });
            }
            if (connection is null)
            {
                connection = new ConnectionEntry
                {
                    State = direction == PacketDirection.Outbound ? ConnectionState.New : ConnectionState.New,
                    InitiatedFrom = direction,
                    LastSeen = now,
                    SourceAddress = packet.SourceAddress,
                    Counted = true
                };
                _connections[key] = connection;
                _connectionsPerSource[packet.SourceAddress] = ConnectionsForSource(packet.SourceAddress) + 1;
            }
            else
            {
                connection.LastSeen = now;
                connection.State = ConnectionState.New;
                connection.InitiatedFrom = direction;
            }
            state = ConnectionState.New;
            return null;
        }

        if (packet.IsSynAck)
        {
            if (connection is null) return Block("State.InvalidSynAck", ConnectionState.Invalid, matchedRule, new List<InspectionFinding>());
            var expected = direction == PacketDirection.Inbound ? PacketDirection.Outbound : PacketDirection.Inbound;
            if (connection.InitiatedFrom != expected)
                return Block("State.InvalidSynAckDirection", ConnectionState.Invalid, matchedRule, new List<InspectionFinding>());
            connection.State = ConnectionState.Established;
            connection.LastSeen = now;
            state = ConnectionState.Established;
            return null;
        }

        if (connection is null)
        {
            if (Policy.RequireTrackedTcpState)
                return Block("State.UntrackedTcp", ConnectionState.Invalid, matchedRule, new List<InspectionFinding>());
            var action = matchedRule?.Action ?? DefaultAction(direction);
            if (action == FilterVerdict.Block) return null;
            connection = new ConnectionEntry
            {
                State = ConnectionState.Established,
                InitiatedFrom = direction,
                LastSeen = now,
                SourceAddress = packet.SourceAddress,
                Counted = true
            };
            _connections[key] = connection;
            _connectionsPerSource[packet.SourceAddress] = ConnectionsForSource(packet.SourceAddress) + 1;
            state = ConnectionState.Established;
            return null;
        }

        if (matchedRule?.Action == FilterVerdict.Block)
            return Block($"Policy.Rule:{matchedRule.Name}", connection.State, matchedRule, new List<InspectionFinding>());

        connection.LastSeen = now;
        if (packet.IsRst)
        {
            RemoveConnection(key, connection);
            state = ConnectionState.Closed;
            return null;
        }
        if (packet.IsFin)
        {
            connection.State = ConnectionState.Closed;
            state = ConnectionState.Closed;
            return null;
        }
        if (connection.State is ConnectionState.New)
            connection.State = ConnectionState.Established;
        state = connection.State;
        return null;
    }

    private FirewallRule? MatchRule(DecodedPacket packet, PacketDirection direction)
    {
        var remoteAddressText = direction == PacketDirection.Inbound ? packet.SourceAddress : packet.DestinationAddress;
        var remotePort = direction == PacketDirection.Inbound ? packet.SourcePort : packet.DestinationPort;
        var localPort = direction == PacketDirection.Inbound ? packet.DestinationPort : packet.SourcePort;
        IPAddress? remoteIp = null;
        foreach (var rule in Policy.RulesInternal)
        {
            if (rule.Direction != direction) continue;
            if (rule.Protocol is { } required && required != packet.Protocol) continue;
            if (rule.RemotePort is { } rp && remotePort != rp) continue;
            if (rule.LocalPort is { } lp && localPort != lp) continue;
            if (rule.RemoteCidr is not null)
            {
                // Cidr.TryParse برای هر بسته و هر قاعده CIDR دوباره تجزیه می‌شد؛
                // اکنون به ازای رشتهٔ CIDR یک‌بار تجزیه و کش می‌شود.
                remoteIp ??= IPAddress.TryParse(remoteAddressText, out var parsed) ? parsed : null;
                if (remoteIp is null) continue;
                var cidr = GetCidr(rule.RemoteCidr);
                if (cidr is null || !cidr.Contains(remoteIp)) continue;
            }
            return rule;
        }
        return null;
    }

    private readonly Dictionary<string, Cidr?> _cidrCache = new(StringComparer.Ordinal);

    private Cidr? GetCidr(string text)
    {
        if (_cidrCache.TryGetValue(text, out var cached)) return cached;
        Cidr.TryParse(text, out var cidr, out _);
        if (_cidrCache.Count < 4096) _cidrCache[text] = cidr;
        return cidr;
    }

    private FilterVerdict DefaultAction(PacketDirection direction) =>
        direction == PacketDirection.Inbound ? Policy.DefaultInboundAction : Policy.DefaultOutboundAction;

    private int ConnectionsForSource(string address) => _connectionsPerSource.TryGetValue(address, out var count) ? count : 0;

    private void RemoveConnection(ConnectionKeyValue key, ConnectionEntry entry)
    {
        if (!_connections.Remove(key)) return;
        if (entry.Counted)
        {
            var current = ConnectionsForSource(entry.SourceAddress);
            if (current <= 1) _connectionsPerSource.Remove(entry.SourceAddress);
            else _connectionsPerSource[entry.SourceAddress] = current - 1;
        }
    }

    private void AutoBlock(string address, DateTimeOffset now, TimeSpan duration)
    {
        _autoBlocked[address] = now + duration;
    }

    /// <summary>
    /// پاک‌سازی دوره‌ای. قبلاً برای هر بسته (هزاران در ثانیه) با پنج ToList و پیمایش
    /// همهٔ جدول‌ها اجرا می‌شد و CPU را می‌خورد؛ حالا حداکثر یک بار در هر ۵۰۰ms.
    /// </summary>
    private DateTimeOffset _lastCleanup = DateTimeOffset.MinValue;

    private static readonly TimeSpan OneSecond = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan TenSeconds = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan CleanupInterval = TimeSpan.FromMilliseconds(500);

    /// <summary>
    /// سقف جدول اتصالات و جدول‌های کمکی. اسکنر می‌تواند با هزاران SYN نیمه‌باز
    /// جدول را پر کند؛ بدون سقف حافظهٔ فرآیند بی‌دلیل بالا می‌رفت.
    /// </summary>
    private const int MaxTrackedConnections = 4096;
    private const int MaxTrackedSources = 2048;

    private void Cleanup(DateTimeOffset now)
    {
        if (now - _lastCleanup < CleanupInterval) return;
        _lastCleanup = now;
        if (_connections.Count > MaxTrackedConnections)
        {
            // قدیمی‌ترین‌ها را با یک پیمایش و انتخاب کمترین‌ها حذف کن (بدون OrderBy/ToList).
            var excess = _connections.Count - MaxTrackedConnections;
            var stale = new List<(ConnectionKeyValue Key, DateTimeOffset LastSeen)>(excess + 16);
            foreach (var kv in _connections)
                stale.Add((kv.Key, kv.Value.LastSeen));
            stale.Sort(static (x, y) => x.LastSeen.CompareTo(y.LastSeen));
            for (var i = 0; i < stale.Count && excess > 0; i++, excess--)
                if (_connections.TryGetValue(stale[i].Key, out var staleEntry))
                    RemoveConnection(stale[i].Key, staleEntry);
        }
        if (_synTimes.Count > MaxTrackedSources) _synTimes.Clear();
        if (_icmpTimes.Count > MaxTrackedSources) _icmpTimes.Clear();
        if (_sourcePorts.Count > MaxTrackedSources) _sourcePorts.Clear();
        if (_autoBlocked.Count > MaxTrackedSources)
        {
            var excess = _autoBlocked.Count - MaxTrackedSources;
            var stale = new List<(string Key, DateTimeOffset Until)>(excess + 16);
            foreach (var kv in _autoBlocked) stale.Add((kv.Key, kv.Value));
            stale.Sort(static (x, y) => x.Until.CompareTo(y.Until));
            for (var i = 0; i < stale.Count && excess > 0; i++, excess--)
                _autoBlocked.Remove(stale[i].Key);
        }
        // پیمایش روی snapshot نیست؛ ابتدا کلیدهای منقضی جمع می‌شوند تا تغییر
        // مجموعه در حین پیمایش رخ ندهد (بدون ToList از کلیدهای سالم).
        var expired = new List<ConnectionKeyValue>();
        foreach (var kv in _connections)
            if (now - kv.Value.LastSeen > Policy.ConnectionIdleTimeout)
                expired.Add(kv.Key);
        foreach (var key in expired)
            if (_connections.TryGetValue(key, out var entry))
                RemoveConnection(key, entry);
        var unblocked = new List<string>();
        foreach (var kv in _autoBlocked)
            if (kv.Value <= now) unblocked.Add(kv.Key);
        foreach (var address in unblocked) _autoBlocked.Remove(address);
        foreach (var address in _synTimes.Keys.ToList())
        {
            var q = _synTimes[address];
            while (q.Count > 0 && now - q.Peek() > OneSecond) q.Dequeue();
            if (q.Count == 0) _synTimes.Remove(address);
        }
        foreach (var address in _icmpTimes.Keys.ToList())
        {
            var q = _icmpTimes[address];
            while (q.Count > 0 && now - q.Peek() > OneSecond) q.Dequeue();
            if (q.Count == 0) _icmpTimes.Remove(address);
        }
        foreach (var address in _sourcePorts.Keys.ToList())
            if (now - _sourcePorts[address].WindowStart > TenSeconds) _sourcePorts.Remove(address);
    }

    private static Queue<DateTimeOffset> GetQueue(Dictionary<string, Queue<DateTimeOffset>> map, string key)
    {
        if (!map.TryGetValue(key, out var q))
        {
            q = new Queue<DateTimeOffset>();
            map[key] = q;
        }
        return q;
    }

    /// <summary>
    /// کلید اتصال بدون تخصیص رشته: قبلاً برای هر بسته (هزاران در ثانیه) چهار
    /// رشتهٔ درون‌یابی‌شده («ip:port») و دو مقایسهٔ رشته‌ای و یک رشتهٔ نهایی
    /// ساخته می‌شد. اکنون یک مقدار چگال (struct) در دیکشنری درج می‌شود.
    /// </summary>
    private readonly struct ConnectionKeyValue : IEquatable<ConnectionKeyValue>
    {
        private readonly long _firstIp;
        private readonly long _secondIp;
        private readonly int _firstPort;
        private readonly int _secondPort;
        private readonly int _protocol;

        public ConnectionKeyValue(DecodedPacket packet)
        {
            _protocol = (int)packet.Protocol;
            var a = AddressValue(packet.SourceAddress);
            var b = AddressValue(packet.DestinationAddress);
            var aPort = packet.SourcePort;
            var bPort = packet.DestinationPort;
            // ترتیب متقارن: (a, aPort) و (b, bPort) بر اساس آدرس سپس پورت
            var swap = a > b || (a == b && aPort > bPort);
            if (swap)
            {
                _firstIp = b; _firstPort = bPort;
                _secondIp = a; _secondPort = aPort;
            }
            else
            {
                _firstIp = a; _firstPort = aPort;
                _secondIp = b; _secondPort = bPort;
            }
        }

        private static long AddressValue(string address)
        {
            // آدرس‌ها در جدول اتصالات همیشه به شکل متنی یکسان می‌آیند؛ هش پایدار
            // (FNV-1a 64) بدون تجزیهٔ IP کافی است و برخورد آن با Equals کامل
            // (مقایسهٔ رشته‌ها) گرفته می‌شود.
            ulong hash = 1469598103934665603UL;
            foreach (var ch in address)
            {
                hash ^= ch;
                hash *= 1099511628211UL;
            }
            return unchecked((long)hash);
        }

        public bool Equals(ConnectionKeyValue other) =>
            _protocol == other._protocol && _firstPort == other._firstPort &&
            _secondPort == other._secondPort && _firstIp == other._firstIp && _secondIp == other._secondIp;

        public override bool Equals(object? obj) => obj is ConnectionKeyValue other && Equals(other);

        public override int GetHashCode() => HashCode.Combine(_protocol, _firstIp, _secondIp, _firstPort, _secondPort);
    }

    private static FilterDecision Block(string reason, ConnectionState state, FirewallRule? rule, List<InspectionFinding> findings) =>
        new(FilterVerdict.Block, reason, state, rule, findings);
}
