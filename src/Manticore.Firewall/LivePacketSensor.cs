using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Manticore.Firewall.Packets;
using Manticore.Core.Diagnostics;

namespace Manticore.Firewall;

/// <summary>
/// User-mode raw-socket capture sensor for Windows. It feeds captured IPv4
/// packets through the stateful filter and raises decisions so the host layer
/// can block malicious sources. Kernel-level drop requires Windows Filtering
/// Platform (WFP); this sensor performs detection, inspection and blacklisting
/// without installing a driver.
/// </summary>
public sealed class LivePacketSensor : IDisposable
{
    private const int SioRcvAll = unchecked((int)0x98000001);
    private readonly StatefulPacketFilter _filter;
    private Socket? _socket;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private IPAddress? _localAddress;

    public event Action<DecodedPacket, FilterDecision, PacketDirection>? PacketInspected;
    public event Action<FilterDecision, DecodedPacket>? ThreatDetected;
    public event Action<string>? Error;

    public bool IsRunning => _loop is { IsCompleted: false };
    public string LocalAddress => _localAddress?.ToString() ?? string.Empty;

    /// <summary>
    /// سیاست فیلتر مشترک؛ پاسخ خودکار به آدرس‌های مخرب (افزودن به فهرست مسدود)
    /// از همین‌جا روی حسگرهای در حال اجرا هم اثر می‌گذارد.
    /// </summary>
    public FirewallPolicy Policy => _filter.Policy;

    public LivePacketSensor(StatefulPacketFilter? filter = null)
    {
        _filter = filter ?? new StatefulPacketFilter();
    }

    public bool TryStart(out string error)
    {
        error = string.Empty;
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            error = "Live raw-socket packet capture is Windows-only.";
            return false;
        }
        if (IsRunning)
        {
            error = "Sensor is already running.";
            return false;
        }
        try
        {
            var address = SelectLocalAddress();
            if (address is null)
            {
                error = "No active non-loopback IPv4 interface was found.";
                return false;
            }
            _localAddress = address;
            _socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            _socket.Bind(new IPEndPoint(address, 0));
            _socket.IOControl(SioRcvAll, BitConverter.GetBytes(1), null);
            _socket.ReceiveBufferSize = 4 * 1024 * 1024;
            _cts = new CancellationTokenSource();
            _loop = Task.Run(() => ReceiveLoop(_socket, _cts.Token));
            return true;
        }
        catch (Exception ex) when (ex is SocketException or UnauthorizedAccessException or PlatformNotSupportedException or IOException)
        {
            error = $"Packet sensor could not start (administrator privileges and Npcap-free raw sockets are required): {ex.Message}";
            DisposeSocket();
            return false;
        }
    }

    public void Stop()
    {
        _cts?.Cancel();
        DisposeSocket();
        try { _loop?.Wait(TimeSpan.FromSeconds(2)); } catch (Exception innerEx) { AppLog.Swallow("LivePacketSensor", innerEx); }
        _loop = null;
    }

    private void ReceiveLoop(Socket socket, CancellationToken token)
    {
        var buffer = new byte[65535];
        while (!token.IsCancellationRequested)
        {
            try
            {
                var received = socket.Receive(buffer);
                if (received <= 0) continue;
                if (!PacketParser.TryParse(buffer.AsSpan(0, received), out var packet, out var parseError,
                        linkLayer: false, verifyIpv4Checksum: false) || packet is null)
                {
                    continue;
                }
                var direction = _localAddress is not null && packet.SourceAddress == _localAddress.ToString()
                    ? PacketDirection.Outbound
                    : PacketDirection.Inbound;
                var decision = _filter.Evaluate(packet, direction);
                try { PacketInspected?.Invoke(packet, decision, direction); } catch (Exception innerEx) { AppLog.Swallow("LivePacketSensor", innerEx); }
                if (decision.IsBlocked)
                {
                    try { ThreatDetected?.Invoke(decision, packet); } catch (Exception innerEx) { AppLog.Swallow("LivePacketSensor", innerEx); }
                }
            }
            catch (SocketException ex)
            {
                if (!token.IsCancellationRequested) Error?.Invoke($"Packet capture socket error: {ex.Message}");
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
        }
    }

    private static IPAddress? SelectLocalAddress()
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily == AddressFamily.InterNetwork)
                    return unicast.Address;
            }
        }
        return null;
    }

    private void DisposeSocket()
    {
        var socket = Interlocked.Exchange(ref _socket, null);
        if (socket is null) return;
        try { socket.IOControl(SioRcvAll, BitConverter.GetBytes(0), null); } catch (Exception innerEx) { AppLog.Swallow("LivePacketSensor", innerEx); }
        try { socket.Close(); } catch (Exception innerEx) { AppLog.Swallow("LivePacketSensor", innerEx); }
        socket.Dispose();
    }

    public void Dispose()
    {
        Stop();
        _cts?.Dispose();
        _cts = null;
        GC.SuppressFinalize(this);
    }
}
