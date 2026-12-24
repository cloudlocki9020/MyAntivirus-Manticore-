using System.Runtime.InteropServices;
using Manticore.Firewall.Packets;
using Manticore.Core.Diagnostics;

namespace Manticore.Firewall.WinDivert;

/// <summary>
/// Packet capture and inline filtering through the WinDivert driver.
/// Requires WinDivert.dll and WinDivert64.sys next to the application (or
/// installed in System32). When the driver is missing, Start returns false
/// with an error so callers can fall back to LivePacketSensor.
/// </summary>
public sealed class WinDivertSensor : IDisposable
{
    private const int LayerNetwork = 0;
    private const int LayerNetworkForward = 1;
    private const uint FlagDrop = 0x0001;
    private const uint FlagReceiveOnly = 0x0002;
    private const int AddressSize = 64;
    private const int MaxPacketSize = 65535;

    private readonly string _filter;
    private readonly bool _dropBlocked;
    private readonly StatefulPacketFilter _packetFilter;
    private readonly object _gate = new();
    private IntPtr _handle;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private bool _disposed;
    private long _lastInspectedTicks;

    public WinDivertSensor(
        string filter,
        StatefulPacketFilter packetFilter,
        bool dropBlocked = true)
    {
        if (!WinDivertFilterBuilder.TryValidate(filter, out var error))
            throw new ArgumentException(error, nameof(filter));
        ArgumentNullException.ThrowIfNull(packetFilter);
        _filter = filter;
        _packetFilter = packetFilter;
        _dropBlocked = dropBlocked;
    }

    public event Action<FilterDecision>? PacketInspected;
    public event Action<string>? Error;

    public bool IsRunning => _handle != IntPtr.Zero && _handle != new IntPtr(-1);

    public static bool IsSupported => OperatingSystem.IsWindows();

    public bool Start(out string error)
    {
        error = string.Empty;
        lock (_gate)
        {
            if (_disposed)
            {
                error = "WinDivert sensor is disposed.";
                return false;
            }
            if (IsRunning) return true;
            if (!OperatingSystem.IsWindows())
            {
                error = "WinDivert packet capture is only available on Windows.";
                return false;
            }
            try
            {
                _handle = WinDivertOpen(_filter, LayerNetwork, 0, 0);
                if (_handle == new IntPtr(-1) || _handle == IntPtr.Zero)
                {
                    var code = Marshal.GetLastWin32Error();
                    _handle = IntPtr.Zero;
                    error = "WinDivertOpen failed (is WinDivert.dll/WinDivert64.sys installed?): Win32 error " + code;
                    return false;
                }
                _cts = new CancellationTokenSource();
                var token = _cts.Token;
                _loop = Task.Run(() => CaptureLoop(token));
                return true;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                error = "WinDivert is unavailable: " + ex.Message;
                _handle = IntPtr.Zero;
                return false;
            }
        }
    }

    private void CaptureLoop(CancellationToken token)
    {
        var packet = new byte[MaxPacketSize];
        var address = new byte[AddressSize];
        while (!token.IsCancellationRequested)
        {
            uint received = 0;
            var ok = WinDivertRecv(_handle, packet, (uint)packet.Length, out received, address);
            if (!ok)
            {
                var code = Marshal.GetLastWin32Error();
                if (token.IsCancellationRequested || code == 232 || code == 995) break; // broken pipe / operation aborted
                SafeError("WinDivertRecv failed: Win32 error " + code);
                break;
            }
            if (received == 0 || received > packet.Length) continue;

            try
            {
                if (!PacketParser.TryParse(packet.AsSpan(0, (int)received), out var decoded, out _, linkLayer: false, verifyIpv4Checksum: false) || decoded is null)
                    continue;

                // WINDIVERT_ADDRESS: timestamp at 0, then Layer/Event/Sniffed/Outbound
                // bit fields in the uint at offset 8; Outbound is bit 24 => byte 11 bit 0.
                var direction = (address[11] & 0x01) != 0 ? PacketDirection.Outbound : PacketDirection.Inbound;
                var result = _packetFilter.Evaluate(decoded, direction);
                // رویداد PacketInspected مصرف‌کنندهٔ UI دارد و برای هر بسته (هزاران در ثانیه)
                // یک marshal به رشتهٔ UI می‌ساخت. حداکثر ۱۰ بار در ثانیه اعلام می‌شود.
                var nowTicks = Environment.TickCount64;
                if (nowTicks - _lastInspectedTicks >= 100)
                {
                    _lastInspectedTicks = nowTicks;
                    try { PacketInspected?.Invoke(result); } catch (Exception innerEx) { AppLog.Swallow("WinDivertSensor", innerEx); }
                }

                var drop = _dropBlocked && result.IsBlocked;
                if (!drop)
                {
                    if (!WinDivertSend(_handle, packet, received, out _, address))
                    {
                        SafeError("WinDivertSend failed: Win32 error " + Marshal.GetLastWin32Error());
                    }
                }
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                SafeError("WinDivert inspection failed: " + ex.Message);
            }
        }
    }

    private void SafeError(string message)
    {
        try { Error?.Invoke(message); } catch (Exception innerEx) { AppLog.Swallow("WinDivertSensor", innerEx); }
    }

    public string Filter => _filter;

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        lock (_gate)
        {
            try { _cts?.Cancel(); } catch (ObjectDisposedException) { }
            if (_handle != IntPtr.Zero && _handle != new IntPtr(-1))
            {
                try { WinDivertClose(_handle); } catch (Exception innerEx) { AppLog.Swallow("WinDivertSensor", innerEx); }
            }
            _handle = IntPtr.Zero;
            _cts?.Dispose();
            _cts = null;
        }
    }

    [DllImport("WinDivert.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);

    [DllImport("WinDivert.dll", SetLastError = true)]
    private static extern bool WinDivertRecv(IntPtr handle, byte[] packet, uint packetLen, out uint recvLen, byte[] address);

    [DllImport("WinDivert.dll", SetLastError = true)]
    private static extern bool WinDivertSend(IntPtr handle, byte[] packet, uint packetLen, out uint sendLen, byte[] address);

    [DllImport("WinDivert.dll", SetLastError = true)]
    private static extern bool WinDivertClose(IntPtr handle);
}
