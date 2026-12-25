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
    private int _disposedFlag;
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

    private static readonly IntPtr InvalidHandle = new(-1);

    public bool IsRunning => _handle != IntPtr.Zero && _handle != InvalidHandle;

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
                if (_handle == InvalidHandle || _handle == IntPtr.Zero)
                {
                    var code = Marshal.GetLastWin32Error();
                    _handle = IntPtr.Zero;
                    error = "WinDivertOpen failed (is WinDivert.dll/WinDivert64.sys installed?): Win32 error " + code;
                    return false;
                }
                _cts = new CancellationTokenSource();
                var token = _cts.Token;
                var handle = _handle;
                _loop = Task.Run(() => CaptureLoop(handle, token));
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

    private void CaptureLoop(IntPtr handle, CancellationToken token)
    {
        var packet = new byte[MaxPacketSize];
        var address = new byte[AddressSize];
        while (!token.IsCancellationRequested)
        {
            uint received = 0;
            var ok = WinDivertRecv(handle, packet, (uint)packet.Length, out received, address);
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
                // InspectCaptured هم تجزیه، هم جهت و هم ارزیابی فیلتر را انجام می‌دهد و
                // تصمیم drop را برمی‌گرداند؛ همان مسیری که تست‌ها هم صدا می‌زنند.
                var drop = InspectCaptured(packet.AsSpan(0, (int)received), address, out var result, out _);
                if (result is null) continue;

                // رویداد PacketInspected مصرف‌کنندهٔ UI دارد و برای هر بسته (هزاران در ثانیه)
                // یک marshal به رشتهٔ UI می‌ساخت. حداکثر ۱۰ بار در ثانیه اعلام می‌شود.
                var nowTicks = Environment.TickCount64;
                if (ShouldRaiseInspected(nowTicks))
                {
                    MarkInspected(nowTicks);
                    try { PacketInspected?.Invoke(result); } catch (Exception innerEx) { AppLog.Swallow("WinDivertSensor", innerEx); }
                }

                if (!drop)
                {
                    if (!WinDivertSend(handle, packet, received, out _, address))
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

    /// <summary>
    /// WINDIVERT_ADDRESS: timestamp at 0, then Layer/Event/Sniffed/Outbound bit fields
    /// in the uint at offset 8; Outbound is bit 24 => byte 11 bit 0.
    /// </summary>
    internal static PacketDirection DecodeDirection(byte[] address) =>
        address.Length > 11 && (address[11] & 0x01) != 0
            ? PacketDirection.Outbound
            : PacketDirection.Inbound;

    /// <summary>
    /// تصمیم برای یک بستهٔ گرفته‌شده: تجزیه، جهت، ارزیابی فیلتر و تصمیم drop.
    /// از حلقهٔ دریافت جدا شده تا بدون درایور WinDivert هم قابل آزمایش باشد.
    /// </summary>
    internal bool InspectCaptured(ReadOnlySpan<byte> frame, byte[] address, out FilterDecision? decision, out PacketDirection direction)
    {
        decision = null;
        direction = DecodeDirection(address);
        if (!PacketParser.TryParse(frame, out var decoded, out _, linkLayer: false, verifyIpv4Checksum: false) || decoded is null)
            return false;
        decision = _packetFilter.Evaluate(decoded, direction);
        return _dropBlocked && decision.IsBlocked;
    }

    /// <summary>آستانهٔ اعلام رویداد PacketInspected به UI (حداکثر ۱۰ بار در ثانیه).</summary>
    internal bool ShouldRaiseInspected(long nowTicks) => nowTicks - _lastInspectedTicks >= 100;

    internal void MarkInspected(long nowTicks) => _lastInspectedTicks = nowTicks;

    private void SafeError(string message)
    {
        try { Error?.Invoke(message); } catch (Exception innerEx) { AppLog.Swallow("WinDivertSensor", innerEx); }
    }

    public string Filter => _filter;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        lock (_gate)
        {
            try { _cts?.Cancel(); } catch (ObjectDisposedException) { }
            if (_handle != IntPtr.Zero && _handle != InvalidHandle)
            {
                try { WinDivertClose(_handle); } catch (Exception innerEx) { AppLog.Swallow("WinDivertSensor", innerEx); }
            }
            _handle = IntPtr.Zero;
            _cts?.Dispose();
            _cts = null;
        }
        // صبر کوتاه برای پایان حلقهٔ دریافت تا از استفادهٔ هم‌زمان با هندل بسته‌شده جلوگیری شود.
        try { _loop?.Wait(TimeSpan.FromSeconds(2)); } catch (Exception innerEx) { AppLog.Swallow("WinDivertSensor", innerEx); }
        _loop = null;
        _disposed = true;
        GC.SuppressFinalize(this);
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
