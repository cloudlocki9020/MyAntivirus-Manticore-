using System.Runtime.InteropServices;
using Manticore.Core.Diagnostics;

namespace Manticore.Realtime.Kernel;

/// <summary>
/// User-mode client for the Manticore kernel minifilter communication port.
/// On Windows it connects to \ManticoreMinifilterPort (fltlib.dll) and
/// exchanges framed file events with the driver. On other platforms, or when
/// the driver is not installed, TryConnect returns false with a clear reason.
/// </summary>
public sealed class MinifilterClient : IDisposable
{
    private const int MaxMessageSize = 64 * 1024;
    private const int FilterMessageHeaderSize = 16;
    private const int FilterReplyHeaderSize = 16;
    private const uint ErrorFileNotFound = 2;

    private static readonly IntPtr InvalidHandle = new(-1);

    private readonly string _portName;
    private IntPtr _port;
    private bool _disposed;
    private int _disposedFlag;
    // بافر بومی خواندن پیام: قبلاً برای هر پیام ۶۴ کیلوبایت AllocHGlobal/FreeHGlobal
    // می‌شد؛ روی فایل‌سیستمی با هزاران رویداد در ثانیه خودِ همین تخصیص CPU می‌خورد.
    private IntPtr _readBuffer;
    private IntPtr _pingBuffer;
    private byte[]? _messageBuffer;
    private IntPtr _replyBuffer;
    private int _replyBufferSize;

    public MinifilterClient(string portName = MinifilterProtocol.DefaultPortName)
    {
        _portName = string.IsNullOrWhiteSpace(portName) ? MinifilterProtocol.DefaultPortName : portName;
    }

    public bool IsConnected
    {
        get
        {
            var port = _port;
            return port != IntPtr.Zero && port != InvalidHandle;
        }
    }

    public static bool IsSupported => OperatingSystem.IsWindows();

    public bool TryConnect(out string error)
    {
        error = string.Empty;
        if (_disposed)
        {
            error = "Minifilter client is disposed.";
            return false;
        }
        if (!OperatingSystem.IsWindows())
        {
            error = "The kernel minifilter communication port is only available on Windows.";
            return false;
        }
        try
        {
            var status = FilterConnectCommunicationPort(_portName, 0, IntPtr.Zero, 0, IntPtr.Zero, out _port);
            if (status != 0)
            {
                error = status == ErrorFileNotFound
                    ? "Manticore minifilter driver is not installed or not running."
                    : $"Failed to connect to minifilter port: Win32 error {status}";
                _port = IntPtr.Zero;
                return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            error = "fltlib.dll is unavailable: " + ex.Message;
            _port = IntPtr.Zero;
            return false;
        }
    }

    public bool TryPing(out string error)
    {
        error = string.Empty;
        if (!IsConnected)
        {
            error = "Not connected to the minifilter port.";
            return false;
        }
        // قالب پینگ ثابت است (۱۶ بایت، بدون مسیر): یک بار ساخته و بومی نگه داشته
        // می‌شود؛ قبلاً هر پینگ AllocHGlobal/FreeHGlobal داشت.
        var buffer = _pingBuffer;
        if (buffer == IntPtr.Zero)
        {
            var payload = MinifilterProtocol.Serialize(new MinifilterMessage(MinifilterMessageType.Ping, 0, 0, string.Empty));
            buffer = Marshal.AllocHGlobal(payload.Length);
            Marshal.Copy(payload, 0, buffer, payload.Length);
            _pingBuffer = buffer;
        }
        var status = FilterSendMessage(_port, buffer, (uint)(FilterMessageHeaderSize), IntPtr.Zero, 0, out _);
        if (status != 0)
        {
            error = $"Minifilter ping failed: Win32 error {status}";
            return false;
        }
        return true;
    }

    public bool TryReadMessage(out MinifilterMessage? message, out ulong messageId, out string error)
    {
        message = null;
        messageId = 0;
        error = string.Empty;
        if (!IsConnected)
        {
            error = "Not connected to the minifilter port.";
            return false;
        }
        var bufferSize = FilterMessageHeaderSize + MaxMessageSize;
        if (_readBuffer == IntPtr.Zero) _readBuffer = Marshal.AllocHGlobal(bufferSize);
        var buffer = _readBuffer;
        {
            var status = FilterGetMessage(_port, buffer, (uint)bufferSize, IntPtr.Zero);
            if (status != 0)
            {
                error = $"Minifilter read failed: Win32 error {status}";
                return false;
            }
            var replyLength = Marshal.ReadInt32(buffer, 0);
            messageId = unchecked((ulong)Marshal.ReadInt64(buffer, 8));
            if (replyLength <= 0 || replyLength > MaxMessageSize)
            {
                error = "Minifilter message has an invalid length.";
                return false;
            }
            // کپی در بافر بازاستفاده: قبلاً برای هر پیام یک byte[] تازه ساخته می‌شد.
            var payload = _messageBuffer;
            if (payload is null || payload.Length < replyLength)
            {
                payload = new byte[Math.Max(replyLength, 4096)];
                _messageBuffer = payload;
            }
            Marshal.Copy(buffer + FilterMessageHeaderSize, payload, 0, replyLength);
            if (!MinifilterProtocol.TryParse(payload.AsSpan(0, replyLength), out message, out error))
                return false;
            return true;
        }
    }

    public bool TryReply(ulong messageId, MinifilterDecision decision, out string error)
    {
        error = string.Empty;
        if (!IsConnected)
        {
            error = "Not connected to the minifilter port.";
            return false;
        }
        var reply = BuildReplyBuffer(messageId, decision);
        var buffer = _replyBuffer;
        if (buffer == IntPtr.Zero || _replyBufferSize < reply.Length)
        {
            if (buffer != IntPtr.Zero)
            {
                try { Marshal.FreeHGlobal(buffer); } catch (Exception innerEx) { AppLog.Swallow("MinifilterClient", innerEx); }
            }
            buffer = Marshal.AllocHGlobal(reply.Length);
            _replyBuffer = buffer;
            _replyBufferSize = reply.Length;
        }
        Marshal.Copy(reply, 0, buffer, reply.Length);
        var status = FilterReplyMessage(_port, buffer, (uint)reply.Length);
        if (status != 0)
        {
            error = $"Minifilter reply failed: Win32 error {status}";
            return false;
        }
        return true;
    }

    public const long StatusSuccess = 0;
    public const long StatusAccessDenied = unchecked((long)0xC0000022);

    public static byte[] BuildReplyBuffer(ulong messageId, MinifilterDecision decision)
    {
        var payload = MinifilterProtocol.SerializeDecisionResponse(decision);
        var buffer = new byte[FilterReplyHeaderSize + payload.Length];
        var status = decision.Allow ? StatusSuccess : StatusAccessDenied;
        System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(0, 8), status);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(8, 8), messageId);
        payload.CopyTo(buffer, FilterReplyHeaderSize);
        return buffer;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        _disposed = true;
        var port = _port;
        _port = IntPtr.Zero;
        if (port != IntPtr.Zero && port != InvalidHandle)
        {
            try { CloseHandle(port); } catch (Exception innerEx) { AppLog.Swallow("MinifilterClient", innerEx); }
        }
        FreeNative(ref _readBuffer);
        FreeNative(ref _pingBuffer);
        FreeNative(ref _replyBuffer);
        _replyBufferSize = 0;
        _messageBuffer = null;
        GC.SuppressFinalize(this);
    }

    private static void FreeNative(ref IntPtr pointer)
    {
        var value = pointer;
        pointer = IntPtr.Zero;
        if (value == IntPtr.Zero) return;
        try { Marshal.FreeHGlobal(value); } catch (Exception innerEx) { AppLog.Swallow("MinifilterClient", innerEx); }
    }

    [DllImport("fltlib.dll", CharSet = CharSet.Unicode)]
    private static extern int FilterConnectCommunicationPort(
        string portName, uint options, IntPtr context, ushort contextSize, IntPtr securityAttributes, out IntPtr port);

    [DllImport("fltlib.dll")]
    private static extern int FilterSendMessage(
        IntPtr port, IntPtr inBuffer, uint inMessageSize, IntPtr outBuffer, uint outMessageSize, out uint bytesReturned);

    [DllImport("fltlib.dll")]
    private static extern int FilterGetMessage(
        IntPtr port, IntPtr messageBuffer, uint messageBufferSize, IntPtr overlapped);

    [DllImport("fltlib.dll")]
    private static extern int FilterReplyMessage(IntPtr port, IntPtr replyBuffer, uint replySize);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
