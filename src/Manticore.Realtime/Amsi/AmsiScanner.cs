using System.Runtime.InteropServices;
using System.Text;

namespace Manticore.Realtime.Amsi;

public sealed record AmsiScanResult(
    bool IsMalicious,
    string Source,
    int ResultCode,
    AmsiClassification Classification);

/// <summary>
/// Anti-Malware Scan Interface integration. On Windows the content is scanned
/// through the registered AMSI providers via amsi.dll (which covers Windows
/// Defender and any third-party AV registered with AMSI). The managed
/// classifier always runs as a second opinion and as a fallback when amsi.dll
/// is unavailable (non-Windows builds or AMSI disabled).
/// </summary>
public sealed class AmsiScanner : IDisposable
{
    private const int S_OK = 0;
    private const int AmsiResultClean = 0;
    private const int AmsiResultDetected = 32768;

    private readonly string _applicationName;
    private readonly object _gate = new();
    private IntPtr _context;
    private bool _initialized;
    private bool _disposed;

    public AmsiScanner(string applicationName = "Manticore")
    {
        _applicationName = string.IsNullOrWhiteSpace(applicationName) ? "Manticore" : applicationName;
    }

    public static bool IsNativeAvailable => OperatingSystem.IsWindows();

    public bool NativeInitialized
    {
        get { lock (_gate) return _initialized && _context != IntPtr.Zero; }
    }

    public AmsiScanResult ScanString(string? content, string contentName = "manticore-scan")
    {
        var classification = AmsiContentClassifier.Classify(content);
        if (string.IsNullOrEmpty(content)) return new AmsiScanResult(false, "Heuristic", AmsiResultClean, classification);

        var nativeResult = TryNativeScanString(content, contentName);
        if (nativeResult is int code)
        {
            var nativeMalicious = code >= AmsiResultDetected;
            return new AmsiScanResult(
                nativeMalicious || classification.IsMalicious,
                nativeMalicious ? "AMSI+Heuristic" : "AMSI",
                code,
                classification);
        }
        return new AmsiScanResult(classification.IsMalicious, "Heuristic", classification.IsMalicious ? AmsiResultDetected : AmsiResultClean, classification);
    }

    public AmsiScanResult ScanBuffer(ReadOnlySpan<byte> content, string contentName = "manticore-scan")
    {
        if (content.IsEmpty) return new AmsiScanResult(false, "Heuristic", AmsiResultClean, AmsiClassification.Clean);
        var text = Encoding.UTF8.GetString(content);
        var classification = AmsiContentClassifier.Classify(text);

        var nativeResult = TryNativeScanBuffer(content, contentName);
        if (nativeResult is int code)
        {
            var nativeMalicious = code >= AmsiResultDetected;
            return new AmsiScanResult(
                nativeMalicious || classification.IsMalicious,
                nativeMalicious ? "AMSI+Heuristic" : "AMSI",
                code,
                classification);
        }
        return new AmsiScanResult(classification.IsMalicious, "Heuristic", classification.IsMalicious ? AmsiResultDetected : AmsiResultClean, classification);
    }

    private int? TryNativeScanString(string content, string contentName)
    {
        if (!TryEnsureContext(out var context)) return null;
        try
        {
            var hr = AmsiScanString(context, content, contentName, IntPtr.Zero, out var result);
            return hr == S_OK ? result : null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            return null;
        }
    }

    private int? TryNativeScanBuffer(ReadOnlySpan<byte> content, string contentName)
    {
        if (!TryEnsureContext(out var context)) return null;
        try
        {
            var buffer = content.ToArray();
            var hr = AmsiScanBuffer(context, buffer, (uint)buffer.Length, contentName, IntPtr.Zero, out var result);
            return hr == S_OK ? result : null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            return null;
        }
    }

    private bool TryEnsureContext(out IntPtr context)
    {
        lock (_gate)
        {
            context = IntPtr.Zero;
            if (_disposed || !OperatingSystem.IsWindows()) return false;
            if (_initialized)
            {
                context = _context;
                return context != IntPtr.Zero;
            }
            _initialized = true;
            try
            {
                var hr = AmsiInitialize(_applicationName, out _context);
                if (hr != S_OK) _context = IntPtr.Zero;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                _context = IntPtr.Zero;
            }
            context = _context;
            return context != IntPtr.Zero;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            if (_context != IntPtr.Zero)
            {
                try { AmsiUninitialize(_context); } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { }
                _context = IntPtr.Zero;
            }
        }
    }

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern int AmsiInitialize(string appName, out IntPtr amsiContext);

    [DllImport("amsi.dll")]
    private static extern void AmsiUninitialize(IntPtr amsiContext);

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern int AmsiScanString(IntPtr amsiContext, string content, string contentName, IntPtr session, out int result);

    [DllImport("amsi.dll")]
    private static extern int AmsiScanBuffer(IntPtr amsiContext, byte[] buffer, uint length, string contentName, IntPtr session, out int result);
}
