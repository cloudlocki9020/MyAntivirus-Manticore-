using System.Runtime.InteropServices;
using System.Text;

namespace Manticore.Realtime.Amsi;

/// <summary>
/// نتیجهٔ خام تلاش برای صحبت با amsi.dll. برای عیب‌یابی «چرا AMSI بومی کار
/// نمی‌کند» استفاده می‌شود (مثلاً وقتی amsi.dll بارگذاری می‌شود ولی
/// AmsiInitialize خطا برمی‌گرداند).
/// </summary>
public sealed record AmsiNativeProbe(
    bool Available,
    bool Initialized,
    int InitializeHResult,
    string Detail);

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
    private bool _nativeUnavailable;
    private bool _disposed;
    private int _disposedFlag;

    public AmsiScanner(string applicationName = "Manticore")
    {
        _applicationName = string.IsNullOrWhiteSpace(applicationName) ? "Manticore" : applicationName;
    }

    public static bool IsNativeAvailable => OperatingSystem.IsWindows();

    /// <summary>
    /// امتحان کامل amsi.dll: بارگذاری کتابخانه، ساخت context و برگرداندن کد
    /// خطای دقیق (HResult) تا معلوم شود AMSI نصب/فعال است یا نه.
    /// </summary>
    public static AmsiNativeProbe ProbeNative()
    {
        if (!OperatingSystem.IsWindows())
            return new AmsiNativeProbe(false, false, 0, "AMSI is only available on Windows.");
        try
        {
            var hr = AmsiInitialize("Manticore", out var context);
            if (hr != S_OK || context == IntPtr.Zero)
            {
                var code = hr == S_OK ? 0 : hr;
                return new AmsiNativeProbe(true, false, code,
                    $"AmsiInitialize failed: 0x{code:X8} ({Marshal.GetExceptionForHR(code)?.Message ?? "unknown"})");
            }
            AmsiUninitialize(context);
            return new AmsiNativeProbe(true, true, 0, "AmsiInitialize succeeded.");
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            return new AmsiNativeProbe(false, false, 0, "amsi.dll is unavailable: " + ex.Message);
        }
    }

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
        // نتیجهٔ بومی اول گرفته می‌شود تا وقتی AMSI بومی در دسترس نیست، از تبدیل
        // UTF-8 و ساخت رشتهٔ کامل صرف‌نظر نکنیم... ولی کلاس‌بند همیشه باید اجرا شود.
        var nativeResult = TryNativeScanBuffer(content, contentName);
        var classification = AmsiContentClassifier.Classify(Encoding.UTF8.GetString(content));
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

    // بافر بازاستفاده برای AmsiScanBuffer (P/Invoke آرایهٔ مدیریت‌شده می‌خواهد):
    // قبلاً برای هر اسکن یک byte[] تازه کپی می‌شد.
    [ThreadStatic] private static byte[]? _scanBuffer;

    private int? TryNativeScanBuffer(ReadOnlySpan<byte> content, string contentName)
    {
        if (!TryEnsureContext(out var context)) return null;
        try
        {
            var buffer = _scanBuffer;
            if (buffer is null || buffer.Length < content.Length)
            {
                buffer = new byte[Math.Max(content.Length, 4096)];
                _scanBuffer = buffer;
            }
            content.CopyTo(buffer);
            try
            {
                var hr = AmsiScanBuffer(context, buffer, (uint)content.Length, contentName, IntPtr.Zero, out var result);
                return hr == S_OK ? result : null;
            }
            finally
            {
                // بافر بین اسکن‌ها بازاستفاده می‌شود؛ پاک کردنش جلوی ماندن محتوای
                // فایل قبلی در حافظهٔ فرایند (و نشت آن به اسکن/گزارش بعدی) را می‌گیرد.
                Array.Clear(buffer, 0, content.Length);
            }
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
            if (_disposed || _nativeUnavailable || !OperatingSystem.IsWindows()) return false;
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
            if (_context == IntPtr.Zero) _nativeUnavailable = true;
            context = _context;
            return context != IntPtr.Zero;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        lock (_gate)
        {
            _disposed = true;
            if (_context != IntPtr.Zero)
            {
                try { AmsiUninitialize(_context); } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { }
                _context = IntPtr.Zero;
            }
        }
        GC.SuppressFinalize(this);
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
