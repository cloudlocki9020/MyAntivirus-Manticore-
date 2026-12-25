using System.Runtime.InteropServices;
using Manticore.Core.Diagnostics;

namespace Manticore.Realtime.Etw;

/// <summary>
/// Real-time ETW consumer for the kernel process, network, file and DNS
/// providers. Windows only; Start reports a clear error on other platforms.
/// </summary>
public sealed class EtwSession : IDisposable
{
    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const uint WnodeFlagTracedGuid = 0x00020000;
    private const uint EventControlCodeEnableProvider = 1;
    private const byte TraceLevelVerbose = 5;
    private const byte TraceLevelInformational = 4;
    private const int ErrorAlreadyExists = 183;
    private const int ErrorWmiInstanceNotFound = 4201;
    private const uint EventTraceControlStop = 1;

    private readonly string _sessionName;
    private readonly IReadOnlyList<Guid> _providers;
    private readonly object _gate = new();
    private readonly EventRecordCallback _callback;
    private readonly BufferCallback _bufferCallback;
    private readonly IntPtr _bufferCallbackPtr;
    private ulong _traceHandle;
    private ulong _consumerHandle;
    private IntPtr _propertiesBuffer;
    private IntPtr _loggerNameBuffer;
    private IntPtr _logfileBuffer;
    private int _lastStartError;
    private Task? _pump;
    private CancellationTokenSource? _cts;
    private volatile bool _running;

    public EtwSession(string sessionName = "Manticore-Etw-Realtime", IEnumerable<Guid>? providers = null)
    {
        _sessionName = string.IsNullOrWhiteSpace(sessionName) ? "Manticore-Etw-Realtime" : sessionName;
        var list = new List<Guid>();
        foreach (var provider in providers ?? EtwProviders.DefaultProviders.Select(p => p.ProviderId))
            if (!list.Contains(provider)) list.Add(provider);
        _providers = list;
        _callback = OnEventRecord;
        _bufferCallback = OnBuffer;
        _bufferCallbackPtr = Marshal.GetFunctionPointerForDelegate(_bufferCallback);
    }

    public event Action<EtwEvent>? EventReceived;
    public event Action<string>? Error;

    public bool IsRunning => _running;

    public static bool IsSupported => OperatingSystem.IsWindows();

    public bool Start(out string error)
    {
        error = string.Empty;
        lock (_gate)
        {
            if (_running) return true;
            if (!OperatingSystem.IsWindows())
            {
                error = "ETW real-time sessions are only available on Windows.";
                return false;
            }
            try
            {
                if (!StartTrace())
                {
                    error = "Failed to start ETW session: " + _lastStartError;
                    return false;
                }
                if (!EnableProviders(out error))
                {
                    StopNative();
                    return false;
                }
                if (!OpenConsumer(out error))
                {
                    StopNative();
                    return false;
                }
                _cts?.Dispose();
                _cts = new CancellationTokenSource();
                _running = true;
                _pump = Task.Run(Pump);
                return true;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or COMException)
            {
                error = "ETW is unavailable: " + ex.Message;
                StopNative();
                return false;
            }
        }
    }

    private bool StartTrace()
    {
        var size = Marshal.SizeOf<EventTraceProperties>();
        var nameBytes = (_sessionName.Length + 1) * sizeof(char);
        var totalSize = size + nameBytes;
        // بافر خواص یک بار برای این نشست ساخته می‌شود؛ قبلاً هر Start آن را آزاد و
        // دوباره تخصیص می‌داد.
        if (_propertiesBuffer == IntPtr.Zero)
            _propertiesBuffer = Marshal.AllocHGlobal(totalSize);

        var props = new EventTraceProperties
        {
            Wnode = new WnodeHeader
            {
                BufferSize = (uint)totalSize,
                ClientContext = 1,
                Flags = WnodeFlagTracedGuid
            },
            BufferSize = 64,
            MinimumBuffers = 4,
            MaximumBuffers = 64,
            MaximumFileSize = 0,
            LogFileMode = EventTraceRealTimeMode,
            FlushTimer = 1,
            LoggerNameOffset = (uint)size,
            LogFileNameOffset = 0
        };
        Marshal.StructureToPtr(props, _propertiesBuffer, false);
        Marshal.Copy(_sessionName.ToCharArray(), 0, _propertiesBuffer + (int)size, _sessionName.Length);
        Marshal.WriteInt16(_propertiesBuffer + (int)size + _sessionName.Length * sizeof(char), 0);

        var status = StartTraceW(out _traceHandle, _sessionName, _propertiesBuffer);
        _lastStartError = status;
        if (status == ErrorAlreadyExists)
        {
            ControlTraceW(0, _sessionName, _propertiesBuffer, EventTraceControlStop);
            Marshal.StructureToPtr(props, _propertiesBuffer, false);
            Marshal.Copy(_sessionName.ToCharArray(), 0, _propertiesBuffer + (int)size, _sessionName.Length);
            Marshal.WriteInt16(_propertiesBuffer + (int)size + _sessionName.Length * sizeof(char), 0);
            status = StartTraceW(out _traceHandle, _sessionName, _propertiesBuffer);
            _lastStartError = status;
        }
        return status == 0;
    }

    private void unsafeFree()
    {
        if (_propertiesBuffer != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_propertiesBuffer);
            _propertiesBuffer = IntPtr.Zero;
        }
    }

    private bool EnableProviders(out string error)
    {
        error = string.Empty;
        foreach (var provider in _providers)
        {
            // سطح «اطلاعات» (4) به‌جای Verbose (5): Kernel-File در سطح Verbose هر
            // خواندن/نوشتن فایل را رویداد می‌کند و CPU را بالا می‌برد؛ سطح 4 همان
            // رویدادهای لازم (Process/DNS/Network) را می‌دهد.
            var hr = EnableTraceEx2(_traceHandle, provider, EventControlCodeEnableProvider,
                TraceLevelInformational, 0, 0, 0, IntPtr.Zero);
            if (hr != 0)
            {
                error = $"Failed to enable ETW provider {provider}: Win32 error {hr}";
                return false;
            }
        }
        return true;
    }

    private bool OpenConsumer(out string error)
    {
        error = string.Empty;
        // ساختار EVENT_TRACE_LOGFILEW باید دقیقاً با etw.h هم‌اندازه باشد وگرنه
        // OpenTraceW فیلدها را در آفست‌های اشتباه می‌خواند. اندازه‌ی درست روی x64
        // 456 بایت است (LogFileName 0، LoggerName 8، CurrentTime 16،
        // ProcessTraceMode 28، CurrentEvent 32، LogfileHeader 128،
        // BufferCallback 408، EventRecordCallback 432، Context 448).
        var logFileSize = Marshal.SizeOf<EventTraceLogfile>();
        if (logFileSize != 456)
        {
            error = $"Internal error: EVENT_TRACE_LOGFILEW layout is {logFileSize} bytes, expected 456.";
            return false;
        }
        // نام لاگر باید تا پایان ProcessTrace در حافظهٔ غیرمدیریت‌شده زنده بماند؛
        // آزاد کردنش بلافاصله بعد از OpenTraceW باعث می‌شد OpenTraceW/ProcessTrace
        // با خطای مبهم (Win32 error 0) شکست بخورد.
        _loggerNameBuffer = Marshal.StringToHGlobalUni(_sessionName);
        var logFile = new EventTraceLogfile
        {
            LoggerName = _loggerNameBuffer,
            ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord,
            // BufferCallback باید IntPtr.Zero نباشد و گرنه ETW مصرف‌کننده را
            // «بدون بافر» می‌بیند و هیچ رویدادی تحویل نمی‌دهد. یک callback که
            // همیشه true برمی‌گرداند یعنی «ادامه بده».
            BufferCallback = _bufferCallbackPtr,
            EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_callback)
        };
        var buffer = Marshal.AllocHGlobal(Marshal.SizeOf<EventTraceLogfile>());
        Marshal.StructureToPtr(logFile, buffer, false);
        try
        {
            _consumerHandle = OpenTraceW(buffer);
            if (_consumerHandle == 0 || _consumerHandle == ulong.MaxValue)
            {
                error = "Failed to open ETW trace consumer: " + Marshal.GetLastWin32Error();
                return false;
            }
            return true;
        }
        finally
        {
            // EVENT_TRACE_LOGFILEW باید تا پایان ProcessTrace در حافظهٔ غیرمدیریت‌شده
            // زنده بماند؛ آزاد کردنش بلافاصله بعد از OpenTraceW باعث می‌شد
            // ProcessTrace بدون هیچ رویدادی برگردد (نشست باز بود ولی حلقهٔ مصرف
            // هیچ‌وقت واقعاً شروع نمی‌شد). با Dispose آزاد می‌شود.
            _logfileBuffer = buffer;
        }
    }

    private void Pump()
    {
        try
        {
            var handle = _consumerHandle;
            var result = ProcessTrace(ref handle, 1, IntPtr.Zero, IntPtr.Zero);
            if (result != 0 && _running)
                SafeError($"ETW ProcessTrace ended with status {result}.");
            else if (result == 0 && _running)
                // ProcessTrace بی‌خطا برگشت در حالی که نشست هنوز باز است: یعنی
                // هیچ رویدادی نرسید و حلقهٔ مصرف‌کننده بسته شد. بدون این خط،
                // IsRunning دروغ می‌گفت و کاربر فقط «۰ رویداد» می‌دید.
                SafeError("ETW ProcessTrace returned 0 while the session was still active (no events delivered).");
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or COMException)
        {
            SafeError("ETW consumer failed: " + ex.Message);
        }
    }

    // بافر بازاستفاده برای بدنهٔ رویداد: قبلاً برای هر رویداد ETW (هزاران در ثانیه)
    // یک byte[] جدید تخصیص می‌یافت. callback روی نخ ProcessTrace اجرا می‌شود، پس
    // thread-static کافی است و هم‌زمانی ندارد.
    [ThreadStatic] private static byte[]? _eventBuffer;

    private void OnEventRecord(IntPtr recordPtr)
    {
        if (recordPtr == IntPtr.Zero) return;
        try
        {
            var record = Marshal.PtrToStructure<EventRecord>(recordPtr);
            if (record.UserData == IntPtr.Zero || record.UserDataLength == 0) return;
            var length = (int)record.UserDataLength;
            var bytes = _eventBuffer;
            if (bytes is null || bytes.Length < length)
            {
                bytes = new byte[Math.Max(length, 512)];
                _eventBuffer = bytes;
            }
            Marshal.Copy(record.UserData, bytes, 0, length);
            var header = record.EventHeader;
            var decoded = EtwEventDecoder.Decode(
                header.ProviderId,
                header.EventDescriptor.Id,
                bytes.AsSpan(0, length),
                (int)header.ProcessId,
                header.TimeStamp);
            if (decoded is null) return;
            try { EventReceived?.Invoke(decoded); } catch (Exception innerEx) { AppLog.Swallow("EtwSession", innerEx); }
        }
        catch (Exception ex) when (ex is ArgumentException or AccessViolationException or InvalidOperationException)
        {
            SafeError("ETW event decode failed: " + ex.Message);
        }
    }

    private void SafeError(string message)
    {
        try { Error?.Invoke(message); } catch (Exception innerEx) { AppLog.Swallow("EtwSession", innerEx); }
    }

    public void Dispose()
    {
        Task? pump;
        lock (_gate)
        {
            if (!_running && _traceHandle == 0) return;
            _running = false;
            try { _cts?.Cancel(); } catch (ObjectDisposedException) { }
            StopNative();
            pump = _pump;
            _pump = null;
        }
        // ProcessTrace پس از CloseTrace برمی‌گردد؛ انتظار کوتاه بیرون از قفل تا
        // از استفادهٔ هم‌زمان callback با بافرهای آزادشده جلوگیری شود.
        try { pump?.Wait(TimeSpan.FromSeconds(2)); } catch (Exception innerEx) { AppLog.Swallow("EtwSession", innerEx); }
        GC.SuppressFinalize(this);
    }

    private void StopNative()
    {
        if (_consumerHandle != 0 && _consumerHandle != ulong.MaxValue)
        {
            try { CloseTrace(_consumerHandle); } catch (Exception innerEx) { AppLog.Swallow("EtwSession", innerEx); }
            _consumerHandle = 0;
        }
        // بعد از CloseTrace دیگر کسی به نام لاگر یا EVENT_TRACE_LOGFILEW اشاره نمی‌کند.
        if (_loggerNameBuffer != IntPtr.Zero)
        {
            try { Marshal.FreeHGlobal(_loggerNameBuffer); } catch (Exception innerEx) { AppLog.Swallow("EtwSession", innerEx); }
            _loggerNameBuffer = IntPtr.Zero;
        }
        if (_logfileBuffer != IntPtr.Zero)
        {
            try { Marshal.FreeHGlobal(_logfileBuffer); } catch (Exception innerEx) { AppLog.Swallow("EtwSession", innerEx); }
            _logfileBuffer = IntPtr.Zero;
        }
        if (_traceHandle != 0)
        {
            try
            {
                if (_propertiesBuffer != IntPtr.Zero)
                {
                    var status = ControlTraceW(_traceHandle, _sessionName, _propertiesBuffer, EventTraceControlStop);
                    if (status != 0 && status != ErrorWmiInstanceNotFound)
                        ControlTraceW(0, _sessionName, _propertiesBuffer, EventTraceControlStop);
                }
            }
            catch (Exception ex) { AppLog.Swallow("EtwSession", ex); }
            _traceHandle = 0;
        }
        unsafeFree();
        _cts?.Dispose();
        _cts = null;
    }

    private delegate void EventRecordCallback(IntPtr eventRecord);

    // BufferCallback: هر بار که بافر پر می‌شود صدا زده می‌شود؛ true = ادامه.
    private delegate bool BufferCallback(IntPtr logfile);

    private static bool OnBuffer(IntPtr logfile) => true;

    [StructLayout(LayoutKind.Sequential)]
    private struct WnodeHeader
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceProperties
    {
        public WnodeHeader Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SystemTime
    {
        public ushort Year;
        public ushort Month;
        public ushort DayOfWeek;
        public ushort Day;
        public ushort Hour;
        public ushort Minute;
        public ushort Second;
        public ushort Milliseconds;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TimeZoneInformation
    {
        public int Bias;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string StandardName;
        public SystemTime StandardDate;
        public int StandardBias;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DaylightName;
        public SystemTime DaylightDate;
        public int DaylightBias;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TraceLogfileHeader
    {
        public uint BufferSize;
        public uint Version;
        public uint ProviderVersion;
        public uint NumberOfProcessors;
        public long EndTime;
        public uint TimerResolution;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint BuffersWritten;
        public Guid LogInstanceGuid;
        public IntPtr LoggerName;
        public IntPtr LogFileName;
        public TimeZoneInformation TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceHeader
    {
        public ushort Size;
        public ushort FieldTypeFlags;
        public uint VersionTypeLevel;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid Guid;
        public ulong ProcessorTime;
        public uint ClientContext;
        public uint Padding;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTrace
    {
        public EventTraceHeader Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public IntPtr MofData;
        public uint MofLength;
        public uint ClientContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceLogfile
    {
        public IntPtr LogFileName;
        public IntPtr LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public EventTrace CurrentEvent;
        public TraceLogfileHeader LogfileHeader;
        public IntPtr BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public IntPtr EventRecordCallback;
        public uint IsKernelTrace;
        public IntPtr Context;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventDescriptor
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventHeader
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EventDescriptor EventDescriptor;
        public ulong ProcessorTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventRecord
    {
        public EventHeader EventHeader;
        public uint BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public IntPtr ExtendedData;
        public IntPtr UserData;
        public IntPtr UserContext;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int StartTraceW(out ulong traceHandle, string instanceName, IntPtr properties);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int ControlTraceW(ulong traceHandle, string instanceName, IntPtr properties, uint controlCode);

    [DllImport("advapi32.dll")]
    private static extern int EnableTraceEx2(ulong traceHandle, Guid providerId, uint controlCode, byte level,
        ulong matchAnyKeyword, ulong matchAllKeyword, uint timeout, IntPtr enableParameters);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern ulong OpenTraceW(IntPtr logfile);

    [DllImport("advapi32.dll")]
    private static extern int ProcessTrace(ref ulong handleArray, uint handleCount, IntPtr startTime, IntPtr endTime);

    [DllImport("advapi32.dll")]
    private static extern int CloseTrace(ulong traceHandle);
}
