using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace Manticore.Firewall;

public sealed record TcpConnectionInfo(
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    string State,
    int ProcessId,
    string ProcessName);

/// <summary>
/// Enumerates active IPv4 TCP endpoints with owning PIDs via iphlpapi's
/// GetExtendedTcpTable (no external dependencies). Read-only monitoring;
/// used by the real-time loop to correlate processes with network activity.
/// </summary>
public static class WindowsNetworkConnectionMonitor
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const int ErrorInsufficientBuffer = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder,
        int ulAf, int tableClass, uint reserved);

    private static readonly Dictionary<int, string> ProcessNames = new();

    private static readonly Dictionary<int, string> TcpStates = new()
    {
        [1] = "Closed", [2] = "Listen", [3] = "SYN_SENT", [4] = "SYN_RCVD", [5] = "Established",
        [6] = "FIN_WAIT1", [7] = "FIN_WAIT2", [8] = "CloseWait", [9] = "Closing", [10] = "LastAck", [11] = "TimeWait", [12] = "DeleteTCB"
    };

    // ایندکس مستقیم وضعیت → رشته (به‌جای جست‌وجوی دیکشنری برای هر ردیف).
    private static readonly string[] TcpStateNames =
    {
        "Unknown", "Closed", "Listen", "SYN_SENT", "SYN_RCVD", "Established",
        "FIN_WAIT1", "FIN_WAIT2", "CloseWait", "Closing", "LastAck", "TimeWait", "DeleteTCB"
    };

    /// <summary>نام وضعیت TCP از شمارهٔ MIB؛ بدون تخصیص و بدون جست‌وجوی دیکشنری.</summary>
    private static string StateName(int state) =>
        state >= 0 && state < TcpStateNames.Length ? TcpStateNames[state] : state.ToString();

    public static IReadOnlyList<TcpConnectionInfo> GetConnections()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return Array.Empty<TcpConnectionInfo>();
        var size = 0;
        var result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
        if (result != ErrorInsufficientBuffer || size <= 0) return Array.Empty<TcpConnectionInfo>();
        // بافر thread-static: هر پیمایش AllocHGlobal/FreeHGlobal می‌کرد؛ بافر
        // رشد می‌کند و دوباره استفاده می‌شود (پیمایش هر ۱۵ ثانیه).
        var buffer = EnsureBuffer(ref size);
        try
        {
            result = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
            if (result != 0) return Array.Empty<TcpConnectionInfo>();
            var count = Marshal.ReadInt32(buffer);
            var rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            var list = new List<TcpConnectionInfo>(count);
            var ptr = IntPtr.Add(buffer, 4);
            var states = TcpStates;
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(ptr);
                ptr = IntPtr.Add(ptr, rowSize);
                if (row.OwningPid == 0) continue;
                var local = AddressToString(row.LocalAddr);
                var remote = AddressToString(row.RemoteAddr);
                list.Add(new TcpConnectionInfo(
                    local, SwapPort(row.LocalPort),
                    remote, SwapPort(row.RemotePort),
                    StateName(row.State),
                    (int)row.OwningPid,
                    ResolveProcess((int)row.OwningPid)));
            }
            return list;
        }
        finally
        {
            // بافر نگه داشته می‌شود؛ فقط اگر بزرگ‌تر از سقف شد آزاد می‌شود.
            if (size > MaxRetainedBufferBytes)
            {
                Marshal.FreeHGlobal(buffer);
                _tableBuffer = IntPtr.Zero;
                _tableBufferSize = 0;
            }
        }
    }

    private const int MaxRetainedBufferBytes = 4 * 1024 * 1024;

    [ThreadStatic] private static IntPtr _tableBuffer;
    [ThreadStatic] private static int _tableBufferSize;

    private static IntPtr EnsureBuffer(ref int size)
    {
        if (_tableBuffer != IntPtr.Zero && _tableBufferSize >= size) return _tableBuffer;
        if (_tableBuffer != IntPtr.Zero) Marshal.FreeHGlobal(_tableBuffer);
        _tableBuffer = Marshal.AllocHGlobal(size);
        _tableBufferSize = size;
        return _tableBuffer;
    }

    private static int SwapPort(uint port) => (int)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

    /// <summary>
    /// تبدیل آدرس IPv4 خام به رشته با کش کوچک؛ در یک پیمایش معمولاً ده‌ها ردیف
    /// آدرس یکسان (۰.۰.۰.۰ یا آدرس سرور محلی) دارند و ساخت IPAddress و ToString
    /// برای هر ردیف تخصیص اضافه می‌ساخت.
    /// </summary>
    private static string AddressToString(uint address)
    {
        // کش thread-static باید تنبل ساخته شود؛ نسخهٔ قبلی فیلد را هرگز مقدار
        // نمی‌داد (هشدار CS0649) و کش عملاً بی‌اثر بود.
        var cache = _addressCache ??= new Dictionary<uint, string>(64);
        if (cache.TryGetValue(address, out var cached)) return cached;
        var text = new IPAddress(address).ToString();
        if (cache.Count < 1024) cache[address] = text;
        return text;
    }

    [ThreadStatic] private static Dictionary<uint, string>? _addressCache;

    private static string ResolveProcess(int pid)
    {
        lock (ProcessNames)
        {
            if (ProcessNames.TryGetValue(pid, out var cached)) return cached;
            try
            {
                using var process = Process.GetProcessById(pid);
                var name = process.ProcessName;
                // پاک‌سازی کامل در سقف، نام همهٔ PIDهای زنده را هم دور می‌ریخت؛
                // به‌جای آن فقط ورودی‌های کهنه (PIDهای دیگر موجود نیستند) حذف می‌شوند.
                if (ProcessNames.Count > 2048) PruneDeadProcesses();
                ProcessNames[pid] = name;
                return name;
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // PID در حین خواندن بسته شد؛ یک بار لاگ سوئیپ (نه برای هر اتصال) کافی است.
                Manticore.Core.Diagnostics.AppLog.Swallow("WindowsNetworkConnectionMonitor.ResolveProcess", ex);
                return "unknown";
            }
        }
    }

    /// <summary>حذف نام PIDهایی که دیگر وجود ندارند (باید زیر قفل ProcessNames صدا زده شود).</summary>
    private static void PruneDeadProcesses()
    {
        List<int>? dead = null;
        foreach (var pid in ProcessNames.Keys)
        {
            if (IsProcessAlive(pid)) continue;
            (dead ??= new List<int>()).Add(pid);
        }
        if (dead is null) return;
        foreach (var pid in dead) ProcessNames.Remove(pid);
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return !process.HasExited;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("WindowsNetworkConnectionMonitor.ResolveProcessName", ex);
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public int State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }
}
