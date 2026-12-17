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

    public static IReadOnlyList<TcpConnectionInfo> GetConnections()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return Array.Empty<TcpConnectionInfo>();
        var size = 0;
        var result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
        if (result != ErrorInsufficientBuffer || size <= 0) return Array.Empty<TcpConnectionInfo>();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            result = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
            if (result != 0) return Array.Empty<TcpConnectionInfo>();
            var count = Marshal.ReadInt32(buffer);
            var rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            var list = new List<TcpConnectionInfo>(count);
            var ptr = IntPtr.Add(buffer, 4);
            var states = new Dictionary<int, string>
            {
                [1] = "Closed", [2] = "Listen", [3] = "SYN_SENT", [4] = "SYN_RCVD", [5] = "Established",
                [6] = "FIN_WAIT1", [7] = "FIN_WAIT2", [8] = "CloseWait", [9] = "Closing", [10] = "LastAck", [11] = "TimeWait", [12] = "DeleteTCB"
            };
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(ptr);
                ptr = IntPtr.Add(ptr, rowSize);
                if (row.OwningPid == 0) continue;
                var local = new IPAddress(row.LocalAddr).ToString();
                var remote = new IPAddress(row.RemoteAddr).ToString();
                list.Add(new TcpConnectionInfo(
                    local, SwapPort(row.LocalPort),
                    remote, SwapPort(row.RemotePort),
                    states.GetValueOrDefault(row.State, row.State.ToString()),
                    (int)row.OwningPid,
                    ResolveProcess((int)row.OwningPid)));
            }
            return list;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static int SwapPort(uint port) => (int)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

    private static string ResolveProcess(int pid)
    {
        lock (ProcessNames)
        {
            if (ProcessNames.TryGetValue(pid, out var cached)) return cached;
            try
            {
                using var process = Process.GetProcessById(pid);
                var name = process.ProcessName;
                if (ProcessNames.Count > 2048) ProcessNames.Clear();
                ProcessNames[pid] = name;
                return name;
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                return "unknown";
            }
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
