using System;
using System.Runtime.InteropServices;

namespace Manticore.App;

/// <summary>
/// خواندن مصرف CPU کل سیستم از GetSystemTimes (بدون PerformanceCounter).
/// مقدار برگشتی درصد ۰..۱۰۰ است؛ اگر خواندن ممکن نباشد ۱- برمی‌گردد.
/// </summary>
internal static class SystemDiagnostics
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;
        public ulong Value => ((ulong)High << 32) | Low;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);

    private static ulong _lastIdle;
    private static ulong _lastKernel;
    private static ulong _lastUser;
    private static bool _hasSample;
    private static readonly object Gate = new();

    public static double GetSystemCpuPercent()
    {
        lock (Gate)
        {
            if (!GetSystemTimes(out var idle, out var kernel, out var user)) return -1;
            ulong idleNow = idle.Value, kernelNow = kernel.Value, userNow = user.Value;
            if (!_hasSample)
            {
                _lastIdle = idleNow;
                _lastKernel = kernelNow;
                _lastUser = userNow;
                _hasSample = true;
                return -1;
            }
            ulong idleDelta = idleNow - _lastIdle;
            ulong kernelDelta = kernelNow - _lastKernel;
            ulong userDelta = userNow - _lastUser;
            _lastIdle = idleNow;
            _lastKernel = kernelNow;
            _lastUser = userNow;
            // kernel time includes idle time, so the busy total is (kernel - idle) + user
            ulong total = kernelDelta + userDelta;
            if (total == 0) return 0;
            double busy = total - Math.Min(idleDelta, total);
            return Math.Clamp(busy / total * 100.0, 0, 100);
        }
    }
}
