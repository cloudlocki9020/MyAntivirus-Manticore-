using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Manticore.App;

/// <summary>
/// خواندن یک نمونهٔ کوچک از حافظهٔ یک پروسهٔ زنده برای MemoryAnalyzer.
/// از <c>ReadProcessMemory</c> روی ناحیهٔ حافظهٔ قابل خواندن استفاده می‌کند
/// (نه dump کامل: ‎MiniDumpWriteDump‎ نیاز به فایل موقت و مجوزهای بیشتر دارد).
/// خروجی همیشه محدود است تا حافظهٔ برنامه منفجر نشود و روی پروسه‌های محافظت‌شده
/// یا دسترسی‌نداشته، بی‌صدا <c>null</c> برمی‌گرداند.
/// </summary>
internal static class MemorySnapshot
{
    private const int MaxSnapshotBytes = 2 * 1024 * 1024;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr process, IntPtr baseAddress,
        byte[] buffer, int size, out int bytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualQueryEx(IntPtr process, IntPtr address,
        out MemoryBasicInformation buffer, IntPtr length);

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryBasicInformation
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    private const uint ProcessVmRead = 0x0010;
    private const uint ProcessQueryInformation = 0x0400;
    private const uint MemCommit = 0x1000;
    private const uint PageNoAccess = 0x01;
    private const uint PageGuard = 0x100;

    /// <summary>
    /// نمونهٔ حافظه از پروسه: حداکثر ۲ مگابایت از ناحیه‌های خواندنی/اجرایی
    /// (Commit و بدون Guard/NoAccess). اگر پروسه در دسترس نباشد null.
    /// </summary>
    public static byte[]? TryCapture(Process process)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (!OperatingSystem.IsWindows()) return null;
        var pid = 0;
        try { pid = process.Id; }
        catch (InvalidOperationException) { return null; }
        catch (System.ComponentModel.Win32Exception) { return null; }
        if (pid <= 4) return null;

        var handle = OpenProcess(ProcessVmRead | ProcessQueryInformation, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var chunks = new List<byte[]>();
            var total = 0;
            var address = IntPtr.Zero;
            var mbi = default(MemoryBasicInformation);
            var mbiSize = (IntPtr)Marshal.SizeOf<MemoryBasicInformation>();
            var queried = 0;
            while (total < MaxSnapshotBytes && queried++ < 4096)
            {
                if (VirtualQueryEx(handle, address, out mbi, mbiSize) == IntPtr.Zero) break;
                var size = (long)mbi.RegionSize;
                if (size <= 0) break;
                if (mbi.State == MemCommit && (mbi.Protect & (PageGuard | PageNoAccess)) == 0)
                {
                    var take = (int)Math.Min(size, MaxSnapshotBytes - total);
                    if (take > 0)
                    {
                        var buffer = new byte[take];
                        if (ReadProcessMemory(handle, mbi.BaseAddress, buffer, take, out var read) && read > 0)
                        {
                            if (read < take) Array.Resize(ref buffer, read);
                            chunks.Add(buffer);
                            total += read;
                        }
                    }
                }
                var next = unchecked((long)mbi.BaseAddress.ToInt64() + size);
                if (next <= address.ToInt64()) break;
                address = (IntPtr)next;
            }
            if (total == 0) return null;
            var result = new byte[total];
            var offset = 0;
            foreach (var chunk in chunks)
            {
                Buffer.BlockCopy(chunk, 0, result, offset, chunk.Length);
                offset += chunk.Length;
            }
            return result;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
            or InvalidOperationException or OverflowException or OutOfMemoryException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("MemorySnapshot.TryCapture", ex);
            return null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }
}
