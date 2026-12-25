using System;
using System.Runtime.InteropServices;

namespace Manticore.App;

/// <summary>
/// خواندن سبک اطلاعات فرآیند از ویندوز (شناسه‌ی پدر) بدون WMI، تا رادار
/// فرآیندها بتواند زنجیره‌ی والد→فرزند را برای تشخیص زنجیره‌های مشکوک ببیند.
/// </summary>
internal static class NativeProcess
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int InfoClassProcessBasicInformation = 0;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr handle, int infoClass,
        ref ProcessBasicInformation info, int length, out int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    /// <summary>شناسه‌ی فرآیند پدر، یا ۰ اگر قابل خواندن نباشد.</summary>
    public static int GetParentPid(int pid)
    {
        if (pid <= 0) return 0;
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero) return 0;
        try
        {
            var info = new ProcessBasicInformation();
            var status = NtQueryInformationProcess(handle, InfoClassProcessBasicInformation, ref info,
                Marshal.SizeOf<ProcessBasicInformation>(), out _);
            if (status != 0) return 0;
            var parent = info.InheritedFromUniqueProcessId.ToInt64();
            return parent > 0 && parent <= int.MaxValue ? (int)parent : 0;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
            or InvalidOperationException or DllNotFoundException or EntryPointNotFoundException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("NativeProcess.GetParentPid", ex);
            return 0;
        }
        finally
        {
            CloseHandle(handle);
        }
    }
}
