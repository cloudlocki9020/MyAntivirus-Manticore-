using System.Runtime.InteropServices;

namespace Manticore.Update;

/// <summary>
/// بررسی امضای Authenticode فایل‌های اجرایی. به‌روزرسانی محصول (exe/dll/sys) فقط
/// وقتی پذیرفته می‌شود که امضای دیجیتال معتبر و قابل‌اعتماد داشته باشد؛ فایل بدون
/// امضا یا با امضای دست‌کاری‌شده رد می‌شود.
/// </summary>
public static class SignatureVerification
{
    /// <summary>نام‌های ممکن اعتماد (trust) برای امضای Authenticode ویندوز.</summary>
    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
        new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static bool HasValidAuthenticode(string path)
    {
        // روی غیرویندوز Authenticode وجود ندارد؛ ProductUpdateInstaller خودش
        // جداگانه گارد می‌کند و تست دور دوم همان رفتار (permissive) را می‌سنجد.
        if (!OperatingSystem.IsWindows()) return true;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;
        try
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = path,
            };
            var fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            try
            {
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
                var data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = 2, // WTD_UI_NONE
                    fdwRevocationChecks = 0, // WTD_REVOKE_NONE
                    dwUnionChoice = 1, // WTD_CHOICE_FILE
                    pFile = fileInfoPtr,
                    dwStateAction = 0, // WTD_STATEACTION_IGNORE
                    dwProvFlags = 0x00001000, // WTD_REVOCATION_CHECK_NONE
                };
                var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                var status = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                return status == 0;
            }
            finally
            {
                Marshal.FreeHGlobal(fileInfoPtr);
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException
            or MarshalDirectiveException or ArgumentException)
        {
            return false;
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid actionId, ref WINTRUST_DATA data);

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }
}
