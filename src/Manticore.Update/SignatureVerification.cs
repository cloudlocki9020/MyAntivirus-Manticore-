using System.Runtime.InteropServices;

namespace Manticore.Update;

/// <summary>
/// بررسی امضای Authenticode یک فایل اجرایی/DLL روی ویندوز (WinVerifyTrust).
/// برای بستهٔ به‌روزرسانی لازم است: هش بسته فقط می‌گوید «همان بایتی که سرور داد»؛
/// امضای Authenticode می‌گوید «این بایت‌ها را ما ساخته‌ایم».
/// روی غیرویندوز همیشه true است (آن‌جا Authenticode وجود ندارد و تست‌ها اجرا می‌شوند).
/// </summary>
public static class SignatureVerification
{
    private static readonly Guid WinTrustActionGenericVerifyV2 =
        new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public int cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public int cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public int dwUIChoice;
        public int fdwRevocationChecks;
        public int dwUnionChoice;
        public IntPtr pFile;
        public int dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public int dwProvFlags;
        public int dwUIContext;
        public IntPtr pSignatureSettings;
    }

    private const int WTD_UI_NONE = 2;
    private const int WTD_REVOKE_NONE = 0;
    private const int WTD_CHOICE_FILE = 1;
    private const int WTD_STATEACTION_VERIFY = 1;
    private const int WTD_STATEACTION_CLOSE = 2;
    private const int WTD_REVOCATION_CHECK_NONE = 0;
    private const int WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    private const int WTD_SAFER_FLAG = 0x100;
    private const int ERROR_SUCCESS = 0;

    /// <summary>
    /// آیا فایل امضای Authenticode معتبر دارد؟ فایل ناموجود/خطای Win32 → false.
    /// روی غیرویندوز → true.
    /// </summary>
    public static bool HasValidAuthenticode(string path)
    {
        if (!OperatingSystem.IsWindows()) return true;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;
        IntPtr filePath = IntPtr.Zero;
        try
        {
            filePath = Marshal.StringToHGlobalUni(Path.GetFullPath(path));
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePath,
            };
            IntPtr fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            try
            {
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
                var data = new WINTRUST_DATA
                {
                    cbStruct = Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pFile = fileInfoPtr,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    // بدون تماس با شبکه در بررسی خودکار: «تأیید فقط با کش» تا
                    // نصب آفلاین یا در شبکهٔ قطع، گیر نکند.
                    dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG,
                };
                var action = WinTrustActionGenericVerifyV2;
                var status = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                // بستن دستهٔ اعتبارسنجی، حتی وقتی نامعتبر است.
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                _ = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                return status == ERROR_SUCCESS;
            }
            finally
            {
                Marshal.FreeHGlobal(fileInfoPtr);
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException
                                       or ArgumentException or NotSupportedException or IOException)
        {
            return false;
        }
        finally
        {
            if (filePath != IntPtr.Zero) Marshal.FreeHGlobal(filePath);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
}
