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

    /// <summary>
    /// ناشر گواهی امضای Authenticode فایل (Subject CN) اگر فایل امضای معتبر
    /// داشته باشد؛ وگرنه null. برای این‌که به‌روزرسانی خودکار فقط بستهٔ امضاشده
    /// با گواهی خود Manticore را بپذیرد (نه هر گواهی معتبر دیگری).
    /// </summary>
    public static string? GetSignerSubject(string path)
    {
        if (!OperatingSystem.IsWindows()) return null;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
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
                    dwUIChoice = 2,
                    fdwRevocationChecks = 0,
                    dwUnionChoice = 1,
                    pFile = fileInfoPtr,
                    dwStateAction = 1, // WTD_STATEACTION_VERIFY
                    dwProvFlags = 0x00001000,
                };
                var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                var status = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                if (status != 0)
                {
                    data.dwStateAction = 2; // WTD_STATEACTION_CLOSE
                    WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                    return null;
                }
                var provider = WTHelperProvDataFromStateData(data.hWVTStateData);
                var signer = provider != IntPtr.Zero
                    ? WTHelperGetProvSignerFromChain(provider, 0, false, 0)
                    : IntPtr.Zero;
                string? subject = null;
                if (signer != IntPtr.Zero)
                {
                    var certInfo = WTHelperGetProvCertFromChain(signer, 0);
                    if (certInfo != IntPtr.Zero)
                    {
                        var certPtr = Marshal.ReadIntPtr(certInfo, IntPtr.Size == 8 ? 8 : 4);
                        if (certPtr != IntPtr.Zero) subject = GetCertSubject(certPtr);
                    }
                }
                data.dwStateAction = 2;
                WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                return subject;
            }
            finally
            {
                Marshal.FreeHGlobal(fileInfoPtr);
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException
            or MarshalDirectiveException or ArgumentException)
        {
            return null;
        }
    }

    private static string? GetCertSubject(IntPtr certContext)
    {
        // CERT_CONTEXT: dwCertEncodingType (4), pbCertEncoded (ptr), cbCertEncoded (4),
        // pCertInfo (ptr). pCertInfo → CERT_INFO → Subject (CERT_NAME_BLOB).
        var certInfo = Marshal.ReadIntPtr(certContext, IntPtr.Size == 8 ? 16 : 12);
        if (certInfo == IntPtr.Zero) return null;
        var subjectBlob = Marshal.ReadIntPtr(certInfo, IntPtr.Size == 8 ? 32 : 24);
        var subjectSize = Marshal.ReadInt32(certInfo, IntPtr.Size == 8 ? 40 : 28);
        if (subjectBlob == IntPtr.Zero || subjectSize <= 0) return null;
        var bytes = new byte[subjectSize];
        Marshal.Copy(subjectBlob, bytes, 0, subjectSize);
        // Subject به‌صورت DER است؛ نام CN را با یک جست‌وجوی ساده از آن بیرون می‌کشیم.
        var text = System.Text.Encoding.Latin1.GetString(bytes);
        var marker = "\nCN=";
        var idx = text.IndexOf(marker, StringComparison.Ordinal);
        if (idx < 0) return null;
        var start = idx + marker.Length;
        var end = text.IndexOf('\n', start);
        return end > start ? text[start..end] : text[start..];
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner, bool fCounterSigner, uint idxCounterSigner);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr pSgnr, uint idxCert);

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
