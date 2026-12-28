using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Manticore.Core.Settings;

/// <summary>
/// سخت‌سازی ACL پوشهٔ دادهٔ برنامه (تنظیمات، قرنطینه، پایگاه امضا) روی ویندوز:
/// فقط SYSTEM، Administrators و حساب جاری مالک/کاربر می‌توانند بخوانند و بنویسند.
/// این لایه جلوی «تأمین خودکار» مهاجمی را که با حساب کاربر عادی اجرا می‌شود
/// می‌گیرد که بخواهد تنظیمات را عوض کند یا امضای تازه به پوشهٔ داده تزریق کند.
/// </summary>
public static class DataFolderAcl
{
    /// <summary>
    /// ACL را روی پوشه اعمال می‌کند. روی غیرویندوز یا وقتی دسترسی کافی نیست
    /// بی‌صدا false برمی‌گرداند (هرگز باعث شکست اجرای برنامه نمی‌شود).
    /// </summary>
    /// <summary>آیا مسیر (پوشه یا فایل) یک junction/symlink است؟</summary>
    private static bool IsReparsePoint(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            return (attributes & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
            or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>
    /// ACL یک فایل تکی (مثلاً کلید خصوصی امضا یا مجوز) را به کاربر جاری محدود می‌کند.
    /// روی غیرویندوز بی‌صدا false برمی‌گرداند.
    /// </summary>
    public static bool ApplyToFile(string file)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var info = new FileInfo(file);
            if (!info.Exists) return false;
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            void Allow(IdentityReference id, FileSystemRights rights)
            {
                security.AddAccessRule(new FileSystemAccessRule(id, rights,
                    AccessControlType.Allow));
            }
            Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl);
            Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
            var current = WindowsIdentity.GetCurrent().User;
            if (current is not null) Allow(current, FileSystemRights.FullControl);
            info.SetAccessControl(security);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
                                       or IOException or PrivilegeNotHeldException or InvalidOperationException)
        {
            Manticore.Core.Diagnostics.AppLog.Warn("DataFolderAcl.ApplyToFile", file + ": " + ex.Message);
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    public static bool Apply(string folder)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            // پوشهٔ داده نباید یک reparse point باشد: اگر مهاجم پیش از اجرای ما
            // پوشهٔ داده را به یک junction (مثلاً C:\Windows\System32) عوض کند،
            // اعمال ACL روی هدفِ لینک می‌نشیند و نه پوشهٔ واقعی — یا بدتر،
            // دسترسی‌های پوشهٔ سیستمی را بازنویسی می‌کند.
            if (IsReparsePoint(folder))
            {
                Manticore.Core.Diagnostics.AppLog.Warn("DataFolderAcl.Apply",
                    folder + ": refusing to apply ACL to a reparse point");
                return false;
            }
            Directory.CreateDirectory(folder);
            var info = new DirectoryInfo(folder);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                Manticore.Core.Diagnostics.AppLog.Warn("DataFolderAcl.Apply",
                    folder + ": refusing to apply ACL to a reparse point");
                return false;
            }
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var propagate = PropagationFlags.None;
            void Allow(IdentityReference id, FileSystemRights rights)
            {
                security.AddAccessRule(new FileSystemAccessRule(id, rights, inherit, propagate, AccessControlType.Allow));
            }
            Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl);
            Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
            var current = WindowsIdentity.GetCurrent().User;
            if (current is not null)
                Allow(current, FileSystemRights.FullControl);
            info.SetAccessControl(security);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
                                       or IOException or PrivilegeNotHeldException or InvalidOperationException)
        {
            Manticore.Core.Diagnostics.AppLog.Warn("DataFolderAcl.Apply", folder + ": " + ex.Message);
            return false;
        }
    }
}
