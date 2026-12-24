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
    [SupportedOSPlatform("windows")]
    public static bool Apply(string folder)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            Directory.CreateDirectory(folder);
            var info = new DirectoryInfo(folder);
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
