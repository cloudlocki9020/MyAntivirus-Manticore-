using System.Security.Cryptography.X509Certificates;
using Manticore.Core.Diagnostics;

namespace Manticore.Firewall.Tls;

/// <summary>
/// نصب گواهی ریشهٔ بازرسی TLS در مخزن گواهی ریشهٔ کاربر جاری
/// (<c>Cert:\CurrentUser\Root</c>). ویندوز برای این مخزن یک دیالوگ تأیید نشان
/// می‌دهد؛ اگر کاربر آن را نپذیرد نصب بی‌صدا ناموفق می‌شود و خروجی false است.
/// روی غیرویندوز بی‌صدا false برمی‌گردد.
/// </summary>
public static class TlsRootTrust
{
    public static bool TryInstall(X509Certificate2? certificate, out string error)
    {
        error = string.Empty;
        if (certificate is null)
        {
            error = "root certificate is not available";
            return false;
        }
        if (!OperatingSystem.IsWindows())
        {
            error = "root trust is only supported on Windows";
            return false;
        }
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            // نصب دوبارهٔ همان گواهی بی‌اثر است ولی خطا هم نمی‌دهد؛ پیش از افزودن
            // بررسی می‌کنیم تا فهرست مخزن با تکراری‌ها بزرگ نشود.
            foreach (var existing in store.Certificates)
            {
                if (existing.Thumbprint.Equals(certificate.Thumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    existing.Dispose();
                    return true;
                }
                existing.Dispose();
            }
            store.Add(certificate);
            return true;
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException
            or UnauthorizedAccessException or System.Security.SecurityException
            or PlatformNotSupportedException or InvalidOperationException)
        {
            AppLog.Warn("TlsRootTrust.TryInstall", ex.Message);
            error = ex.Message;
            return false;
        }
    }

    /// <summary>آیا گواهی ریشه در مخزن ریشهٔ کاربر جاری نصب است؟</summary>
    public static bool IsInstalled(X509Certificate2? certificate)
    {
        if (certificate is null) return false;
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            foreach (var existing in store.Certificates)
            {
                var match = existing.Thumbprint.Equals(certificate.Thumbprint, StringComparison.OrdinalIgnoreCase);
                existing.Dispose();
                if (match) return true;
            }
            return false;
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException
            or UnauthorizedAccessException or System.Security.SecurityException
            or PlatformNotSupportedException or InvalidOperationException)
        {
            AppLog.Swallow("TlsRootTrust.IsInstalled", ex);
            return false;
        }
    }
}
