using System.IO;
using System.Windows;
using System.Windows.Media;
using Manticore.Update;

namespace Manticore.App;

/// <summary>
/// نمایش وضعیت مجوز تجاری در نوار کناری (عنصر LicenseStatusText در MainWindow.xaml)
/// و مقادیر متناسب با سطح. برنامه با مجوز نامعتبر هم کار می‌کند (Community) و فقط
/// قابلیت‌های سطح بالاتر غیرفعال می‌شوند.
/// </summary>
public partial class MainWindow
{
    private LicenseStatus? _licenseStatus;

    /// <summary>آیا قابلیت مجوزدار (مثل پاسخ خودکار EDR یا بازرسی TLS) برای این کاربر مجاز است؟</summary>
    public bool IsFeatureLicensed(string feature) => _licenseStatus is { Valid: true } s && s.HasFeature(feature);

    public LicenseTier CurrentLicenseTier => _licenseStatus?.Tier ?? LicenseTier.Community;

    private void RefreshLicenseStatus()
    {
        _licenseStatus = LicenseService.Load();
        if (LicenseStatusText is null) return;
        var status = _licenseStatus;
        if (status.Valid && status.Payload is { } p)
        {
            var expiry = p.ExpiresAt is null ? "" : $" · {p.ExpiresAt:yyyy-MM-dd}";
            LicenseStatusText.Text = Loc.T(
                $"مجوز {status.Tier} · {p.Holder}{expiry}",
                $"{status.Tier} license · {p.Holder}{expiry}");
            LicenseStatusText.Foreground = new SolidColorBrush(Color.FromRgb(0x3D, 0xDC, 0x97));
        }
        else
        {
            LicenseStatusText.Text = Loc.T(
                "Community (رایگان) — برای ارتقا مجوز وارد کنید",
                "Community (free) — enter a license to upgrade");
            LicenseStatusText.Foreground = new SolidColorBrush(Color.FromRgb(0x8F, 0xA3, 0xBB));
        }
    }

    /// <summary>اعمال محدودیت‌های سطح Community روی تنظیمات کاربر (سطح‌های بالاتر نیازمند مجوز).</summary>
    private void ApplyLicenseLimits()
    {
        if (_licenseStatus is { Valid: true } && _licenseStatus.Tier >= LicenseTier.Pro) return;
        // Community: پاسخ خودکار EDR و بازرسی TLS خاموش می‌مانند.
        if (_settings.EdrAutoResponseEnabled) { _settings.EdrAutoResponseEnabled = false; }
        if (_settings.TlsInspectionEnabled) { _settings.TlsInspectionEnabled = false; }
    }
}
