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

    /// <summary>
    /// آیا قابلیت مجوزدار (مثل پاسخ خودکار EDR یا بازرسی TLS) برای این کاربر مجاز است؟
    /// یک نقطهٔ بررسی واحد برای همهٔ قابلیت‌ها؛ پرچم‌های تنظیمات در
    /// <see cref="ApplyLicenseLimits"/> به همین تابع گره خورده‌اند.
    /// </summary>
    public bool IsFeatureLicensed(string feature) =>
        LicenseService.HasFeature(_licenseStatus, feature);

    public LicenseTier CurrentLicenseTier => _licenseStatus?.Tier ?? LicenseTier.Community;

    private void RefreshLicenseStatus()
    {
        _licenseStatus = LicenseService.Load();
        if (LicenseStatusText is null) return;
        var status = _licenseStatus;
        if (status.Valid && status.Payload is { } p)
        {
            var expiry = p.ExpiresAt is null ? "" : $" · {p.ExpiresAt:yyyy-MM-dd}";
            var seats = $" · {LicenseService.EffectiveSeats(status)}/{LicenseService.MaxSeatsFor(status.Tier)} seats";
            LicenseStatusText.Text = Loc.T(
                $"مجوز {status.Tier} · {p.Holder}{expiry}{seats}",
                $"{status.Tier} license · {p.Holder}{expiry}{seats}");
            LicenseStatusText.Foreground = new SolidColorBrush(Color.FromRgb(0x3D, 0xDC, 0x97));
        }
        else if (status.DeviceMismatch)
        {
            // امضا معتبر است ولی مجوز به دستگاه/کاربر دیگری گره خورده: کاربر باید
            // بداند چرا مجوز کار نمی‌کند، نه فقط «Community».
            LicenseStatusText.Text = Loc.T(
                "مجوز به دستگاه دیگری گره خورده — برای این دستگاه مجوز بگیرید",
                "License is bound to another device — request one for this device");
            LicenseStatusText.Foreground = new SolidColorBrush(Color.FromRgb(0xE5, 0x9E, 0x3B));
        }
        else
        {
            LicenseStatusText.Text = Loc.T(
                "Community (رایگان) — برای ارتقا مجوز وارد کنید",
                "Community (free) — enter a license to upgrade");
            LicenseStatusText.Foreground = new SolidColorBrush(Color.FromRgb(0x8F, 0xA3, 0xBB));
        }
    }

    /// <summary>
    /// وارد کردن مجوز از فایل: کاربر فایل license.json (امضاشده با ECDSA) را
    /// انتخاب می‌کند، متن اعتبارسنجی می‌شود و فقط اگر امضا/انقضا/گره دستگاه درست
    /// بود در مسیر پیش‌فرض مجوز نوشته می‌شود. فایل نامعتبر هرگز جای مجوز فعلی را
    /// نمی‌گیرد تا کاربر با یک انتخاب اشتباه سطح خود را از دست ندهد.
    /// </summary>
    private void BtnImportLicense_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = Loc.T("انتخاب فایل مجوز", "Select license file"),
            Filter = Loc.T("فایل مجوز (*.json)|*.json|همهٔ فایل‌ها (*.*)|*.*",
                           "License file (*.json)|*.json|All files (*.*)|*.*"),
            CheckFileExists = true,
            Multiselect = false,
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var text = File.ReadAllText(dialog.FileName);
            var file = LicenseService.Deserialize(text);
            if (file is null)
            {
                AddActivity("bad", Loc.T("فایل مجوز خوانده نشد (ساختار نامعتبر).",
                                        "License file could not be read (invalid format)."));
                return;
            }
            var status = LicenseService.Verify(file, DateTime.UtcNow, vendorKeyBase64: null);
            if (!status.Valid)
            {
                // پیام دقیق‌تر: گره دستگاه پیام جداگانه دارد تا کاربر بداند مشکل امضا نیست.
                var msg = status.DeviceMismatch
                    ? Loc.T("این مجوز به دستگاه دیگری گره خورده است.",
                            "This license is bound to another device.")
                    : Loc.T($"مجوز نامعتبر: {status.Message}", $"Invalid license: {status.Message}");
                AddActivity("bad", msg);
                return;
            }
            var target = LicenseService.DefaultLicensePath;
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(target, LicenseService.Serialize(file));
            Manticore.Core.Settings.DataFolderAcl.ApplyToFile(target);
            // مهاجرت نرم: نسخهٔ قدیمی مجوز در پروفایل کاربر ممکن است باقی مانده
            // باشد؛ چون Load مسیر ماشین‌محور را اول می‌خواند، همان برنده است.
            // فایل قدیمی پاک نمی‌شود (حذف دادهٔ کاربر بدون اجازه ممنوع است).
            RefreshLicenseStatus();
            ApplyLicenseLimits();
            AddActivity("ok", Loc.T($"مجوز {status.Tier} نصب شد ({status.Payload?.Holder}).",
                                    $"{status.Tier} license installed ({status.Payload?.Holder})."));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            AddActivity("bad", Loc.T($"نصب مجوز ناموفق بود: {ex.Message}",
                                     $"License install failed: {ex.Message}"));
        }
    }

    /// <summary>
    /// اعمال محدودیت‌های سطح روی تنظیمات کاربر. هر پرچم به قابلیت مشخصی از مجوز
    /// گره خورده است (نه فقط «سطح ≥ Pro»): پاسخ خودکار EDR و بازرسی TLS به
    /// <c>edr-auto-response</c>/<c>tls-inspection</c> نیاز دارند. مجوز نامعتبر
    /// یا Community این دو را خاموش می‌کند.
    /// </summary>
    private void ApplyLicenseLimits()
    {
        var licensed = _licenseStatus is { Valid: true };
        if (_settings.EdrAutoResponseEnabled &&
            !(licensed && IsFeatureLicensed(LicenseService.FeatureNames.EdrAutoResponse)))
            _settings.EdrAutoResponseEnabled = false;
        if (_settings.TlsInspectionEnabled &&
            !(licensed && IsFeatureLicensed(LicenseService.FeatureNames.TlsInspection)))
            _settings.TlsInspectionEnabled = false;
    }
}
