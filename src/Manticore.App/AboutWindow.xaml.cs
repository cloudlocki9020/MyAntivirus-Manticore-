using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using Manticore.Core.Diagnostics;

namespace Manticore.App;

public partial class AboutWindow : Window
{
    private readonly bool _protectionOn;
    private readonly Action? _openUpdates;
    private readonly string _summary;
    private readonly string _version;

    public AboutWindow(bool protectionOn, string? databaseVersion = null, Action? openUpdates = null)
    {
        InitializeComponent();
        _protectionOn = protectionOn;
        _openUpdates = openUpdates;

        var v = Assembly.GetExecutingAssembly().GetName().Version;
        _version = v is null ? "1.0.0" : $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}";

        FlowDirection = Loc.IsEnglish ? FlowDirection.LeftToRight : FlowDirection.RightToLeft;
        Title = Loc.T("دربارهٔ Manticore", "About Manticore");
        LogoImage.Source = BrandIcon.LoadImageSource() ?? BrandIcon.LoadBrandLogo();
        SubtitleText.Text = Loc.T("مجموعهٔ امنیتی ویندوز", "Windows Security Suite");
        VersionText.Text = Loc.T($"نسخه {_version}", $"Version {_version}");
        StatusText.Text = protectionOn
            ? Loc.T("محافظت فعال", "Protection active")
            : Loc.T("محافظت متوقف", "Protection paused");
        if (!protectionOn)
        {
            StatusPill.Background = new SolidColorBrush(Color.FromRgb(0x2D, 0x17, 0x1B));
            StatusPill.BorderBrush = new SolidColorBrush(Color.FromRgb(0x5C, 0x2A, 0x35));
            StatusDot.Fill = new SolidColorBrush(Color.FromRgb(0xFF, 0x6B, 0x6B));
            StatusText.Foreground = new SolidColorBrush(Color.FromRgb(0xFF, 0xB4, 0xBC));
        }

        DescText.Text = Loc.T(
            "محافظت لحظه‌ای، موتور تشخیص امضا، هیوریستیک و رفتار، قرنطینهٔ رمزنگاری‌شده، فایروال هوشمند و به‌روزرسانی خودکار — همه در یک برنامهٔ سبک و یکپارچه.",
            "Real-time protection, signature, heuristic and behavioral detection, encrypted quarantine, smart firewall and automatic updates — together in one focused app.");

        FeaturesLabel.Text = Loc.T("قابلیت‌ها", "Capabilities");
        SetFeature(Feat1Title, Feat1Desc,
            Loc.T("محافظت لحظه‌ای", "Real-time protection"),
            Loc.T("پایش پیوستهٔ فایل‌ها، فرایندها و دستگاه‌های جداشدنی.", "Continuous monitoring of files, processes and removable devices."));
        SetFeature(Feat2Title, Feat2Desc,
            Loc.T("تحلیل رفتار و EDR", "Behavioral EDR"),
            Loc.T("تشخیص ناهنجاری، کی‌لاگر و واکنش خودکار در هشدار بالا.", "Anomaly and keylogger detection with automatic high-alert response."));
        SetFeature(Feat3Title, Feat3Desc,
            Loc.T("فایروال هوشمند", "Smart firewall"),
            Loc.T("کنترل اتصال‌ها و فیلتر بسته‌های شبکه.", "Connection control and network packet filtering."));
        SetFeature(Feat4Title, Feat4Desc,
            Loc.T("قرنطینهٔ امن", "Secure quarantine"),
            Loc.T("ایزوله‌سازی رمزنگاری‌شدهٔ تهدیدها با امکان بازگردانی.", "Encrypted isolation of threats with safe restore."));
        SetFeature(Feat5Title, Feat5Desc,
            Loc.T("تحلیل عمیق و سندباکس", "Deep and sandbox analysis"),
            Loc.T("بررسی استاتیک و دینامیک فایل‌ها، اسناد و اسکریپت‌ها.", "Static and dynamic inspection of files, documents and scripts."));
        SetFeature(Feat6Title, Feat6Desc,
            Loc.T("به‌روزرسانی خودکار", "Automatic updates"),
            Loc.T("همگام‌سازی مداوم امضاها از منابع معتبر عمومی.", "Continuous signature sync from trusted public sources."));

        InfoLabel.Text = Loc.T("اطلاعات فنی", "Technical details");
        InfoAppLabel.Text = Loc.T("نسخهٔ برنامه", "App version");
        InfoAppValue.Text = _version;
        InfoEngineLabel.Text = Loc.T("موتور تشخیص", "Detection engine");
        InfoEngineValue.Text = Loc.T("امضا، هیوریستیک، رفتار و سندباکس", "Signature, heuristic, behavioral and sandbox");
        InfoDbLabel.Text = Loc.T("پایگاه امضاها", "Signature database");
        InfoDbValue.Text = string.IsNullOrWhiteSpace(databaseVersion)
            ? Loc.T("به‌روزرسانی خودکار", "Automatic update")
            : $"v{databaseVersion}";
        InfoOsLabel.Text = Loc.T("سیستم‌عامل", "Platform");
        InfoOsValue.Text = $"{RuntimeInformation.OSDescription} · {RuntimeInformation.ProcessArchitecture}";

        // وضعیت مجوز تجاری (آفلاین، امضاشده با ECDSA) در پنجرهٔ درباره نمایش داده می‌شود.
        var license = Manticore.Update.LicenseService.Load();
        InfoLicenseLabel.Text = Loc.T("مجوز", "License");
        InfoLicenseValue.Text = license.Valid && license.Payload is not null
            ? $"{license.Tier} · {license.Payload.Holder}" +
              (license.ExpiresAt is null ? "" : $" · {license.ExpiresAt:yyyy-MM-dd}")
            : Loc.T("Community (رایگان)", "Community (free)");
        InfoLicenseIdLabel.Text = Loc.T("شناسهٔ مجوز", "License id");
        InfoLicenseIdValue.Text = license.Payload is { } lp && license.Valid ? lp.LicenseId : "—";

        BtnCopy.Content = Loc.T("کپی اطلاعات فنی", "Copy diagnostics");
        BtnUpdates.Content = Loc.T("بررسی به‌روزرسانی‌ها", "Check for updates");
        BtnClose.Content = Loc.T("بستن", "Close");
        BtnUpdates.Visibility = openUpdates is null ? Visibility.Collapsed : Visibility.Visible;

        _summary = Loc.IsEnglish
            ? $"Manticore Security Suite {_version}\nStatus: {StatusText.Text}\nEngine: {InfoEngineValue.Text}\nDatabase: {InfoDbValue.Text}\nPlatform: {InfoOsValue.Text}\nLicense: {InfoLicenseValue.Text} ({InfoLicenseIdValue.Text})"
            : $"Manticore Security Suite {_version}\nوضعیت: {StatusText.Text}\nموتور: {InfoEngineValue.Text}\nپایگاه امضا: {InfoDbValue.Text}\nسیستم‌عامل: {InfoOsValue.Text}\nمجوز: {InfoLicenseValue.Text} ({InfoLicenseIdValue.Text})";
    }

    private static void SetFeature(System.Windows.Controls.TextBlock title, System.Windows.Controls.TextBlock desc,
        string titleText, string descText)
    {
        title.Text = titleText;
        desc.Text = descText;
    }

    private void BtnCopy_Click(object sender, RoutedEventArgs e) => CopySummaryAsync();

    private async void CopySummaryAsync()
    {
        try
        {
            Clipboard.SetText(_summary);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.ExternalException
            or System.Threading.ThreadStateException or ArgumentException)
        {
            // Clipboard can be locked by another process; keep the window usable but say so in the log.
            AppLog.Swallow("AboutWindow.Clipboard", ex);
        }

        BtnCopy.Content = Loc.T("کپی شد", "Copied");
        try
        {
            await Task.Delay(1400);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException
            or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            AppLog.Swallow("AboutWindow.CopyDelay", ex);
            return;
        }
        if (IsLoaded) BtnCopy.Content = Loc.T("کپی اطلاعات فنی", "Copy diagnostics");
    }

    private void BtnUpdates_Click(object sender, RoutedEventArgs e)
    {
        var action = _openUpdates;
        Close();
        if (action is not null)
            Dispatcher.BeginInvoke(new Action(action));
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();
}
