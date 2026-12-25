using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using Manticore.Core.Diagnostics;

namespace Manticore.Setup;

public partial class InstallWindow : Window
{
    private bool _busy;
    private bool _installed;
    private bool _loaded;
    private string _installedDir;
    // نقش مدیر در طول عمر پردازه عوض نمی‌شود؛ قبلاً در سازنده و در هر ApplyLanguage
    // و در BtnInstall_Click جداگانه پرسیده می‌شد (هر بار WindowsIdentity.GetCurrent).
    private static readonly Lazy<bool> Elevated = new(InstallerEngine.IsElevated);
    // خط فرمان یک بار خوانده می‌شود (قبلاً دو بار Array.Find روی Environment.GetCommandLineArgs).
    private static readonly string[] CommandLineArgs = Environment.GetCommandLineArgs();
    // لوگو یک بار بارگذاری و یخ‌زده می‌شود؛ پنجره‌های تازه همان نمونه را می‌گیرند.
    private static readonly Lazy<ImageSource?> CachedLogo = new(LoadLogo);

    public InstallWindow()
    {
        InitializeComponent();
        FlowDirection = FlowDirection.RightToLeft;
        Title = "Manticore Setup";
        LogoImage.Source = CachedLogo.Value;
        VersionText.Text = $"Version {InstallerEngine.ProductVersion()}";
        var installedDir = InstallerEngine.InstalledDirectory();
        InstallPathBox.Text = installedDir ?? InstallOptions.DefaultInstallDirectory();
        _installedDir = installedDir ?? string.Empty;
        ChkCli.IsChecked = true;
        ChkDesktop.IsChecked = true;
        ChkStartWithWindows.IsChecked = false;
        ChkLaunch.IsChecked = true;
        if (!Elevated.Value)
            InfoText.Text = SetupLanguages.T("Info.ElevationNeeded");
        if (!string.IsNullOrEmpty(_installedDir))
            StatusText.Text = SetupLanguages.T("Status.Existing", _installedDir);
        else
            StatusText.Text = SetupLanguages.T("Status.Ready");

        ChkRememberLanguage.IsChecked = true;
        SetupTheme.Apply(false);
        ThemeDark.IsChecked = true;

        // زبان پیش‌فرض: --lang روی خط فرمان → زبان ذخیره‌شده → زبان ویندوز
        var forced = FindSwitch(CommandLineArgs, "--lang");
        var saved = InstallerEngine.ReadSavedSetupLanguage();
        SetupLanguage lang;
        if (forced != null)
            lang = SetupLanguages.Detect(forced.Replace("--lang", "").TrimStart('=', ':'));
        else if (saved != null)
            lang = saved == "en" ? SetupLanguage.English : SetupLanguage.Persian;
        else
            lang = SetupLanguages.Detect(null);
        SetupLanguages.Current = lang;
        // اشتراک یک‌بار و بازشدن با بستن پنجره: SetupLanguages.LanguageChanged رویداد
        // استاتیک است و هر پنجرهٔ تازه یک مشترک جدید اضافه می‌کرد (نشتی و اجرای
        // ApplyLanguage روی پنجرهٔ بسته‌شده).
        Loaded += (_, _) => SetupLanguages.LanguageChanged += OnLanguageChanged;
        Closed += (_, _) => SetupLanguages.LanguageChanged -= OnLanguageChanged;

        // تم: --theme روی خط فرمان (ارتقای دسترسی آن را منتقل می‌کند) → تم ذخیره‌شده → تیره
        var themeArg = FindSwitch(CommandLineArgs, "--theme");
        var savedTheme = InstallerEngine.ReadSavedSetupTheme();
        if (themeArg != null && themeArg.Contains("light", StringComparison.OrdinalIgnoreCase))
        {
            ThemeLight.IsChecked = true;
            SetupTheme.Apply(true);
        }
        else if (themeArg == null && savedTheme == "light")
        {
            ThemeLight.IsChecked = true;
            SetupTheme.Apply(true);
        }
        else if (themeArg != null && themeArg.Contains("dark", StringComparison.OrdinalIgnoreCase))
        {
            ThemeDark.IsChecked = true;
            SetupTheme.Apply(false);
        }

        _loaded = true;
        PersistTheme();
        ApplyLanguage();
    }

    /// <summary>یافتن یک سوییچ خط فرمان (بدون Array.Find و delegate).</summary>
    internal static string? FindSwitch(string[] args, string prefix)
    {
        foreach (var a in args)
            if (a.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return a;
        return null;
    }

    private void OnLanguageChanged(object? sender, EventArgs e) => ApplyLanguage();

    /// <summary>همهٔ متن‌های پنجره را به زبان فعال می‌نویسد (بدون بازسازی پنجره).</summary>
    private void ApplyLanguage()
    {
        if (!_loaded) return;
        var rtl = SetupLanguages.Direction;
        FlowDirection = rtl;
        Title = SetupLanguages.T("Window.Install.Title");
        SubtitleText.Text = SetupLanguages.T("Subtitle");
        LblInstallFolder.Text = SetupLanguages.T("Label.InstallFolder");
        BtnBrowse.Content = SetupLanguages.T("Btn.Browse");
        LblFeatures.Text = SetupLanguages.T("Label.Features");
        ChkCli.Content = SetupLanguages.T("Chk.Cli");
        ChkDesktop.Content = SetupLanguages.T("Chk.Desktop");
        ChkStartWithWindows.Content = SetupLanguages.T("Chk.StartWithWindows");
        ChkLaunch.Content = SetupLanguages.T("Chk.Launch");
        ChkRememberLanguage.Content = SetupLanguages.T("Chk.RememberLanguage");
        LblTheme.Text = SetupLanguages.T("Theme");
        ThemeDark.Content = SetupLanguages.T("Theme.Dark");
        ThemeLight.Content = SetupLanguages.T("Theme.Light");
        LblLanguage.Text = SetupLanguages.T("Language");
        LangFa.Content = SetupLanguages.T("Language.Fa");
        LangEn.Content = SetupLanguages.T("Language.En");
        InfoText.Text = Elevated.Value
            ? SetupLanguages.T("Info.Elevation")
            : SetupLanguages.T("Info.ElevationNeeded");
        if (_installed)
        {
            // پس از نصب، متن‌ها را دست نمی‌زنیم جز دکمهٔ پایان
            BtnInstall.Content = SetupLanguages.T("Btn.Finish");
            BtnCancel.Visibility = Visibility.Collapsed;
        }
        else if (_busy)
        {
            BtnInstall.Content = SetupLanguages.T("Btn.Install");
            BtnCancel.Content = SetupLanguages.T("Btn.Cancel");
        }
        else
        {
            BtnInstall.Content = SetupLanguages.T("Btn.Install");
            BtnCancel.Content = SetupLanguages.T("Btn.Cancel");
            StatusText.Text = string.IsNullOrEmpty(_installedDir)
                ? SetupLanguages.T("Status.Ready")
                : SetupLanguages.T("Status.Existing", _installedDir);
        }
        LangFa.IsChecked = SetupLanguages.Current == SetupLanguage.Persian;
        LangEn.IsChecked = SetupLanguages.Current == SetupLanguage.English;
        MirrorHeader(rtl);
    }

    /// <summary>
    /// چیدمان سرصفحه (لوگو + متن) را با جهت زبان هم‌راستا می‌کند:
    /// فارسی → لوگو راست، انگلیسی → لوگو چپ.
    /// </summary>
    private void MirrorHeader(FlowDirection direction)
    {
        if (HeaderGrid == null) return;
        // ستون‌ها: در RTL ستون اول راست است. برای انگلیسی ستون اول را به سمت چپ می‌بریم.
        var auto = HeaderGrid.ColumnDefinitions[0];
        var star = HeaderGrid.ColumnDefinitions[1];
        if (direction == FlowDirection.LeftToRight)
        {
            auto.Width = new GridLength(1, GridUnitType.Star);
            star.Width = GridLength.Auto;
            System.Windows.Controls.Grid.SetColumn(LogoBox, 1);
            System.Windows.Controls.Grid.SetColumn(HeaderTextPanel, 0);
        }
        else
        {
            auto.Width = GridLength.Auto;
            star.Width = new GridLength(1, GridUnitType.Star);
            System.Windows.Controls.Grid.SetColumn(LogoBox, 0);
            System.Windows.Controls.Grid.SetColumn(HeaderTextPanel, 1);
        }
    }

    private void ThemeDark_Checked(object sender, RoutedEventArgs e)
    {
        if (_loaded) SetupTheme.Apply(false);
        PersistTheme();
    }

    private void ThemeLight_Checked(object sender, RoutedEventArgs e)
    {
        if (_loaded) SetupTheme.Apply(true);
        PersistTheme();
    }

    /// <summary>تم انتخاب‌شده را اگر چک‌باکس «حفظ» روشن است ذخیره می‌کند.</summary>
    private void PersistTheme()
    {
        if (!_loaded) return;
        if (ChkRememberLanguage.IsChecked == true)
            InstallerEngine.SaveSetupTheme(SetupTheme.IsLight ? "light" : "dark");
        else
            InstallerEngine.ClearSavedSetupTheme();
    }

    private void LangFa_Checked(object sender, RoutedEventArgs e)
    {
        if (_loaded) SetupLanguages.Current = SetupLanguage.Persian;
        PersistLanguage();
    }

    private void LangEn_Checked(object sender, RoutedEventArgs e)
    {
        if (_loaded) SetupLanguages.Current = SetupLanguage.English;
        PersistLanguage();
    }

    /// <summary>زبان انتخاب‌شده را اگر چک‌باکس «حفظ زبان» روشن است ذخیره می‌کند.</summary>
    private void PersistLanguage()
    {
        if (!_loaded) return;
        if (ChkRememberLanguage.IsChecked == true)
            InstallerEngine.SaveSetupLanguage(SetupLanguages.Current == SetupLanguage.English ? "en" : "fa");
        else
            InstallerEngine.ClearSavedSetupLanguage();
    }

    private void ChkRememberLanguage_Click(object sender, RoutedEventArgs e)
    {
        PersistLanguage();
        PersistTheme();
    }

    private static ImageSource? LoadLogo()
    {
        try
        {
            var uri = new Uri("pack://application:,,,/brand/manticore-logo-light.png", UriKind.Absolute);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.UriSource = uri;
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or NotSupportedException or UriFormatException or InvalidOperationException)
        {
            AppLog.Swallow("InstallWindow.LoadBitmap", ex);
            return null;
        }
    }

    private void BtnBrowse_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var dlg = new OpenFolderDialog { Title = SetupLanguages.T("Dialog.SelectFolder") };
        var current = InstallPathBox.Text;
        if (Directory.Exists(current)) dlg.InitialDirectory = current;
        if (dlg.ShowDialog(this) == true)
            InstallPathBox.Text = dlg.FolderName;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        Close();
    }

    private async void BtnInstall_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var target = InstallPathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(target) || target.Length < 3 || !Path.IsPathFullyQualified(target))
        {
            StatusText.Text = SetupLanguages.T("Error.InvalidPath");
            return;
        }

        // بدون دسترسی مدیر نمی‌توان در Program Files نوشت یا کلید Uninstall را ساخت:
        // همان نصاب با UAC دوباره اجرا می‌شود و این پنجره بسته می‌شود.
        if (!Elevated.Value)
        {
            var langArg = (SetupLanguages.Current == SetupLanguage.English ? " --lang=en" : " --lang=fa")
                          + (SetupTheme.IsLight ? " --theme=light" : "");
            if (InstallerEngine.RelaunchElevated("--elevated" + langArg, out var err))
            {
                Application.Current.Shutdown();
                return;
            }
            StatusText.Text = SetupLanguages.T("Error.NoElevation", err);
            return;
        }

        var options = new InstallOptions
        {
            InstallDirectory = target,
            InstallCli = ChkCli.IsChecked == true,
            DesktopShortcut = ChkDesktop.IsChecked == true,
            StartWithWindows = ChkStartWithWindows.IsChecked == true,
            LaunchAfterInstall = ChkLaunch.IsChecked == true,
            ApplyTheme = true,
            Theme = SetupTheme.IsLight ? "light" : "dark",
        };

        SetBusy(true);
        var progress = new Progress<InstallProgress>(p =>
        {
            ProgressBar.Value = p.Percent;
            StatusText.Text = SetupLanguages.LocalizeEngineMessage(p.Message);
        });
        try
        {
            var outcome = await InstallerEngine.InstallAsync(options, progress);
            ProgressBar.Value = outcome.Success ? 100 : 0;
            StatusText.Text = SetupLanguages.LocalizeEngineMessage(outcome.Message);
            if (outcome.Success)
            {
                _installed = true;
                _busy = false;
                BtnInstall.Content = SetupLanguages.T("Btn.Finish");
                BtnInstall.Click -= BtnInstall_Click;
                BtnInstall.Click += (_, _) => Close();
                BtnCancel.Visibility = Visibility.Collapsed;
                ChkCli.IsEnabled = ChkDesktop.IsEnabled = ChkStartWithWindows.IsEnabled = ChkLaunch.IsEnabled = false;
                ChkRememberLanguage.IsEnabled = false;
                ThemeDark.IsEnabled = ThemeLight.IsEnabled = false;
                InstallPathBox.IsEnabled = false;
                BtnBrowse.IsEnabled = false;
                LangFa.IsEnabled = LangEn.IsEnabled = false;
                BtnInstall.IsEnabled = true;
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Security.SecurityException or InvalidOperationException
            or ArgumentException or NotSupportedException or OperationCanceledException
            or System.ComponentModel.Win32Exception)
        {
            AppLog.Swallow("InstallWindow", ex);
            StatusText.Text = SetupLanguages.T("Error.InstallFailed", ex.Message);
        }
        SetBusy(false);
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        BtnInstall.IsEnabled = !busy;
        BtnCancel.IsEnabled = !busy;
        BtnBrowse.IsEnabled = !busy;
        InstallPathBox.IsEnabled = !busy;
        ChkCli.IsEnabled = ChkDesktop.IsEnabled = ChkStartWithWindows.IsEnabled = ChkLaunch.IsEnabled = !busy;
        ChkRememberLanguage.IsEnabled = !busy;
        LangFa.IsEnabled = LangEn.IsEnabled = !busy;
        ThemeDark.IsEnabled = ThemeLight.IsEnabled = !busy;
        ProgressBar.Visibility = busy || ProgressBar.Value > 0 ? Visibility.Visible : Visibility.Collapsed;
    }
}
