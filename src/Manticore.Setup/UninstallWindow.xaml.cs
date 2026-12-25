using System;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Manticore.Core.Diagnostics;
using System.IO;

namespace Manticore.Setup;

public partial class UninstallWindow : Window
{
    private readonly string _directory;
    private bool _busy;
    private bool _removed;
    private bool _loaded;
    // نقش مدیر و خط فرمان یک بار؛ لوگو یک بار بارگذاری و بین پنجره‌ها مشترک.
    private static readonly Lazy<bool> Elevated = new(InstallerEngine.IsElevated);
    private static readonly string[] CommandLineArgs = Environment.GetCommandLineArgs();
    private static readonly Lazy<ImageSource?> CachedLogo = new(LoadLogo);

    public UninstallWindow(string directory, bool removeData)
    {
        InitializeComponent();
        FlowDirection = FlowDirection.RightToLeft;
        _directory = directory;
        DirText.Text = directory;
        ChkRemoveData.IsChecked = removeData;
        LogoImage.Source = CachedLogo.Value;

        ChkRememberLanguage.IsChecked = true;
        SetupTheme.Apply(false);
        ThemeDark.IsChecked = true;

        // زبان: --lang روی خط فرمان → زبان ذخیره‌شده → زبان ویندوز
        var forced = InstallWindow.FindSwitch(CommandLineArgs, "--lang");
        var saved = InstallerEngine.ReadSavedSetupLanguage();
        if (forced != null)
            SetupLanguages.Current = SetupLanguages.Detect(forced.Replace("--lang", "").TrimStart('=', ':'));
        else if (saved != null)
            SetupLanguages.Current = saved == "en" ? SetupLanguage.English : SetupLanguage.Persian;
        else
            SetupLanguages.Current = SetupLanguages.Detect(null);
        // اشتراک یک‌بار و بازشدن با بستن پنجره: SetupLanguages.LanguageChanged رویداد
        // استاتیک است و هر پنجرهٔ تازه یک مشترک جدید اضافه می‌کرد (نشتی و اجرای
        // ApplyLanguage روی پنجرهٔ بسته‌شده).
        Loaded += (_, _) => SetupLanguages.LanguageChanged += OnLanguageChanged;
        Closed += (_, _) => SetupLanguages.LanguageChanged -= OnLanguageChanged;

        var themeArg = InstallWindow.FindSwitch(CommandLineArgs, "--theme");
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
            AppLog.Swallow("UninstallWindow.LoadBitmap", ex);
            return null;
        }
    }

    private void OnLanguageChanged(object? sender, EventArgs e) => ApplyLanguage();

    private void ApplyLanguage()
    {
        if (!_loaded) return;
        FlowDirection = SetupLanguages.Direction;
        Title = SetupLanguages.T("Window.Uninstall.Title");
        HeadingText.Text = SetupLanguages.T("Uninstall.Heading");
        BodyText1.Text = SetupLanguages.T("Uninstall.Body1");
        BodyText2.Text = SetupLanguages.T("Uninstall.Body2");
        ChkRemoveData.Content = SetupLanguages.T("Chk.RemoveData");
        ChkRememberLanguage.Content = SetupLanguages.T("Chk.UninstallRememberLanguage");
        LblTheme.Text = SetupLanguages.T("Theme");
        ThemeDark.Content = SetupLanguages.T("Theme.Dark");
        ThemeLight.Content = SetupLanguages.T("Theme.Light");
        LblLanguage.Text = SetupLanguages.T("Language");
        LangFa.Content = SetupLanguages.T("Language.Fa");
        LangEn.Content = SetupLanguages.T("Language.En");
        BtnCancel.Content = SetupLanguages.T("Btn.Cancel");
        BtnUninstall.Content = SetupLanguages.T("Btn.Uninstall");
        if (_removed)
        {
            BtnUninstall.Content = SetupLanguages.T("Btn.Finish");
            BtnCancel.Visibility = Visibility.Collapsed;
        }
        else if (!_busy)
        {
            StatusText.Text = Elevated.Value
                ? SetupLanguages.T("Status.UninstallReady")
                : SetupLanguages.T("Status.UninstallElevationNeeded");
        }
        LangFa.IsChecked = SetupLanguages.Current == SetupLanguage.Persian;
        LangEn.IsChecked = SetupLanguages.Current == SetupLanguage.English;
        MirrorHeader(FlowDirection);
    }

    /// <summary>چیدمان سرصفحه را با جهت زبان هم‌راستا می‌کند (لوگو در انگلیسی چپ، در فارسی راست).</summary>
    private void MirrorHeader(FlowDirection direction)
    {
        if (HeaderGrid == null) return;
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

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        Close();
    }

    private async void BtnUninstall_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (!Elevated.Value)
        {
            var langArg = (SetupLanguages.Current == SetupLanguage.English ? " --lang=en" : " --lang=fa")
                          + (SetupTheme.IsLight ? " --theme=light" : "");
            if (InstallerEngine.RelaunchElevated($"--uninstall \"{_directory}\"" +
                                                 (ChkRemoveData.IsChecked == true ? " --remove-data" : "") +
                                                 langArg, out var err))
            {
                Application.Current.Shutdown();
                return;
            }
            StatusText.Text = SetupLanguages.T("Error.NoElevation", err);
            return;
        }

        SetBusy(true);
        var progress = new Progress<InstallProgress>(p =>
        {
            ProgressBar.Value = p.Percent;
            StatusText.Text = SetupLanguages.LocalizeEngineMessage(p.Message);
        });
        try
        {
            var outcome = await InstallerEngine.UninstallAsync(_directory, ChkRemoveData.IsChecked == true, progress);
            ProgressBar.Value = outcome.Success ? 100 : 0;
            StatusText.Text = SetupLanguages.LocalizeEngineMessage(outcome.Message);
            if (outcome.Success)
            {
                _removed = true;
                _busy = false;
                BtnUninstall.Content = SetupLanguages.T("Btn.Finish");
                BtnUninstall.Click -= BtnUninstall_Click;
                BtnUninstall.Click += (_, _) => Close();
                BtnCancel.Visibility = Visibility.Collapsed;
                ChkRemoveData.IsEnabled = false;
                ChkRememberLanguage.IsEnabled = false;
                LangFa.IsEnabled = LangEn.IsEnabled = false;
                BtnUninstall.IsEnabled = true;
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Security.SecurityException or InvalidOperationException
            or ArgumentException or NotSupportedException or OperationCanceledException
            or System.ComponentModel.Win32Exception)
        {
            AppLog.Swallow("UninstallWindow", ex);
            StatusText.Text = SetupLanguages.T("Error.UninstallFailed", ex.Message);
        }
        SetBusy(false);
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        BtnUninstall.IsEnabled = !busy;
        BtnCancel.IsEnabled = !busy;
        ChkRemoveData.IsEnabled = !busy;
        ChkRememberLanguage.IsEnabled = !busy;
        ThemeDark.IsEnabled = ThemeLight.IsEnabled = !busy;
        LangFa.IsEnabled = LangEn.IsEnabled = !busy;
        ProgressBar.Visibility = busy || ProgressBar.Value > 0 ? Visibility.Visible : Visibility.Collapsed;
    }
}
