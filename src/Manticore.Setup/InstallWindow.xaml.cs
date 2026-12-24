using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace Manticore.Setup;

public partial class InstallWindow : Window
{
    private bool _busy;
    private string _installedDir;

    public InstallWindow()
    {
        InitializeComponent();
        FlowDirection = FlowDirection.RightToLeft;
        Title = "Manticore Setup";
        LogoImage.Source = LoadLogo();
        VersionText.Text = $"Version {InstallerEngine.ProductVersion()}";
        InstallPathBox.Text = InstallerEngine.InstalledDirectory() ?? InstallOptions.DefaultInstallDirectory();
        _installedDir = InstallerEngine.InstalledDirectory() ?? string.Empty;
        ChkCli.IsChecked = true;
        ChkDesktop.IsChecked = true;
        ChkStartWithWindows.IsChecked = false;
        ChkLaunch.IsChecked = true;
        if (!InstallerEngine.IsElevated())
            InfoText.Text = "برای نصب دسترسی مدیر لازم است؛ با کلیک روی «نصب» پنجرهٔ UAC نمایش داده می‌شود.";
        if (!string.IsNullOrEmpty(_installedDir))
            StatusText.Text = $"نسخهٔ قبلی در «{_installedDir}» پیدا شد — نصب آن را به‌روزرسانی می‌کند.";
        else
            StatusText.Text = "آمادهٔ نصب";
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
        catch (Exception)
        {
            return null;
        }
    }

    private void BtnBrowse_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var dlg = new OpenFolderDialog { Title = "Select the installation folder" };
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
            StatusText.Text = "مسیر نصب معتبر نیست.";
            return;
        }

        // بدون دسترسی مدیر نمی‌توان در Program Files نوشت یا کلید Uninstall را ساخت:
        // همان نصاب با UAC دوباره اجرا می‌شود و این پنجره بسته می‌شود.
        if (!InstallerEngine.IsElevated())
        {
            if (InstallerEngine.RelaunchElevated("--elevated", out var err))
            {
                Application.Current.Shutdown();
                return;
            }
            StatusText.Text = "دسترسی مدیر داده نشد: " + err;
            return;
        }

        var options = new InstallOptions
        {
            InstallDirectory = target,
            InstallCli = ChkCli.IsChecked == true,
            DesktopShortcut = ChkDesktop.IsChecked == true,
            StartWithWindows = ChkStartWithWindows.IsChecked == true,
            LaunchAfterInstall = ChkLaunch.IsChecked == true,
        };

        SetBusy(true);
        var progress = new Progress<InstallProgress>(p =>
        {
            ProgressBar.Value = p.Percent;
            StatusText.Text = p.Message;
        });
        try
        {
            var outcome = await InstallerEngine.InstallAsync(options, progress);
            ProgressBar.Value = outcome.Success ? 100 : 0;
            StatusText.Text = outcome.Message;
            if (outcome.Success)
            {
                BtnInstall.Content = "پایان";
                BtnInstall.Click -= BtnInstall_Click;
                BtnInstall.Click += (_, _) => Close();
                BtnCancel.Visibility = Visibility.Collapsed;
                ChkCli.IsEnabled = ChkDesktop.IsEnabled = ChkStartWithWindows.IsEnabled = ChkLaunch.IsEnabled = false;
                InstallPathBox.IsEnabled = false;
                BtnBrowse.IsEnabled = false;
                _busy = false;
                BtnInstall.IsEnabled = true;
                return;
            }
        }
        catch (Exception ex)
        {
            StatusText.Text = "نصب ناموفق بود: " + ex.Message;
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
        ProgressBar.Visibility = busy || ProgressBar.Value > 0 ? Visibility.Visible : Visibility.Collapsed;
    }
}
