using System;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Manticore.Setup;

public partial class UninstallWindow : Window
{
    private readonly string _directory;
    private bool _busy;

    public UninstallWindow(string directory, bool removeData)
    {
        InitializeComponent();
        FlowDirection = FlowDirection.RightToLeft;
        _directory = directory;
        DirText.Text = directory;
        ChkRemoveData.IsChecked = removeData;
        try
        {
            var uri = new Uri("pack://application:,,,/brand/manticore-logo-light.png", UriKind.Absolute);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.UriSource = uri;
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.EndInit();
            bmp.Freeze();
            LogoImage.Source = bmp;
        }
        catch (Exception) { }
        if (!InstallerEngine.IsElevated())
            StatusText.Text = "برای حذف دسترسی مدیر لازم است؛ با کلیک روی «حذف» پنجرهٔ UAC نمایش داده می‌شود.";
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        Close();
    }

    private async void BtnUninstall_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (!InstallerEngine.IsElevated())
        {
            if (InstallerEngine.RelaunchElevated($"--uninstall \"{_directory}\"" +
                                                 (ChkRemoveData.IsChecked == true ? " --remove-data" : ""), out var err))
            {
                Application.Current.Shutdown();
                return;
            }
            StatusText.Text = "دسترسی مدیر داده نشد: " + err;
            return;
        }

        SetBusy(true);
        var progress = new Progress<InstallProgress>(p =>
        {
            ProgressBar.Value = p.Percent;
            StatusText.Text = p.Message;
        });
        var outcome = await InstallerEngine.UninstallAsync(_directory, ChkRemoveData.IsChecked == true, progress);
        ProgressBar.Value = outcome.Success ? 100 : 0;
        StatusText.Text = outcome.Message;
        if (outcome.Success)
        {
            BtnUninstall.Content = "پایان";
            BtnUninstall.Click -= BtnUninstall_Click;
            BtnUninstall.Click += (_, _) => Close();
            BtnCancel.Visibility = Visibility.Collapsed;
            ChkRemoveData.IsEnabled = false;
            _busy = false;
            BtnUninstall.IsEnabled = true;
            return;
        }
        SetBusy(false);
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        BtnUninstall.IsEnabled = !busy;
        BtnCancel.IsEnabled = !busy;
        ChkRemoveData.IsEnabled = !busy;
        ProgressBar.Visibility = busy || ProgressBar.Value > 0 ? Visibility.Visible : Visibility.Collapsed;
    }
}
