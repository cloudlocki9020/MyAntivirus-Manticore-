using System;
using System.IO;
using System.Linq;
using System.Windows;

namespace Manticore.Setup;

public partial class App : Application
{
    /// <summary>حالت خط فرمان: --uninstall [dir] [--remove-data] یا --install (بی‌صدا نیست، UI باز می‌شود).</summary>
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var args = e.Args ?? Array.Empty<string>();
        bool uninstall = args.Any(a => string.Equals(a, "--uninstall", StringComparison.OrdinalIgnoreCase));
        bool removeData = args.Any(a => string.Equals(a, "--remove-data", StringComparison.OrdinalIgnoreCase));

        Window window;
        if (uninstall)
        {
            var dir = args.FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal) && Directory.Exists(a))
                      ?? InstallerEngine.InstalledDirectory()
                      ?? InstallOptions.DefaultInstallDirectory();
            window = new UninstallWindow(dir, removeData);
        }
        else
        {
            window = new InstallWindow();
        }
        MainWindow = window;
        window.Show();
    }
}
