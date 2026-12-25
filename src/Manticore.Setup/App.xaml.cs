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
        // یک عبور روی آرگومان‌ها (قبلاً پنج پیمایش LINQ: FirstOrDefault ×۲ و Any ×۲).
        bool uninstall = false;
        bool removeData = false;
        string? dir = null;
        foreach (var a in args)
        {
            if (a.StartsWith("--settings-file", StringComparison.OrdinalIgnoreCase))
            {
                // مسیر جایگزین settings.json برای تست (--settings-file=...)
                InstallerEngine.AppSettingsOverride = a.Substring("--settings-file".Length).TrimStart('=', ':');
            }
            else if (string.Equals(a, "--uninstall", StringComparison.OrdinalIgnoreCase)) uninstall = true;
            else if (string.Equals(a, "--remove-data", StringComparison.OrdinalIgnoreCase)) removeData = true;
            else if (!a.StartsWith("--", StringComparison.Ordinal) && dir is null && Directory.Exists(a)) dir = a;
        }

        Window window;
        if (uninstall)
        {
            dir ??= InstallerEngine.InstalledDirectory() ?? InstallOptions.DefaultInstallDirectory();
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
