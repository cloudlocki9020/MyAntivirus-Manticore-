using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Shell;
using Manticore.Core.Diagnostics;

namespace Manticore.App;

public partial class App : Application
{
    private const string InstanceMutexName = "Local\\ManticoreSecuritySuite.SingleInstance";
    private const string ShowEventName = "Local\\ManticoreSecuritySuite.ShowWindow";
    private TrayService? _tray;
    private MainWindow? _window;
    private bool _fatalShown;
    private Mutex? _instanceMutex;
    private EventWaitHandle? _showEvent;

    protected override void OnStartup(StartupEventArgs e)
    {
        // First heartbeat: reaching this line means the .NET host loaded the
        // managed assembly at all — the single most useful fact when a
        // machine-specific launch failure leaves no other trace.
        Trace($"process started (pid {Environment.ProcessId}, .NET {Environment.Version}, " +
              $"{(Environment.Is64BitProcess ? "x64" : "x86")}) args: [{string.Join(" ", e.Args)}]");

        if (!AcquireSingleInstance())
        {
            Trace("another instance is already running; asking it to show its window");
            try
            {
                using var existing = EventWaitHandle.OpenExisting(ShowEventName);
                existing.Set();
            }
            catch (Exception ex) when (ex is WaitHandleCannotBeOpenedException or UnauthorizedAccessException or IOException) { }
            Shutdown();
            return;
        }

        AppDomain.CurrentDomain.UnhandledException += (_, ev) => ReportFatal(ev.ExceptionObject as Exception);
        DispatcherUnhandledException += (_, ev) =>
        {
            ReportFatal(ev.Exception);
            ev.Handled = true;
        };
        TaskScheduler.UnobservedTaskException += (_, ev) =>
        {
            ev.SetObserved();
            Manticore.Core.Diagnostics.AppLog.Error("Unobserved task exception", ev.Exception);
            WriteLog(ev.Exception);
        };
        // لاگ عملیاتی: خطاهای فراموش‌شده در سایر بخش‌ها (realtime، فایروال،
        // به‌روزرسانی) این‌جا ثبت می‌شوند تا دیگر «بی‌صدا بلعیده» نشوند.
        Manticore.Core.Diagnostics.AppLog.Sink = (level, source, ex) =>
        {
            if (ex is not null) WriteLog(ex);
        };

        base.OnStartup(e);

        try
        {
            StartShell(e.Args);
        }
        catch (Exception ex)
        {
            ReportFatal(ex);
        }
    }

    private void StartShell(string[] args)
    {
        // سخت‌سازی ACL پوشهٔ داده پیش از هر نوشتن/خواندن (تنظیمات، قرنطینه، امضاها).
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore");
                Manticore.Core.Settings.DataFolderAcl.Apply(root);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                Manticore.Core.Diagnostics.AppLog.Warn("App.StartShell", ex.Message);
            }
        }
        Trace("creating main window");
        _window = new MainWindow();
        MainWindow = _window;

        // The window goes up before the notification area: a tray that cannot be
        // created must never leave the user with nothing on screen.
        _window.Show();
        Trace("main window shown");

        try
        {
            CreateTray();
        }
        catch (Exception ex)
        {
            Trace("tray creation failed");
            WriteLog(ex);
        }

        ApplyJumpList();
        HandleArguments(args);
    }

    private void CreateTray()
    {
        if (_window is null) return;

        _tray = new TrayService();
        _tray.OpenRequested += () => OnUi(_window.ShowFromTray);
        _tray.QuickScanRequested += () => OnUi(_window.TriggerQuickScan);
        _tray.FullScanRequested += () => OnUi(_window.TriggerFullScan);
        _tray.QuarantineRequested += () => OnUi(_window.ShowQuarantine);
        _tray.SettingsRequested += () => OnUi(_window.ShowSettings);
        _tray.UpdateRequested += () => OnUi(() => _window.ShowUpdates(runCheck: true));
        _tray.ToggleProtectionRequested += () =>
            OnUi(() => _window.SetProtection(!_window.ProtectionOn));
        _tray.ExitRequested += ExitApplication;

        _window.ProtectionChanged += on => _tray?.SetProtection(on);
        _window.HiddenToTray += () => _tray?.AnnounceMinimisedToTray();
        _window.LanguageChanged += () => _tray?.ApplyLanguage();

        _tray.SetProtection(_window.ProtectionOn);
        _tray.Announce();
        Trace("startup complete: window and tray are up");
    }

    private void HandleArguments(string[] args)
    {
        if (_window is null) return;

        if (args.Contains("--quick-scan", StringComparer.OrdinalIgnoreCase)) _window.TriggerQuickScan();
        else if (args.Contains("--full-scan", StringComparer.OrdinalIgnoreCase)) _window.TriggerFullScan();
        else if (args.Contains("--quarantine", StringComparer.OrdinalIgnoreCase)) _window.ShowQuarantine();
    }

    /// <summary>Right-clicking the taskbar icon offers the same actions as the tray menu.</summary>
    private static void ApplyJumpList()
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe)) return;

            var list = new JumpList { ShowRecentCategory = false, ShowFrequentCategory = false };
            list.JumpItems.Add(JumpItem("Quick scan", "Check running processes and the usual drop folders", "--quick-scan", exe));
            list.JumpItems.Add(JumpItem("Full scan", "Deep scan of every drive", "--full-scan", exe));
            list.JumpItems.Add(JumpItem("Quarantine", "Review and restore isolated files", "--quarantine", exe));
            list.Apply();
        }
        catch (Exception)
        {
            // Jump lists are a convenience: a locked-down shell must not stop startup.
        }
    }

    private static JumpTask JumpItem(string title, string description, string arguments, string exe) => new()
    {
        Title = title,
        Description = description,
        Arguments = arguments,
        ApplicationPath = exe,
        IconResourcePath = exe,
    };

    private void OnUi(Action action)
    {
        var window = _window;
        if (window is null || window.Dispatcher.HasShutdownStarted || window.Dispatcher.HasShutdownFinished) return;
        try
        {
            if (window.Dispatcher.CheckAccess()) action();
            else window.Dispatcher.Invoke(action);
        }
        catch (Exception ex) when (ex is System.Threading.Tasks.TaskCanceledException
            or OperationCanceledException or InvalidOperationException) { }
    }

    private void ExitApplication()
    {
        _tray?.Dispose();
        _tray = null;
        _window?.CloseForExit();
        Shutdown();
    }

    private bool AcquireSingleInstance()
    {
        try
        {
            var mutex = new Mutex(false, InstanceMutexName);
            bool acquired;
            try { acquired = mutex.WaitOne(0, false); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired)
            {
                mutex.Dispose();
                return false;
            }
            _instanceMutex = mutex;
            var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);
            _showEvent = showEvent;
            var listener = new Thread(() =>
            {
                while (true)
                {
                    try
                    {
                        if (!showEvent.WaitOne()) continue;
                    }
                    catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException or NullReferenceException)
                    {
                        break;
                    }
                    OnUi(() => _window?.ShowFromTray());
                }
            }) { IsBackground = true, Name = "Manticore instance listener" };
            listener.Start();
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException or NotSupportedException)
        {
            Trace($"single-instance guard unavailable: {ex.Message}");
            return true;
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        _tray = null;
        try { _instanceMutex?.ReleaseMutex(); } catch (Exception ex) { AppLog.Swallow("App", ex); }
        _instanceMutex?.Dispose();
        _instanceMutex = null;
        _showEvent?.Dispose();
        _showEvent = null;
        base.OnExit(e);
    }

    /// <summary>
    /// A WinExe has no console: without this, any start-up failure looked like
    /// "the program does nothing". Every unhandled error is written to
    /// %LOCALAPPDATA%\Manticore\logs and shown once.
    /// </summary>
    private void ReportFatal(Exception? ex)
    {
        WriteLog(ex);
        if (_fatalShown) return;
        _fatalShown = true;

        try
        {
            MessageBox.Show(
                $"Manticore could not start.\n\n{ex?.GetType().Name}: {ex?.Message}\n\nDetails: {LogFile()}",
                "Manticore", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch (Exception)
        {
            // Nothing left to do if even the message box cannot be created.
        }

        Shutdown(1);
    }

    /// <summary>Appends one progress line to the start-up log; never throws.</summary>
    private static void Trace(string message)
    {
        try
        {
            Directory.CreateDirectory(LogDirectory());
            File.AppendAllText(LogFile(), $"[{DateTime.Now:u}] {message}\r\n");
        }
        catch (Exception)
        {
            // Logging must never become the reason the app fails.
        }
    }

    private static void WriteLog(Exception? ex)
    {
        if (ex is null) return;
        try
        {
            var dir = LogDirectory();
            Directory.CreateDirectory(dir);
            File.AppendAllText(LogFile(), $"""
                [{DateTime.Now:u}] Manticore {typeof(App).Assembly.GetName().Version} on {Environment.OSVersion}
                exe: {Environment.ProcessPath}
                cwd: {Environment.CurrentDirectory}
                {ex}

                """);
        }
        catch (Exception)
        {
            // Logging must never become the reason the app fails.
        }
    }

    private static string LogDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "logs");

    private static string LogFile() => Path.Combine(LogDirectory(), "startup.log");
}
