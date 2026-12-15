using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.Signatures;
using Manticore.Realtime;
using IOPath = System.IO.Path;

namespace Manticore.App;

public partial class MainWindow : Window
{
    private readonly ManticoreEngine _engine;
    private readonly QuarantineManager _quarantine;
    private RealTimeProtector? _realtime;
    private CancellationTokenSource? _scanCts;
    private bool _allowClose;
    private bool _trayHintShown;

    public MainWindow()
    {
        InitializeComponent();
        Icon = BrandIcon.LoadImageSource();

        // A missing or unreadable database must not stop the window from opening:
        // the app starts with fewer signatures and says so in the status line.
        _engine = LoadEngine(out var note);
        _quarantine = new QuarantineManager();
        StatusText.Text = note ?? $"Signature database v{_engine.Database.Version} · {_engine.SignatureCount} entries";
        UpdateProtectionRing(false);
    }

    private static ManticoreEngine LoadEngine(out string? note)
    {
        note = null;
        foreach (var dir in DataDirCandidates())
        {
            var file = IOPath.Combine(dir, "signatures.json");
            if (!File.Exists(file)) continue;
            try
            {
                return ManticoreEngine.LoadDefault(dir);
            }
            catch (Exception ex)
            {
                note = $"Signature database at {file} could not be read ({ex.Message}); running without signatures.";
            }
        }

        note ??= "Signature database not found next to the program; running without signatures. Reinstall or run 'manticore update'.";
        return new ManticoreEngine(new SignatureDatabase());
    }

    /// <summary>
    /// The install directory first (a shortcut may start the app with any working
    /// directory), then per-user and machine-wide data folders used by updates.
    /// </summary>
    private static string[] DataDirCandidates() => new[]
    {
        IOPath.Combine(AppContext.BaseDirectory, "data"),
        IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data"),
        IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Manticore", "data"),
        "data",
    };

    private void UpdateProtectionRing(bool secure)
    {
        Ring.Stroke = new SolidColorBrush(secure
            ? Color.FromRgb(0x00, 0xC8, 0x53)   // سبز
            : Color.FromRgb(0xF5, 0xA6, 0x23)); // زرد
        RingStatus.Text = secure ? "You are protected!" : "Protection off";
        RingHint.Text = secure ? "Real-time and firewall are on" : "Turn on real-time protection";
    }

    private async void BtnQuickScan(object sender, RoutedEventArgs e) => await RunScan(ScanMode.Quick);
    private async void BtnFullScan(object sender, RoutedEventArgs e) => await RunScan(ScanMode.Full);

    private async Task RunScan(ScanMode mode)
    {
        var root = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _scanCts = new CancellationTokenSource();
        BtnQuick.IsEnabled = BtnFull.IsEnabled = false;
        ResultList.Items.Clear();
        ScanStatus.Text = mode == ScanMode.Quick ? "Quick scan running…" : "Full scan running…";
        try
        {
            var report = await _engine.ScanAsync(root, mode, ThreatAction.Quarantine, _quarantine, _scanCts.Token);
            foreach (var t in report.Threats)
                ResultList.Items.Add($"⚠ {t.Severity}: {t.ThreatName} → {t.FilePath}");
            ScanStatus.Text = $"{report.ThreatsFound} threats, {report.FilesScanned} files scanned, {report.FilesSkipped} skipped";
            if (report.ThreatsFound > 0) TabQuarantine.IsSelected = true;
        }
        catch (OperationCanceledException) { ScanStatus.Text = "Scan cancelled."; }
        catch (Exception ex) { ScanStatus.Text = $"Scan failed: {ex.Message}"; }
        finally
        {
            BtnQuick.IsEnabled = BtnFull.IsEnabled = true;
            _scanCts?.Dispose();
            _scanCts = null;
            RefreshQuarantine();
        }
    }

    private void BtnToggleRealtime(object sender, RoutedEventArgs e) => SetProtection(_realtime is null);

    public bool ProtectionOn => _realtime is not null;

    /// <summary>Raised whenever real-time protection is switched, so the tray stays truthful.</summary>
    public event Action<bool>? ProtectionChanged;

    /// <summary>Raised the first time the window is closed into the notification area.</summary>
    public event Action? HiddenToTray;

    public void SetProtection(bool on)
    {
        if (on && _realtime is null)
        {
            _realtime = new RealTimeProtector(_engine, _quarantine);
            _realtime.ThreatDetected += t => Dispatcher.Invoke(() =>
                ResultList.Items.Insert(0, $"🔒 BLOCKED {t.ThreatName} → {t.FilePath}"));
            _realtime.Error += msg => Dispatcher.Invoke(() => ScanStatus.Text = $"monitor: {msg}");
            _realtime.StartDefaultScope();
            BtnRealtime.Content = "Turn OFF real-time";
            UpdateProtectionRing(true);
        }
        else if (!on && _realtime is not null)
        {
            _realtime.Dispose();
            _realtime = null;
            BtnRealtime.Content = "Turn ON real-time";
            UpdateProtectionRing(false);
        }

        ProtectionChanged?.Invoke(ProtectionOn);
    }

    public void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
    }

    public void TriggerQuickScan()
    {
        ShowFromTray();
        _ = RunScan(ScanMode.Quick);
    }

    public void TriggerFullScan()
    {
        ShowFromTray();
        _ = RunScan(ScanMode.Full);
    }

    public void ShowQuarantine()
    {
        ShowFromTray();
        TabQuarantine.IsSelected = true;
    }

    /// <summary>The tray's Exit: really close, instead of hiding.</summary>
    public void CloseForExit()
    {
        _allowClose = true;
        Close();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose)
        {
            e.Cancel = true;
            Hide();
            if (!_trayHintShown)
            {
                _trayHintShown = true;
                HiddenToTray?.Invoke();
            }
            return;
        }

        base.OnClosing(e);
    }

    private void RefreshQuarantine()
    {
        QuarantineList.Items.Clear();
        foreach (var r in _quarantine.Records)
            QuarantineList.Items.Add($"{r.Id} · {r.ThreatName} · {r.Severity} · {r.OriginalPath}");
    }

    private void BtnRestoreSelected(object sender, RoutedEventArgs e)
    {
        if (QuarantineList.SelectedItem is not string s || s.Length < 12) return;
        try { _quarantine.Restore(s[..12]); RefreshQuarantine(); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Restore failed"); }
    }

    private void BtnDeleteSelected(object sender, RoutedEventArgs e)
    {
        if (QuarantineList.SelectedItem is not string s || s.Length < 12) return;
        _quarantine.Delete(s[..12]);
        RefreshQuarantine();
    }

    protected override void OnClosed(EventArgs e)
    {
        _realtime?.Dispose();
        _scanCts?.Cancel();
        base.OnClosed(e);
    }
}
