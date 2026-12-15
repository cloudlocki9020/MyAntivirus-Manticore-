using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Realtime;

namespace Manticore.App;

public partial class MainWindow : Window
{
    private readonly ManticoreEngine _engine;
    private readonly QuarantineManager _quarantine;
    private RealTimeProtector? _realtime;
    private CancellationTokenSource? _scanCts;

    public MainWindow()
    {
        InitializeComponent();
        var dataDir = FindDataDir();
        _engine = ManticoreEngine.LoadDefault(dataDir);
        _quarantine = new QuarantineManager();
        StatusText.Text = $"Signature database v{_engine.Database.Version} · {_engine.SignatureCount} entries";
        UpdateProtectionRing(false);
    }

    private static string FindDataDir()
    {
        var candidates = new[] { "data", System.IO.Path.Combine(AppContext.BaseDirectory, "data") };
        return candidates.FirstOrDefault(Directory.Exists) ?? "data";
    }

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

    private void BtnToggleRealtime(object sender, RoutedEventArgs e)
    {
        if (_realtime is null)
        {
            _realtime = new RealTimeProtector(_engine, _quarantine);
            _realtime.ThreatDetected += t => Dispatcher.Invoke(() =>
                ResultList.Items.Insert(0, $"🔒 BLOCKED {t.ThreatName} → {t.FilePath}"));
            _realtime.Error += msg => Dispatcher.Invoke(() => ScanStatus.Text = $"monitor: {msg}");
            _realtime.StartDefaultScope();
            BtnRealtime.Content = "Turn OFF real-time";
            UpdateProtectionRing(true);
        }
        else
        {
            _realtime.Dispose();
            _realtime = null;
            BtnRealtime.Content = "Turn ON real-time";
            UpdateProtectionRing(false);
        }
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
