using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.Signatures;
using Manticore.Firewall;
using Manticore.Realtime;
using Manticore.Update;
using IOPath = System.IO.Path;

namespace Manticore.App;

public partial class MainWindow : Window
{
    private readonly ManticoreEngine _engine;
    private readonly QuarantineManager _quarantine;
    private readonly SmartFirewall _firewall = new();
    private string _dataDir;
    private readonly string? _dbNote;
    private readonly Dictionary<string, int> _history = new();
    private readonly DispatcherTimer _perfTimer = new() { Interval = TimeSpan.FromSeconds(2) };

    private RealTimeProtector? _realtime;
    private CancellationTokenSource? _scanCts;
    private bool _allowClose;
    private bool _trayHintShown;
    private bool? _firewallOn;
    private bool _firewallSupported;
    private DateTime? _lastFullScanUtc;
    private long _sessionScanned;
    private long _sessionBlocked;
    private DateTime _lastCpuSample = DateTime.UtcNow;
    private TimeSpan _lastCpuTime;

    public MainWindow()
    {
        InitializeComponent();
        Icon = BrandIcon.LoadImageSource();
        BrandImage.Source = Icon;

        LoadState();
        _engine = LoadEngine(out _dataDir, out _dbNote);
        _quarantine = new QuarantineManager();
        _lastCpuSample = DateTime.UtcNow;
        try { _lastCpuTime = System.Diagnostics.Process.GetCurrentProcess().TotalProcessorTime; } catch (Exception) { }

        var user = Environment.UserName;
        AvatarText.Text = string.IsNullOrWhiteSpace(user) ? "M" : user.Trim()[..1].ToUpperInvariant();

        UpdateDbStatus();
        RefreshQuarantine();
        NavDashboard.IsChecked = true;
        RefreshDashboard();

        AddActivity("info", "برنامه راه‌اندازی شد");
        if (_dbNote is null)
            AddActivity("ok", $"پایگاه امضاها بارگذاری شد — v{_engine.Database.Version} با {Fa(_engine.SignatureCount)} امضا");
        else
            AddActivity("warn", "پایگاه امضاها بارگذاری نشد؛ برنامه بدون امضا اجرا شد");

        _perfTimer.Tick += (_, _) => UpdatePerf();
        _perfTimer.Start();
        Loaded += async (_, _) =>
        {
            UpdatePerf();
            await RefreshFirewallAsync();
        };
    }

    private static ManticoreEngine LoadEngine(out string dataDir, out string? note)
    {
        note = null;
        SignatureDatabase? best = null;
        string? bestDir = null;
        foreach (var dir in DataDirCandidates())
        {
            var file = IOPath.Combine(dir, "signatures.json");
            if (!File.Exists(file)) continue;
            try
            {
                var db = SignatureDatabase.LoadFromFile(file);
                if (best is null || db.UpdatedAt > best.UpdatedAt)
                {
                    best = db;
                    bestDir = dir;
                }
            }
            catch (Exception ex)
            {
                note ??= $"فایل امضاها در {file} خوانده نشد ({ex.Message})";
            }
        }

        if (best is not null)
        {
            dataDir = bestDir!;
            return new ManticoreEngine(best);
        }

        dataDir = IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
        note ??= "پایگاه امضاها پیدا نشد؛ برنامه بدون امضا اجرا می‌شود";
        return new ManticoreEngine(new SignatureDatabase());
    }

    /// <summary>
    /// The install directory first (a shortcut may start the app with any working
    /// directory), then per-user and machine-wide data folders used by updates;
    /// the newest readable database wins.
    /// </summary>
    private static string[] DataDirCandidates() => new[]
    {
        IOPath.Combine(AppContext.BaseDirectory, "data"),
        IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data"),
        IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Manticore", "data"),
        "data",
    };

    // ---------------- protection / scans ----------------

    public bool ProtectionOn => _realtime is not null;

    /// <summary>Raised whenever real-time protection is switched, so the tray stays truthful.</summary>
    public event Action<bool>? ProtectionChanged;

    /// <summary>Raised the first time the window is closed into the notification area.</summary>
    public event Action? HiddenToTray;

    public void SetProtection(bool on)
    {
        bool changed = false;
        if (on && _realtime is null)
        {
            _realtime = new RealTimeProtector(_engine, _quarantine);
            _realtime.ThreatDetected += OnThreatDetected;
            _realtime.Error += OnRealtimeError;
            _realtime.StartDefaultScope();
            changed = true;
            AddActivity("ok", "محافظت لحظه‌ای روشن شد");
        }
        else if (!on && _realtime is not null)
        {
            _realtime.Dispose();
            _realtime = null;
            changed = true;
            AddActivity("warn", "محافظت لحظه‌ای خاموش شد");
        }

        RefreshDashboard();
        if (changed) ProtectionChanged?.Invoke(ProtectionOn);
    }

    private void OnThreatDetected(ThreatInfo t) => Dispatcher.Invoke(() =>
    {
        _sessionBlocked++;
        AddHistoryToday(1);
        AddActivity("bad", $"محافظت لحظه‌ای مسدود کرد: {t.ThreatName} — {IOPath.GetFileName(t.FilePath)}");
        RefreshQuarantine();
        RefreshDashboard();
    });

    private void OnRealtimeError(string message) => Dispatcher.Invoke(() =>
        AddActivity("warn", $"خطای پایش لحظه‌ای: {message}"));

    private void BtnRealtime_Click(object sender, RoutedEventArgs e) => SetProtection(_realtime is null);

    private async void BtnQuick_Click(object sender, RoutedEventArgs e) => await RunScan(ScanMode.Quick);

    private async void BtnFull_Click(object sender, RoutedEventArgs e) => await RunScan(ScanMode.Full);

    private async Task RunScan(ScanMode mode)
    {
        if (_scanCts is not null) return;

        var root = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) root = AppContext.BaseDirectory;

        _scanCts = new CancellationTokenSource();
        BtnHeroScan.IsEnabled = false;
        var title = mode == ScanMode.Quick ? "اسکن سریع" : "اسکن کامل";
        ScanStatus.Text = $"{title} در حال اجرا…";
        AddActivity("info", $"{title} شروع شد");
        _engine.Progress += OnScanProgress;
        try
        {
            var report = await _engine.ScanAsync(root, mode, ThreatAction.Quarantine, _quarantine, _scanCts.Token);
            _sessionScanned += report.FilesScanned;
            if (report.ThreatsFound > 0)
            {
                _sessionBlocked += report.ThreatsFound;
                AddHistoryToday((int)report.ThreatsFound);
                foreach (var t in report.Threats)
                    AddActivity("bad", $"تهدید قرنطینه شد: {t.ThreatName} — {IOPath.GetFileName(t.FilePath)}");
            }
            if (mode == ScanMode.Full)
            {
                _lastFullScanUtc = DateTime.UtcNow;
                SaveState();
            }

            ScanStatus.Text = $"{title} کامل شد — {Fa(report.FilesScanned)} فایل بررسی شد، {Fa(report.ThreatsFound)} تهدید، {Fa(report.FilesSkipped)} رد شد";
            AddActivity(report.ThreatsFound > 0 ? "warn" : "ok",
                $"{title} پایان یافت: {Fa(report.FilesScanned)} فایل، {Fa(report.ThreatsFound)} تهدید");
            if (report.ThreatsFound > 0)
            {
                RefreshQuarantine();
                NavQuarantine.IsChecked = true;
            }
        }
        catch (OperationCanceledException)
        {
            ScanStatus.Text = "اسکن لغو شد.";
            AddActivity("warn", $"{title} لغو شد");
        }
        catch (Exception ex)
        {
            ScanStatus.Text = $"اسکن ناموفق بود: {ex.Message}";
            AddActivity("bad", $"{title} ناموفق بود: {ex.Message}");
        }
        finally
        {
            _engine.Progress -= OnScanProgress;
            BtnHeroScan.IsEnabled = true;
            _scanCts?.Dispose();
            _scanCts = null;
            RefreshDashboard();
        }
    }

    private void OnScanProgress(long done, long total) => Dispatcher.Invoke(() =>
    {
        if (_scanCts is null) return;
        ScanStatus.Text = total > 0
            ? $"در حال اسکن… {Fa(done)} از {Fa(total)} فایل"
            : $"در حال اسکن… {Fa(done)} فایل";
    });

    private void BtnUpdateTile_Click(object sender, RoutedEventArgs e) => NavUpdate.IsChecked = true;

    private void BtnQuarantineTile_Click(object sender, RoutedEventArgs e) => NavQuarantine.IsChecked = true;

    // ---------------- navigation ----------------

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (ViewDashboard is null) return;
        var tag = (sender as FrameworkElement)?.Tag as string ?? "dashboard";
        ShowView(tag);
    }

    private void ShowView(string tag)
    {
        ViewDashboard.Visibility = tag == "dashboard" ? Visibility.Visible : Visibility.Collapsed;
        ViewQuarantine.Visibility = tag == "quarantine" ? Visibility.Visible : Visibility.Collapsed;
        ViewFirewall.Visibility = tag == "firewall" ? Visibility.Visible : Visibility.Collapsed;
        ViewUpdate.Visibility = tag == "update" ? Visibility.Visible : Visibility.Collapsed;

        switch (tag)
        {
            case "quarantine":
                PageTitle.Text = "قرنطینه";
                PageSub.Text = "مدیریت فایل‌های ایزوله‌شده";
                RefreshQuarantine();
                break;
            case "firewall":
                PageTitle.Text = "فایروال";
                PageSub.Text = "وضعیت و کنترل فایروال ویندوز";
                _ = RefreshFirewallAsync();
                break;
            case "update":
                PageTitle.Text = "به‌روزرسانی";
                PageSub.Text = "وضعیت پایگاه امضاها";
                RefreshUpdateInfo();
                break;
            default:
                PageTitle.Text = "داشبورد امنیتی";
                PageSub.Text = $"وضعیت لحظه‌ای سیستم · {PersianDate(DateTime.Now)}";
                RefreshDashboard();
                break;
        }
        MainScroll.ScrollToTop();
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
        NavQuarantine.IsChecked = true;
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

    protected override void OnClosed(EventArgs e)
    {
        _perfTimer.Stop();
        _realtime?.Dispose();
        _scanCts?.Cancel();
        base.OnClosed(e);
    }

    // ---------------- dashboard ----------------

    private void UpdateDbStatus()
    {
        var db = _engine.Database;
        DbVersionText.Text = "v" + db.Version;
        DbEntriesText.Text = $"{Fa(_engine.SignatureCount)} امضا";
        if (_engine.SignatureCount > 0 && _dbNote is null)
        {
            DbStateDot.Fill = B("#3DDC97");
            DbStateText.Text = "پایگاه امضاها فعال است";
        }
        else
        {
            DbStateDot.Fill = B("#F5A623");
            DbStateText.Text = "پایگاه امضاها بارگذاری نشد";
        }
    }

    private void RefreshDashboard()
    {
        if (HeroTitle is null) return;
        bool on = ProtectionOn;
        bool sigOk = _engine.SignatureCount > 0;
        bool recentFull = _lastFullScanUtc is not null && (DateTime.UtcNow - _lastFullScanUtc.Value).TotalDays <= 7;

        int score = (on ? 35 : 0) + (sigOk ? 25 : 0) + (_firewallOn == true ? 25 : 0) + (recentFull ? 15 : 0);

        HeroTitle.Text = on ? "سیستم شما محافظت می‌شود" : "محافظت غیرفعال است";
        HeroSub.Text = on
            ? "محافظت لحظه‌ای فعال است و فایل‌های جدید در دانلودها و دسکتاپ را خودکار بررسی می‌کند."
            : "برای بررسی خودکار فایل‌های جدید، محافظت لحظه‌ای را روشن کنید.";
        BtnRealtime.Content = on ? "خاموش کردن محافظت لحظه‌ای" : "روشن کردن محافظت لحظه‌ای";

        StatusPillText.Text = on ? "محافظت فعال" : "محافظت غیرفعال";
        StatusPill.Background = B(on ? "#12201C" : "#241C12");
        StatusPill.BorderBrush = B(on ? "#24443A" : "#4A3A1E");
        StatusPillDot.Fill = B(on ? "#3DDC97" : "#F5A623");

        HeroGaugePct.Text = $"{score}%";
        HeroGaugeLabel.Text = "امتیاز امنیت";
        SetRing(HeroRing, score / 100.0, B(on ? "#3DDC97" : "#F5A623"), 13);
        ScorePct.Text = $"{score}%";
        SetRing(ScoreRing, score / 100.0, B(on ? "#3DDC97" : "#F5A623"), 9);

        ChipRealtimeText.Text = on ? "محافظت لحظه‌ای: روشن" : "محافظت لحظه‌ای: خاموش";
        ChipFirewallText.Text = _firewallOn == true ? "فایروال: روشن" : _firewallOn == false ? "فایروال: خاموش" : "فایروال: نامشخص";
        ChipSigText.Text = sigOk ? $"نسخه {_engine.Database.Version}" : "امضاها: بارگذاری نشد";
        ChipRealtime.Background = B(on ? "#16281F" : "#141C26");
        ChipFirewall.Background = B(_firewallOn == true ? "#16281F" : _firewallOn == false ? "#2A1D14" : "#141C26");

        StatBlocked.Text = Fa(_sessionBlocked);
        StatScanned.Text = Fa(_sessionScanned);
        StatSignatures.Text = Fa(_engine.SignatureCount);
        StatSignaturesSub.Text = "v" + _engine.Database.Version;
        StatFirewall.Text = _firewallOn == true ? "روشن" : _firewallOn == false ? "خاموش" : "نامشخص";
        StatFirewallSub.Text = _firewallOn == true ? "همه پروفایل‌ها فعال" : _firewallOn == false ? "برخی پروفایل‌ها غیرفعال" : (_firewallSupported ? "در حال بررسی" : "در دسترس نیست");

        if (!on)
        {
            RecoTitle.Text = "محافظت لحظه‌ای خاموش است";
            RecoText.Text = "با روشن کردن آن، فایل‌های جدید در دانلودها و دسکتاپ به‌صورت خودکار بررسی می‌شوند.";
            RecoButton.Content = "روشن کردن";
            RecoButton.Tag = "realtime";
            RecoButton.Visibility = Visibility.Visible;
        }
        else if (!sigOk)
        {
            RecoTitle.Text = "پایگاه امضاها بارگذاری نشد";
            RecoText.Text = "برای شناسایی تهدیدها فایل امضاها را در پوشه data قرار دهید یا به‌روزرسانی کنید.";
            RecoButton.Content = "به‌روزرسانی";
            RecoButton.Tag = "update";
            RecoButton.Visibility = Visibility.Visible;
        }
        else if (_firewallOn == false)
        {
            RecoTitle.Text = "فایروال ویندوز خاموش است";
            RecoText.Text = "برای محافظت بیشتر، فایروال را روشن یا تنظیمات امن را اعمال کنید.";
            RecoButton.Content = "فایروال";
            RecoButton.Tag = "firewall";
            RecoButton.Visibility = Visibility.Visible;
        }
        else
        {
            RecoTitle.Text = "همه‌چیز به‌روز است";
            RecoText.Text = "محافظت لحظه‌ای فعال است و پایگاه امضاها بارگذاری شده است.";
            RecoButton.Tag = "";
            RecoButton.Visibility = Visibility.Collapsed;
        }

        BuildScoreList(on, sigOk, recentFull);
        RebuildChart();
    }

    private void BuildScoreList(bool on, bool sigOk, bool recentFull)
    {
        ScoreList.Children.Clear();
        AddScoreRow("محافظت لحظه‌ای", on ? "روشن" : "خاموش", on);
        AddScoreRow("پایگاه امضاها", sigOk ? $"فعال (v{_engine.Database.Version})" : "بارگذاری نشده", sigOk);
        AddScoreRow("فایروال ویندوز", _firewallOn == true ? "روشن" : _firewallOn == false ? "خاموش" : "نامشخص", _firewallOn == true);
        AddScoreRow("آخرین اسکن کامل", RelativeFa(_lastFullScanUtc), recentFull);
    }

    private void AddScoreRow(string label, string value, bool ok)
    {
        var grid = new Grid { Margin = new Thickness(0, 0, 0, 6) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var dot = new Ellipse { Width = 6, Height = 6, Fill = B(ok ? "#3DDC97" : "#F5A623"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) };
        var name = new TextBlock { Text = label, FontSize = 10.5, Foreground = B("#8D99AB"), VerticalAlignment = VerticalAlignment.Center };
        var val = new TextBlock { Text = value, FontSize = 10.5, Foreground = B("#DCE4EF"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 0, 0) };
        Grid.SetColumn(name, 1);
        Grid.SetColumn(val, 2);
        grid.Children.Add(dot);
        grid.Children.Add(name);
        grid.Children.Add(val);
        ScoreList.Children.Add(grid);
    }

    private void RebuildChart()
    {
        HistoryChartHost.Children.Clear();
        HistoryChartHost.ColumnDefinitions.Clear();
        int max = 1;
        int total = 0;
        var today = DateTime.Today;
        var values = new int[30];
        for (int i = 0; i < 30; i++)
        {
            var d = today.AddDays(-(29 - i));
            _history.TryGetValue(d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), out values[i]);
            if (values[i] > max) max = values[i];
            total += values[i];
            HistoryChartHost.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        }

        for (int i = 0; i < 30; i++)
        {
            var d = today.AddDays(-(29 - i));
            int v = values[i];
            var col = new Grid { Margin = new Thickness(2, 0, 2, 0) };
            double frac = v <= 0 ? 0.04 : Math.Max(0.10, (double)v / max);
            var bar = new Border
            {
                CornerRadius = new CornerRadius(3),
                Height = Math.Max(3, 106 * frac),
                VerticalAlignment = VerticalAlignment.Bottom,
                Background = v <= 0 ? B("#1D2833") : (i == 29 ? B("#3DDC97") : B("#2A7F65"))
            };
            if (v > 0)
                bar.ToolTip = $"{PersianDate(d)} — {Fa(v)} تهدید";
            col.Children.Add(bar);
            Grid.SetColumn(col, i);
            HistoryChartHost.Children.Add(col);
        }
        HistoryTotal.Text = $"{Fa(total)} تهدید";
    }

    private static void SetRing(Ellipse ring, double fraction, Brush brush, double thickness)
    {
        ring.Stroke = brush;
        fraction = Math.Clamp(fraction, 0, 1);
        if (fraction <= 0.001)
        {
            ring.StrokeThickness = 0;
            ring.StrokeDashArray = null;
            return;
        }
        ring.StrokeThickness = thickness;
        if (fraction >= 0.999)
        {
            ring.StrokeDashArray = null;
            return;
        }
        double circumference = Math.PI * (ring.Width - thickness);
        ring.StrokeDashArray = new DoubleCollection
        {
            fraction * circumference / thickness,
            (1 - fraction) * circumference / thickness
        };
    }

    private void RecoButton_Click(object sender, RoutedEventArgs e)
    {
        switch ((sender as FrameworkElement)?.Tag as string)
        {
            case "realtime":
                SetProtection(true);
                break;
            case "update":
                NavUpdate.IsChecked = true;
                break;
            case "firewall":
                NavFirewall.IsChecked = true;
                break;
        }
    }

    private void AddActivity(string kind, string text)
    {
        if (ActivityList is null) return;
        string color = kind switch
        {
            "ok" => "#3DDC97",
            "warn" => "#F5A623",
            "bad" => "#FF5C6C",
            _ => "#4D8BFF"
        };
        var grid = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var dot = new Ellipse { Width = 7, Height = 7, Fill = B(color), VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 5, 8, 0) };
        var panel = new StackPanel();
        panel.Children.Add(new TextBlock { Text = text, FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Foreground = B("#DCE4EF") });
        panel.Children.Add(new TextBlock
        {
            Text = DateTime.Now.ToString("HH:mm", CultureInfo.InvariantCulture),
            FontSize = 10,
            Foreground = B("#5F6C7E"),
            FlowDirection = FlowDirection.LeftToRight,
            HorizontalAlignment = HorizontalAlignment.Left
        });
        Grid.SetColumn(panel, 1);
        grid.Children.Add(dot);
        grid.Children.Add(panel);
        ActivityList.Children.Insert(0, grid);
        while (ActivityList.Children.Count > 10) ActivityList.Children.RemoveAt(ActivityList.Children.Count - 1);
    }

    // ---------------- performance ----------------

    private void UpdatePerf()
    {
        try
        {
            using var p = System.Diagnostics.Process.GetCurrentProcess();
            var now = DateTime.UtcNow;
            var cpuTime = p.TotalProcessorTime;
            double elapsed = Math.Max(0.1, (now - _lastCpuSample).TotalSeconds);
            double cpuPct = Math.Clamp((cpuTime - _lastCpuTime).TotalSeconds / elapsed / Math.Max(1, Environment.ProcessorCount) * 100.0, 0, 100);
            _lastCpuSample = now;
            _lastCpuTime = cpuTime;
            double ramMb = p.WorkingSet64 / 1048576.0;

            double diskPct = 0;
            try
            {
                var root = IOPath.GetPathRoot(Environment.SystemDirectory);
                if (!string.IsNullOrEmpty(root))
                {
                    var drive = new DriveInfo(root);
                    if (drive.IsReady && drive.TotalSize > 0)
                        diskPct = 100.0 * (drive.TotalSize - drive.AvailableFreeSpace) / drive.TotalSize;
                }
            }
            catch (Exception) { }

            PerfCpuText.Text = $"{cpuPct:0.0}%";
            PerfRamText.Text = $"{ramMb:0} MB";
            PerfDiskText.Text = $"{diskPct:0}%";
            SetFill(PerfCpuTrack, PerfCpuFill, cpuPct);
            SetFill(PerfRamTrack, PerfRamFill, Math.Min(100, ramMb / 512.0 * 100));
            SetFill(PerfDiskTrack, PerfDiskFill, diskPct);
        }
        catch (Exception) { }
    }

    private static void SetFill(FrameworkElement track, FrameworkElement fill, double pct)
    {
        double width = track.ActualWidth;
        if (width <= 0) width = 160;
        fill.Width = Math.Max(2, width * Math.Clamp(pct, 0, 100) / 100.0);
    }

    // ---------------- quarantine ----------------

    private void RefreshQuarantine()
    {
        var rows = _quarantine.Records
            .OrderByDescending(r => r.QuarantinedAt)
            .Select(r => new QuarantineRow
            {
                Id = r.Id,
                ThreatName = r.ThreatName,
                PathText = r.OriginalPath,
                SeverityText = SeverityFa(r.Severity),
                MetaText = $"{FormatBytes(r.Size)} · {r.QuarantinedAt.ToLocalTime():yyyy/MM/dd HH:mm}"
            })
            .ToList();

        QuarantineList.ItemsSource = rows;
        QuarantineEmpty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        QuarantineList.Visibility = rows.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        QuarantineSummary.Text = rows.Count == 0
            ? "فایل آلوده‌ای قرنطینه نشده است."
            : $"{Fa(rows.Count)} فایل در قرنطینه نگهداری می‌شود.";
        NavQuarantineCount.Text = Fa(rows.Count);
        BtnRestore.IsEnabled = BtnDelete.IsEnabled = false;
    }

    private void QuarantineList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        bool has = QuarantineList.SelectedItem is QuarantineRow;
        BtnRestore.IsEnabled = BtnDelete.IsEnabled = has;
    }

    private void BtnRestore_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineList.SelectedItem is not QuarantineRow row) return;
        try
        {
            _quarantine.Restore(row.Id);
            AddActivity("ok", $"فایل بازیابی شد: {row.ThreatName}");
            RefreshQuarantine();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "بازیابی ناموفق بود", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnDelete_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineList.SelectedItem is not QuarantineRow row) return;
        try
        {
            _quarantine.Delete(row.Id);
            AddActivity("info", $"فایل برای همیشه حذف شد: {row.ThreatName}");
            RefreshQuarantine();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "حذف ناموفق بود", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ---------------- firewall ----------------

    private async Task RefreshFirewallAsync()
    {
        FirewallStatusText.Text = "در حال بررسی وضعیت فایروال…";
        try
        {
            var status = await Task.Run(() => _firewall.GetStatus());
            _firewallSupported = status.Supported;
            if (!status.Supported)
            {
                _firewallOn = null;
                FirewallStatusText.Text = "مدیریت فایروال ویندوز در این سیستم در دسترس نیست.";
            }
            else if (status.Profiles.Count == 0)
            {
                _firewallOn = null;
                FirewallStatusText.Text = "وضعیت پروفایل‌های فایروال خوانده نشد.";
            }
            else
            {
                _firewallOn = status.Profiles.All(p => p.Enabled);
                FirewallStatusText.Text = _firewallOn == true
                    ? $"فایروال روشن است — {Fa(status.Profiles.Count)} پروفایل فعال، {Fa(status.Rules.Count)} قاعده."
                    : "فایروال در برخی پروفایل‌ها خاموش است.";
            }

            FirewallProfiles.Children.Clear();
            foreach (var p in status.Profiles)
            {
                var card = new Border
                {
                    Background = B("#10151D"),
                    BorderBrush = B("#1C2532"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(12),
                    Padding = new Thickness(14, 10, 14, 10),
                    Margin = new Thickness(0, 0, 0, 8)
                };
                var grid = new Grid();
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var info = new StackPanel();
                info.Children.Add(new TextBlock { Text = ProfileFa(p.Profile), FontSize = 12.5, FontWeight = FontWeights.SemiBold });
                info.Children.Add(new TextBlock
                {
                    Text = $"ورودی: {PolicyFa(p.InboundPolicy)} · خروجی: {PolicyFa(p.OutboundPolicy)}",
                    FontSize = 10.5,
                    Foreground = B("#8D99AB"),
                    Margin = new Thickness(0, 3, 0, 0)
                });
                var state = new Border
                {
                    CornerRadius = new CornerRadius(9),
                    Background = B(p.Enabled ? "#16281F" : "#2A1D14"),
                    Padding = new Thickness(10, 3, 10, 3),
                    VerticalAlignment = VerticalAlignment.Center
                };
                state.Child = new TextBlock
                {
                    Text = p.Enabled ? "روشن" : "خاموش",
                    FontSize = 10.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = B(p.Enabled ? "#3DDC97" : "#F5A623")
                };
                Grid.SetColumn(state, 1);
                grid.Children.Add(info);
                grid.Children.Add(state);
                card.Child = grid;
                FirewallProfiles.Children.Add(card);
            }
        }
        catch (Exception ex)
        {
            _firewallOn = null;
            FirewallStatusText.Text = $"خطا در خواندن وضعیت فایروال: {ex.Message}";
        }
        RefreshDashboard();
    }

    private async void BtnFirewallRefresh_Click(object sender, RoutedEventArgs e) => await RefreshFirewallAsync();

    private async void BtnFirewallOn_Click(object sender, RoutedEventArgs e) => await FirewallActionAsync("روشن کردن فایروال", () => _firewall.SetEnabled(true));

    private async void BtnFirewallOff_Click(object sender, RoutedEventArgs e) => await FirewallActionAsync("خاموش کردن فایروال", () => _firewall.SetEnabled(false));

    private async void BtnFirewallSecure_Click(object sender, RoutedEventArgs e) => await FirewallActionAsync("اعمال تنظیمات امن", () => _firewall.ApplySecureDefaults());

    private async Task FirewallActionAsync(string label, Func<bool> action)
    {
        BtnFirewallOn.IsEnabled = BtnFirewallOff.IsEnabled = BtnFirewallSecure.IsEnabled = false;
        FirewallResultText.Text = $"{label} در حال اجرا…";
        try
        {
            bool ok = await Task.Run(action);
            FirewallResultText.Text = ok
                ? $"{label}: انجام شد."
                : $"{label}: ناموفق بود — احتمالاً به دسترسی مدیر نیاز دارد.";
            AddActivity(ok ? "ok" : "warn", $"{label}: {(ok ? "انجام شد" : "ناموفق")}");
        }
        catch (Exception ex)
        {
            FirewallResultText.Text = $"{label}: خطا — {ex.Message}";
            AddActivity("bad", $"{label}: خطا — {ex.Message}");
        }
        finally
        {
            BtnFirewallOn.IsEnabled = BtnFirewallOff.IsEnabled = BtnFirewallSecure.IsEnabled = true;
        }
        await RefreshFirewallAsync();
    }

    private static string ProfileFa(string profile) => profile.ToLowerInvariant() switch
    {
        "domainprofile" => "پروفایل دامنه",
        "privateprofile" => "پروفایل شبکه خصوصی",
        "publicprofile" => "پروفایل شبکه عمومی",
        _ => profile
    };

    private static string PolicyFa(string policy) => policy.ToLowerInvariant() switch
    {
        "blockinbound" or "blockinboundalways" => "مسدود",
        "allowinbound" => "مجاز",
        "allowoutbound" => "مجاز",
        "blockoutbound" => "مسدود",
        _ => string.IsNullOrWhiteSpace(policy) ? "نامشخص" : policy
    };

    // ---------------- updates ----------------

    private void RefreshUpdateInfo()
    {
        var db = _engine.Database;
        UpdateVersionText.Text = "v" + db.Version;
        UpdateEntriesText.Text = $"{Fa(_engine.SignatureCount)} امضا";
        UpdateUpdatedText.Text = PersianDate(db.UpdatedAt.ToLocalTime());
        UpdateSourceText.Text = _dataDir;
    }

    private async void BtnPickUpdate_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "انتخاب پوشه به‌روزرسانی امضاها" };
        if (dialog.ShowDialog(this) != true) return;
        await RunUpdateAsync(dialog.FolderName);
    }

    private async Task RunUpdateAsync(string folder)
    {
        BtnPickUpdate.IsEnabled = false;
        BtnRollback.IsEnabled = false;
        UpdateResultText.Text = "در حال بررسی و به‌روزرسانی…";
        try
        {
            var targetDir = _dataDir;
            if (!IsWritable(targetDir))
            {
                targetDir = IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
                Directory.CreateDirectory(targetDir);
                var localDb = IOPath.Combine(targetDir, "signatures.json");
                var currentDb = IOPath.Combine(_dataDir, "signatures.json");
                if (!File.Exists(localDb) && File.Exists(currentDb)) File.Copy(currentDb, localDb, overwrite: true);
                var keysSource = IOPath.Combine(_dataDir, "keys");
                if (Directory.Exists(keysSource))
                {
                    var keysTarget = IOPath.Combine(targetDir, "keys");
                    Directory.CreateDirectory(keysTarget);
                    foreach (var keyFile in Directory.GetFiles(keysSource))
                        File.Copy(keyFile, IOPath.Combine(keysTarget, IOPath.GetFileName(keyFile)), overwrite: true);
                }
            }

            var service = new SignatureUpdateService(targetDir);
            var result = await service.UpdateAsync(folder, _engine);
            UpdateResultText.Text = result.Success
                ? $"به‌روزرسانی انجام شد: {result.Message} ({Fa(result.NewCount)} امضا)"
                : $"به‌روزرسانی رد شد: {result.Message}";
            AddActivity(result.Success ? "ok" : "warn", result.Success
                ? $"پایگاه امضاها به v{result.NewVersion} به‌روز شد"
                : "به‌روزرسانی امضاها پذیرفته نشد");
            if (result.Success)
            {
                _dataDir = targetDir;
                UpdateDbStatus();
                RefreshUpdateInfo();
                RefreshDashboard();
            }
        }
        catch (Exception ex)
        {
            UpdateResultText.Text = $"به‌روزرسانی ناموفق بود: {ex.Message}";
            AddActivity("bad", $"به‌روزرسانی ناموفق بود: {ex.Message}");
        }
        finally
        {
            BtnPickUpdate.IsEnabled = true;
            BtnRollback.IsEnabled = true;
        }
    }

    private void BtnRollback_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var service = new SignatureUpdateService(_dataDir);
            var result = service.Rollback(_engine);
            UpdateResultText.Text = result.Success
                ? $"بازگردانی انجام شد: {result.Message}"
                : $"بازگردانی ناموفق بود: {result.Message}";
            AddActivity(result.Success ? "info" : "warn", result.Success ? "به نسخه قبلی امضاها بازگشت" : "بازگردانی امضاها ناموفق بود");
            if (result.Success)
            {
                UpdateDbStatus();
                RefreshUpdateInfo();
                RefreshDashboard();
            }
        }
        catch (Exception ex)
        {
            UpdateResultText.Text = $"بازگردانی ناموفق بود: {ex.Message}";
        }
    }

    private static bool IsWritable(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = IOPath.Combine(dir, ".write-test-" + Guid.NewGuid().ToString("N")[..6]);
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    // ---------------- state / formatting ----------------

    private string StateFile => IOPath.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "ui-state.json");

    private void LoadState()
    {
        try
        {
            if (!File.Exists(StateFile)) return;
            var state = JsonSerializer.Deserialize<UiState>(File.ReadAllText(StateFile));
            if (state is null) return;
            _lastFullScanUtc = state.LastFullScanUtc;
            foreach (var kv in state.History) _history[kv.Key] = kv.Value;
            var cutoff = DateTime.Today.AddDays(-60).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            foreach (var key in _history.Keys.Where(k => string.CompareOrdinal(k, cutoff) < 0).ToList())
                _history.Remove(key);
        }
        catch (Exception)
        {
            // A corrupt UI state must never stop the app from starting.
        }
    }

    private void SaveState()
    {
        try
        {
            Directory.CreateDirectory(IOPath.GetDirectoryName(StateFile)!);
            var state = new UiState { LastFullScanUtc = _lastFullScanUtc, History = new Dictionary<string, int>(_history) };
            File.WriteAllText(StateFile, JsonSerializer.Serialize(state));
        }
        catch (Exception)
        {
            // Persisting dashboard history is best-effort.
        }
    }

    private void AddHistoryToday(int delta)
    {
        var key = DateTime.Today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        _history.TryGetValue(key, out var current);
        _history[key] = current + delta;
        SaveState();
    }

    private static string RelativeFa(DateTime? utc)
    {
        if (utc is null) return "انجام نشده";
        var span = DateTime.UtcNow - utc.Value;
        if (span.TotalMinutes < 1) return "همین حالا";
        if (span.TotalHours < 1) return $"{Fa((long)span.TotalMinutes)} دقیقه پیش";
        if (span.TotalDays < 1) return $"{Fa((long)span.TotalHours)} ساعت پیش";
        return $"{Fa((long)span.TotalDays)} روز پیش";
    }

    private static string SeverityFa(string severity) => severity.ToLowerInvariant() switch
    {
        "critical" => "بحرانی",
        "high" => "بالا",
        "medium" => "متوسط",
        "low" => "کم",
        _ => severity
    };

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{Fa(bytes)} بایت";
        if (bytes < 1024 * 1024) return $"{Fa(bytes / 1024)} کیلوبایت";
        return $"{Fa(bytes / (1024 * 1024))} مگابایت";
    }

    private static readonly string[] FaDigitChars = { "۰", "۱", "۲", "۳", "۴", "۵", "۶", "۷", "۸", "۹" };
    private static readonly string[] MonthNames =
    {
        "فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور",
        "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"
    };
    private static readonly string[] DayNames =
    {
        "یکشنبه", "دوشنبه", "سه‌شنبه", "چهارشنبه", "پنجشنبه", "جمعه", "شنبه"
    };

    private static string Fa(long n)
    {
        var s = n.ToString(CultureInfo.InvariantCulture);
        var chars = s.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
            if (chars[i] >= '0' && chars[i] <= '9')
                chars[i] = FaDigitChars[chars[i] - '0'][0];
        return new string(chars);
    }

    private static string PersianDate(DateTime dt)
    {
        var pc = new PersianCalendar();
        return $"{DayNames[(int)dt.DayOfWeek]} {Fa(pc.GetDayOfMonth(dt))} {MonthNames[pc.GetMonth(dt) - 1]} {Fa(pc.GetYear(dt))}";
    }

    private static SolidColorBrush B(string hex) => new((Color)ColorConverter.ConvertFromString(hex));
}

public sealed class QuarantineRow
{
    public string Id { get; set; } = "";
    public string ThreatName { get; set; } = "";
    public string PathText { get; set; } = "";
    public string MetaText { get; set; } = "";
    public string SeverityText { get; set; } = "";
}

public sealed class UiState
{
    public DateTime? LastFullScanUtc { get; set; }
    public Dictionary<string, int> History { get; set; } = new();
}
