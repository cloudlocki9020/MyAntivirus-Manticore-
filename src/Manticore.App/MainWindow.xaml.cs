using System.ComponentModel;
using System.Diagnostics;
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
using Manticore.Core.Settings;
using Manticore.Core.Signatures;
using Manticore.Firewall;
using Manticore.Realtime;
using Manticore.Realtime.Etw;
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
    private AdvancedProtectionHost? _advancedProtection;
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
    private string _language = "fa";
    private string _currentView = "dashboard";
    private bool _updateBusy;
    private long _updateReceivedToday;
    private DateTime? _lastUpdateAppliedUtc;
    private System.Windows.Threading.DispatcherTimer? _updateProgressTimer;
    private DispatcherTimer? _watchdogTimer;
    private double _updateProgressPct;

    public MainWindow()
    {
        InitializeComponent();
        Icon = BrandIcon.LoadImageSource();
        BrandImage.Source = BrandIcon.LoadBrandLogo() ?? Icon;

        LoadState();
        Loc.Set(_language);
        ApplyLanguageStatic();
        DbProgressTrack.SizeChanged += (_, _) => UpdateDbProgress();

        _engine = LoadEngine(out _dataDir, out _dbNote);
        _engine.Exclusions = LoadPersistedExclusions();
        _settings.Exclusions = _engine.Exclusions.ToList();
        _quarantine = new QuarantineManager();
        _lastCpuSample = DateTime.UtcNow;
        try { _lastCpuTime = System.Diagnostics.Process.GetCurrentProcess().TotalProcessorTime; } catch (Exception) { }

        var user = Environment.UserName;
        AvatarText.Text = string.IsNullOrWhiteSpace(user) ? "M" : user.Trim()[..1].ToUpperInvariant();

        UpdateDbStatus();
        RefreshQuarantine();
        NavDashboard.IsChecked = true;
        RefreshDashboard();

        AddActivity("info", Loc.T("برنامه راه‌اندازی شد", "Application started"));
        if (_dbNote is null)
            AddActivity("ok", Loc.T($"پایگاه امضاها بارگذاری شد — v{_engine.Database.Version} با {Fa(_engine.SignatureCount)} امضا",
                $"Signature database loaded — v{_engine.Database.Version} with {Fa(_engine.SignatureCount)} {Loc.Plural(_engine.SignatureCount, "signature", "signatures")}"));
        else
            AddActivity("warn", Loc.T("پایگاه امضاها بارگذاری نشد؛ برنامه بدون امضا اجرا شد", "Signature database failed to load; running without signatures"));

        // رادار فرآیندها هر فرآیند مشکوک جدیدی را که ببیند در «فعالیت‌های اخیر» ثبت می‌کند
        // تا کاربر بدون نگاه‌کردن به داشبورد هم از آن باخبر شود.
        if (PidRadar is not null)
        {
            PidRadar.SetExclusions(_engine.Exclusions);
            PidRadar.SuspiciousObserved += (name, pid, reason) => OnUi(() => AddActivity("warn",
                Loc.T($"فرآیند مشکوک: {name} (PID {pid}) — {reason}",
                    $"Suspicious process: {name} (PID {pid}) — {reason}")));
        }

        _perfTimer.Tick += (_, _) => UpdatePerf();
        _perfTimer.Start();

        // نگهبان سلامت: هر ۳۰ ثانیه پایشگرهای فایل‌سیستم را بررسی و در صورت نیاز بازسازی می‌کند.
        _watchdogTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _watchdogTimer.Tick += (_, _) =>
        {
            try
            {
                if (_realtime is not null) _realtime.EnsureWatchersAlive();
            }
            catch (Exception) { }
        };
        _watchdogTimer.Start();
        Loaded += async (_, _) =>
        {
            UpdatePerf();
            InitializeThreatCenter();
            SetProtection(true);
            InitializeSettingsAndMonitors();
            await RefreshFirewallAsync();
            RefreshThreatCenter();
        };
    }

    private void ApplyLanguageStatic()
    {
        Loc.Apply(this);
        BtnLanguage.Content = Loc.IsEnglish ? "فارسی" : "English";
        PidRadar?.RefreshLanguage();
        if (SwitchStartWithWindows is not null)
        {
            RefreshSettingsUi();
            RefreshScansUi();
        }
    }

    private void BtnLanguage_Click(object sender, RoutedEventArgs e)
    {
        _language = Loc.IsEnglish ? "fa" : "en";
        Loc.Set(_language);
        SaveState();
        ApplyLanguageStatic();
        ShowView(_currentView);
        UpdateDbStatus();
        RefreshQuarantine();
        RefreshUpdateInfo();
        RefreshDashboard();
        UpdatePerf();
        LanguageChanged?.Invoke();
        if (_currentView == "firewall") _ = RefreshFirewallAsync();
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
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException
                or InvalidDataException or NotSupportedException or ArgumentException)
            {
                note ??= $"فایل امضاها در {file} خوانده نشد ({ex.Message})";
                // ریکاوری خودکار: اگر فایل اصلی خراب است، نسخه‌ی پشتیبان کنار آن
                // (.bak) را امتحان می‌کنیم تا برنامه با پایگاه سالم بالا بیاید.
                var backup = file + ".bak";
                if (!File.Exists(backup)) continue;
                try
                {
                    var restored = SignatureDatabase.LoadFromFile(backup);
                    if (best is null || restored.UpdatedAt > best.UpdatedAt)
                    {
                        best = restored;
                        bestDir = dir;
                        note = $"فایل امضاها در {file} خراب بود؛ نسخه پشتیبان v{restored.Version} بازیابی شد";
                    }
                }
                catch (Exception backupError) when (backupError is IOException or UnauthorizedAccessException
                    or System.Text.Json.JsonException or InvalidDataException or NotSupportedException or ArgumentException)
                {
                    // هر دو فایل خراب‌اند؛ به پوشه‌ی بعدی برو.
                }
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
    public event Action? LanguageChanged;

    public void SetProtection(bool on)
    {
        bool changed = false;
        if (on && _realtime is null)
        {
            RealTimeProtector? protector = null;
            try
            {
                protector = new RealTimeProtector(_engine, _quarantine, _threatManager, null,
                    p => _engine.IsExcluded(p));
                protector.ThreatDetected += OnThreatDetected;
                protector.Error += OnRealtimeError;
                protector.StartDefaultScope();
                _realtime = protector;
                changed = true;
                AddActivity("ok", Loc.T("محافظت لحظه‌ای روشن شد", "Real-time protection enabled"));
                StartEdrLoop();
                StartUsbWatcher();
                StartAdvancedProtection();
                StartProcessHunt();
            }
            catch (Exception ex)
            {
                try { protector?.Dispose(); } catch (Exception) { }
                AddActivity("warn", Loc.T($"روشن‌کردن محافظت لحظه‌ای ناموفق بود: {ex.Message}",
                    $"Failed to enable real-time protection: {ex.Message}"));
            }
        }
        else if (!on && _realtime is not null)
        {
            try { _realtime.Dispose(); }
            catch (Exception ex)
            {
                AddActivity("warn", Loc.T($"خاموش‌کردن محافظت لحظه‌ای با خطا مواجه شد: {ex.Message}",
                    $"Disabling real-time protection reported an error: {ex.Message}"));
            }
            _realtime = null;
            StopEdrLoop();
            StopUsbWatcher();
            StopAdvancedProtection();
            StopProcessHunt();
            changed = true;
            AddActivity("warn", Loc.T("محافظت لحظه‌ای خاموش شد", "Real-time protection disabled"));
        }

        RefreshDashboard();
        if (changed) ProtectionChanged?.Invoke(ProtectionOn);
    }

    private void OnUi(Action action)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        try
        {
            if (Dispatcher.CheckAccess()) action();
            else Dispatcher.Invoke(action);
        }
        catch (Exception ex) when (ex is TaskCanceledException or OperationCanceledException or InvalidOperationException) { }
    }

    // ---- EDR self-defense loop + removable-device watcher (Full level) ----

    private EdrSelfDefense? _edr;
    private System.Threading.Timer? _edrTimer;
    private readonly HashSet<string> _usbScanned = new();
    private readonly object _usbLock = new();

    private void StartEdrLoop()
    {
        if (_edr is not null) return;
        // اجراکننده‌ی واقعی پاسخ: بدون آن، EDR فقط تشخیص ثبت می‌کرد و هیچ اقدامی انجام نمی‌شد.
        var responder = new ThreatResponseExecutor(_engine, _quarantine,
            allowProcessTermination: _settings.EdrAutoResponseEnabled);
        _edr = new EdrSelfDefense(new ProtectionLevelGate(() => _settings.Level), responder,
            () => _settings.EdrAutoResponseEnabled);
        _edr.DetectionObserved += d => OnUi(() => AddActivity("warn", Loc.T(
            $"EDR: {d.Name} روی {d.Target} ({d.Severity})",
            $"EDR: {d.Name} on {d.Target} ({d.Severity})")));
        _edr.Responded += (d, outcomes) => OnUi(() =>
        {
            foreach (var o in outcomes)
                AddActivity(o.Executed ? "ok" : "warn", Loc.T(
                    $"پاسخ خودکار EDR به {d.Target}: {o.Detail}",
                    $"EDR self-response on {d.Target}: {o.Detail}"));
        });
        _edrTimer = new System.Threading.Timer(_ =>
        {
            if (_settings.Level < ProtectionLevel.Full) return;
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    if (EdrSelfDefenseIsSystemProcess(proc.ProcessName)) continue;
                    var findings = KeyloggerDetector.InspectProcess(proc);
                    foreach (var f in findings)
                        _edr.Report(new EdrDetection("keylogger", "Behavior.Keylogger.Hooks",
                            proc.ProcessName, SafeProcId(proc), f.Severity, f.Evidence));
                }
                catch (Exception ex) when (ex is InvalidOperationException
                    or System.ComponentModel.Win32Exception or System.IO.IOException) { }
                finally { proc.Dispose(); }
            }
        }, null, TimeSpan.FromSeconds(45), TimeSpan.FromMinutes(5));
    }

    private void StopEdrLoop()
    {
        _edrTimer?.Dispose();
        _edrTimer = null;
        _edr = null;
    }

    // ---- advanced protection layers (AMSI, ETW, minifilter, WFP, WinDivert, TLS) ----

    private void StartAdvancedProtection()
    {
        if (_advancedProtection is not null) return;
        try
        {
            var host = new AdvancedProtectionHost(
                new ProtectionLevelGate(() => _settings.Level),
                _settings,
                note => OnUi(() => AddActivity("info", Loc.T(
                    $"لایهٔ حفاظتی پیشرفته: {note}",
                    $"Advanced protection layer: {note}"))),
                intelBlockedDomains: LoadIntelBlockedDomains());
            host.EtwEventReceived += evt =>
            {
                if (evt.Kind == EtwEventKind.DnsQuery && evt.Details.Length > 0)
                    OnUi(() => AddActivity("info", Loc.T($"DNS (ETW): {evt.Details}", $"DNS (ETW): {evt.Details}")));
                else if (evt.Kind == EtwEventKind.ProcessCreate)
                    OnEtwProcessCreate(evt);
            };
            host.Start();
            _advancedProtection = host;
        }
        catch (Exception ex)
        {
            AddActivity("warn", Loc.T($"راه‌اندازی لایه‌های پیشرفته ناموفق بود: {ex.Message}",
                $"Failed to start advanced protection layers: {ex.Message}"));
        }
    }

    /// <summary>
    /// دامنه‌های مخرب/فیشینگ از خوراک‌های تهدید (threat-intel.json) تا فیلتر
    /// بسته‌ها و پراکسی TLS همان‌ها را از لحظه‌ی راه‌اندازی مسدود کنند.
    /// خروجی در آخرین بارگذاری کش می‌شود تا هر به‌روزرسانی و هر راه‌اندازی
    /// دوباره فایل چندمگابایتی را تجزیه نکند.
    /// </summary>
    private string[] _intelDomainsCache = Array.Empty<string>();
    private DateTime _intelDomainsStamp = DateTime.MinValue;
    private IReadOnlyList<string> LoadIntelBlockedDomains()
    {
        try
        {
            var path = IOPath.Combine(_dataDir, "threat-intel.json");
            if (!File.Exists(path)) return Array.Empty<string>();
            var stamp = File.GetLastWriteTimeUtc(path);
            if (stamp == _intelDomainsStamp && _intelDomainsCache.Length > 0)
                return _intelDomainsCache;
            var intel = Manticore.Core.Detection.ThreatIntelIndex.Load(_dataDir);
            if (!intel.HasAny) return Array.Empty<string>();
            // فقط دامنه‌های واقعی (نه هش یا IP)؛ سقف ۵۰ هزار دامنه برای فیلتر.
            _intelDomainsCache = intel.BlockedDomainsSample(50_000).ToArray();
            _intelDomainsStamp = stamp;
            return _intelDomainsCache;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>
    /// رخداد ساخت فرآیند از ETW: اگر فایل اجرایی تازه ساخته‌شده در مسیر
    /// قابل‌نوشتن کاربر باشد، همان لحظه اسکن می‌شود تا فرآیند پیش از جرم
    /// دیده شود (به‌جای انتظار برای رویداد فایل‌سیستم).
    /// </summary>
    private void OnEtwProcessCreate(EtwEvent evt)
    {
        var image = evt.Fields.TryGetValue("ImageName", out var full) && full.Length > 0
            ? full.Trim('"')
            : AdvancedProtectionHost.ExtractImageNameFromCommandLine(evt.Details);
        if (string.IsNullOrWhiteSpace(image)) return;
        // فقط مسیرهای مطلق فایل واقعی را اسکن می‌کنیم؛ نام کوتاه (مثل cmd.exe)
        // را نمی‌شود بدون جست‌وجو به فایل نسبت داد و حدس‌زدن مسیر درست نیست.
        if (image.Length < 3 || image[1] != ':' || !File.Exists(image)) return;
        HuntFile(image, "ETW process");
    }

    /// <summary>فهرست مسیرهای اخیراً اسکن‌شده توسط شکار بلادرنگ (برای جلوگیری از اسکن تکراری).</summary>
    private readonly Dictionary<string, DateTime> _hunted = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _huntGate = new();

    /// <summary>
    /// شکار بلادرنگ یک فایل: اسکن با موتور کامل، و در صورت تهدید همان مسیر
    /// قرنطینه/گزارش عادی. ورودی تکراری در پنجره‌ی کوتاه نادیده گرفته می‌شود.
    /// </summary>
    private void HuntFile(string path, string origin)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            if (_engine.IsExcluded(path)) return;
            lock (_huntGate)
            {
                var now = DateTime.UtcNow;
                if (_hunted.TryGetValue(path, out var last) && now - last < TimeSpan.FromSeconds(2)) return;
                _hunted[path] = now;
                if (_hunted.Count > 512)
                    foreach (var stale in _hunted.Where(kv => now - kv.Value > TimeSpan.FromMinutes(5)).Select(kv => kv.Key).ToList())
                        _hunted.Remove(stale);
            }
            Task.Run(() =>
            {
                try
                {
                    if (!File.Exists(path)) return;
                    var result = _engine.ScanFile(path);
                    if (result.IsThreat && result.Threat is { } threat)
                    {
                        try
                        {
                            if ((threat.DetectionType != DetectionType.Heuristic || threat.Severity >= ThreatSeverity.High)
                                && !_engine.IsExcluded(threat.FilePath))
                            {
                                var record = _quarantine.Quarantine(threat);
                                // حافظه‌ی ایمنی: هش نمونه‌ی قرنطینه‌شده در پایگاه محلی ثبت
                                // می‌شود تا دوباره دیده شدنش فوری مسدود شود.
                                _engine.RememberQuarantined(record.Sha256, record.Sha1, record.Md5,
                                    threat.ThreatName, threat.Severity.ToString());
                            }
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                            or System.Security.Cryptography.CryptographicException) { }
                        OnUi(() => AddActivity("bad", Loc.T(
                            $"شکار بلادرنگ ({origin}): {threat.ThreatName} — {IOPath.GetFileName(threat.FilePath)}",
                            $"Real-time hunt ({origin}): {threat.ThreatName} — {IOPath.GetFileName(threat.FilePath)}")));
                        OnThreatDetected(threat);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                    or InvalidDataException or ArgumentException or NotSupportedException) { }
            });
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { }
    }

    /// <summary>
    /// شکار بلادرنگ فرآیندهای در حال اجرا: هر ۱۵ ثانیه مسیر اجرایی فرآیندهای
    /// تازه‌دیده‌شده (به‌جز مسیرهای سیستمی) با موتور اسکن می‌شود؛ فقط مسیرهایی
    /// که در پنجره‌ی اخیر تغییر کرده‌اند دوباره بررسی می‌شوند.
    /// </summary>
    private void StartProcessHunt()
    {
        _huntTimer ??= new System.Threading.Timer(_ => HuntRunningProcesses(), null,
            TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));
    }

    private void StopProcessHunt()
    {
        _huntTimer?.Dispose();
        _huntTimer = null;
    }

    private System.Threading.Timer? _huntTimer;

    private void HuntRunningProcesses()
    {
        try
        {
            if (_realtime is null) return;
            foreach (var process in Process.GetProcesses())
            {
                try
                {
                    if (process.Id == Environment.ProcessId) continue;
                    var name = process.ProcessName;
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    if (EdrSelfDefenseIsSystemProcess(name)) continue;
                    string? path = null;
                    try { path = process.MainModule?.FileName; } catch (Exception) { }
                    if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                    HuntFile(path, "process hunt");
                }
                catch (Exception) { }
                finally { try { process.Dispose(); } catch (Exception) { } }
            }
        }
        catch (Exception) { }
    }

    private void StopAdvancedProtection()
    {
        try { _advancedProtection?.Dispose(); } catch (Exception) { }
        _advancedProtection = null;
    }

    private static bool EdrSelfDefenseIsSystemProcess(string name) =>
        name.Equals("manticore", StringComparison.OrdinalIgnoreCase)
        || name.Equals("explorer", StringComparison.OrdinalIgnoreCase)
        || name.Equals("wininit", StringComparison.OrdinalIgnoreCase)
        || name.Equals("csrss", StringComparison.OrdinalIgnoreCase)
        || name.Equals("services", StringComparison.OrdinalIgnoreCase)
        || name.Equals("lsass", StringComparison.OrdinalIgnoreCase)
        || name.Equals("smss", StringComparison.OrdinalIgnoreCase)
        || name.Equals("winlogon", StringComparison.OrdinalIgnoreCase)
        || name.Equals("dwm", StringComparison.OrdinalIgnoreCase);

    private static int? SafeProcId(Process proc)
    {
        try { return proc.Id; }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return null; }
    }

    private void StartUsbWatcher()
    {
        // First sweep of whatever is already mounted, then poll for arrivals.
        CheckUsbDrives();
        _usbTimer ??= new System.Threading.Timer(_ => CheckUsbDrives(), null,
            TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
    }

    private System.Threading.Timer? _usbTimer;

    private void StopUsbWatcher()
    {
        _usbTimer?.Dispose();
        _usbTimer = null;
        lock (_usbLock) _usbScanned.Clear();
    }

    private void CheckUsbDrives()
    {
        if (!_settings.UsbScanEnabled) return;
        if (_settings.Level < ProtectionLevel.Normal) return;
        var scanner = new RemovableDeviceScanner(_engine, _quarantine,
            t => OnThreatDetected(t));
        foreach (var drive in RemovableDeviceScanner.GetRemovableDrives())
        {
            bool firstTime;
            lock (_usbLock) firstTime = _usbScanned.Add(drive);
            if (!firstTime) continue;
            Task.Run(() =>
            {
                try
                {
                    var autoQuarantine = _settings.UsbScanAutoQuarantine;
                    var result = scanner.ScanDrive(drive, autoQuarantine);
                    OnUi(() => AddActivity(
                        result.Threats.Count == 0 ? "ok" : "warn",
                        Loc.T($"اسکن {drive}: {result.Summary}",
                            $"Scan of {drive}: {result.Summary}")));
                }
                catch (OperationCanceledException) { }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                    or System.Security.SecurityException or InvalidOperationException)
                {
                    OnUi(() => AddActivity("warn", Loc.T(
                        $"اسکن {drive} ناموفق بود: {ex.Message}",
                        $"Scan of {drive} failed: {ex.Message}")));
                }
            });
        }
    }

    private void OnThreatDetected(ThreatInfo t) => OnUi(() =>
    {
        _sessionBlocked++;
        AddHistoryToday(1);
        AddActivity("bad", Loc.T($"محافظت لحظه‌ای مسدود کرد: {t.ThreatName} — {IOPath.GetFileName(t.FilePath)}",
            $"Real-time protection blocked: {t.ThreatName} — {IOPath.GetFileName(t.FilePath)}"));
        RefreshQuarantine();
        RefreshDashboard();
    });

    private void OnRealtimeError(string message) => OnUi(() =>
    {
        AddActivity("warn", Loc.T($"خطای پایش لحظه‌ای: {message}", $"Real-time monitor error: {message}"));
        // ریکاوری خودکار: پایشگر فایل‌سیستم پس از خطا (سرریز بافر/از دست رفتن دسترسی)
        // بازسازی می‌شود تا محافظت لحظه‌ای بدون دخالت کاربر خاموش نماند.
        try { _realtime?.EnsureWatchersAlive(); } catch (Exception) { }
    });

    private void BtnRealtime_Click(object sender, RoutedEventArgs e) => SetProtection(_realtime is null);

    private async void BtnQuick_Click(object sender, RoutedEventArgs e) => await RunScan(ScanMode.Quick);

    private async void BtnFull_Click(object sender, RoutedEventArgs e) => await RunScan(ScanMode.Full);

    private async Task<bool> RunScan(ScanMode mode, bool scheduled = false)
    {
        if (_scanCts is not null) return false;

        var root = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) root = AppContext.BaseDirectory;

        _scanCts = new CancellationTokenSource();
        var completed = false;
        var title = mode == ScanMode.Quick ? Loc.T("اسکن هوشمند", "Smart scan") : Loc.T("اسکن کامل", "Full scan");
        if (BtnHeroScan is not null) BtnHeroScan.IsEnabled = false;
        if (BtnScanSmart is not null) BtnScanSmart.IsEnabled = false;
        if (BtnScanFull is not null) BtnScanFull.IsEnabled = false;
        if (BtnScanCancel is not null) BtnScanCancel.Visibility = Visibility.Visible;
        if (ScanProgressTrack is not null) ScanProgressTrack.Visibility = Visibility.Visible;
        if (ScanProgressFill is not null) ScanProgressFill.Width = 0;
        if (ScanViewStatus is not null)
            ScanViewStatus.Text = Loc.T($"{title} در حال اجرا…", $"{title} running…");
        ScanStatus.Text = Loc.T($"{title} در حال اجرا…", $"{title} running…");
        AddActivity("info", Loc.T($"{title} شروع شد", $"{title} started"));
        _engine.Progress += OnScanProgress;
        try
        {
            var report = await _engine.ScanAsync(root, mode, ThreatAction.Quarantine, _quarantine, _scanCts.Token);
            completed = true;
            _sessionScanned += report.FilesScanned;
            if (report.ThreatsFound > 0)
            {
                _sessionBlocked += report.ThreatsFound;
                AddHistoryToday((int)report.ThreatsFound);
                foreach (var t in report.Threats)
                    AddActivity("bad", Loc.T($"تهدید قرنطینه شد: {t.ThreatName} — {IOPath.GetFileName(t.FilePath)}",
                        $"Threat quarantined: {t.ThreatName} — {IOPath.GetFileName(t.FilePath)}"));
            }
            if (mode == ScanMode.Full)
            {
                _lastFullScanUtc = DateTime.UtcNow;
                SaveState();
            }

            var summary = Loc.T(
                $"{title} کامل شد — {Fa(report.FilesScanned)} فایل بررسی شد، {Fa(report.ThreatsFound)} تهدید، {Fa(report.FilesSkipped)} رد شد",
                $"{title} complete — {Fa(report.FilesScanned)} {Loc.Plural(report.FilesScanned, "file", "files")} scanned, {Fa(report.ThreatsFound)} {Loc.Plural(report.ThreatsFound, "threat", "threats")}, {Fa(report.FilesSkipped)} skipped");
            // فایل‌های ردشده «پاک» نیستند: کاربر باید صریحاً بداند چه چیزی بررسی نشده است.
            if (report.FilesSkipped > 0)
            {
                summary += Loc.T(" · توجه: فایل‌های ردشده بررسی نشده‌اند", " · note: skipped files were not verified");
                ScanStatus.ToolTip = string.Join(Environment.NewLine, report.Errors.Take(8));
                AddActivity("warn", Loc.T(
                    $"{Fa(report.FilesSkipped)} فایل بررسی نشد (بزرگ‌تر از ۱۲۸ مگابایت یا غیرقابل‌دسترس)",
                    $"{Fa(report.FilesSkipped)} {Loc.Plural(report.FilesSkipped, "file was", "files were")} not scanned (over 128 MiB or unreadable)"));
            }
            ScanStatus.Text = summary;
            if (ScanViewStatus is not null) ScanViewStatus.Text = summary;
            if (ScanProgressFill is not null && ScanProgressTrack is not null)
                ScanProgressFill.Width = ScanProgressTrack.ActualWidth;
            AddActivity(report.ThreatsFound > 0 ? "warn" : "ok", Loc.T(
                $"{title} پایان یافت: {Fa(report.FilesScanned)} فایل، {Fa(report.ThreatsFound)} تهدید",
                $"{title} finished: {Fa(report.FilesScanned)} {Loc.Plural(report.FilesScanned, "file", "files")}, {Fa(report.ThreatsFound)} {Loc.Plural(report.ThreatsFound, "threat", "threats")}"));
            AddScanHistory(title, report, scheduled);
            if (report.ThreatsFound > 0)
            {
                RefreshQuarantine();
                NavQuarantine.IsChecked = true;
            }
        }
        catch (OperationCanceledException)
        {
            ScanStatus.Text = Loc.T("اسکن لغو شد.", "Scan cancelled.");
            if (ScanViewStatus is not null) ScanViewStatus.Text = ScanStatus.Text;
            AddActivity("warn", Loc.T($"{title} لغو شد", $"{title} cancelled"));
        }
        catch (Exception ex)
        {
            ScanStatus.Text = Loc.T($"اسکن ناموفق بود: {ex.Message}", $"Scan failed: {ex.Message}");
            if (ScanViewStatus is not null) ScanViewStatus.Text = ScanStatus.Text;
            AddActivity("bad", Loc.T($"{title} ناموفق بود: {ex.Message}", $"{title} failed: {ex.Message}"));
        }
        finally
        {
            _engine.Progress -= OnScanProgress;
            if (BtnHeroScan is not null) BtnHeroScan.IsEnabled = true;
            if (BtnScanSmart is not null) BtnScanSmart.IsEnabled = true;
            if (BtnScanFull is not null) BtnScanFull.IsEnabled = true;
            if (BtnScanCancel is not null) BtnScanCancel.Visibility = Visibility.Collapsed;
            if (ScanProgressTrack is not null) ScanProgressTrack.Visibility = Visibility.Collapsed;
            _scanCts?.Dispose();
            _scanCts = null;
            RefreshDashboard();
        }
        return completed;
    }

    private void OnScanProgress(long done, long total) => OnUi(() =>
    {
        if (_scanCts is null) return;
        var text = total > 0
            ? Loc.T($"در حال اسکن… {Fa(done)} از {Fa(total)} فایل", $"Scanning… {Fa(done)} of {Fa(total)} {Loc.Plural(total, "file", "files")}")
            : Loc.T($"در حال اسکن… {Fa(done)} فایل", $"Scanning… {Fa(done)} {Loc.Plural(done, "file", "files")}");
        ScanStatus.Text = text;
        if (ScanViewStatus is not null) ScanViewStatus.Text = text;
        if (ScanProgressTrack is not null && ScanProgressFill is not null && ScanProgressTrack.ActualWidth > 0)
        {
            var fraction = total > 0 ? Math.Clamp((double)done / total, 0.02, 1.0) : 0.05;
            ScanProgressFill.Width = ScanProgressTrack.ActualWidth * fraction;
        }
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
        _currentView = tag;
        ViewDashboard.Visibility = tag == "dashboard" ? Visibility.Visible : Visibility.Collapsed;
        ViewQuarantine.Visibility = tag == "quarantine" ? Visibility.Visible : Visibility.Collapsed;
        ViewFirewall.Visibility = tag == "firewall" ? Visibility.Visible : Visibility.Collapsed;
        ViewUpdate.Visibility = tag == "update" ? Visibility.Visible : Visibility.Collapsed;
        ViewScans.Visibility = tag == "scans" ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = tag == "settings" ? Visibility.Visible : Visibility.Collapsed;
        // رادار فقط وقتی داشبورد دیده می‌شود نمونه‌برداری می‌کند.
        PidRadar?.SetSuspended(tag != "dashboard");

        switch (tag)
        {
            case "scans":
                PageTitle.Text = Loc.T("اسکن‌ها", "Scans");
                PageSub.Text = Loc.T("اسکن هوشمند، اسکن کامل و اسکن خودکار زمان‌بندی‌شده", "Smart scan, full scan and scheduled self-scan");
                RefreshScansUi();
                break;
            case "settings":
                PageTitle.Text = Loc.T("تنظیمات", "Settings");
                PageSub.Text = Loc.T("راه‌اندازی، اسکن خودکار، اعلان‌ها و مسیرهای مستثنی", "Startup, self-scan schedule, notifications and exclusions");
                RefreshSettingsUi();
                RefreshScansUi();
                break;
            case "quarantine":
                PageTitle.Text = Loc.T("قرنطینه", "Quarantine");
                PageSub.Text = Loc.T("مدیریت فایل‌های ایزوله‌شده", "Manage isolated files");
                RefreshQuarantine();
                break;
            case "firewall":
                PageTitle.Text = Loc.T("فایروال", "Firewall");
                PageSub.Text = Loc.T("وضعیت و کنترل فایروال ویندوز", "Windows Firewall status and control");
                _ = RefreshFirewallAsync();
                break;
            case "update":
                PageTitle.Text = Loc.T("به‌روزرسانی", "Updates");
                PageSub.Text = Loc.T("وضعیت پایگاه امضاها", "Signature database status");
                RefreshUpdateInfo();
                break;
            default:
                PageTitle.Text = Loc.T("داشبورد امنیتی", "Security dashboard");
                PageSub.Text = Loc.T($"وضعیت لحظه‌ای سیستم · {PersianDate(DateTime.Now)}", $"Live system status · {PersianDate(DateTime.Now)}");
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
        if (NavQuarantine.IsChecked == true) ShowView("quarantine");
        else NavQuarantine.IsChecked = true;
    }

    public void ShowSettings()
    {
        ShowFromTray();
        if (NavSettings.IsChecked == true) ShowView("settings");
        else NavSettings.IsChecked = true;
    }

    public void ShowUpdates(bool runCheck = false)
    {
        ShowFromTray();
        if (NavUpdate.IsChecked == true) ShowView("update");
        else NavUpdate.IsChecked = true;
        if (runCheck) _ = RunUpdateAsync(UpdateSourceUrl, allowFallback: true);
    }

    /// <summary>The tray's Exit: really close, instead of hiding.</summary>
    public void CloseForExit()
    {
        _allowClose = true;
        Close();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose && _settings.MinimizeToTray)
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
        _selfScanTimer?.Stop();
        _processTimer?.Stop();
        _autoUpdateTimer?.Stop();
        StopThreatCenter();
        StopAdvancedProtection();
        _realtime?.Dispose();
        _scanCts?.Cancel();
        base.OnClosed(e);
    }

    // ---------------- dashboard ----------------

    private void UpdateDbStatus()
    {
        var db = _engine.Database;
        DbVersionText.Text = "v" + db.Version;
        DbEntriesText.Text = Loc.T($"{Fa(_engine.SignatureCount)} امضا", $"{Fa(_engine.SignatureCount)} {Loc.Plural(_engine.SignatureCount, "signature", "signatures")}");
        if (_engine.SignatureCount > 0 && _dbNote is null)
        {
            DbStateDot.Fill = B("#3DDC97");
            DbStateText.Text = Loc.T("پایگاه امضاها فعال است", "Signature database is active");
        }
        else
        {
            DbStateDot.Fill = B("#F5A623");
            DbStateText.Text = Loc.T("پایگاه امضاها بارگذاری نشد", "Signature database failed to load");
        }
        var sync = _lastUpdateAppliedUtc;
        if (sync is null)
        {
            try
            {
                var dbPath = IOPath.Combine(_dataDir, "signatures.json");
                if (File.Exists(dbPath)) sync = File.GetLastWriteTimeUtc(dbPath);
            }
            catch (Exception) { }
        }
        DbLastSyncText.Text = Loc.T($"آخرین همگام‌سازی: {RelativeFa(sync)}", $"Last sync: {RelativeFa(sync)}");
        UpdateDbProgress();
    }

    private void UpdateDbProgress()
    {
        double pct = _engine is not null && _engine.SignatureCount > 0 && _dbNote is null ? 100 : 0;
        double width = DbProgressTrack.ActualWidth;
        if (width <= 0) width = 200;
        DbProgressFill.Width = Math.Max(0, width * pct / 100.0);
        DbProgressFill.Background = B(pct > 0 ? "#3DDC97" : "#F5A623");
    }

    private void RefreshDashboard()
    {
        if (HeroTitle is null) return;
        bool on = ProtectionOn;
        bool sigOk = _engine.SignatureCount > 0;
        bool recentFull = _lastFullScanUtc is not null && (DateTime.UtcNow - _lastFullScanUtc.Value).TotalDays <= 7;

        int score = (on ? 35 : 0) + (sigOk ? 25 : 0) + (_firewallOn == true ? 25 : 0) + (recentFull ? 15 : 0);

        HeroTitle.Text = on
            ? Loc.T("سیستم شما محافظت می‌شود", "Your system is protected")
            : Loc.T("محافظت غیرفعال است", "Protection is off");
        HeroSub.Text = on
            ? Loc.T("سپر لحظه‌ای فعال است، پایگاه امضاها به‌روز است و فایروال هوشمند همه اتصالات را زیر نظر دارد؛ یک نگاه همه‌چیز را نشان می‌دهد و یک کلیک اسکن کامل را اجرا می‌کند.",
                "Real-time shield active, signature database current, and the smart firewall watching every connection. One glance tells you everything; one click runs a full scan.")
            : Loc.T("برای بررسی خودکار فایل‌های جدید، محافظت لحظه‌ای را روشن کنید.",
                "Turn on real-time protection to automatically check new files.");
        BtnRealtime.Content = on
            ? Loc.T("محافظت لحظه‌ای: فعال", "Real-time protection: on")
            : Loc.T("روشن کردن محافظت لحظه‌ای", "Turn on real-time protection");

        StatusPillText.Text = on ? Loc.T("محافظت فعال", "Protection on") : Loc.T("محافظت غیرفعال", "Protection off");
        StatusPill.Background = B(on ? "#12201C" : "#241C12");
        StatusPill.BorderBrush = B(on ? "#24443A" : "#4A3A1E");
        StatusPillDot.Fill = B(on ? "#3DDC97" : "#F5A623");

        HeroGaugePct.Text = $"{score}%";
        HeroGaugeLabel.Text = Loc.T("امتیاز امنیت", "Security score");
        SetRing(HeroRing, score / 100.0, B(on ? "#3DDC97" : "#F5A623"), 13);
        ScorePct.Text = $"{score}%";
        SetRing(ScoreRing, score / 100.0, B(on ? "#3DDC97" : "#F5A623"), 9);

        ChipRealtimeText.Text = on ? Loc.T("محافظت لحظه‌ای: روشن", "Real-time: on") : Loc.T("محافظت لحظه‌ای: خاموش", "Real-time: off");
        ChipFirewallText.Text = _firewallOn == true ? Loc.T("فایروال: روشن", "Firewall: on") : _firewallOn == false ? Loc.T("فایروال: خاموش", "Firewall: off") : Loc.T("فایروال: نامشخص", "Firewall: unknown");
        ChipSigText.Text = sigOk ? Loc.T($"نسخه {_engine.Database.Version}", $"Version {_engine.Database.Version}") : Loc.T("امضاها: بارگذاری نشد", "Signatures: not loaded");
        ChipRealtime.Background = B(on ? "#16281F" : "#141C26");
        ChipFirewall.Background = B(_firewallOn == true ? "#16281F" : _firewallOn == false ? "#2A1D14" : "#141C26");

        StatBlocked.Text = Fa(_sessionBlocked);
        StatScanned.Text = Fa(_sessionScanned);
        StatSignatures.Text = Fa(_engine.SignatureCount);
        StatSignaturesSub.Text = "v" + _engine.Database.Version;
        StatFirewall.Text = _firewallOn == true ? Loc.T("روشن", "On") : _firewallOn == false ? Loc.T("خاموش", "Off") : Loc.T("نامشخص", "Unknown");
        StatFirewallSub.Text = _firewallOn == true
            ? Loc.T("همه پروفایل‌ها فعال", "All profiles active")
            : _firewallOn == false
                ? Loc.T("برخی پروفایل‌ها غیرفعال", "Some profiles are off")
                : (_firewallSupported ? Loc.T("در حال بررسی", "Checking") : Loc.T("در دسترس نیست", "Unavailable"));

        if (!on)
        {
            RecoTitle.Text = Loc.T("محافظت لحظه‌ای خاموش است", "Real-time protection is off");
            RecoText.Text = Loc.T("با روشن کردن آن، فایل‌های جدید در دانلودها و دسکتاپ به‌صورت خودکار بررسی می‌شوند.",
                "Turn it on to automatically check new files in Downloads and Desktop.");
            RecoButton.Content = Loc.T("روشن کردن", "Turn on");
            RecoButton.Tag = "realtime";
            RecoButton.Visibility = Visibility.Visible;
        }
        else if (!sigOk)
        {
            RecoTitle.Text = Loc.T("پایگاه امضاها بارگذاری نشد", "Signature database failed to load");
            RecoText.Text = Loc.T("برای شناسایی تهدیدها فایل امضاها را در پوشه data قرار دهید یا به‌روزرسانی کنید.",
                "Place the signature file in the data folder or update it to detect threats.");
            RecoButton.Content = Loc.T("به‌روزرسانی", "Updates");
            RecoButton.Tag = "update";
            RecoButton.Visibility = Visibility.Visible;
        }
        else if (_firewallOn == false)
        {
            RecoTitle.Text = Loc.T("فایروال ویندوز خاموش است", "Windows Firewall is off");
            RecoText.Text = Loc.T("برای محافظت بیشتر، فایروال را روشن یا تنظیمات امن را اعمال کنید.",
                "Turn on the firewall or apply secure settings for better protection.");
            RecoButton.Content = Loc.T("فایروال", "Firewall");
            RecoButton.Tag = "firewall";
            RecoButton.Visibility = Visibility.Visible;
        }
        else
        {
            RecoTitle.Text = Loc.T("همه‌چیز به‌روز است", "Everything is up to date");
            RecoText.Text = Loc.T("محافظت لحظه‌ای فعال است و پایگاه امضاها بارگذاری شده است.",
                "Real-time protection is active and the signature database is loaded.");
            RecoButton.Tag = "";
            RecoButton.Visibility = Visibility.Collapsed;
        }

        BuildScoreList(on, sigOk, recentFull);
        RebuildChart();
    }

    private void BuildScoreList(bool on, bool sigOk, bool recentFull)
    {
        ScoreList.Children.Clear();
        AddScoreRow(Loc.T("محافظت لحظه‌ای", "Real-time protection"), on ? Loc.T("روشن", "On") : Loc.T("خاموش", "Off"), on);
        AddScoreRow(Loc.T("پایگاه امضاها", "Signature database"),
            sigOk ? Loc.T($"فعال (v{_engine.Database.Version})", $"Active (v{_engine.Database.Version})") : Loc.T("بارگذاری نشده", "Not loaded"), sigOk);
        AddScoreRow(Loc.T("فایروال ویندوز", "Windows Firewall"),
            _firewallOn == true ? Loc.T("روشن", "On") : _firewallOn == false ? Loc.T("خاموش", "Off") : Loc.T("نامشخص", "Unknown"), _firewallOn == true);
        AddScoreRow(Loc.T("آخرین اسکن کامل", "Last full scan"), RelativeFa(_lastFullScanUtc), recentFull);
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
                bar.ToolTip = Loc.T($"{PersianDate(d)} — {Fa(v)} تهدید", $"{PersianDate(d)} — {Fa(v)} {Loc.Plural(v, "threat", "threats")}");
            col.Children.Add(bar);
            Grid.SetColumn(col, i);
            HistoryChartHost.Children.Add(col);
        }
        HistoryTotal.Text = Loc.T($"{Fa(total)} تهدید", $"{Fa(total)} {Loc.Plural(total, "threat", "threats")}");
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
            // CPU کل سیستم: idle کل هسته‌ها منهای مصرف فعلی (بدون نیاز به PerformanceCounter).
            double sysCpuPct = 0;
            try
            {
                var sys = SystemDiagnostics.GetSystemCpuPercent();
                if (sys >= 0) sysCpuPct = sys;
            }
            catch (Exception) { }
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
            if (SystemCpuText is not null)
                SystemCpuText.Text = sysCpuPct >= 0 ? $"{sysCpuPct:0}%" : "—";
            SetFill(PerfSysCpuTrack, PerfSysCpuFill, Math.Max(0, sysCpuPct));
            PerfRamText.Text = $"{ramMb:0} MB";
            PerfDiskText.Text = $"{diskPct:0}%";
            SetFill(PerfCpuTrack, PerfCpuFill, cpuPct);
            SetFill(PerfRamTrack, PerfRamFill, Math.Min(100, ramMb / 512.0 * 100));
            SetFill(PerfDiskTrack, PerfDiskFill, diskPct);
            RefreshThreatCenter();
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

    private string _quarantineFolderFilter = string.Empty;
    private readonly HashSet<string> _quarantineChecked = new(StringComparer.Ordinal);

    private void RefreshQuarantine()
    {
        var all = _quarantine.Records.OrderByDescending(r => r.QuarantinedAt).ToList();
        // تیک‌های مربوط به مواردی که دیگر در قرنطینه نیستند پاک می‌شوند.
        _quarantineChecked.RemoveWhere(id => !all.Any(r => r.Id == id));
        var folder = _quarantineFolderFilter;
        var visible = string.IsNullOrWhiteSpace(folder)
            ? all
            : all.Where(r => QuarantineManager.IsUnderFolder(r.OriginalPath, folder)).ToList();

        var rows = visible
            .Select(r => new QuarantineRow
            {
                Id = r.Id,
                ThreatName = r.ThreatName,
                PathText = r.OriginalPath,
                SeverityText = SeverityFa(r.Severity),
                MetaText = $"{FormatBytes(r.Size)} · {r.QuarantinedAt.ToLocalTime():yyyy/MM/dd HH:mm}",
                // بازیابی فقط تا وقتی معنا دارد که خود فایل رمزشده هنوز روی دیسک باشد.
                CanRestore = File.Exists(r.EncryptedFile),
                // تیک‌های کاربر با هر بازسازی فهرست (مثلاً پس از بازیابی یک مورد) حفظ می‌شوند.
                IsChecked = _quarantineChecked.Contains(r.Id)
            })
            .ToList();
        foreach (var row in rows)
            row.PropertyChanged += QuarantineRow_PropertyChanged;

        QuarantineList.ItemsSource = rows;
        QuarantineEmpty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        QuarantineList.Visibility = rows.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        QuarantineSummary.Text = all.Count == 0
            ? Loc.T("فایل آلوده‌ای قرنطینه نشده است.", "No infected files are quarantined.")
            : Loc.T($"{Fa(all.Count)} فایل در قرنطینه نگهداری می‌شود.",
                all.Count == 1 ? "1 file is quarantined." : $"{Fa(all.Count)} files are quarantined.");
        NavQuarantineCount.Text = Fa(all.Count);
        BtnRestore.IsEnabled = BtnDelete.IsEnabled = false;
        BtnRestoreAll.IsEnabled = all.Count > 0;
        BtnRestoreFolder.IsEnabled = all.Count > 0 && !string.IsNullOrWhiteSpace(QuarantineFolderBox.Text);
        UpdateQuarantineSelectionUi();
    }

    private void QuarantineRow_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(QuarantineRow.IsChecked) || sender is not QuarantineRow row) return;
        if (row.IsChecked) _quarantineChecked.Add(row.Id);
        else _quarantineChecked.Remove(row.Id);
        UpdateQuarantineSelectionUi();
    }

    private void UpdateQuarantineSelectionUi()
    {
        var rows = QuarantineList.ItemsSource as List<QuarantineRow> ?? new List<QuarantineRow>();
        int checkedCount = rows.Count(r => r.IsChecked);
        BtnRestoreSelected.IsEnabled = checkedCount > 0;
        BtnDeleteSelected.IsEnabled = checkedCount > 0;
        BtnQuarantineSelectAll.Content = rows.Count > 0 && checkedCount == rows.Count
            ? Loc.T("برداشتن همهٔ تیک‌ها", "Clear all ticks")
            : Loc.T("انتخاب همه", "Select all");
        BtnQuarantineSelectAll.IsEnabled = rows.Count > 0;
        QuarantineSelectionSummary.Text = checkedCount == 0
            ? Loc.T("هیچ موردی تیک نخورده است.", "No item is ticked.")
            : Loc.T($"{Fa(checkedCount)} مورد از {Fa(rows.Count)} تیک خورده است.",
                checkedCount == 1 ? $"1 of {rows.Count} items is ticked." : $"{Fa(checkedCount)} of {Fa(rows.Count)} items are ticked.");
    }

    private void BtnQuarantineSelectAll_Click(object sender, RoutedEventArgs e)
    {
        var rows = QuarantineList.ItemsSource as List<QuarantineRow>;
        if (rows is null || rows.Count == 0) return;
        bool allChecked = rows.All(r => r.IsChecked);
        foreach (var row in rows) row.IsChecked = !allChecked;
        UpdateQuarantineSelectionUi();
    }

    private void BtnRestoreSelected_Click(object sender, RoutedEventArgs e)
    {
        var rows = (QuarantineList.ItemsSource as List<QuarantineRow>)?.Where(r => r.IsChecked).ToList();
        if (rows is null || rows.Count == 0) return;
        var results = new List<QuarantineRestoreResult>();
        var recordById = _quarantine.Records.ToDictionary(r => r.Id, StringComparer.Ordinal);
        foreach (var row in rows)
        {
            var record = recordById.TryGetValue(row.Id, out var rec)
                ? rec
                : new QuarantineRecord
                {
                    Id = row.Id, OriginalPath = row.PathText, ThreatName = row.ThreatName,
                    Severity = "", EncryptedFile = "", Sha256 = ""
                };
            try
            {
                _quarantine.Restore(row.Id);
                results.Add(new QuarantineRestoreResult(record, true, null));
                _quarantineChecked.Remove(row.Id);
            }
            catch (Exception ex)
            {
                results.Add(new QuarantineRestoreResult(record, false, ex.Message));
            }
        }
        ReportRestoreResults(results, Loc.T("بازیابی انتخاب‌شده‌ها", "Restore selected"));
    }

    private void BtnDeleteSelected_Click(object sender, RoutedEventArgs e)
    {
        var rows = (QuarantineList.ItemsSource as List<QuarantineRow>)?.Where(r => r.IsChecked).ToList();
        if (rows is null || rows.Count == 0) return;
        var answer = MessageBox.Show(this,
            Loc.T($"{Fa(rows.Count)} مورد تیک‌خورده برای همیشه حذف شوند؟ این کار برگشت‌پذیر نیست.",
                  $"{rows.Count} ticked item(s) will be deleted permanently. This cannot be undone."),
            Loc.T("حذف انتخاب‌شده‌ها", "Delete selected"), MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;
        int deleted = 0;
        foreach (var row in rows)
        {
            try
            {
                _quarantine.Delete(row.Id);
                _quarantineChecked.Remove(row.Id);
                deleted++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        AddActivity("info", Loc.T($"{Fa(deleted)} مورد برای همیشه حذف شد", $"{deleted} item(s) permanently deleted"));
        RefreshQuarantine();
    }

    private void QuarantineFolderBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        var raw = (QuarantineFolderBox.Text ?? string.Empty).Trim().Trim('"');
        // تا وقتی مسیر کامل نیست فهرست فیلتر نمی‌شود؛ با تایپ کامل، فقط موارد همان پوشه دیده می‌شوند.
        var filter = string.IsNullOrWhiteSpace(raw) || !IsCompletePath(raw) ? string.Empty : raw;
        if (!string.Equals(filter, _quarantineFolderFilter, StringComparison.Ordinal))
        {
            _quarantineFolderFilter = filter;
            RefreshQuarantine();
        }
        else
        {
            BtnRestoreFolder.IsEnabled = _quarantine.Records.Count > 0 && !string.IsNullOrWhiteSpace(raw);
        }
    }

    private static bool IsCompletePath(string path)
    {
        try { return IOPath.IsPathFullyQualified(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException) { return false; }
    }

    private void BtnRestoreAll_Click(object sender, RoutedEventArgs e)
    {
        if (_quarantine.Records.Count == 0) return;
        if (!_quarantine.Records.Any(r => File.Exists(r.EncryptedFile)))
        {
            MessageBox.Show(this, Loc.T("فایل‌های رمزشدهٔ قرنطینه روی دیسک پیدا نشد؛ چیزی برای بازیابی نیست.",
                                        "The encrypted quarantine files were not found on disk; nothing to restore."),
                Loc.T("بازیابی همه", "Restore all"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var results = _quarantine.RestoreAll();
        _quarantineFolderFilter = string.Empty;
        _quarantineChecked.Clear();
        QuarantineFolderBox.Text = string.Empty;
        ReportRestoreResults(results, Loc.T("بازیابی همه", "Restore all"));
    }

    private void BtnRestoreFolder_Click(object sender, RoutedEventArgs e)
    {
        var folder = (QuarantineFolderBox.Text ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(folder))
        {
            MessageBox.Show(this, Loc.T("مسیر پوشه را وارد کنید.", "Enter a folder path."),
                Loc.T("بازیابی پوشه", "Restore folder"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        // پوشه لازم نیست الان روی دیسک باشد (ممکن است بعد از قرنطینه پاک شده باشد)؛
        // مهم این است که مسیر یک مسیر کامل و معتبر باشد.
        if (!IsCompletePath(folder))
        {
            MessageBox.Show(this, Loc.T($"مسیر پوشه معتبر نیست: {folder}", $"Not a valid folder path: {folder}"),
                Loc.T("بازیابی پوشه", "Restore folder"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        IReadOnlyList<QuarantineRestoreResult> results;
        try { results = _quarantine.RestoreFolder(folder); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            MessageBox.Show(this, Loc.T($"مسیر پوشه معتبر نیست: {folder}", $"Not a valid folder path: {folder}"),
                Loc.T("بازیابی پوشه", "Restore folder"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (results.Count == 0)
        {
            MessageBox.Show(this,
                Loc.T($"هیچ فایل قرنطینه‌شده‌ای مربوط به این پوشه پیدا نشد: {folder}",
                      $"No quarantined file belongs to this folder: {folder}"),
                Loc.T("بازیابی پوشه", "Restore folder"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        _quarantineFolderFilter = string.Empty;
        QuarantineFolderBox.Text = string.Empty;
        ReportRestoreResults(results, Loc.T("بازیابی پوشه", "Restore folder"));
    }

    /// <summary>
    /// نتیجهٔ بازیابی گروهی را هم در «فعالیت‌های اخیر» ثبت می‌کند و هم (در صورت خطا) به کاربر می‌گوید.
    /// </summary>
    private void ReportRestoreResults(IReadOnlyList<QuarantineRestoreResult> results, string label)
    {
        if (results.Count == 0) return;
        int ok = results.Count(r => r.Success);
        int failed = results.Count - ok;
        if (ok > 0)
            AddActivity("ok", Loc.T($"{Fa(ok)} فایل از قرنطینه بازیابی شد ({label})",
                $"{ok} file(s) restored from quarantine ({label})"));
        if (failed > 0)
            AddActivity("warn", Loc.T($"{Fa(failed)} فایل بازیابی نشد ({label})",
                $"{failed} file(s) could not be restored ({label})"));
        RefreshQuarantine();
        if (failed > 0)
        {
            var first = results.First(r => !r.Success);
            MessageBox.Show(this,
                Loc.T($"{Fa(ok)} فایل بازیابی شد و {Fa(failed)} فایل ناموفق بود.\nنمونه: {first.Record.OriginalPath}\n{first.Error}",
                      $"{ok} file(s) restored, {failed} failed.\nExample: {first.Record.OriginalPath}\n{first.Error}"),
                Loc.T("بازیابی ناقص بود", "Restore incomplete"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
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
            _quarantineChecked.Remove(row.Id);
            AddActivity("ok", Loc.T($"فایل بازیابی شد: {row.ThreatName}", $"File restored: {row.ThreatName}"));
            // اگر فهرست با فیلتر پوشه محدود شده، همان فیلتر حفظ می‌شود و فقط ردیف بازیابی‌شده حذف می‌شود.
            RefreshQuarantine();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, Loc.T("بازیابی ناموفق بود", "Restore failed"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnDelete_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineList.SelectedItem is not QuarantineRow row) return;
        try
        {
            _quarantine.Delete(row.Id);
            _quarantineChecked.Remove(row.Id);
            AddActivity("info", Loc.T($"فایل برای همیشه حذف شد: {row.ThreatName}", $"File permanently deleted: {row.ThreatName}"));
            RefreshQuarantine();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, Loc.T("حذف ناموفق بود", "Delete failed"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ---------------- firewall ----------------

    private async Task RefreshFirewallAsync()
    {
        FirewallStatusText.Text = Loc.T("در حال بررسی وضعیت فایروال…", "Checking firewall status…");
        try
        {
            var status = await Task.Run(() => _firewall.GetStatus());
            _firewallSupported = status.Supported;
            if (!status.Supported)
            {
                _firewallOn = null;
                FirewallStatusText.Text = Loc.T("مدیریت فایروال ویندوز در این سیستم در دسترس نیست.", "Windows Firewall management is not available on this system.");
            }
            else if (status.Profiles.Count == 0)
            {
                _firewallOn = null;
                FirewallStatusText.Text = Loc.T("وضعیت پروفایل‌های فایروال خوانده نشد.", "Could not read firewall profile status.");
            }
            else
            {
                _firewallOn = status.Profiles.All(p => p.Enabled);
                FirewallStatusText.Text = _firewallOn == true
                    ? Loc.T($"فایروال روشن است — {Fa(status.Profiles.Count)} پروفایل فعال، {Fa(status.Rules.Count)} قاعده.",
                        $"Firewall is on — {Fa(status.Profiles.Count)} active {Loc.Plural(status.Profiles.Count, "profile", "profiles")}, {Fa(status.Rules.Count)} {Loc.Plural(status.Rules.Count, "rule", "rules")}.")
                    : Loc.T("فایروال در برخی پروفایل‌ها خاموش است.", "Firewall is off in some profiles.");

                if (status.Supported && status.Profiles.Any(p => !p.Enabled) && !_autoFirewallAttempted)
                {
                    _autoFirewallAttempted = true;
                    var enabled = await Task.Run(() => _firewall.SetEnabled(true));
                    if (enabled)
                    {
                        AddActivity("info", Loc.T("فایروال به‌صورت خودکار روشن شد", "Firewall enabled automatically"));
                        var refreshed = await Task.Run(() => _firewall.GetStatus());
                        if (refreshed.Supported && refreshed.Profiles.Count > 0) status = refreshed;
                        _firewallOn = status.Profiles.All(p => p.Enabled);
                        FirewallStatusText.Text = _firewallOn == true
                            ? Loc.T($"فایروال روشن است — {Fa(status.Profiles.Count)} پروفایل فعال، {Fa(status.Rules.Count)} قاعده.",
                                $"Firewall is on — {Fa(status.Profiles.Count)} active {Loc.Plural(status.Profiles.Count, "profile", "profiles")}, {Fa(status.Rules.Count)} {Loc.Plural(status.Rules.Count, "rule", "rules")}.")
                            : Loc.T("فایروال در برخی پروفایل‌ها خاموش است؛ برای روشن کردن به دسترسی مدیر نیاز است.",
                                "Firewall is off in some profiles; administrator rights are required to enable it.");
                    }
                    else
                    {
                        AddActivity("warn", Loc.T("روشن کردن خودکار فایروال ناموفق بود؛ به دسترسی مدیر نیاز است.",
                            "Automatic firewall enable failed; administrator rights are required."));
                    }
                }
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
                    Text = Loc.T($"ورودی: {PolicyFa(p.InboundPolicy)} · خروجی: {PolicyFa(p.OutboundPolicy)}",
                        $"Inbound: {PolicyFa(p.InboundPolicy)} · Outbound: {PolicyFa(p.OutboundPolicy)}"),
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
                    Text = p.Enabled ? Loc.T("روشن", "On") : Loc.T("خاموش", "Off"),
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
            FirewallStatusText.Text = Loc.T($"خطا در خواندن وضعیت فایروال: {ex.Message}", $"Failed to read firewall status: {ex.Message}");
        }
        RefreshDashboard();
    }

    private async void BtnFirewallRefresh_Click(object sender, RoutedEventArgs e) => await RefreshFirewallAsync();

    private async void BtnFirewallOn_Click(object sender, RoutedEventArgs e) =>
        await FirewallActionAsync(Loc.T("روشن کردن فایروال", "Turn on firewall"), () => _firewall.SetEnabled(true));

    private async void BtnFirewallOff_Click(object sender, RoutedEventArgs e) =>
        await FirewallActionAsync(Loc.T("خاموش کردن فایروال", "Turn off firewall"), () => _firewall.SetEnabled(false));

    private async void BtnFirewallSecure_Click(object sender, RoutedEventArgs e) =>
        await FirewallActionAsync(Loc.T("اعمال تنظیمات امن", "Apply secure settings"), () => _firewall.ApplySecureDefaults());

    private async void BtnFirewallBlockApp_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Filter = Loc.T("برنامه‌های اجرایی (*.exe)|*.exe", "Programs (*.exe)|*.exe"),
            Title = Loc.T("انتخاب برنامه برای مسدودسازی", "Choose an application to block")
        };
        if (dialog.ShowDialog() != true) return;
        var path = dialog.FileName;
        var name = IOPath.GetFileName(path);
        await FirewallActionAsync(Loc.T($"مسدود کردن {name}", $"Block {name}"), () => _firewall.BlockApplication(path));
    }

    private async void BtnFirewallUnblockApp_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Filter = Loc.T("برنامه‌های اجرایی (*.exe)|*.exe", "Programs (*.exe)|*.exe"),
            Title = Loc.T("انتخاب برنامه برای رفع مسدودی", "Choose an application to unblock")
        };
        if (dialog.ShowDialog() != true) return;
        var path = dialog.FileName;
        var name = IOPath.GetFileName(path);
        await FirewallActionAsync(Loc.T($"رفع مسدودی {name}", $"Unblock {name}"), () => _firewall.UnblockApplication(path));
    }

    private async Task FirewallActionAsync(string label, Func<bool> action)
    {
        BtnFirewallOn.IsEnabled = BtnFirewallOff.IsEnabled = BtnFirewallSecure.IsEnabled = BtnFirewallBlockApp.IsEnabled = BtnFirewallUnblockApp.IsEnabled = false;
        FirewallResultText.Text = Loc.T($"{label} در حال اجرا…", $"{label} running…");
        try
        {
            bool ok = await Task.Run(action);
            FirewallResultText.Text = ok
                ? Loc.T($"{label}: انجام شد.", $"{label}: done.")
                : Loc.T($"{label}: ناموفق بود — احتمالاً به دسترسی مدیر نیاز دارد.", $"{label}: failed — administrator rights may be required.");
            AddActivity(ok ? "ok" : "warn", Loc.T($"{label}: {(ok ? "انجام شد" : "ناموفق")}", $"{label}: {(ok ? "done" : "failed")}"));
        }
        catch (Exception ex)
        {
            FirewallResultText.Text = Loc.T($"{label}: خطا — {ex.Message}", $"{label}: error — {ex.Message}");
            AddActivity("bad", Loc.T($"{label}: خطا — {ex.Message}", $"{label}: error — {ex.Message}"));
        }
        finally
        {
            BtnFirewallOn.IsEnabled = BtnFirewallOff.IsEnabled = BtnFirewallSecure.IsEnabled = BtnFirewallBlockApp.IsEnabled = BtnFirewallUnblockApp.IsEnabled = true;
        }
        await RefreshFirewallAsync();
    }

    private static string ProfileFa(string profile) => profile.ToLowerInvariant() switch
    {
        "domainprofile" => Loc.T("پروفایل دامنه", "Domain profile"),
        "privateprofile" => Loc.T("پروفایل شبکه خصوصی", "Private network profile"),
        "publicprofile" => Loc.T("پروفایل شبکه عمومی", "Public network profile"),
        _ => profile
    };

    private static string PolicyFa(string policy) => policy.ToLowerInvariant() switch
    {
        "blockinbound" or "blockinboundalways" => Loc.T("مسدود", "Block"),
        "allowinbound" => Loc.T("مجاز", "Allow"),
        "allowoutbound" => Loc.T("مجاز", "Allow"),
        "blockoutbound" => Loc.T("مسدود", "Block"),
        _ => string.IsNullOrWhiteSpace(policy) ? Loc.T("نامشخص", "Unknown") : policy
    };

    // ---------------- updates ----------------

    private static string UpdateSourceUrl
    {
        get
        {
            var env = Environment.GetEnvironmentVariable("MANTICORE_UPDATE_URL");
            return string.IsNullOrWhiteSpace(env)
                ? SignatureUpdateSources.Primary
                : env.Trim();
        }
    }

    private void RefreshUpdateInfo()
    {
        var db = _engine.Database;
        bool sigOk = _engine.SignatureCount > 0 && _dbNote is null;
        UpdateVersionText.Text = "v" + db.Version;
        UpdateEntriesText.Text = Loc.T($"{Fa(_engine.SignatureCount)} امضا", $"{Fa(_engine.SignatureCount)} {Loc.Plural(_engine.SignatureCount, "signature", "signatures")}");
        UpdateUpdatedText.Text = PersianDate(db.UpdatedAt.ToLocalTime());
        UpdateSourceText.Text = _dataDir;

        UpdateHealthText.Text = sigOk ? "100%" : "0%";
        UpdateHealthHint.Text = sigOk
            ? Loc.T("پایگاه امضاها بارگذاری شده و آماده است", "Signature database loaded and ready")
            : Loc.T("پایگاه امضاها بارگذاری نشده است", "Signature database is not loaded");

        UpdateTodayText.Text = Fa(_updateReceivedToday);
        UpdateTodayHint.Text = _updateReceivedToday > 0
            ? Loc.T("امضای جدید در آخرین به‌روزرسانی دریافت شد", "New signatures received in the latest update")
            : Loc.T("به‌روزرسانی جدیدی امروز دریافت نشد", "No new update received today");

        var keyId = ReadSigningKeyId();
        UpdateKeyText.Text = string.IsNullOrEmpty(keyId) ? Loc.T("نامشخص", "Unknown") : keyId;
        UpdateKeyHint.Text = string.IsNullOrEmpty(keyId)
            ? Loc.T("کلید عمومی امضا یافت نشد", "Signing public key not found")
            : Loc.T("کلید عمومی امضای مانیفست", "Manifest signing public key");

        UpdateSourceInfoText.Text = Loc.T(
            "به‌روزرسانی به‌صورت خودکار از منابع امضاشده (GitHub و آینه‌ها) و خوراک‌های عمومی تهدید دریافت و در پوشه داده ذخیره می‌شود.",
            "Updates are fetched automatically from signed GitHub mirrors and public threat feeds, then stored in the app data folder.");
        UpdateSourceUrlText.Text = UpdateSourceUrl;

        var backup = ReadBackupVersion();
        UpdateChangesText.Text = backup is null
            ? Loc.T($"نسخه {db.Version} — {Fa(_engine.SignatureCount)} امضا · انتشار {PersianDate(db.UpdatedAt.ToLocalTime())} · کلید {keyId}",
                $"Version {db.Version} — {Fa(_engine.SignatureCount)} {Loc.Plural(_engine.SignatureCount, "signature", "signatures")} · Released {PersianDate(db.UpdatedAt.ToLocalTime())} · Key {keyId}")
            : Loc.T($"نسخه {db.Version} — {Fa(_engine.SignatureCount)} امضا · انتشار {PersianDate(db.UpdatedAt.ToLocalTime())} · نسخه پشتیبان v{backup}",
                $"Version {db.Version} — {Fa(_engine.SignatureCount)} {Loc.Plural(_engine.SignatureCount, "signature", "signatures")} · Released {PersianDate(db.UpdatedAt.ToLocalTime())} · Backup v{backup}");
    }

    private string ReadSigningKeyId()
    {
        try
        {
            var keysDir = IOPath.Combine(_dataDir, "keys");
            if (Directory.Exists(keysDir))
            {
                var key = Directory.GetFiles(keysDir, "*.pub").OrderBy(f => f).FirstOrDefault();
                if (key is not null) return IOPath.GetFileNameWithoutExtension(key);
            }
            var manifest = IOPath.Combine(_dataDir, "manifest.json");
            if (File.Exists(manifest))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(manifest));
                if (doc.RootElement.TryGetProperty("signing_key_id", out var k)) return k.GetString() ?? "";
            }
        }
        catch (Exception) { }
        return "";
    }

    private string? ReadBackupVersion()
    {
        try
        {
            var backup = IOPath.Combine(_dataDir, "signatures.json.bak");
            if (!File.Exists(backup)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(backup));
            return doc.RootElement.TryGetProperty("Version", out var v) ? v.GetString() : null;
        }
        catch (Exception) { return null; }
    }

    private void StartUpdateProgress()
    {
        _updateProgressPct = 5;
        UpdateProgressTrack.Visibility = Visibility.Visible;
        UpdateProgressFill.Width = 0;
        _updateProgressTimer?.Stop();
        _updateProgressTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        _updateProgressTimer.Tick += (_, _) =>
        {
            _updateProgressPct = Math.Min(92, _updateProgressPct + 3);
            UpdateUpdateProgressWidth();
        };
        _updateProgressTimer.Start();
        UpdateUpdateProgressWidth();
    }

    private void FinishUpdateProgress(bool success)
    {
        _updateProgressTimer?.Stop();
        _updateProgressTimer = null;
        _updateProgressPct = success ? 100 : 0;
        UpdateUpdateProgressWidth();
    }

    private void UpdateUpdateProgressWidth()
    {
        double width = UpdateProgressTrack.ActualWidth;
        if (width <= 0) width = 600;
        UpdateProgressFill.Width = width * _updateProgressPct / 100.0;
    }

    private async void BtnCheckUpdate_Click(object sender, RoutedEventArgs e)
    {
        await RunUpdateAsync(UpdateSourceUrl, allowFallback: true);
    }

    private async Task RunUpdateAsync(string source, bool allowFallback = false, bool background = false)
    {
        if (_updateBusy) return;
        _updateBusy = true;
        BtnCheckUpdate.IsEnabled = false;
        if (!background)
        {
            UpdateResultText.Text = Loc.T("در حال بررسی و به‌روزرسانی…", "Checking and updating…");
            StartUpdateProgress();
        }
        bool success = false;
        try
        {
            var previousVersion = _engine.Database.Version;
            var targetDir = IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
            if (!IsWritable(targetDir))
            {
                targetDir = _dataDir;
            }
            else if (!string.Equals(IOPath.GetFullPath(targetDir), IOPath.GetFullPath(_dataDir), StringComparison.OrdinalIgnoreCase))
            {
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

            using var service = new AutomaticUpdateService(targetDir, extraSources: _settings.ExtraUpdateSources);
            var result = await service.UpdateAsync(source, _engine, allowFallback);
            var msg = Loc.DescribeUpdateMessage(result.Message);
            success = result.Success;
            UpdateResultText.Text = result.Success
                ? Loc.T($"به‌روزرسانی انجام شد: {msg} ({Fa(result.TotalSignatures)} امضا)",
                    $"Update complete: {msg} ({Fa(result.TotalSignatures)} {Loc.Plural(result.TotalSignatures, "signature", "signatures")})")
                : Loc.T($"به‌روزرسانی رد شد: {msg}", $"Update rejected: {msg}");
            if (!background || !result.Success)
                AddActivity(result.Success ? "ok" : "warn", result.Success
                    ? Loc.T($"پایگاه امضاها به v{result.Version} به‌روز شد", $"Signature database updated to v{result.Version}")
                    : Loc.T("به‌روزرسانی امضاها پذیرفته نشد", "Signature update was rejected"));
            if (result.Success)
            {
                if (!string.Equals(previousVersion, result.Version, StringComparison.OrdinalIgnoreCase))
                    _updateReceivedToday = result.AddedSignatures;
                _lastUpdateAppliedUtc = DateTime.UtcNow;
                _dataDir = targetDir;
                // فهرست دامنه‌های مسدود لایه‌های شبکه از همان خوراک تازه به‌روز می‌شود.
                if (_advancedProtection is not null)
                    _advancedProtection.IntelBlockedDomains = LoadIntelBlockedDomains();
                UpdateDbStatus();
                RefreshUpdateInfo();
                RefreshDashboard();
            }
        }
        catch (Exception ex)
        {
            UpdateResultText.Text = Loc.T($"به‌روزرسانی ناموفق بود: {ex.Message}", $"Update failed: {ex.Message}");
            AddActivity("bad", Loc.T($"به‌روزرسانی ناموفق بود: {ex.Message}", $"Update failed: {ex.Message}"));
        }
        finally
        {
            _updateBusy = false;
            BtnCheckUpdate.IsEnabled = true;
            FinishUpdateProgress(success);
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
            if (!string.IsNullOrWhiteSpace(state.Language)) _language = state.Language;
            foreach (var kv in state.History) _history[kv.Key] = kv.Value;
            var cutoff = DateTime.Today.AddDays(-60).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            foreach (var key in _history.Keys.Where(k => string.CompareOrdinal(k, cutoff) < 0).ToList())
                _history.Remove(key);
            if (state.ScanHistory is not null)
            {
                _scanHistory.Clear();
                _scanHistory.AddRange(state.ScanHistory.Take(12));
            }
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
            var state = new UiState
            {
                LastFullScanUtc = _lastFullScanUtc,
                Language = _language,
                History = new Dictionary<string, int>(_history),
                ScanHistory = new List<ScanHistoryRow>(_scanHistory),
            };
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
        if (utc is null) return Loc.T("انجام نشده", "Never");
        var span = DateTime.UtcNow - utc.Value;
        if (span.TotalMinutes < 1) return Loc.T("همین حالا", "Just now");
        if (span.TotalHours < 1)
        {
            var m = (long)span.TotalMinutes;
            return Loc.T($"{Fa(m)} دقیقه پیش", $"{Fa(m)} {Loc.Plural(m, "minute", "minutes")} ago");
        }
        if (span.TotalDays < 1)
        {
            var h = (long)span.TotalHours;
            return Loc.T($"{Fa(h)} ساعت پیش", $"{Fa(h)} {Loc.Plural(h, "hour", "hours")} ago");
        }
        var d = (long)span.TotalDays;
        return Loc.T($"{Fa(d)} روز پیش", $"{Fa(d)} {Loc.Plural(d, "day", "days")} ago");
    }

    private static string SeverityFa(string severity) => severity.ToLowerInvariant() switch
    {
        "critical" => Loc.T("بحرانی", "Critical"),
        "high" => Loc.T("بالا", "High"),
        "medium" => Loc.T("متوسط", "Medium"),
        "low" => Loc.T("کم", "Low"),
        _ => severity
    };

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return Loc.T($"{Fa(bytes)} بایت", $"{Fa(bytes)} {Loc.Plural(bytes, "byte", "bytes")}");
        if (bytes < 1024 * 1024) return Loc.T($"{Fa(bytes / 1024)} کیلوبایت", $"{Fa(bytes / 1024)} KB");
        return Loc.T($"{Fa(bytes / (1024 * 1024))} مگابایت", $"{Fa(bytes / (1024 * 1024))} MB");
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
        if (Loc.IsEnglish) return s;
        var chars = s.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
            if (chars[i] >= '0' && chars[i] <= '9')
                chars[i] = FaDigitChars[chars[i] - '0'][0];
        return new string(chars);
    }

    private static string PersianDate(DateTime dt)
    {
        if (Loc.IsEnglish)
            return dt.ToString("MMM d, yyyy", CultureInfo.InvariantCulture);
        var pc = new PersianCalendar();
        return $"{DayNames[(int)dt.DayOfWeek]} {Fa(pc.GetDayOfMonth(dt))} {MonthNames[pc.GetMonth(dt) - 1]} {Fa(pc.GetYear(dt))}";
    }

    private static SolidColorBrush B(string hex) => new((Color)ColorConverter.ConvertFromString(hex));
}

public sealed class QuarantineRow : INotifyPropertyChanged
{
    private bool _isChecked;
    public string Id { get; set; } = "";
    public string ThreatName { get; set; } = "";
    public string PathText { get; set; } = "";
    public string MetaText { get; set; } = "";
    public string SeverityText { get; set; } = "";
    public bool CanRestore { get; set; }

    /// <summary>تیک انتخاب ردیف؛ با کلیک روی چک‌باکس عوض می‌شود و به ViewModel برمی‌گردد.</summary>
    public bool IsChecked
    {
        get => _isChecked;
        set
        {
            if (_isChecked == value) return;
            _isChecked = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsChecked)));
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed class UiState
{
    public DateTime? LastFullScanUtc { get; set; }
    public string? Language { get; set; }
    public Dictionary<string, int> History { get; set; } = new();
    public List<ScanHistoryRow> ScanHistory { get; set; } = new();
}
