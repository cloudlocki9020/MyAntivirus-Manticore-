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
using Manticore.Firewall.Tls;
using Manticore.Realtime;
using Manticore.Realtime.Etw;
using Manticore.Update;
using IOPath = System.IO.Path;
using Manticore.Core.Diagnostics;
using System.Threading;

namespace Manticore.App;

public partial class MainWindow : Window
{
    private readonly ManticoreEngine _engine;
    private readonly QuarantineManager _quarantine;
    private readonly SmartFirewall _firewall = new();
    private string _dataDir;
    private readonly string? _dbNote;
    private readonly Dictionary<string, int> _history = new();
        // ۲ ثانیه برای یک نمایشگر «مصرف» لازم نیست؛ ۵ ثانیه همان اطلاعات را با یک‌سوم
    // کار UI می‌دهد (هر تیک چند متن و شش نوار دوباره چیده می‌شوند).
    private readonly DispatcherTimer _perfTimer = new() { Interval = TimeSpan.FromSeconds(5) };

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
        // تم ذخیره‌شده باید پیش از نمایش پنجره اعمال شود تا رنگ‌ها یک‌باره درست باشند
        try
        {
            var saved = SettingsStore.Load(SettingsFile);
            ThemeManager.Apply(saved.LightTheme);
        }
        catch (Exception ex) { AppLog.Swallow("MainWindow", ex); }
        DbProgressTrack.SizeChanged += (_, _) => UpdateDbProgress();

        _engine = LoadEngine(out _dataDir, out _dbNote);
        _engine.Exclusions = LoadPersistedExclusions();
        // بدون LINQ: کپی کردن فهرست استثناها در یک لیست معمولی.
        var engineExclusions = _engine.Exclusions;
        var exclusionsCopy = new List<string>(engineExclusions.Count);
        for (var i = 0; i < engineExclusions.Count; i++) exclusionsCopy.Add(engineExclusions[i]);
        _settings.Exclusions = exclusionsCopy;
        _quarantine = new QuarantineManager();
        _lastCpuSample = DateTime.UtcNow;
        try { _lastCpuTime = System.Diagnostics.Process.GetCurrentProcess().TotalProcessorTime; } catch (Exception innerEx) { AppLog.Swallow("MainWindow", innerEx); }

        var user = Environment.UserName;
        AvatarText.Text = string.IsNullOrWhiteSpace(user) ? "M" : user.Trim()[..1].ToUpperInvariant();

        UpdateDbStatus();
        RefreshQuarantine();
        // شمارندهٔ فهرست KEV در نوار کناری از ابتدا پر باشد (نه فقط وقتی کاربر
        // صفحه را باز می‌کند).
        RefreshKevPage();
        NavDashboard.IsChecked = true;
        RefreshDashboard();

        AddActivity("info", Loc.T("برنامه راه‌اندازی شد", "Application started"));
        if (_dbNote is null)
            AddActivity("ok", Loc.T($"پایگاه امضاها بارگذاری شد — v{_engine.Database.Version} با {Fa(_engine.SignatureCount)} امضا",
                $"Signature database loaded — v{_engine.Database.Version} with {Fa(_engine.SignatureCount)} {Loc.Plural(_engine.SignatureCount, "signature", "signatures")}"));
        else
        {
            // پایگاه رد شد یا پیدا نشد: دلیل را هم در گزارش فعالیت نشان بده تا
            // کاربر بفهمد چرا موتور بدون امضا بالا آمده است.
            AddActivity("warn", Loc.T("پایگاه امضاها بارگذاری نشد؛ برنامه بدون امضا اجرا شد",
                "Signature database failed to load; running without signatures"));
            AddActivity("warn", _dbNote);
        }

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
            catch (Exception ex) { AppLog.Swallow("MainWindow", ex); }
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
            var file = ResolveDatabaseFile(dir);
            if (file is null) continue;
            // پایگاهی که از دیسک خوانده می‌شود باید با manifest.json امضاشدهٔ همان
            // پوشه بخواند (هش + امضا با کلید pin‌شده). پیش‌تر فقط UpdatedAt
            // بزرگ‌تر برنده بود و یک signatures.json در پوشهٔ کاری یا پوشهٔ دادهٔ
            // قابل‌نوشتن می‌توانست پایگاه سالم همراه باینری را کنار بزند و موتور
            // تشخیص را عملاً خنثی کند.
            if (!SignatureUpdateService.VerifyDatabaseOnDisk(file))
            {
                note ??= "پایگاه امضاها امضا/هش معتبر ندارد؛ نادیده گرفته شد: " + file;
                continue;
            }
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
                // نسخهٔ پشتیبان هم باید با همان manifest امضا شده باشد.
                if (!SignatureUpdateService.VerifyDatabaseOnDisk(backup))
                {
                    note ??= "نسخهٔ پشتیبان پایگاه امضاها امضای معتبر ندارد؛ نادیده گرفته شد: " + backup;
                    continue;
                }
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
    /// the newest database whose manifest signature and hash verify wins.
    /// </summary>
    /// <summary>
    /// مسیر پایگاه امضا در یک پوشهٔ داده: <c>signatures.mcd</c> (فشرده) اگر
    /// وجود داشته باشد، وگرنه <c>signatures.json</c>. هر دو با
    /// <see cref="SignatureDatabase.LoadFromFile"/> خوانده می‌شوند.
    /// </summary>
    internal static string? ResolveDatabaseFile(string dir)
    {
        var compact = IOPath.Combine(dir, "signatures.mcd");
        if (File.Exists(compact)) return compact;
        var json = IOPath.Combine(dir, "signatures.json");
        return File.Exists(json) ? json : null;
    }

    /// <summary>
    /// پوشه‌های شناخته‌شدهٔ داده: پوشهٔ نصب، دادهٔ کاربر و دادهٔ ماشین.
    /// «data» نسبی (پوشهٔ کاری) حذف شد: شورتکات یا لانچر می‌تواند پوشهٔ کاری را
    /// هر جایی تنظیم کند و آن پوشه برای کاربر عادی قابل‌نوشتن است؛ قبلاً یک
    /// signatures.json دست‌ساز همان‌جا با UpdatedAt جدیدتر پایگاه سالم را کنار
    /// می‌زد.
    /// </summary>
    internal static string[] DataDirCandidates() => new[]
    {
        IOPath.Combine(AppContext.BaseDirectory, "data"),
        IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data"),
        IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Manticore", "data"),
    };

    // ---------------- protection / scans ----------------

    public bool ProtectionOn => _realtime is not null;

    /// <summary>Raised whenever real-time protection is switched, so the tray stays truthful.</summary>
    public event Action<bool>? ProtectionChanged;

    /// <summary>Raised the first time the window is closed into the notification area.</summary>
    public event Action? HiddenToTray;
    public event Action? LanguageChanged;

    /// <summary>هشدار خطای لایهٔ حفاظتی (WinDivert/TLS) برای بالن نوار اعلان.</summary>
    public event Action<string>? LayerWarningRaised;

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
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
                or System.ComponentModel.Win32Exception or ArgumentException or NotSupportedException)
            {
                AppLog.Swallow("MainWindow.Realtime.Enable", ex);
                try { protector?.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("MainWindow", innerEx); }
                AddActivity("warn", Loc.T($"روشن‌کردن محافظت لحظه‌ای ناموفق بود: {ex.Message}",
                    $"Failed to enable real-time protection: {ex.Message}"));
            }
        }
        else if (!on && _realtime is not null)
        {
            try { _realtime.Dispose(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
                or System.ComponentModel.Win32Exception)
            {
                AppLog.Swallow("MainWindow.Realtime.Disable", ex);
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
            // InvokeAsync به‌جای Invoke: فراخوانی از نخ پس‌زمینه (ETW، حسگر بسته،
            // اسکن) قبلاً تا پایان اجرای کنش روی نخ UI قفل می‌کرد و اگر UI مشغول
            // بود، نخ پس‌زمینه (و صف رویدادها) معطل می‌ماند.
            else Dispatcher.InvokeAsync(action);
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
        _edr = new EdrSelfDefense(
            new ProtectionLevelGate(() => _settings.Level, () => _settings), responder,
            () => _settings.EdrAutoResponseEnabled,
            memoryReader: MemorySnapshot.TryCapture);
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
                    // حسگر حافظه: فقط وقتی سطح حفاظت کامل و تنظیم «تحلیل حافظه»
                    // روشن است (EdrSelfDefense.MemorySensorEnabled خودش بررسی می‌کند).
                    if (_edr.MemorySensorEnabled) _edr.ObserveLiveProcess(proc);
                }
                catch (Exception ex) when (ex is InvalidOperationException
                    or System.ComponentModel.Win32Exception or System.IO.IOException) { }
                finally { proc.Dispose(); }
            }
        }, null, TimeSpan.FromSeconds(45), TimeSpan.FromMinutes(15));
    }

    private void StopEdrLoop()
    {
        _edrTimer?.Dispose();
        _edrTimer = null;
        _edr = null;
    }

    // ---- advanced protection layers (AMSI, ETW, minifilter, WFP, WinDivert, TLS) ----

    private long _lastEtwDnsLog;

    private void StartAdvancedProtection()
    {
        if (_advancedProtection is not null) return;
        try
        {
            var host = new AdvancedProtectionHost(
                new ProtectionLevelGate(() => _settings.Level, () => _settings),
                _settings,
                note => OnUi(() => AddActivity("info", Loc.T(
                    $"لایهٔ حفاظتی پیشرفته: {note}",
                    $"Advanced protection layer: {note}"))),
                intelBlockedDomains: LoadIntelBlockedDomains());
            host.EtwEventReceived += evt =>
            {
                if (evt.Kind == EtwEventKind.DnsQuery && evt.Details.Length > 0)
                {
                    // هر مرورگر ده‌ها کوئری DNS در ثانیه می‌زند؛ ثبت همهٔ آن‌ها روی رشتهٔ UI
                    // پنجره را قفل می‌کرد. حداکثر یکی در هر ۵ ثانیه ثبت می‌شود.
                    var now = Environment.TickCount64;
                    if (now - _lastEtwDnsLog > 5000)
                    {
                        _lastEtwDnsLog = now;
                        OnUi(() => AddActivity("info", Loc.T($"DNS (ETW): {evt.Details}", $"DNS (ETW): {evt.Details}")));
                    }
                }
                else if (evt.Kind == EtwEventKind.ProcessCreate)
                {
                    OnEtwProcessCreate(evt);
                    PidRadar?.NotifyProcessChange();
                    OnEtwProcessListChanged();
                }
                else if (evt.Kind == EtwEventKind.ProcessTerminate)
                {
                    PidRadar?.NotifyProcessChange();
                    OnEtwProcessListChanged();
                }
            };
            // رویدادهای بازرسی TLS پیش از این هیچ مصرف‌کننده‌ای نداشتند: نتیجهٔ
            // بازرسی و مسدودسازی به فعالیت‌ها/هشدارهای UI نمی‌رسید و کاربر
            // نمی‌فهمید بازرسی TLS چه چیزی دیده یا چه چیزی را بسته است.
            host.TlsRequestInspected += OnTlsRequestInspected;
            host.TlsConnectionBlocked += OnTlsConnectionBlocked;
            // خطاهای WinDivert/TLS پیش از این فقط در Notes صفحهٔ تنظیمات
            // می‌ماندند؛ حالا به فعالیت‌ها و بالن نوار اعلان هم می‌رسند.
            host.LayerWarning += OnAdvancedLayerWarning;
            host.Start();
            _advancedProtection = host;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or System.ComponentModel.Win32Exception or ArgumentException or NotSupportedException)
        {
            AppLog.Swallow("MainWindow.AdvancedProtection", ex);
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
            // همهٔ دامنه‌های مسدود (نه فقط ۵۰ هزارتای اول): فهرست قبلی بریده
            // می‌شد و نیمی از دامنه‌های فید هرگز به فیلتر نمی‌رسید. فیلتر اکنون
            // HashSet است، پس هزینهٔ نگه‌داشتن کل فهرست ناچیز است.
            // بدون LINQ: IReadOnlySet یک List نیست، پس مستقیم کپی می‌کنیم.
            var blocked = intel.BlockedDomains;
            var domains = new string[blocked.Count];
            var di = 0;
            foreach (var domain in blocked)
            {
                if (di >= domains.Length) break;
                domains[di++] = domain;
            }
            _intelDomainsCache = domains;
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
                // شکار بلادرنگ هر ۱۵ ثانیه کل فرآیندها را می‌پیماید؛ پنجرهٔ ۲ ثانیه‌ای یعنی
                // اسکن دوبارهٔ همهٔ مسیرها در هر تیک. ۵ دقیقه همان مسیر را از اسکن تکراری نگه می‌دارد.
                if (_hunted.TryGetValue(path, out var last) && now - last < TimeSpan.FromMinutes(5)) return;
                _hunted[path] = now;
                if (_hunted.Count > 512)
                {
                    // بدون LINQ: فهرست موقت فقط وقتی لازم است که واقعاً ورودی کهنه باشد.
                    List<string>? stale = null;
                    foreach (var kv in _hunted)
                        if (now - kv.Value > TimeSpan.FromMinutes(5))
                            (stale ??= new List<string>()).Add(kv.Key);
                    if (stale is not null)
                        foreach (var key in stale) _hunted.Remove(key);
                }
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
                            // قرنطینه فقط برای تشخیص قطعی (امضا/هش/قاعده/الگو) یا هیوریستیکِ
                            // بحرانی. هیوریستیک با شدت High (مثل Phishing.Heuristic یا
                            // MLClassifier) فقط گزارش می‌شود؛ قبلاً همین باعث می‌شد فایل‌های
                            // سالمِ برنامه‌های نصب‌شده قرنطینه شوند.
                            if ((threat.DetectionType != DetectionType.Heuristic || threat.Severity >= ThreatSeverity.Critical)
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
            TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60));
    }

    private void StopProcessHunt()
    {
        _huntTimer?.Dispose();
        _huntTimer = null;
    }

    private System.Threading.Timer? _huntTimer;

    /// <summary>
    /// پیمایش فرآیندهای در حال اجرا برای شکار بلادرنگ.
    /// هر ۱۵ ثانیه کل فرآیندها پیمایش می‌شوند ولی مسیر اجرایی فقط یک بار برای هر PID
    /// خوانده می‌شود (نه در هر تیک) و فرآیندهای سیستمی/بدون‌دسترسی بی‌صدا رد می‌شوند؛
    /// خواندن MainModule برای فرآیندهای محافظت‌شده خطای دسترسی می‌دهد و نباید در لاگ
    /// ۲۰۰+ خط در دقیقه تولید کند.
    /// </summary>
    private void HuntRunningProcesses()
    {
        try
        {
            if (_realtime is null) return;
            // اگر پیمایش قبلی هنوز تمام نشده، این تیک را رد کن تا دو پیمایش روی هم نیفتند.
            if (Interlocked.Exchange(ref _huntBusy, 1) == 1) return;
            try
            {
            PruneProcessPathCache();
            var hunter = 0;
            foreach (var process in Process.GetProcesses())
            {
                try
                {
                    // انصاف: پیمایش فرآیندها هر چند ثانیه اجرا می‌شود؛ بین فرآیندها
                    // یک نفس کوتاه می‌گیریم تا حلقه روی UI و ماوس فشار نیاورد.
                    if ((++hunter & 0xF) == 0)
                        Manticore.Core.Scheduling.ScanFairness.Shared.Yield();
                    if (process.Id == Environment.ProcessId) continue;
                    var name = process.ProcessName;
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    if (EdrSelfDefenseIsSystemProcess(name)) continue;
                    // فقط فرآیندی که مسیرش را نمی‌دانیم یا تازه‌تر از ۵ دقیقه عوض شده را دوباره بررسی کن.
                    string? path = null;
                    try
                    {
                        if (_processPathCache.TryGetValue(process.Id, out var cached)
                            && DateTime.UtcNow - cached.At < TimeSpan.FromMinutes(5))
                        {
                            path = cached.Path;
                        }
                        else
                        {
                            path = process.MainModule?.FileName;
                            if (!string.IsNullOrEmpty(path))
                                _processPathCache[process.Id] = (path, DateTime.UtcNow);
                        }
                    }
                    catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
                        or InvalidOperationException or UnauthorizedAccessException
                        or NotSupportedException)
                    {
                        // فرآیند محافظت‌شده/سیستمی: دسترسی به ماژول‌ها ممکن نیست — بی‌صدا رد شود.
                        // (این حالت هر تیک برای ده‌ها فرآیند تکرار می‌شود و لاگ کردنش فقط CPU می‌خورد.)
                        continue;
                    }
                    if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                    HuntFile(path, "process hunt");
                }
                catch (Exception ex) { AppLog.Swallow("MainWindow.HuntProcess", ex); }
                finally
                {
                    try { process.Dispose(); }
                    catch (InvalidOperationException) { /* already disposed */ }
                }
            }
            }
            finally { Interlocked.Exchange(ref _huntBusy, 0); }
        }
        catch (Exception ex) { AppLog.Swallow("MainWindow.HuntProcess", ex); }
    }

    private int _huntBusy;

    /// <summary>کش مسیر اجرایی هر PID تا ۵ دقیقه — تا هر تیک ۱۵ ثانیه‌ای MainModule دوباره خوانده نشود.</summary>
    private readonly Dictionary<int, (string Path, DateTime At)> _processPathCache = new();

    /// <summary>
    /// کش مسیر فرآیندها سقف دارد: اگر برای مدت طولانی صدها PID آمده و رفته باشند،
    /// بی‌سقف بودن دیکشنری یعنی هزاران رشتهٔ مسیر تا ابد در حافظه می‌مانند.
    /// </summary>
    private const int ProcessPathCacheLimit = 512;

    private void PruneProcessPathCache()
    {
        var now = DateTime.UtcNow;
        // بدون LINQ: پیمایش مستقیم دیکشنری و جمع‌کردن کلیدهای کهنه در یک لیست.
        List<int>? stale = null;
        foreach (var kv in _processPathCache)
            if (now - kv.Value.At > TimeSpan.FromMinutes(5))
                (stale ??= new List<int>()).Add(kv.Key);
        if (stale is not null)
            foreach (var key in stale) _processPathCache.Remove(key);
        if (_processPathCache.Count > ProcessPathCacheLimit)
            _processPathCache.Clear();
    }

    private void StopAdvancedProtection()
    {
        try { _advancedProtection?.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("MainWindow", innerEx); }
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

    /// <summary>
    /// خطای یک لایهٔ پیشرفته (WinDivert/TLS) را هم در فهرست فعالیت‌ها و هم به
    /// صورت بالن در نوار اعلان نشان می‌دهد تا کاربر بدون باز کردن تنظیمات
    /// بفهمد لایه‌ای بالا نیامده یا وسط کار خطا داده.
    /// </summary>
    private void OnAdvancedLayerWarning(string message)
    {
        OnUi(() =>
        {
            AddActivity("warn", Loc.T($"لایهٔ حفاظتی: {message}", $"Protection layer: {message}"));
            LayerWarningRaised?.Invoke(message);
        });
    }

    private long _lastTlsInspectedLog;

    /// <summary>
    /// هر درخواست HTTPS از پراکسی TLS یک رویداد می‌سازد؛ ثبت همهٔ آن‌ها در
    /// فهرست فعالیت‌ها پنجره را قفل می‌کرد (مثل DNS در ETW). حداکثر یکی در هر
    /// ۵ ثانیه و فقط وقتی یافته‌ای هست ثبت می‌شود؛ مسدودسازی‌ها همیشه ثبت می‌شوند.
    /// </summary>
    private void OnTlsRequestInspected(TlsInspectionRecord record)
    {
        if (record.Findings is not { Count: > 0 }) return;
        var now = Environment.TickCount64;
        if (now - _lastTlsInspectedLog < 5000) return;
        _lastTlsInspectedLog = now;
        var host = record.HttpHost ?? record.Sni ?? "(بدون نام میزبان)";
        var first = record.Findings[0];
        OnUi(() => AddActivity(first.Severity >= ThreatSeverity.High ? "bad" : "warn",
            Loc.T($"بازرسی TLS: {first.Title} — {host}",
                $"TLS inspection: {first.Title} — {host}")));
    }

    private void OnTlsConnectionBlocked(TlsBlockedRecord record)
    {
        var host = record.Sni ?? "(بدون نام میزبان)";
        OnUi(() => AddActivity("bad",
            Loc.T($"اتصال TLS مسدود شد: {host} — {record.Reason}",
                $"TLS connection blocked: {host} — {record.Reason}")));
    }

    private void OnThreatDetected(ThreatInfo t) => OnUi(() =>
    {
        _sessionBlocked++;
        AddHistoryToday(1);
        AddActivity("bad", Loc.T($"محافظت لحظه‌ای مسدود کرد: {t.ThreatName} — {IOPath.GetFileName(t.FilePath)}",
            $"Real-time protection blocked: {t.ThreatName} — {IOPath.GetFileName(t.FilePath)}"));
        ScheduleQuarantineRefresh();
    });

    private bool _quarantineRefreshPending;

    /// <summary>
    /// تازه‌سازی فهرست قرنطینه/داشبورد را یکی‌کرده و با تاخیر کوتاه انجام می‌دهد: وقتی چند
    /// تهدید پشت سر هم کشف می‌شوند، بازسازی UI برای هر کدام پنجره را قفل می‌کرد.
    /// </summary>
    private DispatcherTimer? _quarantineRefreshTimer;

    private void ScheduleQuarantineRefresh()
    {
        if (_quarantineRefreshPending) return;
        _quarantineRefreshPending = true;
        // یک تایمر بازاستفاده‌شده به‌جای ساختن DispatcherTimer تازه برای هر موج
        // تهدید (که هر بار هم به Dispatcher ثبت و بعد رها می‌شد).
        if (_quarantineRefreshTimer is null)
        {
            _quarantineRefreshTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(700) };
            _quarantineRefreshTimer.Tick += (_, _) =>
            {
                _quarantineRefreshTimer?.Stop();
                _quarantineRefreshPending = false;
                try
                {
                    RefreshQuarantine();
                    RefreshDashboard();
                }
                catch (Exception ex) { AppLog.Swallow("MainWindow.QuarantineRefresh", ex); }
            };
        }
        _quarantineRefreshTimer.Stop();
        _quarantineRefreshTimer.Start();
    }

    private void OnRealtimeError(string message) => OnUi(() =>
    {
        AddActivity("warn", Loc.T($"خطای پایش لحظه‌ای: {message}", $"Real-time monitor error: {message}"));
        // ریکاوری خودکار: پایشگر فایل‌سیستم پس از خطا (سرریز بافر/از دست رفتن دسترسی)
        // بازسازی می‌شود تا محافظت لحظه‌ای بدون دخالت کاربر خاموش نماند.
        try { _realtime?.EnsureWatchersAlive(); } catch (Exception innerEx) { AppLog.Swallow("MainWindow", innerEx); }
    });

    private void BtnRealtime_Click(object sender, RoutedEventArgs e) => SetProtection(_realtime is null);


    /// <summary>
    /// اجرای ایمن یک هندلر async void: هر استثنای فرارکرده ثبت می‌شود و به‌جای
    /// از کار انداختن برنامه (که رفتار پیش‌فرض async void است) در لاگ می‌نشیند.
    /// INTENTIONAL-CATCH: مرز async void؛ نوع استثنا هرچه باشد باید به لاگ برود
    /// وگرنه روی رشتهٔ UI فرار می‌کند و برنامه را می‌بندد.
    /// </summary>
    private async void RunHandlerAsync(string name, Func<Task> handler)
    {
        try { await handler(); }
        catch (Exception ex)
        {
            AppLog.Error($"ui.{name}", ex, "unhandled exception in an async UI handler");
        }
    }

    private void BtnQuick_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(nameof(BtnQuick_Click), () => RunScan(ScanMode.Quick));

    private void BtnFull_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(nameof(BtnFull_Click), () => RunScan(ScanMode.Full));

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
                // بدون LINQ: حداکثر ۸ خطای اول.
                var shownErrors = report.Errors.Count < 8 ? report.Errors.Count : 8;
                var errorText = new System.Text.StringBuilder();
                for (var i = 0; i < shownErrors; i++)
                {
                    if (i > 0) errorText.Append(Environment.NewLine);
                    errorText.Append(report.Errors[i]);
                }
                ScanStatus.ToolTip = errorText.ToString();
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
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or InvalidDataException or ArgumentException or NotSupportedException
            or System.Security.SecurityException or System.Text.Json.JsonException or TimeoutException)
        {
            AppLog.Swallow("MainWindow.Scan", ex, title);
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
        ViewWebDoctor.Visibility = tag == "webdoctor" ? Visibility.Visible : Visibility.Collapsed;
        ViewUpdate.Visibility = tag == "update" ? Visibility.Visible : Visibility.Collapsed;
        ViewKev.Visibility = tag == "kev" ? Visibility.Visible : Visibility.Collapsed;
        ViewScans.Visibility = tag == "scans" ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = tag == "settings" ? Visibility.Visible : Visibility.Collapsed;
        // رادار فقط وقتی داشبورد دیده می‌شود نمونه‌برداری می‌کند؛ اگر پنجره در سینی
        // پنهان یا کوچک شده باشد هم متوقف می‌ماند (هیچ‌کس رادار را نمی‌بیند).
        PidRadar?.SetSuspended(tag != "dashboard" || !IsVisible || WindowState == WindowState.Minimized);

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
            case "webdoctor":
                PageTitle.Text = Loc.T("دکتر وب", "Web Doctor");
                PageSub.Text = Loc.T("ترمیم خودکار شبکه، DNS و پروکسی", "Automatic repair of network, DNS and proxy");
                break;
            case "firewall":
                PageTitle.Text = Loc.T("فایروال", "Firewall");
                PageSub.Text = Loc.T("وضعیت و کنترل فایروال ویندوز", "Windows Firewall status and control");
                // فهرست فرآیندها پرهزینه است (شمارش ماژول‌ها و CPU)؛ فقط با ورود به این صفحه خوانده می‌شود.
                RefreshProcessMonitor();
                _ = RefreshFirewallAsync();
                break;
            case "update":
                PageTitle.Text = Loc.T("به‌روزرسانی", "Updates");
                PageSub.Text = Loc.T("وضعیت پایگاه امضاها", "Signature database status");
                RefreshUpdateInfo();
                break;
            case "kev":
                PageTitle.Text = Loc.T("در حال بهره‌برداری", "Known Exploited");
                PageSub.Text = Loc.T("آسیب‌پذیری‌های CISA KEV و پوشش الگوهای اکسپلویت",
                    "CISA KEV vulnerabilities and exploit-pattern coverage");
                RefreshKevPage();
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
        // پنجره دوباره دیده می‌شود: حسگر بسته‌ها و رادار برگردند.
        SetPacketSensorActive(true);
        PidRadar?.SetSuspended(_currentView != "dashboard");
        Activate();
        Topmost = true;
        Topmost = false;
    }

    /// <summary>نمایش پنجره بدون دست‌زدن به حسگر بسته‌ها/رادار (مسیر «نمایش» از نمونهٔ دوم).</summary>
    private void BringWindowToFront()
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

    /// <summary>اجرای درخواست خط فرمانی که از یک نمونهٔ دیگر رسیده است.</summary>
    public void ApplyCommandRequest(string request)
    {
        switch (request)
        {
            case "quick": TriggerQuickScan(); break;
            case "full": TriggerFullScan(); break;
            case "quarantine": ShowQuarantine(); break;
            case "kev": ShowKev(); break;
            case "show": BringWindowToFront(); break;
        }
    }

    public void TriggerFullScan()
    {
        ShowFromTray();
        _ = RunScan(ScanMode.Full);
    }

    /// <summary>نمایش صفحهٔ «آسیب‌پذیری‌های در حال بهره‌برداری» (سوئیچ --kev).</summary>
    public void ShowKev()
    {
        ShowFromTray();
        if (NavKev.IsChecked == true) ShowView("kev");
        else NavKev.IsChecked = true;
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
            // در سینی سیستم چیزی برای دیدن نیست؛ حسگر بسته‌ها و رادار تا برگشتن پنجره خاموش می‌مانند.
            SetPacketSensorActive(false);
            PidRadar?.SetSuspended(true);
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
        _quarantineRefreshTimer?.Stop();
        _watchdogTimer?.Stop();
        StopThreatCenter();
        StopAdvancedProtection();
        _realtime?.Dispose();
        _scanCts?.Cancel();
        base.OnClosed(e);
    }

    // ---------------- dashboard ----------------

    private void UpdateDbStatus()
    {
        if (DbVersionText is null) return;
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
                var dbPath = ResolveDatabaseFile(_dataDir);
                if (dbPath is not null) sync = File.GetLastWriteTimeUtc(dbPath);
            }
            catch (Exception ex) { AppLog.Swallow("MainWindow", ex); }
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

    private string _scoreListSignature = string.Empty;

    private void BuildScoreList(bool on, bool sigOk, bool recentFull)
    {
        var rtLabel = Loc.T("محافظت لحظه‌ای", "Real-time protection");
        var rtValue = on ? Loc.T("روشن", "On") : Loc.T("خاموش", "Off");
        var sigLabel = Loc.T("پایگاه امضاها", "Signature database");
        var sigValue = sigOk ? Loc.T($"فعال (v{_engine.Database.Version})", $"Active (v{_engine.Database.Version})") : Loc.T("بارگذاری نشده", "Not loaded");
        var fwLabel = Loc.T("فایروال ویندوز", "Windows Firewall");
        var fwValue = _firewallOn == true ? Loc.T("روشن", "On") : _firewallOn == false ? Loc.T("خاموش", "Off") : Loc.T("نامشخص", "Unknown");
        var scanLabel = Loc.T("آخرین اسکن کامل", "Last full scan");
        var scanValue = RelativeFa(_lastFullScanUtc);

        // این چهار ردیف در هر RefreshDashboard (هر ۵ ثانیه و هر تیک) از نو ساخته
        // می‌شدند و چند Grid/TextBlock/Ellipse به درخت بصری اضافه و حذف می‌کردند.
        // حالا فقط وقتی متن یا وضعیت واقعاً عوض شده باشد بازسازی می‌شوند.
        var signature = string.Join("\u0001", rtLabel, rtValue, on ? "1" : "0", sigLabel, sigValue, sigOk ? "1" : "0",
            fwLabel, fwValue, _firewallOn == true ? "1" : "0", scanLabel, scanValue, recentFull ? "1" : "0");
        if (signature == _scoreListSignature) return;
        _scoreListSignature = signature;

        ScoreList.Children.Clear();
        AddScoreRow(rtLabel, rtValue, on);
        AddScoreRow(sigLabel, sigValue, sigOk);
        AddScoreRow(fwLabel, fwValue, _firewallOn == true);
        AddScoreRow(scanLabel, scanValue, recentFull);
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

    private string _chartSignature = string.Empty;
    private readonly int[] _chartValues = new int[30];

    private void RebuildChart()
    {
        int max = 1;
        int total = 0;
        var today = DateTime.Today;
        var values = _chartValues;
        for (int i = 0; i < 30; i++)
        {
            var d = today.AddDays(-(29 - i));
            _history.TryGetValue(d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), out values[i]);
            if (values[i] > max) max = values[i];
            total += values[i];
        }

        // نمودار ۳۰ ستونی در هر تیک داشبورد از نو ساخته می‌شد؛ وقتی داده‌ها و
        // زبان عوض نشده‌اند همان درخت بصری دست‌نخورده می‌ماند.
        var signature = string.Join("|", total, max, Loc.Language, string.Join(",", values));
        if (signature == _chartSignature) return;
        _chartSignature = signature;

        HistoryChartHost.Children.Clear();
        HistoryChartHost.ColumnDefinitions.Clear();
        for (int i = 0; i < 30; i++)
            HistoryChartHost.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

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
