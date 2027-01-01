using System.Diagnostics;
using System.Globalization;
using System.Security.Principal;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Manticore.Core.Detection;
using Manticore.Core.Models;
using Manticore.Core.Settings;
using IOPath = System.IO.Path;
using Manticore.Core.Diagnostics;
using System.IO;

namespace Manticore.App;

public partial class MainWindow
{
    private ManticoreSettings _settings = new();
    private DispatcherTimer? _selfScanTimer;
    private DispatcherTimer? _processTimer;
    private DispatcherTimer? _autoUpdateTimer;
    private DateTime _lastAutoUpdateAttemptUtc = DateTime.MinValue;
    private bool _selfScanRunning;
    private bool _settingsLoading;
    private bool _autoFirewallAttempted;
    private bool _processMonitorPaused;
    private readonly List<ScanHistoryRow> _scanHistory = new();

    private string SettingsFile => IOPath.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "settings.json");

    private void InitializeSettingsAndMonitors()
    {
        _settingsLoading = true;
        _settings = SettingsStore.Load(SettingsFile);
        // سیاست مرکزی (Enterprise): اگر <data-dir>\policy.json امضاشده باشد،
        // استثناها/منابع به‌روزرسانی/سطح محافظت را روی تنظیمات اعمال می‌کند. تا
        // پیش از این فقط CLI فرمان `manticore central-policy` آن را می‌دید و
        // برنامهٔ دسکتاپ هیچ‌وقت سیاست سازمانی را نمی‌خواند، یعنی مشتری
        // Enterprise سیاستش را عملاً اعمال نمی‌شد.
        if (_dataDir is not null)
        {
            try
            {
                var hasPolicy = Manticore.Core.Policy.CentralPolicy.ApplyFromDataDir(_dataDir, _settings, out var policy);
                if (hasPolicy)
                {
                    _centralPolicy = policy;
                    _settingsLoading = false;
                    AddActivity("ok", Loc.T(
                        $"سیاست مرکزی «{policy.Name}» اعمال شد.",
                        $"Central policy \"{policy.Name}\" applied."));
                    _settingsLoading = true;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or System.Text.Json.JsonException or NotSupportedException or ArgumentException)
            {
                AppLog.Swallow("MainWindow.CentralPolicy", ex);
            }
        }
        _settingsLoading = false;
        if (_settings.SettingsIntegrityFailed)
        {
            // فایل تنظیمات با پاکت امضایش نمی‌خواند (دست‌کاری‌شده): پیش‌فرض امن
            // اعمال شد و به کاربر هشدار می‌دهیم؛ تنظیمات دستی باید بازبینی شود.
            AddActivity("bad", Loc.T(
                "فایل تنظیمات دست‌کاری شده بود؛ تنظیمات پیش‌فرض امن اعمال شد.",
                "The settings file failed its integrity check; safe defaults were applied."));
        }
        // تم ذخیره‌شده را اینجا هم اعمال می‌کنیم (پنجره ممکن است پیش از Loaded ساخته شده باشد)
        ThemeManager.Apply(_settings.LightTheme);
        PidRadar?.ApplyTheme();
        if (SwitchLightTheme is not null) SwitchLightTheme.IsChecked = _settings.LightTheme;
        _engine.Exclusions = _settings.Exclusions;
        ApplyStartupRegistration(notify: false);
        RefreshSettingsUi();
        RefreshLicenseStatus();
        ApplyLicenseLimits();
        RefreshScansUi();
        StartSelfScanScheduler();
        StartAutoUpdateScheduler();
        StartProcessMonitor();
    }

    private void SaveSettings() => SettingsStore.Save(SettingsFile, _settings);

    /// <summary>
    /// استثناها باید پیش از InitializeSettingsAndMonitors() روی موتور اعمال شوند، چون
    /// بارگذاری تنظیمات در Loaded() انجام می‌شود. اینجا همان فایل را می‌خوانیم تا
    /// مسیرهای ذخیره‌شده از لحظه‌ی اول اسکن و پایش لحظه‌ای رعایت شوند.
    /// </summary>
    private List<string> LoadPersistedExclusions()
    {
        try
        {
            var loaded = SettingsStore.Load(SettingsFile);
            // تعداد ورودی‌هایی که سیاست استثنا رد کرده (ریشهٔ درایو، پوشهٔ سیستمی،
            // متغیر محیطی، مسیر ۸.۳) در Normalize ثبت شده است؛ برای هشدار به کاربر.
            if (loaded.SettingsIntegrityFailed)
                AddActivity("bad", Loc.T(
                    "فایل تنظیمات دست‌کاری شده بود؛ استثناهای آن نادیده گرفته شد.",
                    "The settings file failed its integrity check; its exclusions were ignored."));
            if (loaded.RejectedExclusions > 0)
                AddActivity("warn", Loc.T(
                    $"{Fa(loaded.RejectedExclusions)} مسیر مستثنی غیرمجاز از تنظیمات حذف شد.",
                    $"{loaded.RejectedExclusions} disallowed exclusion(s) were removed from settings."));
            return loaded.Exclusions;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or System.Text.Json.JsonException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("MainWindow.LoadPersistedExclusions", ex);
            return new List<string>();
        }
    }

    private void ApplyStartupRegistration(bool notify)
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe)) exe = Process.GetCurrentProcess().MainModule?.FileName ?? "";
            if (!StartupRegistration.TryApply(_settings.StartWithWindows, exe, out var message))
            {
                if (notify && SettingsHintText is not null)
                    SettingsHintText.Text = Loc.T($"ثبت اجرای خودکار ناموفق بود: {message}", $"Could not update startup entry: {message}");
                return;
            }
            if (notify)
            {
                var text = _settings.StartWithWindows
                    ? Loc.T("اجرای خودکار با شروع ویندوز فعال شد.", "Start with Windows enabled.")
                    : Loc.T("اجرای خودکار با شروع ویندوز غیرفعال شد.", "Start with Windows disabled.");
                if (SettingsHintText is not null) SettingsHintText.Text = text;
                AddActivity("info", text);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException
            or System.ComponentModel.Win32Exception or InvalidOperationException or ArgumentException)
        {
            AppLog.Swallow("MainWindow.StartupRegistration", ex);
            if (notify && SettingsHintText is not null)
                SettingsHintText.Text = Loc.T($"ثبت اجرای خودکار ناموفق بود: {ex.Message}", $"Could not update startup entry: {ex.Message}");
        }
    }

    private static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException
            or System.Security.SecurityException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("MainWindow.IsElevated", ex);
            return false;
        }
    }

    /// <summary>
    /// انتساب IsChecked با گارد null. کنترل‌های XAML پیش از اجرای سازنده ممکن
    /// است مقدار نداشته باشند (ApplyLanguageStatic → RefreshSettingsUi پیش از
    /// LoadEngine صدا زده می‌شود)؛ انتساب مستقیم روی null استثنا می‌داد.
    /// </summary>
    private static void SetChecked(System.Windows.Controls.Primitives.ToggleButton? control, bool value)
    {
        if (control is not null) control.IsChecked = value;
    }

    private void RefreshSettingsUi()
    {
        if (SwitchStartWithWindows is null) return;
        _settingsLoading = true;
        try
        {
            // هر کنترل ممکن است در لحظهٔ فراخوانی از سازنده (پیش از LoadEngine)
            // هنوز مقدار نداشته باشد؛ همه با SetChecked محافظت می‌شوند.
            SetChecked(SwitchStartWithWindows, _settings.StartWithWindows);
            SetChecked(SwitchMinimizeToTray, _settings.MinimizeToTray);
            SetChecked(SwitchSelfScan, _settings.SelfScanEnabled);
            SetChecked(SwitchAutoUpdate, _settings.AutoUpdateSignatures);
            SetChecked(SwitchThreatNotify, _settings.ThreatNotifications);
            SetChecked(SwitchUpdateNotify, _settings.UpdateNotifications);
            SetChecked(SwitchLightTheme, _settings.LightTheme);
            SetChecked(RbInterval6, _settings.SelfScanIntervalHours == 6);
            SetChecked(RbInterval12, _settings.SelfScanIntervalHours == 12);
            SetChecked(RbInterval24, _settings.SelfScanIntervalHours == 24);
            SetChecked(RbInterval72, _settings.SelfScanIntervalHours == 72);
            SetChecked(RbInterval168, _settings.SelfScanIntervalHours == 168);
            SetChecked(RbTypeSmart, _settings.SelfScanType == "smart");
            SetChecked(RbTypeFull, _settings.SelfScanType == "full");
            SetChecked(RbLevelNormal, _settings.Level == ProtectionLevel.Normal);
            SetChecked(RbLevelSilent, _settings.Level == ProtectionLevel.Silent);
            SetChecked(RbLevelFull, _settings.Level == ProtectionLevel.Full);
            SetChecked(SwitchUsbScan, _settings.UsbScanEnabled);
            SetChecked(SwitchSandbox, _settings.SandboxAnalysisEnabled);
            SetChecked(SwitchMemoryAnalysis, _settings.MemoryAnalysisEnabled);
            SetChecked(SwitchTlsInspection, _settings.TlsInspectionEnabled);
            // سازندهٔ پنجره پیش از LoadEngine() این متد را صدا می‌زند (ApplyLanguageStatic
            // → RefreshSettingsUi)، پس کنترل‌های XAML هنوز مقدار ندارند و _engine هم null است.
            // قبلاً همین‌جا NullReferenceException می‌داد و برنامه هنگام بالا آمدن کرش می‌کرد.
            if (LevelHintText is not null)
                LevelHintText.Text = Loc.T(
                    LevelHintFa(_settings.Level), LevelHintEn(_settings.Level));
            // سازندهٔ پنجره پیش از LoadEngine() این متد را صدا می‌زند (ApplyLanguageStatic
            // → RefreshSettingsUi)، پس _engine هنوز null است. قبلاً همین خط
            // NullReferenceException می‌داد و برنامهٔ نصب‌شده هنگام بالا آمدن کرش می‌کرد.
            if (_engine is not null)
            {
                _engine.DeepAnalysisEnabled = _settings.Level >= ProtectionLevel.Full && _settings.StaticDeepScanEnabled;
                _engine.SandboxEmulationEnabled = _settings.SandboxAnalysisEnabled;
            }

            var admin = IsAdministrator();
            if (AdminStatusText is not null)
            {
                AdminStatusText.Text = admin
                    ? Loc.T("در حال اجرا با دسترسی مدیر", "Running as administrator")
                    : Loc.T("بدون دسترسی مدیر", "Administrator rights not granted");
                AdminStatusText.Foreground = (Brush)FindResource(admin ? "AccentBrush" : "AmberBrush");
            }
            if (AdminStatusHint is not null)
                AdminStatusHint.Text = admin
                    ? Loc.T("برنامه به‌صورت پیش‌فرض با دسترسی مدیر (requireAdministrator) اجرا می‌شود؛ فایروال و قرنطینه کامل فعال‌اند.",
                        "Manticore runs elevated by default (requireAdministrator); firewall and quarantine are fully active.")
                    : Loc.T("ویندوز هنگام شروع برنامه دسترسی مدیر را درخواست می‌کند (UAC). برای فعال‌سازی کامل فایروال برنامه را دوباره باز کنید.",
                        "Windows asks for elevation (UAC) at launch. Restart Manticore to grant administrator rights to the firewall.");

            var excluded = _settings.Exclusions;
            if (ExclusionList is not null)
            {
                ExclusionList.ItemsSource = null;
                ExclusionList.ItemsSource = excluded;
            }
            if (ExclusionEmptyText is not null)
                ExclusionEmptyText.Visibility = excluded.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        finally
        {
            _settingsLoading = false;
        }
        RefreshScheduleUi();
        RefreshLayersUi();
    }

    /// <summary>
    /// نمایش وضعیت لایه‌های پیشرفته (AMSI/ETW/مینی‌فیلتر/WFP/WinDivert/TLS) در
    /// تنظیمات. تا پیش از این هیچ‌جا در رابط کاربری دیده نمی‌شد که درایور
    /// مینی‌فیلتر یا WinDivert نصب است یا نه؛ کاربر فقط با خواندن لاگ می‌فهمید.
    /// </summary>
    private void RefreshLayersUi()
    {
        if (LayerStatusText is null) return;
        var host = _advancedProtection;
        var status = host?.Status;
        if (status is null)
        {
            LayerStatusText.Text = Loc.T(
                "لایه‌های پیشرفته هنوز راه‌اندازی نشده‌اند.",
                "Advanced layers are not started yet.");
            return;
        }
        var on = Loc.IsEnglish ? "on" : "فعال";
        var off = Loc.IsEnglish ? "off" : "غیرفعال";
        var sb = new System.Text.StringBuilder();
        AppendLayer(sb, "AMSI", status.AmsiAvailable, on, off);
        AppendLayer(sb, "ETW", status.EtwActive, on, off);
        AppendLayer(sb, "مینی‌فیلتر کرنل", status.MinifilterConnected, on, off);
        AppendLayer(sb, "WFP", status.WfpOpen, on, off);
        AppendLayer(sb, "WinDivert", status.WinDivertActive, on, off);
        if (status.TlsProxyActive && status.TlsProxyPort > 0)
            AppendLayer(sb, $"بازرسی TLS (پورت {status.TlsProxyPort})", true, on, off);
        else
            AppendLayer(sb, "بازرسی TLS", status.TlsProxyActive, on, off);
        if (status.TlsProxyActive && status.TlsProxyPort > 0 && _advancedProtection is not null)
        {
            // گواهی ریشه فقط وقتی در مخزن ریشهٔ کاربر نصب باشد مرورگرها اتصال
            // بازرسی‌شده را می‌پذیرند؛ وضعیتش باید در همان فهرست لایه‌ها دیده شود.
            var trusted = _advancedProtection.RootCertificate is { } rootCert
                && Manticore.Firewall.Tls.TlsRootTrust.IsInstalled(rootCert);
            AppendLayer(sb, Loc.T("گواهی ریشهٔ TLS", "TLS root certificate"), trusted, on, off);
        }
        if (status.Notes is { Count: > 0 })
        {
            sb.AppendLine();
            sb.AppendLine(Loc.T("یادداشت‌ها:", "Notes:"));
            foreach (var note in status.Notes) sb.AppendLine("• " + note);
        }
        LayerStatusText.Text = sb.ToString().TrimEnd();
    }

    private static void AppendLayer(System.Text.StringBuilder sb, string name, bool active, string on, string off)
    {
        if (sb.Length > 0) sb.AppendLine();
        sb.Append("• ").Append(name).Append(": ").Append(active ? on : off);
    }

    private void BtnRefreshLayers_Click(object sender, RoutedEventArgs e) => RefreshLayersUi();

    private void RefreshScheduleUi()
    {
        if (SettingsNextScanText is null) return;
        var next = SelfScanPolicy.NextRunUtc(_settings.SelfScanEnabled, _settings.LastSelfScanUtc, _settings.SelfScanIntervalHours, DateTime.UtcNow);
        var interval = IntervalLabel(_settings.SelfScanIntervalHours);
        SettingsNextScanText.Text = next is null
            ? Loc.T("اسکن خودکار غیرفعال است.", "Scheduled self-scan is off.")
            : Loc.T($"اسکن بعدی: {FormatLocalTime(next.Value)} ({interval})", $"Next scan: {FormatLocalTime(next.Value)} ({interval})");
        if (SettingsLastScanText is not null)
            SettingsLastScanText.Text = Loc.T($"آخرین اسکن زمان‌بندی‌شده: {RelativeFa(_settings.LastSelfScanUtc)}",
                $"Last scheduled scan: {RelativeFa(_settings.LastSelfScanUtc)}");

        if (SelfScanSummaryText is not null)
        {
            var typeLabel = _settings.SelfScanType == "full" ? Loc.T("اسکن کامل", "full scan") : Loc.T("اسکن هوشمند", "smart scan");
            SelfScanSummaryText.Text = _settings.SelfScanEnabled
                ? Loc.T($"اسکن خودکار فعال است — {interval} با {typeLabel}.", $"Automatic scanning is on — {interval}, {typeLabel}.")
                : Loc.T("اسکن خودکار غیرفعال است؛ از تنظیمات فعالش کنید.", "Automatic scanning is off; enable it in Settings.");
            if (SelfScanNextText is not null && SettingsNextScanText is not null)
                SelfScanNextText.Text = SettingsNextScanText.Text;
            if (SelfScanLastText is not null && SettingsLastScanText is not null)
                SelfScanLastText.Text = SettingsLastScanText.Text;
        }
    }

    private static string IntervalLabel(int hours) => hours switch
    {
        6 => Loc.T("هر ۶ ساعت", "every 6 hours"),
        12 => Loc.T("هر ۱۲ ساعت", "every 12 hours"),
        24 => Loc.T("هر روز", "every day"),
        72 => Loc.T("هر ۳ روز", "every 3 days"),
        168 => Loc.T("هر هفته", "every week"),
        _ => Loc.T($"هر {hours} ساعت", $"every {hours} hours"),
    };

    private static string FormatLocalTime(DateTime time) => time.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    // ---------------- scheduled self-scan ----------------

    private void StartSelfScanScheduler()
    {
        if (_selfScanTimer is null)
        {
            // زمان‌بندی بر حسب ساعت است؛ تیک ۲۰ ثانیه‌ای یعنی ۱۸۰ بررسی بی‌فایده در ساعت
            // روی رشتهٔ UI. هر ۶۰ ثانیه کافی است.
            _selfScanTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(60) };
            _selfScanTimer.Tick += SelfScanTick;
        }
        _selfScanTimer.Start();
        _ = CheckScheduledSelfScanAsync();
    }

    private void SelfScanTick(object? sender, EventArgs e) =>
        RunHandlerAsync(nameof(SelfScanTick), () => CheckScheduledSelfScanAsync());

    private async Task CheckScheduledSelfScanAsync()
    {
        if (_selfScanRunning || _scanCts is not null) return;
        if (!SelfScanPolicy.IsDue(_settings.SelfScanEnabled, _settings.LastSelfScanUtc, _settings.SelfScanIntervalHours, DateTime.UtcNow)) return;
        await RunScheduledSelfScanNowAsync();
    }

    private async Task RunScheduledSelfScanNowAsync()
    {
        if (_selfScanRunning || _scanCts is not null) return;
        _selfScanRunning = true;
        try
        {
            var mode = _settings.SelfScanType == "full" ? ScanMode.Full : ScanMode.Quick;
            AddActivity("info", Loc.T("اسکن خودکار زمان‌بندی‌شده آغاز شد", "Scheduled self-scan started"));
            var completed = await RunScan(mode, scheduled: true);
            if (completed)
            {
                _settings.LastSelfScanUtc = DateTime.UtcNow;
                SaveSettings();
                RefreshScheduleUi();
            }
        }
        finally
        {
            _selfScanRunning = false;
        }
    }

    private void BtnSettingsScanNow_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(nameof(BtnSettingsScanNow_Click), async () =>
    {
        if (_scanCts is not null || _selfScanRunning) return;
        await RunScheduledSelfScanNowAsync();
    });

    private void BtnOpenSchedule_Click(object sender, RoutedEventArgs e)
    {
        NavSettings.IsChecked = true;
    }

    private void BtnScanCancel_Click(object sender, RoutedEventArgs e)
    {
        try { _scanCts?.Cancel(); } catch (ObjectDisposedException) { }
    }

    // ---------------- settings handlers ----------------

    private void SwitchStartWithWindows_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.StartWithWindows = SwitchStartWithWindows.IsChecked == true;
        SaveSettings();
        ApplyStartupRegistration(notify: true);
    }

    private void SwitchMinimizeToTray_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.MinimizeToTray = SwitchMinimizeToTray.IsChecked == true;
        SaveSettings();
    }

    private void SwitchSelfScan_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.SelfScanEnabled = SwitchSelfScan.IsChecked == true;
        SaveSettings();
        RefreshScheduleUi();
        RefreshScansUi();
    }

    private void ProtectionLevel_Checked(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        var level = sender switch
        {
            RadioButton { Tag: "silent" } => ProtectionLevel.Silent,
            RadioButton { Tag: "full" } => ProtectionLevel.Full,
            _ => ProtectionLevel.Normal,
        };
        _settings.Level = level;
        SaveSettings();
        // سطح محافظت در ProtectionLevelGate خوانده می‌شود و لایه‌های پیشرفته
        // (از جمله بازرسی TLS) فقط یک‌بار در Start ارزیابی می‌شوند. بدون
        // راه‌اندازی دوبارهٔ لایه‌ها، تغییر سطح تا اجرای بعدی برنامه اثری نداشت:
        // کاربر «کامل» را انتخاب می‌کرد و پراکسی TLS هرگز بالا نمی‌آمد.
        if (_advancedProtection is not null)
        {
            StopAdvancedProtection();
            StartAdvancedProtection();
            RefreshLayersUi();
        }
        if (LevelHintText is not null)
            LevelHintText.Text = Loc.T(LevelHintFa(level), LevelHintEn(level));
        if (LevelStatusText is not null)
            LevelStatusText.Text = Loc.T("سطح محافظت ذخیره شد.", "Protection level saved.");
        AddActivity("info", Loc.T($"سطح محافظت: {LevelFa(level)}", $"Protection level: {LevelEn(level)}"));
    }

    private void SwitchUsbScan_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.UsbScanEnabled = SwitchUsbScan.IsChecked == true;
        SaveSettings();
    }

    private void SwitchSandbox_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.SandboxAnalysisEnabled = SwitchSandbox.IsChecked == true;
        _engine.SandboxEmulationEnabled = _settings.SandboxAnalysisEnabled;
        SaveSettings();
        RefreshLayersUi();
    }

    private void SwitchMemoryAnalysis_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.MemoryAnalysisEnabled = SwitchMemoryAnalysis.IsChecked == true;
        SaveSettings();
        RefreshLayersUi();
    }

    /// <summary>
    /// کلید روشن/خاموش بازرسی TLS. تا پیش از این هیچ کنترلی در رابط کاربری برای
    /// این پرچم نبود و فقط از راه ویرایش دستی settings.json یا سیاست مرکزی قابل
    /// روشن‌کردن بود؛ یعنی قابلیت عملاً برای کاربر عادی دست‌نیافتنی بود.
    /// </summary>
    private void SwitchTlsInspection_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.TlsInspectionEnabled = SwitchTlsInspection.IsChecked == true;
        SaveSettings();
        // پرچم فقط در Start خوانده می‌شود؛ بدون راه‌اندازی دوبارهٔ لایه‌ها،
        // روشن‌کردن کلید تا اجرای بعدی برنامه اثری نداشت. اگر لایه‌ها الان
        // فعال‌اند، خاموش و دوباره (با تنظیمات تازه) راه‌اندازی می‌شوند.
        if (_advancedProtection is not null)
        {
            StopAdvancedProtection();
            StartAdvancedProtection();
        }
        RefreshLayersUi();
        // پراکسی TLS هنگام بالا آمدن خودش را در تنظیمات پروکسی سیستم ثبت
        // می‌کند و گواهی ریشه را در مخزن کاربر نصب می‌کند؛ نتیجهٔ هر دو در
        // Notes وضعیت لایه‌ها گزارش می‌شود، پس اینجا فقط به کاربر گفته می‌شود
        // که برای اعمال گواهی ممکن است ویندوز تأیید بخواهد.
        var tlsPort = _advancedProtection?.Status.TlsProxyPort ?? 0;
        if (_settings.TlsInspectionEnabled && tlsPort > 0)
        {
            AddActivity("info", Loc.T(
                $"بازرسی TLS روی 127.0.0.1:{tlsPort} فعال است و به‌عنوان پروکسی سیستم ثبت شد. اگر ویندوز برای نصب گواهی ریشهٔ محلی تأیید خواست، بپذیرید.",
                $"TLS inspection is active on 127.0.0.1:{tlsPort} and was registered as the system proxy. If Windows asks to trust the local root certificate, accept it."));
        }
    }

    private static string LevelFa(ProtectionLevel level) => level switch
    {
        ProtectionLevel.Silent => "بی‌صدا",
        ProtectionLevel.Full => "کامل",
        _ => "معمولی",
    };

    private static string LevelEn(ProtectionLevel level) => level switch
    {
        ProtectionLevel.Silent => "silent",
        ProtectionLevel.Full => "full",
        _ => "normal",
    };

    private static string LevelHintFa(ProtectionLevel level) => level switch
    {
        ProtectionLevel.Silent => "همهٔ تشخیص‌ها فعال‌اند و اقدامات پیشنهادی بی‌سؤال اجرا می‌شوند؛ بدون اعلان و صدا.",
        ProtectionLevel.Full => "همهٔ سامانه‌ها فعال: شبیه‌ساز سندباکس، تحلیل حافظه، اسکن خودکار USB و پاسخ خودکار EDR به تهدیدهای سطح بالا.",
        _ => "محافظت پس‌زمینه با تشخیص رفتاری و اعلان‌ها؛ اقدامات حساس با تأیید شما انجام می‌شود.",
    };

    private static string LevelHintEn(ProtectionLevel level) => level switch
    {
        ProtectionLevel.Silent => "All detections on; recommended actions run without prompts — no notifications or sounds.",
        ProtectionLevel.Full => "Everything on: sandbox emulation, memory analysis, automatic USB scanning and EDR self-response on high alert.",
        _ => "Background protection with heuristics and notifications; sensitive actions ask first.",
    };

    private void SwitchAutoUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.AutoUpdateSignatures = SwitchAutoUpdate.IsChecked == true;
        SaveSettings();
        if (_settings.AutoUpdateSignatures) _ = AutoUpdateCheckAsync(force: true);
    }

    private void StartAutoUpdateScheduler()
    {
        if (_autoUpdateTimer is null)
        {
            _autoUpdateTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(15) };
            _autoUpdateTimer.Tick += async (_, _) => await AutoUpdateCheckAsync();
        }
        _autoUpdateTimer.Start();
        if (_settings.AutoUpdateSignatures) _ = AutoUpdateCheckAsync();
    }

    private async Task AutoUpdateCheckAsync(bool force = false)
    {
        if (!_settings.AutoUpdateSignatures || _updateBusy) return;
        // فاصلهٔ بررسی از سطح مجوز می‌آید: Community/Pro هر ۶ ساعت، مجوزی که
        // قابلیت priority-updates دارد هر ۱ ساعت (LicenseService.UpdateIntervalHours).
        var interval = TimeSpan.FromHours(Manticore.Update.LicenseService.UpdateIntervalHours(_licenseStatus));
        if (!force && _lastAutoUpdateAttemptUtc != DateTime.MinValue &&
            DateTime.UtcNow - _lastAutoUpdateAttemptUtc < interval) return;
        _lastAutoUpdateAttemptUtc = DateTime.UtcNow;
        try { await RunUpdateAsync(UpdateSourceUrl, allowFallback: true, background: true); }
        catch (Exception ex) { AppLog.Swallow("MainWindow.Settings", ex); }
    }

    private void SwitchThreatNotify_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.ThreatNotifications = SwitchThreatNotify.IsChecked == true;
        SaveSettings();
    }

    private void SwitchUpdateNotify_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.UpdateNotifications = SwitchUpdateNotify.IsChecked == true;
        SaveSettings();
    }

    private void SwitchLightTheme_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        _settings.LightTheme = SwitchLightTheme.IsChecked == true;
        ThemeManager.Apply(_settings.LightTheme);
        SaveSettings();
        // رنگ‌های دستی (ردیف‌های ساخته‌شده با کد) دوباره اعمال شوند
        PidRadar?.ApplyTheme();
        RefreshSettingsUi();
        RefreshQuarantine();
        RefreshThreatCenter();
        RefreshDashboard();
    }

    private void ScanInterval_Checked(object sender, RoutedEventArgs e)
    {
        if (_settingsLoading) return;
        if (sender is FrameworkElement fe && int.TryParse(fe.Tag as string, NumberStyles.Integer, CultureInfo.InvariantCulture, out var hours))
        {
            _settings.SelfScanIntervalHours = SelfScanPolicy.NormalizeInterval(hours);
            SaveSettings();
            RefreshScheduleUi();
            RefreshScansUi();
        }
    }

    private void ScanTypeSmart_Checked(object sender, RoutedEventArgs e) => SetSelfScanType("smart");
    private void ScanTypeFull_Checked(object sender, RoutedEventArgs e) => SetSelfScanType("full");

    private void SetSelfScanType(string type)
    {
        if (_settingsLoading) return;
        _settings.SelfScanType = SelfScanPolicy.NormalizeScanType(type);
        SaveSettings();
        RefreshScheduleUi();
        RefreshScansUi();
    }

    private void BtnAddExclusion_Click(object sender, RoutedEventArgs e)
    {
        var raw = (NewExclusionBox.Text ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            SettingsHintText.Text = Loc.T("یک مسیر معتبر وارد کنید.", "Enter a valid folder path.");
            return;
        }
        // اعتبارسنجی مسیر: ریشهٔ درایو، پوشه‌های سیستمی و پروفایل کاربر پذیرفته
        // نمی‌شوند؛ وگرنه یک استثنای اشتباه کل اسکن را خنثی می‌کند.
        var validated = ExclusionPolicy.Validate(raw, out var reason);
        if (validated is null)
        {
            SettingsHintText.Text = Loc.T($"این مسیر مجاز نیست: {reason}", $"This path cannot be excluded: {reason}");
            AddActivity("warn", Loc.T($"استثنای ردشده: {raw} ({reason})", $"Exclusion rejected: {raw} ({reason})"));
            return;
        }
        raw = validated;
        if (_settings.Exclusions.Count >= ExclusionPolicy.MaxExclusions)
        {
            SettingsHintText.Text = Loc.T($"حداکثر {ExclusionPolicy.MaxExclusions} مسیر مستثنی مجاز است.",
                $"At most {ExclusionPolicy.MaxExclusions} exclusions are allowed.");
            return;
        }
        if (!_settings.Exclusions.Contains(raw, StringComparer.OrdinalIgnoreCase))
        {
            _settings.Exclusions.Add(raw);
            _engine.Exclusions = _settings.Exclusions;
            PidRadar?.SetExclusions(_settings.Exclusions);
            SaveSettings();
            RefreshSettingsUi();
            SettingsHintText.Text = Loc.T($"مسیر مستثنی اضافه شد: {raw}", $"Exclusion added: {raw}");
            AddActivity("info", Loc.T($"مسیر مستثنی شد: {raw}", $"Excluded from scans: {raw}"));
        }
        NewExclusionBox.Text = string.Empty;
    }

    private void BtnRemoveExclusion_Click(object sender, RoutedEventArgs e)
    {
        var path = (sender as FrameworkElement)?.Tag as string;
        if (string.IsNullOrWhiteSpace(path)) return;
        if (_settings.Exclusions.RemoveAll(x => string.Equals(x, path, StringComparison.OrdinalIgnoreCase)) > 0)
        {
            _engine.Exclusions = _settings.Exclusions;
            PidRadar?.SetExclusions(_settings.Exclusions);
            SaveSettings();
            RefreshSettingsUi();
            SettingsHintText.Text = Loc.T($"مسیر از فهرست مستثنی‌ها حذف شد: {path}", $"Exclusion removed: {path}");
        }
    }

    private void BtnResetSettings_Click(object sender, RoutedEventArgs e)
    {
        _settings = new ManticoreSettings();
        _engine.Exclusions = _settings.Exclusions;
        PidRadar?.SetExclusions(_settings.Exclusions);
        SaveSettings();
        ApplyStartupRegistration(notify: false);
        RefreshSettingsUi();
        RefreshScansUi();
        SettingsHintText.Text = Loc.T("تنظیمات به مقادیر پیش‌فرض امن بازگشت.", "Settings restored to safe defaults.");
        AddActivity("info", Loc.T("تنظیمات بازنشانی شد", "Settings reset to defaults"));
    }

    // ---------------- scan history ----------------

    private void AddScanHistory(string title, ScanReport report, bool scheduled)
    {
        _scanHistory.Insert(0, new ScanHistoryRow
        {
            TimestampUtc = DateTime.UtcNow,
            Title = scheduled ? Loc.T($"{title} (زمان‌بندی‌شده)", $"{title} (scheduled)") : title,
            Detail = Loc.T($"{Fa(report.FilesScanned)} فایل · {Fa(report.ThreatsFound)} تهدید · {Fa(report.FilesSkipped)} ردشده",
                $"{Fa(report.FilesScanned)} files · {Fa(report.ThreatsFound)} threats · {Fa(report.FilesSkipped)} skipped"),
        });
        while (_scanHistory.Count > 12) _scanHistory.RemoveAt(_scanHistory.Count - 1);
        SaveState();
        RefreshScansUi();
    }

    private void RefreshScansUi()
    {
        if (ScanHistoryList is null) return;
        // یک فهرست تازه و یک انتساب ItemsSource (قبلاً با null کردن و دوباره
        // ست کردن، WPF دو بار کل فهرست را بازسازی می‌کرد).
        var rows = new List<ScanHistoryRow>(_scanHistory.Count);
        foreach (var h in _scanHistory)
        {
            rows.Add(new ScanHistoryRow
            {
                TimestampUtc = h.TimestampUtc,
                Title = h.Title,
                Detail = h.Detail,
                WhenText = RelativeFa(h.TimestampUtc),
            });
        }
        ScanHistoryList.ItemsSource = rows;
        ScanHistoryEmpty.Visibility = _scanHistory.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        RefreshScheduleUi();
    }

    // ---------------- firewall process monitor ----------------

    private void StartProcessMonitor()
    {
        if (_processTimer is null)
        {
            // هر ۴ ثانیه پیمایش کامل فرآیندها + خواندن مسیر/CPU همهٔ آن‌ها فقط برای یک
            // جدول روی صفحه لازم نیست؛ ۸ ثانیه همان کار را با نصف بار انجام می‌دهد.
            _processTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(8) };
            _processTimer.Tick += ProcessMonitorTick;
        }
        _processTimer.Start();
        // فهرست فرآیندها فقط وقتی خوانده می‌شود که صفحهٔ فایروال باز باشد؛ خواندن آن
        // هنگام راه‌اندازی (که صفحهٔ داشبورد دیده می‌شود) فقط بار اضافه بود.
        if (_currentView == "firewall") RefreshProcessMonitor();
    }

    private void ProcessMonitorTick(object? sender, EventArgs e)
    {
        if (_processMonitorPaused) return;
        // تایمر فقط وقتی صفحهٔ فایروال دیده می‌شود کار می‌کند؛ در بقیهٔ صفحه‌ها
        // خاموش می‌ماند تا هر ۴ ثانیه یک تیک بی‌کار نزند. این بررسی پیش از
        // Yield است تا در صفحه‌های دیگر حتی یک نوبت‌دهی هم هزینه نشود.
        if (_currentView != "firewall") return;
        // انصاف: اگر اسکن یا کار سنگین دیگری در جریان است، این تیک کوتاه صبر
        // می‌کند تا فهرست پردازش‌ها روی نخ UI فشار نیاورد.
        Manticore.Core.Scheduling.ScanFairness.Shared.Yield();
        if (_etwProcessHintPending)
        {
            _etwProcessHintPending = false;
        }
        RefreshProcessMonitor();
    }

    /// <summary>نشانهٔ ETW: فهرست فرآیندها را همان لحظه (نه در تیک بعدی) تازه کن.</summary>
    private bool _etwProcessHintPending;

    private void OnEtwProcessListChanged()
    {
        _etwProcessHintPending = true;
        if (_currentView == "firewall" && !_processMonitorPaused) RefreshProcessMonitor();
    }

    private readonly Dictionary<int, (TimeSpan Cpu, DateTime At)> _procCpuBaseline = new();

    /// <summary>کش مسیر اجرایی هر PID تا ۵ دقیقه برای جدول پایش فرآیندها.</summary>
    private readonly Dictionary<int, (string Path, DateTime At)> _procPathCache = new();

    private bool _processRefreshBusy;

    private void RefreshProcessMonitor()
    {
        if (ProcessList is null) return;
        // اگر تیک قبلی هنوز تمام نشده، تیک جدید را رد کن تا پردازش‌ها روی هم نیفتند.
        if (_processRefreshBusy) return;
        // وقتی پایش متوقف شده یا کاربر روی صفحهٔ فایروال نیست، فهرست فرآیندها
        // (گران‌ترین بخش پایش: پیمایش کامل + MainModule) دوباره خوانده نمی‌شود.
        if (_processMonitorPaused) return;
        _processRefreshBusy = true;
        // جمع‌آوری فهرست فرآیندها (شمارش ماژول‌ها و CPU) ممکن است صدها میلی‌ثانیه طول
        // بکشد؛ روی رشته‌ی UI اجرا نمی‌شود تا پنجره هنگام باز کردن صفحه‌ی فایروال یا
        // تیک چهارثانیه‌ای یخ نزند.
        _ = Task.Run(() =>
        {
            List<ProcessRow> rows;
            try { rows = CollectProcessRows(); }
            catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException
                or System.ComponentModel.Win32Exception or NotSupportedException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("MainWindow.RefreshProcessList", ex);
                return;
            }
            finally { _processRefreshBusy = false; }
            if (ProcessList is null) return;
            _ = Dispatcher.InvokeAsync(() => ApplyProcessRows(rows));
        });
    }

    private void ApplyProcessRows(List<ProcessRow> top)
    {
        if (ProcessList is null) return;
        ProcessList.ItemsSource = top;
        ProcessEmptyText.Visibility = top.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        // بدون LINQ: این متد هر ۴ ثانیه روی نخ UI برای به‌روزرسانی جدول اجرا می‌شود.
        var suspicious = 0;
        for (var i = 0; i < top.Count; i++)
            if (top[i].SuspicionScore > 0) suspicious++;
        ProcessMonitorStatus.Text = _processMonitorPaused
            ? Loc.T("پایش فرآیندها متوقف شد.", "Process monitoring paused.")
            : suspicious > 0
                ? Loc.T($"{Fa(top.Count)} فرآیند تحت نظر — {Fa(suspicious)} مورد مشکوک (به‌روزرسانی هر ۴ ثانیه).",
                    $"{top.Count} processes watched — {suspicious} suspicious (refreshes every 4 seconds).")
                : Loc.T($"پایش زنده فعال است — {Fa(top.Count)} فرآیند تحت نظر فایروال (به‌روزرسانی هر ۴ ثانیه).",
                    $"Live monitoring active — {top.Count} processes watched by the firewall (refreshes every 4 seconds).");
    }

    private List<ProcessRow> CollectProcessRows()
    {
        try
        {
            var now = DateTime.UtcNow;
            var rows = new List<ProcessRow>();
            var seen = new HashSet<int>();
            // PIDهایی که دیگر وجود ندارند از کش‌ها بیرون می‌روند؛ وگرنه هر بار که
            // یک برنامه باز و بسته می‌شود یک ردیف تازه در دو دیکشنری جا می‌ماند.
            // کش مسیر نباید هر تیک پاک شود: خواندن MainModule برای همهٔ فرآیندها
            // گران‌ترین بخش این تابع است و کش ۵ دقیقه‌ای فقط باید ورودی‌های
            // فرآیندهای از بین رفته را کنار بگذارد (پایین‌تر، با seen).
            _procCpuBaseline.Clear();
            var watched = 0;
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    // انصاف: این تابع هر ۸ ثانیه روی نخ UI اجرا می‌شود؛ هر ۱۶ فرآیند
                    // یک نفس کوتاه تا فهرست پردازش‌ها پنجره را کند نکند.
                    if ((++watched & 0xF) == 0)
                        Manticore.Core.Scheduling.ScanFairness.Shared.Yield();
                    var name = p.ProcessName;
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    seen.Add(p.Id);
                    long mem = 0;
                    try { mem = p.WorkingSet64; } catch (Exception ex) { AppLog.Swallow("MainWindow.Settings", ex); }
                    TimeSpan cpu = TimeSpan.Zero;
                    try { cpu = p.TotalProcessorTime; } catch (Exception ex) { AppLog.Swallow("MainWindow.Settings", ex); }
                    string path = "";
                    // مسیر اجرایی هر فرآیند تا ۵ دقیقه کش می‌شود؛ خواندن MainModule برای
                    // همهٔ فرآیندها در هر تیک گران‌ترین بخش این تابع است.
                    if (_procPathCache.TryGetValue(p.Id, out var cachedPath)
                        && now - cachedPath.At < TimeSpan.FromMinutes(5))
                    {
                        path = cachedPath.Path;
                    }
                    else
                    {
                        // فرآیندهای محافظت‌شده (سیستم/AV) خواندن Modules را با
                        // «Access is denied» رد می‌کنند؛ این خطای مورد انتظار است و
                        // نباید هر ۸ ثانیه در لاگ ثبت شود (۲۸ بار در لاگ واقعی).
                        try { path = p.MainModule?.FileName ?? ""; }
                        catch (System.ComponentModel.Win32Exception) { path = ""; }
                        catch (InvalidOperationException) { path = ""; }
                        catch (Exception ex) { AppLog.Swallow("MainWindow.Settings", ex); }
                        _procPathCache[p.Id] = (path, now);
                    }
                    double cpuPercent = 0;
                    if (_procCpuBaseline.TryGetValue(p.Id, out var baseInfo))
                    {
                        var wall = (now - baseInfo.At).TotalSeconds;
                        if (wall > 0.05)
                            cpuPercent = Math.Max(0, (cpu - baseInfo.Cpu).TotalSeconds / wall * 100.0);
                    }
                    _procCpuBaseline[p.Id] = (cpu, now);

                    var parentPid = NativeProcess.GetParentPid(p.Id);
                    var (score, reason) = ProcessSuspicion.Score(name, path,
                        TimeSpan.FromMilliseconds(cpuPercent * 10), parentPid);
                    rows.Add(new ProcessRow
                    {
                        Name = name,
                        MemoryBytes = mem,
                        PidText = "#" + p.Id.ToString(CultureInfo.InvariantCulture),
                        MemoryText = FormatMemory(mem),
                        CpuText = cpuPercent <= 0.05 ? "—" : cpuPercent.ToString("0.0", CultureInfo.InvariantCulture) + "%",
                        Path = path,
                        PathText = string.IsNullOrEmpty(path) ? "—" : path,
                        SuspicionScore = score,
                        SuspicionReason = reason,
                        SuspicionText = score <= 0 ? "" : Loc.T($"مشکوک ({score})", $"Suspicious ({score})"),
                    });
                }
                catch (Exception ex) { AppLog.Swallow("MainWindow.Settings", ex); }
                finally { try { p.Dispose(); } catch (Exception ex) { AppLog.Swallow("MainWindow.Settings", ex); } }
            }
            // پاک‌سازی ورودی‌های مرده بدون ساختن دو فهرست میانی (Where/ToList)؛
            // پیمایش روی خود دیکشنری با شمارنده‌ها بی‌تخصیص است.
            PruneMissing(_procCpuBaseline, seen);
            PruneMissing(_procPathCache, seen);

            // مشکوک‌ها اول، بعد بر اساس حافظه. Sort + GetRange به‌جای LINQ سه‌مرحله‌ای
            // (OrderByDescending/ThenByDescending/Take) که هر بار مقایسه‌گر و بافر
            // میانی تخصیص می‌داد.
            rows.Sort(static (a, b) =>
            {
                var byScore = b.SuspicionScore.CompareTo(a.SuspicionScore);
                return byScore != 0 ? byScore : b.MemoryBytes.CompareTo(a.MemoryBytes);
            });
            const int MaxProcessRows = 40;
            if (rows.Count > MaxProcessRows) rows.RemoveRange(MaxProcessRows, rows.Count - MaxProcessRows);
            return rows;
        }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException
            or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("MainWindow.CollectProcessRows", ex);
            return new List<ProcessRow>();
        }
    }

    /// <summary>ورودی‌های دیکشنری که PID آن‌ها دیگر وجود ندارد را حذف می‌کند.</summary>
    private static void PruneMissing<TValue>(Dictionary<int, TValue> map, HashSet<int> alive)
    {
        if (map.Count == 0) return;
        List<int>? dead = null;
        foreach (var key in map.Keys)
        {
            if (alive.Contains(key)) continue;
            (dead ??= new List<int>()).Add(key);
        }
        if (dead is null) return;
        foreach (var key in dead) map.Remove(key);
    }

    private static string FormatMemory(long bytes)
    {
        if (bytes >= 1024L * 1024L * 1024L) return (bytes / (1024.0 * 1024.0 * 1024.0)).ToString("0.0", CultureInfo.InvariantCulture) + " GB";
        return (bytes / (1024.0 * 1024.0)).ToString("0", CultureInfo.InvariantCulture) + " MB";
    }

    private void BtnProcessPause_Click(object sender, RoutedEventArgs e)
    {
        _processMonitorPaused = !_processMonitorPaused;
        BtnProcessPause.Content = _processMonitorPaused
            ? Loc.T("ادامه پایش", "Resume monitoring")
            : Loc.T("توقف پایش", "Pause monitoring");
        if (!_processMonitorPaused) RefreshProcessMonitor();
        else ProcessMonitorStatus.Text = Loc.T("پایش فرآیندها متوقف شد.", "Process monitoring paused.");
    }

    private void BtnProcessRefresh_Click(object sender, RoutedEventArgs e) => RefreshProcessMonitor();

    private void BtnProcessBlock_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(nameof(BtnProcessBlock_Click), async () =>
    {
        var button = sender as FrameworkElement;
        var path = button?.Tag as string ?? string.Empty;
        var name = (button?.DataContext as ProcessRow)?.Name ?? Loc.T("فرآیند", "process");
        if (string.IsNullOrWhiteSpace(path))
        {
            ProcessMonitorStatus.Text = Loc.T("مسیر این فرآیند در دسترس نیست (نیاز به دسترسی مدیر).",
                "The path of this process is unavailable (administrator rights required).");
            return;
        }
        if (string.Equals(path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
        {
            ProcessMonitorStatus.Text = Loc.T("مسدودسازی خود مانتیکور مجاز نیست.", "Manticore cannot block itself.");
            return;
        }
        await FirewallActionAsync(Loc.T($"مسدودسازی {name}", $"Block {name}"), () => _firewall.BlockApplication(path));
        RefreshProcessMonitor();
    });
}

public sealed class ScanHistoryRow
{
    public DateTime TimestampUtc { get; set; }
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
    public string WhenText { get; set; } = "";
}

public sealed class ProcessRow
{
    public string Name { get; set; } = "";
    public long MemoryBytes { get; set; }
    public string PidText { get; set; } = "";
    public string MemoryText { get; set; } = "";
    public string Path { get; set; } = "";
    public string PathText { get; set; } = "";
    /// <summary>مصرف CPU نسبت به نمونه‌ی قبلی (درصد از یک هسته).</summary>
    public string CpuText { get; set; } = "—";
    /// <summary>امتیاز مشکوک‌بودن ۰..۱۰۰ که با ProcessSuspicion محاسبه می‌شود.</summary>
    public int SuspicionScore { get; set; }
    /// <summary>رنگ نشان مشکوک: قرمز برای امتیاز بالا، کهربایی برای متوسط.</summary>
    // براش‌های ثابت و یخ‌زده: قبلاً برای هر ردیف جدول در هر بازسازی فهرست یک
    // SolidColorBrush تازه ساخته می‌شد؛ اکنون همهٔ ردیف‌ها یک براش مشترک دارند.
    private static readonly Brush HighSuspicionBrush = FrozenBrush(Color.FromRgb(0xF8, 0x71, 0x71));
    private static readonly Brush MediumSuspicionBrush = FrozenBrush(Color.FromRgb(0xF5, 0xA6, 0x23));

    private static Brush FrozenBrush(Color color)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    public Brush SuspicionBrush => SuspicionScore >= 70 ? HighSuspicionBrush : MediumSuspicionBrush;
    public string SuspicionText { get; set; } = "";
    public string SuspicionReason { get; set; } = "";
}
