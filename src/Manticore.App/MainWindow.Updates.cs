using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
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
using Manticore.Core.Diagnostics;

namespace Manticore.App;

public partial class MainWindow
{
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

    /// <summary>
    /// خواندن کلید امضا با کش بر اساس زمان تغییر فایل. RefreshUpdateInfo در هر ورود
    /// به صفحهٔ به‌روزرسانی و هر تغییر زبان/تنظیمات صدا زده می‌شود؛ قبلاً هر بار پوشهٔ
    /// keys پیمایش و manifest.json کامل تجزیه می‌شد.
    /// </summary>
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
                var stamp = File.GetLastWriteTimeUtc(manifest);
                if (stamp == _manifestStamp && _manifestKeyId is not null) return _manifestKeyId;
                using var doc = JsonDocument.Parse(File.ReadAllText(manifest), new JsonDocumentOptions { MaxDepth = 32 });
                _manifestKeyId = doc.RootElement.TryGetProperty("signing_key_id", out var k) ? k.GetString() ?? "" : "";
                _manifestStamp = stamp;
                return _manifestKeyId;
            }
        }
        catch (Exception ex) { AppLog.Swallow("MainWindow.Updates", ex); }
        return "";
    }

    private static string? ReadJsonVersion(string path)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(path), new JsonDocumentOptions { MaxDepth = 32 });
        return doc.RootElement.TryGetProperty("Version", out var v) ? v.GetString() : null;
    }

    private string? _manifestKeyId;
    private DateTime _manifestStamp = DateTime.MinValue;
    private string? _backupVersionCache;
    private DateTime _backupVersionStamp = DateTime.MinValue;

    private string? ReadBackupVersion()
    {
        try
        {
            var backup = IOPath.Combine(_dataDir, "signatures.json.bak");
            if (!File.Exists(backup)) return null;
            var stamp = File.GetLastWriteTimeUtc(backup);
            if (stamp == _backupVersionStamp && _backupVersionCache is not null) return _backupVersionCache;
            // نسخهٔ پشتیبان هم می‌تواند قالب فشرده باشد (پایگاه .mcd).
            _backupVersionCache = Manticore.Core.Signatures.SignatureDatabase.IsCompactFile(backup)
                ? Manticore.Core.Signatures.SignatureDatabase.LoadFromFile(backup).Version
                : ReadJsonVersion(backup);
            _backupVersionStamp = stamp;
            return _backupVersionCache;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or InvalidDataException or System.Text.Json.JsonException or FormatException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("MainWindow.ReadBackupVersion", ex);
            return null;
        }
    }

    private void StartUpdateProgress()
    {
        _updateProgressPct = 5;
        UpdateProgressTrack.Visibility = Visibility.Visible;
        UpdateProgressFill.Width = 0;
        _updateProgressTimer?.Stop();
        // تایمر پیشرفت یک بار ساخته و بازاستفاده می‌شود؛ قبلاً هر به‌روزرسانی یک
        // DispatcherTimer تازه (و ثبت تازه در Dispatcher) می‌ساخت.
        if (_updateProgressTimer is null)
        {
            _updateProgressTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
            _updateProgressTimer.Tick += (_, _) =>
            {
                _updateProgressPct = Math.Min(92, _updateProgressPct + 3);
                UpdateUpdateProgressWidth();
            };
        }
        _updateProgressTimer.Start();
        UpdateUpdateProgressWidth();
    }

    private void FinishUpdateProgress(bool success)
    {
        _updateProgressTimer?.Stop();
        _updateProgressPct = success ? 100 : 0;
        UpdateUpdateProgressWidth();
    }

    private void UpdateUpdateProgressWidth()
    {
        double width = UpdateProgressTrack.ActualWidth;
        if (width <= 0) width = 600;
        UpdateProgressFill.Width = width * _updateProgressPct / 100.0;
    }

    private void BtnCheckUpdate_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(nameof(BtnCheckUpdate_Click), async () =>
    {
        await RunUpdateAsync(UpdateSourceUrl, allowFallback: true);
    });

    // ---------------------------------------------------------------------
    // به‌روزرسانی خودِ برنامه (باینری) — تا پیش از این فقط دستور
    // «manticore app-update» در CLI این مسیر را داشت و کاربر UI به آن
    // دسترسی نداشت.
    // ---------------------------------------------------------------------

    private bool _appUpdateBusy;

    /// <summary>
    /// پس از نصب موفق بستهٔ به‌روزرسانی، خودِ برنامه را دوباره راه‌اندازی
    /// می‌کند: یک cmd کوتاه که منتظر خروج pid جاری می‌ماند، سپس برنامهٔ تازه
    /// را اجرا می‌کند و خودش بسته می‌شود. هیچ فایلی جابه‌جا نمی‌شود (نصب‌کننده
    /// جایگزینی را انجام داده) — فقط «خروج + اجرای دوباره».
    /// </summary>
    private void RestartToApplyUpdate(string installRoot)
    {
        try
        {
            var exe = System.IO.Path.Combine(installRoot, "Manticore.exe");
            if (!System.IO.File.Exists(exe))
            {
                AddActivity("warn", Loc.T("فایل اجرایی جدید پیدا نشد؛ برنامه را دستی باز کنید.",
                                          "New executable not found; start the app manually."));
                return;
            }
            // آرگومان‌ها با ProcessStartInfo.ArgumentList ساخته می‌شوند (نه
            // چسباندن رشته) تا مسیر دارای فاصله/گیومه هرگز تزریق نشود.
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "cmd.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden,
            };
            psi.ArgumentList.Add("/c");
            psi.ArgumentList.Add("timeout /t 2 /nobreak >nul & start \"\" " + '"' + exe + '"');
            System.Diagnostics.Process.Start(psi);
            // خروج تمیز: پنجره بسته می‌شود و cmd پس از ۲ ثانیه برنامه را باز می‌کند.
            Dispatcher.BeginInvoke(new Action(() =>
            {
                try { Close(); } catch (Exception innerEx) { AppLog.Swallow("MainWindow.AppUpdate.Restart", innerEx); }
                Application.Current?.Shutdown();
            }));
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException
            or UnauthorizedAccessException or InvalidOperationException)
        {
            AppLog.Swallow("MainWindow.AppUpdate.Restart", ex);
            AddActivity("warn", Loc.T("راه‌اندازی مجدد خودکار ممکن نشد؛ برنامه را دستی باز کنید.",
                                      "Automatic restart failed; start the app manually."));
        }
    }

    private void BtnCheckAppUpdate_Click(object sender, RoutedEventArgs e) =>
        RunHandlerAsync(nameof(BtnCheckAppUpdate_Click), async () =>
        {
            if (_appUpdateBusy) return;
            _appUpdateBusy = true;
            BtnCheckAppUpdate.IsEnabled = false;
            AppUpdateResultText.Text = Loc.T("در حال بررسی به‌روزرسانی برنامه…", "Checking application update…");
            try
            {
                var current = AppProductVersion();
                using var service = new ProductUpdateService();
                var check = await service.CheckAsync(UpdateSourceUrl, current);
                if (!check.UpdateAvailable || check.Release is null)
                {
                    AppUpdateResultText.Text = check.UpdateAvailable
                        ? Loc.T("نسخهٔ جدید پیدا شد ولی اطلاعات آن کامل نیست.",
                                "A new version was found but its details are incomplete.")
                        : Loc.T($"برنامه به‌روز است ({current}).", $"The application is up to date ({current}).");
                    return;
                }

                AppUpdateResultText.Text = Loc.T(
                    $"نسخهٔ {check.Release.Version} موجود است؛ در حال دانلود و نصب…",
                    $"Version {check.Release.Version} is available; downloading and installing…");
                var tempDir = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
                    "manticore-app-update-" + Guid.NewGuid().ToString("N")[..8]);
                var (packagePath, downloadMessage) = await service.DownloadAsync(check.Release, tempDir);
                if (packagePath is null)
                {
                    AppUpdateResultText.Text = Loc.T($"دانلود ناموفق بود: {downloadMessage}",
                                                     $"Download failed: {downloadMessage}");
                    AddActivity("warn", Loc.T("دانلود به‌روزرسانی برنامه رد شد",
                                              "Application update download was rejected"));
                    return;
                }

                var installRoot = AppContext.BaseDirectory.TrimEnd(
                    System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
                var installer = new ProductUpdateInstaller(installRoot);
                var result = await Task.Run(() => installer.Install(check.Release, packagePath));
                AppUpdateResultText.Text = result.Success
                    ? Loc.T($"برنامه به {result.InstalledVersion} به‌روز شد؛ برنامه دوباره راه‌اندازی می‌شود…",
                            $"Application updated to {result.InstalledVersion}; restarting the app…")
                    : Loc.T($"نصب به‌روزرسانی ناموفق بود: {result.Message}",
                            $"Update install failed: {result.Message}");
                if (result.Success)
                {
                    // جایگزینی خودِ برنامه در حال اجرا: exe قفل است، پس یک
                    // فرایند کمکی (cmd) بعد از خروج ما فایل‌ها را جابه‌جا و
                    // برنامه را دوباره اجرا می‌کند. اگر راه‌اندازی کمکی ممکن
                    // نباشد، کاربر باید دستی برنامه را باز کند (پیام بالا).
                    RestartToApplyUpdate(installRoot);
                }
                AddActivity(result.Success ? "ok" : "bad", result.Success
                    ? Loc.T($"برنامه به {result.InstalledVersion} به‌روز شد",
                            $"Application updated to {result.InstalledVersion}")
                    : Loc.T("نصب به‌روزرسانی برنامه ناموفق بود", "Application update install failed"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or InvalidOperationException or System.Text.Json.JsonException
                or System.ComponentModel.Win32Exception or TimeoutException
                or InvalidDataException or ArgumentException or NotSupportedException)
            {
                AppLog.Swallow("MainWindow.AppUpdate", ex);
                AppUpdateResultText.Text = Loc.T($"بررسی به‌روزرسانی برنامه ناموفق بود: {ex.Message}",
                                                 $"Application update check failed: {ex.Message}");
            }
            finally
            {
                _appUpdateBusy = false;
                BtnCheckAppUpdate.IsEnabled = true;
            }
        });

    /// <summary>نسخهٔ فعلی برنامه از اسمبلی (همان مقداری که CLI استفاده می‌کند).</summary>
    private static string AppProductVersion()
    {
        var v = typeof(MainWindow).Assembly.GetName().Version;
        return v is null ? "0.0.0" : $"{v.Major}.{v.Minor}.{v.Build}";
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
                // اگر پایگاه فشرده (.mcd) هست، همان کپی می‌شود تا قالب فشرده
                // با یک فایل JSON خالی جایگزین نشود.
                var localDb = ResolveDatabaseFile(targetDir);
                var currentDb = ResolveDatabaseFile(_dataDir);
                if (localDb is null && currentDb is not null)
                    File.Copy(currentDb, IOPath.Combine(targetDir, IOPath.GetFileName(currentDb)), overwrite: true);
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
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or System.Text.Json.JsonException or System.ComponentModel.Win32Exception or TimeoutException
            or InvalidDataException or ArgumentException or NotSupportedException)
        {
            AppLog.Swallow("MainWindow.Update", ex);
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
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("MainWindow.ProbeDataDirWritable", ex);
            return false;
        }
    }
}
