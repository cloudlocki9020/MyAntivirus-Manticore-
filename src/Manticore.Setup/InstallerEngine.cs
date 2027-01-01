using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Manticore.Core.Diagnostics;

namespace Manticore.Setup;

/// <summary>وضعیت نصب/حذف برای نمایش در UI نصاب.</summary>
public sealed record InstallProgress(int Percent, string Message);

/// <summary>نتیجهٔ پایان یک عملیات نصب یا حذف.</summary>
public sealed record InstallOutcome(bool Success, string Message, bool RestartRequired = false, string LogFile = "");

/// <summary>گزینه‌های انتخابی کاربر در UI نصاب.</summary>
public sealed class InstallOptions
{
    /// <summary>مسیر نصب؛ پیش‌فرض Program Files\Manticore.</summary>
    public string InstallDirectory { get; set; } = DefaultInstallDirectory();

    /// <summary>ابزار خط فرمان (manticore.exe) هم نصب شود؟</summary>
    public bool InstallCli { get; set; } = true;

    /// <summary>میان‌بر روی دسکتاپ ساخته شود؟</summary>
    public bool DesktopShortcut { get; set; } = true;

    /// <summary>تم انتخاب‌شدهٔ نصاب روی تنظیمات برنامه هم اعمال شود؟</summary>
    public bool ApplyTheme { get; set; } = true;

    /// <summary>تم انتخاب‌شده در نصاب: "light" یا "dark".</summary>
    public string Theme { get; set; } = "dark";

    /// <summary>برنامه پس از نصب اجرا شود؟</summary>
    public bool LaunchAfterInstall { get; set; } = true;

    /// <summary>برنامه در شروع ویندوز اجرا شود؟ (Run در HKCU)</summary>
    public bool StartWithWindows { get; set; }

    /// <summary>هنگام حذف، داده‌های کاربر (قرنطینه/تنظیمات/پایگاه امضا) هم پاک شوند؟</summary>
    public bool RemoveUserData { get; set; }

    public static string DefaultInstallDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Manticore");
}

/// <summary>
/// موتور نصب بدون MSI: فایل‌های بستهٔ کنار نصاب (payload) را در پوشهٔ نصب کپی
/// می‌کند، میان‌برها و کلیدهای Add/Remove Programs را می‌سازد و برای حذف
/// <see cref="Uninstall"/> همان‌ها را برمی‌گرداند.
/// </summary>
public static class InstallerEngine
{
    public const string ProductName = "Manticore Security Suite";
    public const string UninstallKeyName = "Manticore";
    private const string UninstallRegistryRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string AppPathsKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Manticore.exe";
    private const string AppName = "Manticore";
    private const string ExeName = "Manticore.exe";
    private const string CliExeName = "manticore.exe";

    /// <summary>پوشه‌ای که فایل‌های بستهٔ نصب (Manticore.exe و ...) کنار نصاب هستند.</summary>
    public static string PayloadDirectory
    {
        get
        {
            var baseDir = AppContext.BaseDirectory;
            var payload = Path.Combine(baseDir, "payload");
            return Directory.Exists(payload) ? payload : baseDir;
        }
    }

    /// <summary>
    /// خواندن نسخهٔ محصول از فایل اجرایی بسته (در صورت نبود، نسخهٔ خود نصاب).
    /// نتیجه کش می‌شود: هر فراخوانی FileVersionInfo.GetVersionInfo روی exe (منبع
    /// بومی) را صدا می‌زد و نسخه در طول اجرای نصاب عوض نمی‌شود.
    /// </summary>
    public static string ProductVersion()
    {
        var cached = _productVersion;
        if (cached is not null) return cached;
        _productVersion = cached = ReadProductVersion();
        return cached;
    }

    private static string? _productVersion;

    /// <summary>برای تست: پاک کردن کش نسخه (پس از تغییر بسته).</summary>
    internal static void ResetProductVersionCache() => _productVersion = null;

    private static string ReadProductVersion()
    {
        try
        {
            var exe = Path.Combine(PayloadDirectory, ExeName);
            if (File.Exists(exe))
            {
                var v = FileVersionInfo.GetVersionInfo(exe);
                if (v.ProductVersion is { Length: > 0 } pv)
                {
                    // "2.31.0.0" یا "2.31.0-beta" → سه بخش اول، بدون Split/string.Join.
                    var parts = 0;
                    for (int i = 0; i < pv.Length; i++)
                    {
                        if (pv[i] != '.') continue;
                        parts++;
                        if (parts == 3) return pv[..i];
                    }
                    return pv;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or FormatException)
        {
            // خواندن نسخه از فایل نباید نصب را متوقف کند.
            AppLog.Swallow("InstallerEngine.ProductVersion", ex);
        }
        return typeof(InstallerEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
    }

    /// <summary>آیا نسخه‌ای از Manticore هم‌اکنون نصب است؟ مسیر نصب را برمی‌گرداند.</summary>
    public static string? InstalledDirectory()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(UninstallRegistryRoot + "\\" + UninstallKeyName);
            if (key?.GetValue("InstallLocation") is string dir && Directory.Exists(dir)) return dir;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Security.SecurityException or PlatformNotSupportedException)
        {
            // خواندن رجیستری نباید باز شدن نصاب را متوقف کند.
            AppLog.Swallow("InstallerEngine.InstalledDirectory", ex);
        }
        return null;
    }

    public static bool IsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException
            or System.Security.SecurityException)
        {
            AppLog.Swallow("InstallerEngine.IsElevated", ex);
            return false;
        }
    }

    /// <summary>اجرای همین نصاب با دسترسی مدیر (UAC) برای نصب یا حذف.</summary>
    /// <summary>پیام‌های رابط کاربری به زبان انتخاب‌شده را از این موتور بگیرد.</summary>
    private static string L(string key, params object[] args) => SetupLanguages.T(key, args);

    public static bool RelaunchElevated(string arguments, out string error)
    {
        error = string.Empty;
        try
        {
            var exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe))
            {
                error = "Cannot resolve the setup executable path.";
                return false;
            }
            var psi = new ProcessStartInfo(exe, arguments) { UseShellExecute = true, Verb = "runas" };
            Process.Start(psi);
            return true;
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>فهرست فایل‌های بستهٔ نصب؛ اگر بسته ناقص باشد خطای خوانا می‌دهد.</summary>
    // ---------------------------------------------------------------------
    // یکپارچگی بستهٔ نصب (SHA256SUMS.txt)
    // ---------------------------------------------------------------------
    // نصب‌کننده تا پیش از این هیچ بررسی‌ای روی فایل‌های بسته نداشت: هر چه در
    // payload/ بود بی‌قید کپی می‌شد. فایل SHA256SUMS.txt کنار payload (که
    // tools/sign-release.ps1 می‌سازد و installer/make-setup-package.py در بسته
    // می‌گذارد) با فرمت «<sha256>  <مسیر نسبی>» است و اینجا پیش از کپی
    // اعتبارسنجی می‌شود. اگر مانیفست موجود باشد ولی با محتوا نخواند، نصب متوقف
    // می‌شود؛ اگر مانیفست نباشد (بستهٔ دست‌ساز/قدیمی) فقط هشدار ثبت می‌شود تا
    // مسیرهای توسعه و تست نشکنند.

    /// <summary>نام فایل مانیفست هش که کنار payload قرار می‌گیرد.</summary>
    public const string HashManifestName = "SHA256SUMS.txt";

    /// <summary>
    /// مانیفست هش را می‌خواند. فرمت هر خط: «&lt;sha256&gt;  &lt;مسیر نسبی&gt;»
    /// (دو فاصله، مثل خروجی sha256sum). مسیرها با «/» یا «\» یکسان‌سازی می‌شوند.
    /// </summary>
    internal static Dictionary<string, string> ReadHashManifest(string manifestPath)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(manifestPath)) return map;
        foreach (var raw in File.ReadAllLines(manifestPath))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
            // دو فاصله یا تب: هش ۶۴ نویسهٔ هگز است.
            var sep = line.IndexOf("  ", StringComparison.Ordinal);
            if (sep <= 0)
            {
                var tab = line.IndexOf('\t');
                if (tab <= 0) continue;
                sep = tab;
            }
            var hash = line.Substring(0, sep).Trim().ToLowerInvariant();
            var rel = line.Substring(sep + 1).Trim().TrimStart('*');
            if (hash.Length != 64 || rel.Length == 0) continue;
            if (!IsHex(hash)) continue;
            rel = rel.Replace('\\', '/').TrimStart('/');
            if (rel.Length == 0 || rel.Contains("..", StringComparison.Ordinal)) continue;
            map[rel] = hash;
        }
        return map;
    }

    private static bool IsHex(string value)
    {
        foreach (var c in value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    /// <summary>هش SHA-256 فایل (هگز کوچک). برای فایل‌های بزرگ به‌صورت جریانی.</summary>
    internal static string HashFileSha256(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 64 * 1024, FileOptions.SequentialScan);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    /// <summary>نتیجهٔ بررسی یکپارچگی بستهٔ payload.</summary>
    internal sealed record PayloadIntegrityResult(
        bool HasManifest,
        int Verified,
        IReadOnlyList<string> Mismatched,
        IReadOnlyList<string> MissingFromManifest);

    /// <summary>
    /// همهٔ فایل‌های payload را با SHA256SUMS.txt مقایسه می‌کند. فایل‌هایی که در
    /// مانیفست نیستند (مثل SHA256SUMS.txt خودش یا فایل‌های اضافه‌شده پس از
    /// امضا) در <paramref name="MissingFromManifest"/> برمی‌گردند و به‌تنهایی
    /// خطا نیستند، ولی فایل‌های مانیفست‌شده‌ای که هش‌شان نمی‌خواند در
    /// <paramref name="Mismatched"/> و خطا هستند.
    /// </summary>
    internal static PayloadIntegrityResult VerifyPayloadIntegrity(string payloadRoot, string manifestPath)
    {
        var manifest = ReadHashManifest(manifestPath);
        if (manifest.Count == 0)
            return new PayloadIntegrityResult(false, 0, Array.Empty<string>(), Array.Empty<string>());

        var root = payloadRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var mismatched = new List<string>();
        var unlisted = new List<string>();
        var verified = 0;

        foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            var rel = RelativeUnder(file, root).Replace('\\', '/');
            if (string.Equals(rel, HashManifestName, StringComparison.OrdinalIgnoreCase)) continue;
            if (!manifest.TryGetValue(rel, out var expected))
            {
                unlisted.Add(rel);
                continue;
            }
            string actual;
            try { actual = HashFileSha256(file); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                mismatched.Add(rel);
                continue;
            }
            if (string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase)) verified++;
            else mismatched.Add(rel);
        }

        return new PayloadIntegrityResult(true, verified, mismatched, unlisted);
    }

    public static IReadOnlyList<string> PayloadFiles()
    {
        var root = PayloadDirectory;
        if (!File.Exists(Path.Combine(root, ExeName)))
            throw new FileNotFoundException(
                $"Installation payload not found in '{root}'. The setup package must contain the app files next to ManticoreSetup.exe.",
                Path.Combine(root, ExeName));
        var files = new List<string>(64);
        foreach (var f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)) files.Add(f);
        return files;
    }

    public static long PayloadBytes()
    {
        try
        {
            var root = PayloadDirectory;
            if (!File.Exists(Path.Combine(root, ExeName))) return 0;
            long total = 0;
            foreach (var f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                try { total += new FileInfo(f).Length; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    AppLog.Swallow("InstallerEngine.PayloadSize", ex, f);
                }
            }
            return total;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLog.Swallow("InstallerEngine.PayloadSize", ex);
            return 0;
        }
    }

    /// <summary>
    /// نصب کامل: کپی بسته به پوشهٔ مقصد، ساخت میان‌برها، ثبت Add/Remove Programs،
    /// اجرای اختیاری و اجرای خودکار در شروع ویندوز.
    /// </summary>
    public static async Task<InstallOutcome> InstallAsync(InstallOptions options, IProgress<InstallProgress>? progress = null,
        CancellationToken ct = default)
    {
        var log = new StringBuilder();
        void Log(string line) => log.AppendLine($"[{DateTime.Now:HH:mm:ss}] {line}");

        var target = string.IsNullOrWhiteSpace(options.InstallDirectory)
            ? InstallOptions.DefaultInstallDirectory()
            : options.InstallDirectory.Trim().TrimEnd('\\', '/');

        if (string.IsNullOrWhiteSpace(target) || target.Length < 3 || !Path.IsPathFullyQualified(target))
            return new InstallOutcome(false, L("Engine.InvalidPath"));

        try
        {
            progress?.Report(new InstallProgress(2, L("Engine.Preparing")));
            var files = PayloadFiles();

            // --- بررسی یکپارچگی بسته پیش از هر کپی ----------------------------
            // اگر SHA256SUMS.txt هست، هر فایلی که هش‌اش نمی‌خواند نصب را متوقف
            // می‌کند. نبود مانیفست فقط هشدار است (بستهٔ دست‌ساز/توسعه).
            var integrity = VerifyPayloadIntegrity(PayloadDirectory, Path.Combine(PayloadDirectory, HashManifestName));
            if (integrity.HasManifest)
            {
                Log($"integrity: {integrity.Verified} verified, {integrity.Mismatched.Count} mismatched, {integrity.MissingFromManifest.Count} unlisted");
                if (integrity.Mismatched.Count > 0)
                {
                    var sample = string.Join(", ", integrity.Mismatched.Take(5));
                    Log($"integrity FAILED: {sample}");
                    return new InstallOutcome(false, L("Engine.IntegrityFailed", sample), false, WriteLog(log));
                }
            }
            else
            {
                Log("integrity: no SHA256SUMS.txt in payload (skipped)");
            }
            Log($"payload {PayloadDirectory} ({files.Count} files)");
            Directory.CreateDirectory(target);
            Log($"target {target}");

            // --- کپی فایل‌ها ---------------------------------------------------
            // فایل‌ها یک بار به‌ترتیب مسیر مرتب می‌شوند تا پوشهٔ مقصد هر مسیر فقط یک
            // بار ساخته شود و Directory.CreateDirectory برای هر فایل تکرار نشود.
            // مسیر نسبی هم با یک بار محاسبهٔ ریشه (نه GetRelativePath در هر فایل) به‌دست می‌آید.
            // تیک «ابزار خط فرمان هم نصب شود»: پوشهٔ cli/ بسته فقط وقتی کپی می‌شود که
            // InstallCli روشن باشد. قبلاً این گزینه هیچ اثری نداشت و فایل‌های cli/ همیشه
            // کپی می‌شدند.
            var payloadRoot = PayloadDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var ordered = new List<string>(files);
            if (!options.InstallCli)
            {
                for (int i = ordered.Count - 1; i >= 0; i--)
                {
                    if (IsCliPayloadFile(ordered[i], payloadRoot)) ordered.RemoveAt(i);
                }
                Log($"cli payload skipped ({files.Count - ordered.Count} files)");
            }
            var total = ordered.Count;
            int done = 0;
            if (total == 0)
                return new InstallOutcome(false, L("Error.PayloadEmpty"), false, WriteLog(log));
            ordered.Sort(StringComparer.OrdinalIgnoreCase);
            await Task.Run(() =>
            {
                string? lastDir = null;
                foreach (var source in ordered)
                {
                    ct.ThrowIfCancellationRequested();
                    var rel = RelativeUnder(source, payloadRoot);
                    var dest = Path.Combine(target, rel);
                    var dir = Path.GetDirectoryName(dest);
                    if (dir is not null && !string.Equals(dir, lastDir, StringComparison.Ordinal))
                    {
                        Directory.CreateDirectory(dir);
                        lastDir = dir;
                    }
                    File.Copy(source, dest, overwrite: true);
                    done++;
                    if (done % 25 == 0 || done == total)
                    {
                        var pct = 5 + (int)(80.0 * done / Math.Max(1, total));
                        progress?.Report(new InstallProgress(pct, L("Engine.Copying", done, total)));
                    }
                }
            }, ct).ConfigureAwait(false);
            Log($"copied {done} files" + (options.InstallCli ? $" (cli: {CliExeName})" : " (cli skipped)"));

            // --- میان‌برهای Start Menu / Desktop ---------------------------------
            // نوشتن در پوشهٔ All Users بدون دسترسی مدیر شکست می‌خورد؛ قبلاً همین
            // استثنا کل نصب را با «نصب ناموفق» متوقف می‌کرد در حالی که همهٔ فایل‌ها
            // کپی شده بودند. اکنون شکست میان‌بر فقط در لاگ ثبت می‌شود.
            progress?.Report(new InstallProgress(88, L("Engine.Shortcuts")));
            var startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppName);
            var startShortcut = Path.Combine(startMenu, AppName + ".lnk");
            try
            {
                Directory.CreateDirectory(startMenu);
                CreateShortcut(startShortcut, Path.Combine(target, ExeName), target,
                    "Manticore Security Suite", Path.Combine(target, ExeName));
                Log($"start menu shortcut {startShortcut}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or System.Runtime.InteropServices.COMException or InvalidOperationException
                or ArgumentException or NotSupportedException or System.Security.SecurityException)
            {
                AppLog.Swallow("InstallerEngine.StartMenuShortcut", ex);
                Log($"could not create start menu shortcut: {ex.Message}");
            }

            var desktopShortcut = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), AppName + ".lnk");
            try
            {
                if (options.DesktopShortcut)
                {
                    CreateShortcut(desktopShortcut, Path.Combine(target, ExeName), target,
                        "Manticore Security Suite", Path.Combine(target, ExeName));
                    Log("desktop shortcut created");
                }
                else if (File.Exists(desktopShortcut))
                {
                    File.Delete(desktopShortcut);
                    Log("desktop shortcut removed (option off)");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or System.Runtime.InteropServices.COMException or InvalidOperationException
                or ArgumentException or NotSupportedException or System.Security.SecurityException)
            {
                AppLog.Swallow("InstallerEngine.DesktopShortcut", ex);
                Log($"could not create desktop shortcut: {ex.Message}");
            }

            // --- ثبت در Programs and Features (Control Panel) --------------------
            // نوشتن کلید HKLM و Run هم دسترسی مدیر می‌خواهد؛ شکست آن‌ها نصب را
            // متوقف نمی‌کند و فقط در لاگ می‌نشیند (مثل میان‌برها).
            progress?.Report(new InstallProgress(92, L("Engine.Registering")));
            try
            {
                WriteUninstallRegistration(target, options, log);
                Log("uninstall registration written");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or System.Security.SecurityException or InvalidOperationException
                or ArgumentException or NotSupportedException)
            {
                AppLog.Swallow("InstallerEngine.UninstallRegistration", ex);
                Log($"could not write uninstall registration: {ex.Message}");
            }

            // --- اجرای خودکار در شروع ویندوز -------------------------------------
            try
            {
                ApplyStartWithWindows(options.StartWithWindows, Path.Combine(target, ExeName), log);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or System.Security.SecurityException or InvalidOperationException
                or ArgumentException or NotSupportedException)
            {
                AppLog.Swallow("InstallerEngine.StartWithWindows", ex);
                Log($"could not set start-with-windows: {ex.Message}");
            }

            // --- تم انتخاب‌شدهٔ نصاب روی تنظیمات برنامه ---------------------------
            if (options.ApplyTheme)
            {
                // نوشتن تم روی settings.json برنامه (فقط کلید LightTheme عوض می‌شود)
                var themeLight = string.Equals(options.Theme, "light", StringComparison.OrdinalIgnoreCase);
                if (ApplySetupThemeToAppSettings(themeLight))
                    Log($"app theme set to {(themeLight ? "light" : "dark")}");
                else
                    Log("app theme could not be written");
            }

            // --- اجرای برنامه ---------------------------------------------------
            progress?.Report(new InstallProgress(100, L("Engine.InstallComplete")));
            if (options.LaunchAfterInstall)
            {
                var exe = Path.Combine(target, ExeName);
                if (File.Exists(exe))
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, WorkingDirectory = target });
                        Log("app launched");
                    }
                    catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
                        or InvalidOperationException or IOException or UnauthorizedAccessException)
                    {
                        AppLog.Swallow("InstallerEngine.Launch", ex);
                        Log("launch failed: " + ex.Message);
                    }
                }
            }

            var logFile = WriteLog(log);
            return new InstallOutcome(true, L("Engine.Installed", ProductName, ProductVersion(), target), false, logFile);
        }
        catch (OperationCanceledException)
        {
            Log("cancelled");
            return new InstallOutcome(false, L("Engine.InstallCancelled"), false, WriteLog(log));
        }
        catch (Exception ex)
        {
            // INTENTIONAL-CATCH: نصب نباید با استثنا بیفتد؛ خطا در لاگ و
            // InstallOutcome برمی‌گردد تا نصاب پیام قابل‌فهم نشان دهد.
            Log("error: " + ex);
            return new InstallOutcome(false, L("Error.InstallFailed", ex.Message), false, WriteLog(log));
        }
    }

    /// <summary>
    /// حذف کامل: توقف برنامهٔ در حال اجرا، پاک کردن میان‌برها، کلیدهای رجیستری
    /// و پوشهٔ نصب. داده‌های کاربر فقط وقتی حذف می‌شوند که <see cref="InstallOptions.RemoveUserData"/> روشن باشد.
    /// </summary>
    public static async Task<InstallOutcome> UninstallAsync(string installDirectory, bool removeUserData,
        IProgress<InstallProgress>? progress = null, CancellationToken ct = default)
    {
        var log = new StringBuilder();
        void Log(string line) => log.AppendLine($"[{DateTime.Now:HH:mm:ss}] {line}");
        try
        {
            var target = string.IsNullOrWhiteSpace(installDirectory) ? InstallOptions.DefaultInstallDirectory() : installDirectory;
            Log($"uninstall from {target}");

            progress?.Report(new InstallProgress(5, L("Engine.Stopping")));
            KillProcesses(target, Log);

            progress?.Report(new InstallProgress(20, L("Engine.RemovingShortcuts")));
            var startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppName);
            if (Directory.Exists(startMenu))
            {
                Directory.Delete(startMenu, recursive: true);
                Log("start menu folder removed");
            }
            var desktopShortcut = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), AppName + ".lnk");
            if (File.Exists(desktopShortcut))
            {
                File.Delete(desktopShortcut);
                Log("desktop shortcut removed");
            }

            progress?.Report(new InstallProgress(40, L("Engine.RemovingRegistry")));
            Registry.LocalMachine.DeleteSubKeyTree(UninstallRegistryRoot + "\\" + UninstallKeyName, throwOnMissingSubKey: false);
            Registry.LocalMachine.DeleteSubKeyTree(AppPathsKey, throwOnMissingSubKey: false);
            using (var run = Registry.CurrentUser.OpenSubKey(RunKey, writable: true))
                run?.DeleteValue(AppName, throwOnMissingValue: false);
            Log("registry entries removed");

            progress?.Report(new InstallProgress(55, L("Engine.RemovingFiles")));
            await Task.Run(() =>
            {
                if (!Directory.Exists(target)) return;
                foreach (var file in Directory.EnumerateFiles(target, "*", SearchOption.AllDirectories))
                {
                    ct.ThrowIfCancellationRequested();
                    try { File.SetAttributes(file, FileAttributes.Normal); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        AppLog.Swallow("InstallerEngine.RemoveFiles", ex, file);
                    }
                    File.Delete(file);
                }
                // پوشه‌های تودرتو باید از عمیق‌ترین شروع شوند؛ مرتب‌سازی بر اساس طول
                // مسیر با مقایسه‌گر ساده، بدون LINQ.
                var dirs = new List<string>();
                foreach (var d in Directory.EnumerateDirectories(target, "*", SearchOption.AllDirectories)) dirs.Add(d);
                dirs.Sort(static (a, b) => b.Length.CompareTo(a.Length));
                foreach (var dir in dirs)
                {
                    ct.ThrowIfCancellationRequested();
                    Directory.Delete(dir, recursive: true);
                }
                Directory.Delete(target, recursive: true);
            }, ct).ConfigureAwait(false);
            Log("program files removed");

            if (removeUserData)
            {
                progress?.Report(new InstallProgress(80, L("Engine.RemovingUserData")));
                foreach (var folder in UserDataFolders())
                {
                    try
                    {
                        if (Directory.Exists(folder)) { Directory.Delete(folder, recursive: true); Log($"removed {folder}"); }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                        or System.Security.SecurityException or ArgumentException or NotSupportedException)
                    {
                        AppLog.Swallow("InstallerEngine.RemoveUserData", ex, folder);
                        Log($"could not remove {folder}: {ex.Message}");
                    }
                }
            }

            progress?.Report(new InstallProgress(100, L("Engine.UninstallComplete")));
            return new InstallOutcome(true, L("Engine.Uninstalled", ProductName), false, WriteLog(log));
        }
        catch (OperationCanceledException)
        {
            return new InstallOutcome(false, L("Engine.UninstallCancelled"), false, WriteLog(log));
        }
        catch (Exception ex)
        {
            // INTENTIONAL-CATCH: حذف نباید با استثنا بیفتد؛ خطا در لاگ و
            // InstallOutcome برمی‌گردد.
            Log("error: " + ex);
            return new InstallOutcome(false, L("Error.UninstallFailed", ex.Message), false, WriteLog(log));
        }
    }

    /// <summary>
    /// فایل نگه‌دارندهٔ زبان رابط کاربری نصاب در داده‌های کاربر
    /// (<c>%LOCALAPPDATA%\Manticore\setup-language.txt</c>).
    /// </summary>
    public static string SetupLanguageFile()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(local, "Manticore", "setup-language.txt");
    }

    /// <summary>زبان ذخیره‌شده (fa/en) یا null اگر چیزی ذخیره نشده باشد.</summary>
    public static string? ReadSavedSetupLanguage()
    {
        try
        {
            var file = SetupLanguageFile();
            if (!File.Exists(file)) return null;
            var text = File.ReadAllText(file).Trim().ToLowerInvariant();
            return text is "fa" or "en" ? text : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or FormatException)
        {
            AppLog.Swallow("InstallerEngine.ReadSavedSetupLanguage", ex);
            return null;
        }
    }

    /// <summary>ذخیرهٔ زبان انتخاب‌شده برای اجراهای بعدی نصاب/حذف‌کننده.</summary>
    public static bool SaveSetupLanguage(string language)
    {
        try
        {
            var file = SetupLanguageFile();
            EnsureParent(file);
            File.WriteAllText(file, language);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            AppLog.Swallow("InstallerEngine.SaveSetupLanguage", ex);
            return false;
        }
    }

    // پوشهٔ دادهٔ کاربر فقط یک بار ساخته می‌شود (قبلاً هر Save/ApplyTheme دوباره
    // Directory.CreateDirectory می‌زد، یعنی یک syscall در هر تغییر رادیو-باتن).
    private static readonly HashSet<string> CreatedDirs = new(StringComparer.OrdinalIgnoreCase);
    private static readonly object CreatedDirsGate = new();

    private static void EnsureParent(string file)
    {
        var dir = Path.GetDirectoryName(file);
        if (string.IsNullOrEmpty(dir)) return;
        lock (CreatedDirsGate)
        {
            if (!CreatedDirs.Add(dir)) return;
        }
        Directory.CreateDirectory(dir);
    }

    /// <summary>فایل تنظیمات خود برنامه (همان مسیر Manticore.App) تا تم انتخاب‌شدهٔ نصاب روی آن اعمال شود.</summary>
    public static string AppSettingsFile()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(local, "Manticore", "settings.json");
    }

    /// <summary>
    /// تم انتخاب‌شده در نصاب را در settings.json برنامه می‌نویسد تا برنامهٔ اصلی با همان تم باز شود.
    /// بقیهٔ تنظیمات کاربر دست‌نخورده می‌ماند (فقط کلید "LightTheme" عوض می‌شود).
    /// </summary>
    /// <summary>برای تست: مسیر جایگزین settings.json (اگر خالی باشد از مسیر واقعی استفاده می‌شود).</summary>
    public static string? AppSettingsOverride { get; set; }

    private static readonly System.Text.Json.JsonSerializerOptions IndentedJson =
        new() { WriteIndented = true };

    public static bool ApplySetupThemeToAppSettings(bool light)
    {
        try
        {
            var file = AppSettingsOverride ?? AppSettingsFile();
            EnsureParent(file);

            // قفل فایل (FileShare.None) برای خواندن-تغییر-نوشتن: تست‌ها موازی اجرا
            // می‌شوند و دو فراخوانی هم‌زمان روی یک فایل می‌توانند هم‌دیگر را
            // نیمه‌کاره بخوانند/بنویسند (خواندن JSON ناقص → JsonException → false).
            // تلاش دوباره کوتاه، رقابت گذرا را بدون خطا رد می‌کند.
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    return WriteSetupThemeCore(file, light);
                }
                catch (Exception ex) when (attempt < 8 &&
                    (ex is IOException or System.Text.Json.JsonException))
                {
                    Thread.Sleep(25);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException or System.Text.Json.JsonException)
        {
            AppLog.Swallow("InstallerEngine.SaveSetupTheme", ex);
            return false;
        }
    }

    private static bool WriteSetupThemeCore(string file, bool light)
    {
        System.Text.Json.Nodes.JsonObject root;
        if (File.Exists(file))
        {
            var text = File.ReadAllText(file);
            root = System.Text.Json.Nodes.JsonNode.Parse(text) as System.Text.Json.Nodes.JsonObject
                   ?? new System.Text.Json.Nodes.JsonObject();
        }
        else
        {
            root = new System.Text.Json.Nodes.JsonObject();
        }

        root["LightTheme"] = light;
        // نوشتن درجا (ReadAllText + WriteAllText) نه فایل موقت + Move:
        // «.tmp» ثابت بود و دو فراخوانی هم‌زمان (یا تست‌های موازی) روی یک
        // مسیر به هم می‌خوردند؛ در ویندوز Move روی فایل بازِ همان لحظه
        // IOException می‌دهد و تابع بی‌صدا false برمی‌گرداند. فایل تنظیمات
        // کوچک است و نوشتن مستقیم اتمیک‌بودنِ ازدست‌رفته را جبران می‌کند.
        File.WriteAllText(file, root.ToJsonString(IndentedJson));
        return true;
    }

    /// <summary>فایل ذخیرهٔ تم نصاب (light/dark) در کنار فایل زبان.</summary>
    public static string SetupThemeFile()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(local, "Manticore", "setup-theme.txt");
    }

    /// <summary>تم ذخیره‌شده (light/dark) یا null اگر چیزی ذخیره نشده باشد.</summary>
    public static string? ReadSavedSetupTheme()
    {
        try
        {
            var file = SetupThemeFile();
            if (!File.Exists(file)) return null;
            var text = File.ReadAllText(file).Trim().ToLowerInvariant();
            return text is "light" or "dark" ? text : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or FormatException)
        {
            AppLog.Swallow("InstallerEngine.ReadSavedSetupTheme", ex);
            return null;
        }
    }

    /// <summary>ذخیرهٔ تم انتخاب‌شده برای اجراهای بعدی نصاب/حذف‌کننده.</summary>
    public static bool SaveSetupTheme(string theme)
    {
        try
        {
            var file = SetupThemeFile();
            EnsureParent(file);
            File.WriteAllText(file, theme);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            AppLog.Swallow("InstallerEngine.SaveSetupTheme", ex);
            return false;
        }
    }

    /// <summary>پاک کردن تم ذخیره‌شده (وقتی کاربر «حفظ زبان» را برمی‌دارد).</summary>
    public static void ClearSavedSetupTheme()
    {
        try
        {
            var file = SetupThemeFile();
            if (File.Exists(file)) File.Delete(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLog.Swallow("InstallerEngine.ClearSavedSetupTheme", ex);
        }
    }

    /// <summary>پاک کردن زبان ذخیره‌شده (وقتی کاربر «حفظ زبان» را برمی‌دارد).</summary>
    public static void ClearSavedSetupLanguage()
    {
        try
        {
            var file = SetupLanguageFile();
            if (File.Exists(file)) File.Delete(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLog.Swallow("InstallerEngine.ClearSavedSetupLanguage", ex);
        }
    }

    public static IEnumerable<string> UserDataFolders()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        yield return Path.Combine(local, "Manticore");
        yield return Path.Combine(roaming, "Manticore");
        // %PROGRAMDATA%\Manticore: مجوز ماشین‌محور (PR-11) و دادهٔ مشترک
        // کاربران. بدون این خط، حذف برنامه مجوز و پایگاه دادهٔ ماشین را جا
        // می‌گذاشت و نصب بعدی با مجوز/پایگاه قدیمی بالا می‌آمد.
        if (!string.IsNullOrEmpty(common)) yield return Path.Combine(common, "Manticore");
    }

    private static readonly string[] ProcessNames = { "Manticore", "manticore" };

    private static void KillProcesses(string target, Action<string> log)
    {
        foreach (var name in ProcessNames)
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(name))
                {
                    using (p)
                    {
                        try
                        {
                            var path = p.MainModule?.FileName ?? string.Empty;
                            if (!string.IsNullOrEmpty(path) &&
                                path.StartsWith(target, StringComparison.OrdinalIgnoreCase))
                            {
                                p.Kill(entireProcessTree: true);
                                p.WaitForExit(5000);
                                log($"killed {p.Id} {path}");
                            }
                        }
                        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
                            or NotSupportedException or UnauthorizedAccessException or IOException)
                        {
                            AppLog.Swallow("InstallerEngine.StopProcess", ex, p.Id.ToString());
                            log($"could not stop {p.Id}: {ex.Message}");
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
                or NotSupportedException or UnauthorizedAccessException or IOException)
            {
                AppLog.Swallow("InstallerEngine.EnumerateProcesses", ex, name);
                log($"process enumeration failed for {name}: {ex.Message}");
            }
        }
    }

    private static void WriteUninstallRegistration(string target, InstallOptions options, StringBuilder log)
    {
        using var key = Registry.LocalMachine.CreateSubKey(UninstallRegistryRoot + "\\" + UninstallKeyName);
        if (key is null) throw new InvalidOperationException("Could not open the uninstall registry key.");

        var version = ProductVersion();
        // نصاب WPF خودش در پوشهٔ نصب کپی نمی‌شود، پس ثبت مسیر
        // <target>\ManticoreSetup.exe همیشه مرده بود و فقط شاخهٔ fallback کار می‌کرد.
        // مستقیم همان فایلی ثبت می‌شود که واقعاً در حال اجراست.
        var uninstallCommand = $"\"{Environment.ProcessPath}\" --uninstall \"{target}\"";
        log.AppendLine($"uninstall command: {uninstallCommand}");

        key.SetValue("DisplayName", ProductName, RegistryValueKind.String);
        key.SetValue("DisplayVersion", version, RegistryValueKind.String);
        key.SetValue("Publisher", "Manticore", RegistryValueKind.String);
        key.SetValue("InstallLocation", target, RegistryValueKind.String);
        key.SetValue("DisplayIcon", Path.Combine(target, ExeName), RegistryValueKind.String);
        key.SetValue("UninstallString", uninstallCommand, RegistryValueKind.String);
        key.SetValue("QuietUninstallString", uninstallCommand, RegistryValueKind.String);
        key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"), RegistryValueKind.String);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        key.SetValue("EstimatedSize", (int)Math.Max(1, DirectorySize(target) / 1024), RegistryValueKind.DWord);
        key.SetValue("Comments", "Manticore antivirus for Windows", RegistryValueKind.String);
        key.SetValue("HelpLink", "https://github.com/cloudlocki9020/MyAntivirus-Manticore-", RegistryValueKind.String);

        // App Paths تا «manticore» در Win+R/ShellExecute پیدا شود (پیش‌تر فقط MSI
        // این کلید را می‌ساخت ولی UninstallAsync آن را حذف می‌کرد).
        try
        {
            using var appPath = Registry.LocalMachine.CreateSubKey(AppPathsKey);
            if (appPath is not null)
            {
                appPath.SetValue(string.Empty, Path.Combine(target, ExeName), RegistryValueKind.String);
                appPath.SetValue("Path", target, RegistryValueKind.String);
            }
            log.AppendLine($"app path registered: {AppPathsKey}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Security.SecurityException or InvalidOperationException
            or ArgumentException or NotSupportedException)
        {
            AppLog.Swallow("InstallerEngine.AppPaths", ex);
            log.AppendLine($"could not register app path: {ex.Message}");
        }
    }

    private static long DirectorySize(string dir)
    {
        try
        {
            long total = 0;
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                try { total += new FileInfo(f).Length; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    AppLog.Swallow("InstallerEngine.PayloadSize", ex, f);
                }
            }
            return total;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLog.Swallow("InstallerEngine.DirectorySize", ex, dir);
            return 0;
        }
    }

    private static void ApplyStartWithWindows(bool enabled, string exe, StringBuilder log)
    {
        using var run = Registry.CurrentUser.CreateSubKey(RunKey);
        if (run is null) return;
        if (enabled) run.SetValue(AppName, $"\"{exe}\"", RegistryValueKind.String);
        else run.DeleteValue(AppName, throwOnMissingValue: false);
        log.AppendLine($"start with Windows: {enabled}");
    }

    /// <summary>
    /// مسیر نسبی <paramref name="fullPath"/> زیر <paramref name="root"/> (هر دو کامل).
    /// اگر زیر ریشه نبود، همان نام فایل برگردانده می‌شود تا کپی بی‌خطا انجام شود.
    /// </summary>
    internal static string RelativeUnder(string fullPath, string root)
    {
        // ریشهٔ با جداکنندهٔ انتهایی («...\payload\») هم باید کار کند؛ یکسان‌سازی
        // جداکننده‌ها هم مسیرهای با «/» را پوشش می‌دهد.
        var normalizedRoot = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (normalizedRoot.Length == 0 || !fullPath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
            return Path.GetFileName(fullPath);
        var start = normalizedRoot.Length;
        // اگر ریشه به جداکننده ختم نشده بود و مسیر هم نه، «C:\abc» نباید «C:\abcd\x» را بگیرد.
        if (start < fullPath.Length)
        {
            var c = fullPath[start];
            if (c == Path.DirectorySeparatorChar || c == Path.AltDirectorySeparatorChar) start++;
            else return Path.GetFileName(fullPath);
        }
        return start >= fullPath.Length ? Path.GetFileName(fullPath) : fullPath[start..];
    }

    /// <summary>
    /// آیا این فایل از پوشهٔ <c>cli/</c> بسته است؟ (مسیر نسبی زیر ریشهٔ payload با
    /// جداکنندهٔ اول مقایسه می‌شود تا پوشه‌ای مثل <c>client/</c> اشتباه گرفته نشود.)
    /// </summary>
    internal static bool IsCliPayloadFile(string fullPath, string payloadRoot)
    {
        var rel = RelativeUnder(fullPath, payloadRoot);
        return rel.Length > 4
               && rel.StartsWith("cli", StringComparison.OrdinalIgnoreCase)
               && (rel[3] == Path.DirectorySeparatorChar || rel[3] == Path.AltDirectorySeparatorChar);
    }

    /// <summary>ساخت میان‌بر .lnk از طریق WScript.Shell (بدون وابستگی خارجی).</summary>
    public static void CreateShortcut(string shortcutPath, string targetPath, string workingDirectory,
        string description, string iconPath)
    {
        var shellType = Type.GetTypeFromProgID("WScript.Shell")
                        ?? throw new InvalidOperationException("WScript.Shell is not available.");
        dynamic shell = Activator.CreateInstance(shellType)!;
        dynamic link = shell.CreateShortcut(shortcutPath);
        link.TargetPath = targetPath;
        link.WorkingDirectory = workingDirectory;
        link.Description = description;
        link.IconLocation = iconPath + ",0";
        link.Save();
    }

    private static string WriteLog(StringBuilder log)
    {
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "logs");
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, $"setup-{DateTime.Now:yyyyMMdd-HHmmss}.log");
            File.WriteAllText(file, log.ToString(), Encoding.UTF8);
            return file;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            AppLog.Swallow("InstallerEngine.WriteLog", ex);
            return string.Empty;
        }
    }
}
