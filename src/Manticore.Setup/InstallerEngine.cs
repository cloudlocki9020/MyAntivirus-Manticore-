using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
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
    public const string ProductKey = "Manticore Security Suite";
    public const string UninstallKeyName = "Manticore";
    private const string UninstallRegistryRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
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

    /// <summary>خواندن نسخهٔ محصول از فایل اجرایی بسته (در صورت نبود، نسخهٔ خود نصاب).</summary>
    public static string ProductVersion()
    {
        try
        {
            var exe = Path.Combine(PayloadDirectory, ExeName);
            if (File.Exists(exe))
            {
                var v = FileVersionInfo.GetVersionInfo(exe);
                if (v.ProductVersion is { Length: > 0 } pv)
                {
                    var parts = pv.Split('.');
                    return parts.Length >= 3 ? string.Join('.', parts.Take(3)) : pv;
                }
            }
        }
        catch (Exception)
        {
            // خواندن نسخه از فایل نباید نصب را متوقف کند.
        }
        return typeof(InstallerEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
    }

    /// <summary>آیا نسخه‌ای از Manticore هم‌اکنون نصب است؟ مسیر نصب را برمی‌گرداند.</summary>
    public static string? InstalledDirectory()
    {
        using var key = Registry.LocalMachine.OpenSubKey(UninstallRegistryRoot + "\\" + UninstallKeyName);
        if (key?.GetValue("InstallLocation") is string dir && Directory.Exists(dir)) return dir;
        return null;
    }

    public static bool IsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception)
        {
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
    public static IReadOnlyList<string> PayloadFiles()
    {
        var root = PayloadDirectory;
        if (!File.Exists(Path.Combine(root, ExeName)))
            throw new FileNotFoundException(
                $"Installation payload not found in '{root}'. The setup package must contain the app files next to ManticoreSetup.exe.",
                Path.Combine(root, ExeName));
        return Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).ToList();
    }

    public static long PayloadBytes()
    {
        try { return PayloadFiles().Sum(f => new FileInfo(f).Length); }
        catch (Exception) { return 0; }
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
            Log($"payload {PayloadDirectory} ({files.Count} files)");
            Directory.CreateDirectory(target);
            Log($"target {target}");

            // --- کپی فایل‌ها ---------------------------------------------------
            var total = files.Count;
            int done = 0;
            await Task.Run(() =>
            {
                foreach (var source in files)
                {
                    ct.ThrowIfCancellationRequested();
                    var rel = Path.GetRelativePath(PayloadDirectory, source);
                    var dest = Path.Combine(target, rel);
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    File.Copy(source, dest, overwrite: true);
                    done++;
                    if (done % 25 == 0 || done == total)
                    {
                        var pct = 5 + (int)(80.0 * done / Math.Max(1, total));
                        progress?.Report(new InstallProgress(pct, L("Engine.Copying", done, total)));
                    }
                }
            }, ct).ConfigureAwait(false);
            Log($"copied {done} files");

            // --- میان‌برهای Start Menu / Desktop ---------------------------------
            progress?.Report(new InstallProgress(88, L("Engine.Shortcuts")));
            var startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppName);
            Directory.CreateDirectory(startMenu);
            var startShortcut = Path.Combine(startMenu, AppName + ".lnk");
            CreateShortcut(startShortcut, Path.Combine(target, ExeName), target,
                "Manticore Security Suite", Path.Combine(target, ExeName));
            Log($"start menu shortcut {startShortcut}");

            var desktopShortcut = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), AppName + ".lnk");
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

            // --- ثبت در Programs and Features (Control Panel) --------------------
            progress?.Report(new InstallProgress(92, L("Engine.Registering")));
            WriteUninstallRegistration(target, options, log);
            Log("uninstall registration written");

            // --- اجرای خودکار در شروع ویندوز -------------------------------------
            ApplyStartWithWindows(options.StartWithWindows, Path.Combine(target, ExeName), log);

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
                    catch (Exception ex)
                    {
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
            Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Manticore.exe", throwOnMissingSubKey: false);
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
                    try { File.SetAttributes(file, FileAttributes.Normal); } catch (Exception innerEx) { AppLog.Swallow("InstallerEngine", innerEx); }
                    File.Delete(file);
                }
                foreach (var dir in Directory.EnumerateDirectories(target, "*", SearchOption.AllDirectories)
                             .OrderByDescending(d => d.Length))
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
                    catch (Exception ex) { Log($"could not remove {folder}: {ex.Message}"); }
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
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>ذخیرهٔ زبان انتخاب‌شده برای اجراهای بعدی نصاب/حذف‌کننده.</summary>
    public static bool SaveSetupLanguage(string language)
    {
        try
        {
            var file = SetupLanguageFile();
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, language);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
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

    public static bool ApplySetupThemeToAppSettings(bool light)
    {
        try
        {
            var file = AppSettingsOverride ?? AppSettingsFile();
            var dir = Path.GetDirectoryName(file);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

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
            var temp = file + ".tmp";
            File.WriteAllText(temp, root.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
            File.Move(temp, file, overwrite: true);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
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
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>ذخیرهٔ تم انتخاب‌شده برای اجراهای بعدی نصاب/حذف‌کننده.</summary>
    public static bool SaveSetupTheme(string theme)
    {
        try
        {
            var file = SetupThemeFile();
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, theme);
            return true;
        }
        catch (Exception)
        {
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
        catch (Exception ex) { AppLog.Swallow("InstallerEngine", ex); }
    }

    /// <summary>پاک کردن زبان ذخیره‌شده (وقتی کاربر «حفظ زبان» را برمی‌دارد).</summary>
    public static void ClearSavedSetupLanguage()
    {
        try
        {
            var file = SetupLanguageFile();
            if (File.Exists(file)) File.Delete(file);
        }
        catch (Exception ex) { AppLog.Swallow("InstallerEngine", ex); }
    }

    public static IEnumerable<string> UserDataFolders()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        yield return Path.Combine(local, "Manticore");
        yield return Path.Combine(roaming, "Manticore");
    }

    private static void KillProcesses(string target, Action<string> log)
    {
        foreach (var name in new[] { "Manticore", "manticore" })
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
                        catch (Exception ex) { log($"could not stop {p.Id}: {ex.Message}"); }
                    }
                }
            }
            catch (Exception ex) { log($"process enumeration failed for {name}: {ex.Message}"); }
        }
    }

    private static void WriteUninstallRegistration(string target, InstallOptions options, StringBuilder log)
    {
        using var key = Registry.LocalMachine.CreateSubKey(UninstallRegistryRoot + "\\" + UninstallKeyName);
        if (key is null) throw new InvalidOperationException("Could not open the uninstall registry key.");

        var version = ProductVersion();
        var uninstaller = Path.Combine(target, "ManticoreSetup.exe");
        // اگر نسخه‌ای از نصابِ خودِ برنامه کپی شده باشد، از همان برای حذف استفاده می‌شود؛
        // در غیر این صورت msiexec/نصب‌کنندهٔ کنونی جایگزین است.
        var uninstallCommand = File.Exists(uninstaller)
            ? $"\"{uninstaller}\" --uninstall \"{target}\"{(options.RemoveUserData ? " --remove-data" : "")}"
            : $"\"{Environment.ProcessPath}\" --uninstall \"{target}\"";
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
    }

    private static long DirectorySize(string dir)
    {
        try { return Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length); }
        catch (Exception) { return 0; }
    }

    private static void ApplyStartWithWindows(bool enabled, string exe, StringBuilder log)
    {
        using var run = Registry.CurrentUser.CreateSubKey(RunKey);
        if (run is null) return;
        if (enabled) run.SetValue(AppName, $"\"{exe}\"", RegistryValueKind.String);
        else run.DeleteValue(AppName, throwOnMissingValue: false);
        log.AppendLine($"start with Windows: {enabled}");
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
        catch (Exception)
        {
            return string.Empty;
        }
    }
}
