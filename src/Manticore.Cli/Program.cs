using Manticore.Core;
using Manticore.Core.Engines;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.Settings;
using Manticore.Core.ThreatManagement;
using Manticore.Firewall;
using Manticore.Realtime;
using Manticore.Update;
using Manticore.Core.Detection;
using Manticore.Core.Signatures;

namespace Manticore.Cli;

internal static class Program
{
    /// <summary>گزینه‌های مشترک JSON گزارش (قبلاً در هر نوشتن تازه ساخته می‌شد).</summary>
    private static readonly System.Text.Json.JsonSerializerOptions ReportJsonOptions =
        new() { WriteIndented = true };

    private static readonly System.Text.Json.JsonSerializerOptions ManifestReadOptions =
        new() { PropertyNameCaseInsensitive = true };

    private static readonly System.Text.Json.JsonSerializerOptions ManifestJsonOptions =
        new()
        {
            PropertyNameCaseInsensitive = true,
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };
    private static async Task<int> Main(string[] args)
    {
        try { Console.OutputEncoding = System.Text.Encoding.UTF8; }
        catch (Exception ex) when (ex is IOException or PlatformNotSupportedException or UnauthorizedAccessException) { }
        // خروجی ماشین‌خوان (feed-ids) نباید آرم/بنر داشته باشد تا در اسکریپت‌ها parse شود.
        if (!string.Equals(args[0], "feed-ids", StringComparison.OrdinalIgnoreCase)) Banner();
        if (args.Length == 0) { Help(); return 0; }
        try
        {
            switch (args[0].ToLowerInvariant())
            {
                case "scan": return CmdScan(args[1..]);
                case "monitor": return await CmdMonitorAsync();
                case "protection": return CmdProtection(args[1..]);
                case "usb": return CmdUsbScan(args[1..]);
                case "quarantine": return CmdQuarantine(args[1..]);
                case "update": return await CmdUpdateAsync(args[1..]);
                case "feed-ids": return CmdFeedIds(args[1..]);
                case "sign-manifest": return CmdSignManifest(args[1..]);
                case "sign-release": return CmdSignRelease(args[1..]);
                case "compact-db": return CmdCompactDb(args[1..]);
                case "check-manifest": return CmdCheckManifest(args[1..]);
                case "firewall": return CmdFirewall(args[1..]);
                case "threat": return CmdThreat(args[1..]);
                case "schedule": return CmdSchedule(args[1..]);
                case "selftest": return CmdSelfTest(args[1..]);
                case "version": return 0;
                case "diagnose-startup": return DiagnoseStartupCommand.Run(args[1..]);
                case "netdoctor": return NetDoctorCommand.Run(args[1..]);
                // `layers` نام قدیمی است؛ همان probe با همان خروجی و کد خروج
                // (فقط بدون کد ۳، تا اسکریپت‌های قدیمی نشکنند).
                case "layers": return ProbeCommand.Run(args[1..], legacyName: true);
                case "probe": return ProbeCommand.Run(args[1..]);
                case "cloud-report": return await CmdCloudReportAsync(args[1..]);
                case "license": return CmdLicense(args[1..]);
                case "license-device": return CmdLicenseDevice(args[1..]);
            case "features": return CmdFeatures(args);
                case "license-keygen": return CmdLicenseKeygen(args[1..]);
                case "license-issue": return CmdLicenseIssue(args[1..]);
                case "seat": return CmdSeat(args[1..]);
                case "central": return CmdCentral(args[1..]);
                case "sso": return CmdSso(args[1..]);
                case "app-update": return await CmdAppUpdateAsync(args[1..]);
                default: Help(); return 1;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or ArgumentException or NotSupportedException or System.Security.SecurityException
            or System.Text.Json.JsonException or InvalidDataException or System.ComponentModel.Win32Exception
            or TimeoutException)
        {
            // خطای موردانتظار (فایل/دسترسی/ورودی) با پیام روشن به کاربر؛ ریزخطا در لاگ.
            Manticore.Core.Diagnostics.AppLog.Swallow("cli.main", ex);
            Console.Error.WriteLine($"[error] {ex.Message}");
            return 1;
        }
    }

    /// <summary>نسخهٔ محصول از اسمبلی (AssemblyVersion) — به‌جای رشتهٔ دستی که جا می‌ماند.</summary>
    private static string ProductVersion
    {
        get
        {
            var v = typeof(Program).Assembly.GetName().Version;
            return v is null ? "0.0.0" : $"{v.Major}.{v.Minor}.{v.Build}";
        }
    }

    private static void Banner()
    {
        Console.WriteLine("┌──────────────────────────────────────────────┐");
        Console.WriteLine($"│  Manticore Security Suite  ·  engine {ProductVersion,-8} │");
        Console.WriteLine("└──────────────────────────────────────────────┘");
    }

    private static void Help()
    {
        Console.WriteLine("usage:");
        Console.WriteLine("  manticore scan <path> [--quick|--full] [--quarantine] [--engines] [--report <file.json>]");
        Console.WriteLine("  manticore schedule on <path> [--interval <hours>] [--full] | off");
        Console.WriteLine("  manticore monitor");
        Console.WriteLine("  manticore quarantine list | restore <id> | restore-all | restore-folder <folder> | delete <id>");
        Console.WriteLine("  manticore update [auto|<source-folder-or-url>] [--feeds-only] [--merge-feeds] [--no-feeds] [--feed <id>]...");
        Console.WriteLine("  manticore feed-ids [--public|--keyed|--keyed-ready]");
        Console.WriteLine("  manticore sign-manifest <private-key.pem> <key-id> [data-dir]");
        Console.WriteLine("  manticore sign-release <private-key.pem> <key-id> <version> <url> <package.zip> [--notes <text>] [--min-version <v>] [--out release.json]");
        Console.WriteLine("  manticore license-device [--fingerprint]");
        Console.WriteLine("  manticore compact-db [data-dir] [--intel]");
        Console.WriteLine("  manticore check-manifest [data-dir]");
        Console.WriteLine("  manticore selftest [data-dir]");
        Console.WriteLine("  manticore probe [all|amsi|etw|wfp|minifilter|rawsocket|windivert|tls|firewall] [--json]   (alias: layers)");
        Console.WriteLine("  manticore firewall status | on | off | secure | block <exe> | unblock <exe>");
        Console.WriteLine("  manticore threat posture | harden");
        Console.WriteLine("  manticore selftest");
        Console.WriteLine("  manticore diagnose-startup [startup-log-path]");
        Console.WriteLine("  manticore netdoctor check | fix | run");
        Console.WriteLine("  manticore cloud-report <sha256> <false_positive|false_negative|suspicious> [threat-name] [--note <text>]");
        Console.WriteLine("  manticore license [status|<license.json>]");
        Console.WriteLine("  manticore license-keygen <private.pem>");
        Console.WriteLine("  manticore license-issue <private.pem> <holder> [--tier pro|enterprise|community] [--email <e>] [--days <n>] [--seats <n>] [--features a,b] [--out <license.json>]");
        Console.WriteLine("  manticore seat reserve|status|release|list [--dir <seats-dir>] [--license <license.json>]");
        Console.WriteLine("  manticore central status | apply | report | aggregate <dir> [--out <file.json>] [--data-dir <dir>] [--license <license.json>]");
        Console.WriteLine("  manticore sso metadata <entity-id> <acs-url> | request <idp-url> <acs-url> <sp-entity-id> | verify <assertion.xml> <idp-cert.b64>");
        Console.WriteLine("  manticore app-update [check|download] [source]");
    }

    /// <summary>
    /// انتخاب پوشهٔ داده از میان مسیرهای شناخته‌شده: تازه‌ترین signatures.json
    /// برنده است. قبلاً چهار پیمایش LINQ (Where/Select/Select/OrderByDescending)
    /// و دو بافر میانی می‌ساخت؛ اکنون یک حلقه روی همان چهار نامزد.
    /// </summary>
    internal static string FindDataDir(string? baseDir = null)
    {
        baseDir ??= AppContext.BaseDirectory;
        var local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
        // «data» نسبی حذف شد: پوشهٔ کاری جاری برای کاربر عادی قابل‌نوشتن است و
        // پیش‌تر می‌توانست با یک signatures.json دست‌ساز (فقط بر اساس زمان
        // ویرایش فایل) پایگاه سالم نصب را کنار بزند. اکنون نامزدها فقط پوشهٔ
        // دادهٔ کاربر و پوشه‌های کنار باینری هستند.
        var candidates = new[]
        {
            local,
            Path.Combine(baseDir, "data"),
            Path.Combine(Path.GetFullPath(Path.Combine(baseDir, "..")), "data"),
        };
        string? bestDir = null;
        var bestStamp = DateTime.MinValue;
        foreach (var dir in candidates)
        {
            if (!Directory.Exists(dir)) continue;
            var db = ResolveDatabaseFile(dir);
            var stamp = db is not null ? File.GetLastWriteTimeUtc(db) : DateTime.MinValue;
            // نامزدهای هم‌زمان (هر دو بی‌فایل): اولی که وجود دارد می‌ماند، چون
            // OrderByDescending در LINQ پایدار است و ترتیب ورودی را حفظ می‌کند.
            if (bestDir is null || stamp > bestStamp)
            {
                bestDir = dir;
                bestStamp = stamp;
            }
        }
        return bestDir ?? Path.Combine(baseDir, "data");
    }

    /// <summary>
    /// مسیر پایگاه امضا در یک پوشهٔ داده: <c>signatures.mcd</c> (فشرده) اگر
    /// باشد، وگرنه <c>signatures.json</c>.
    /// </summary>
    internal static string? ResolveDatabaseFile(string dir)
    {
        var compact = Path.Combine(dir, "signatures.mcd");
        if (File.Exists(compact)) return compact;
        var json = Path.Combine(dir, "signatures.json");
        return File.Exists(json) ? json : null;
    }

    private static bool IsWritable(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, ".write-test-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(probe, "x");
            File.Delete(probe);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private static (ManticoreEngine, QuarantineManager) CreateEngine()
    {
        var engine = ManticoreEngine.LoadDefault(FindDataDir());
        // مسیرهای مستثنی‌شده‌ی کاربر در CLI هم اعمال می‌شوند تا اسکن خط فرمان با
        // تنظیمات برنامه‌ی گرافیکی یکسان رفتار کند (همان فایل settings.json).
        try
        {
            var localSettings = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Manticore", "settings.json");
            if (File.Exists(localSettings))
            {
                // استثناهای کاربر اضافه می‌شوند، نه جایگزین: استثنای پوشهٔ دادهٔ خودِ
                // موتور (که LoadDefault گذاشته) نباید با خواندن تنظیمات پاک شود.
                var userExclusions = SettingsStore.Load(localSettings).Exclusions;
                var merged = new List<string>(engine.Exclusions.Count + userExclusions.Count);
                for (var i = 0; i < engine.Exclusions.Count; i++) merged.Add(engine.Exclusions[i]);
                for (var i = 0; i < userExclusions.Count; i++)
                    if (!merged.Contains(userExclusions[i], StringComparer.OrdinalIgnoreCase))
                        merged.Add(userExclusions[i]);
                engine.Exclusions = merged;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            // تنظیمات ناخوانا نباید اجرای CLI را متوقف کند.
        }
        var quarantine = new QuarantineManager();
        Console.WriteLine($"[i] signatures loaded: {engine.SignatureCount} (db v{engine.Database.Version})");
        return (engine, quarantine);
    }

    private static int CmdScan(string[] args)
    {
        if (args.Length == 0) { Console.Error.WriteLine("usage: manticore scan <path> [--quick|--full] [--quarantine] [--engines]"); return 1; }
        var path = args[0];
        // یک عبور روی آرگومان‌ها به‌جای پنج پیمایش جدا (Contains ×۳ + IndexOf + …).
        var mode = ScanMode.Custom;
        var act = ThreatAction.LogOnly;
        var useEngines = false;
        string? reportPath = null;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--full": mode = ScanMode.Full; break;
                case "--quick": if (mode != ScanMode.Full) mode = ScanMode.Quick; break;
                case "--quarantine": act = ThreatAction.Quarantine; break;
                case "--engines": useEngines = true; break;
                // گزارش ماشین‌خوان اسکن برای اتوماسیون: --report <file.json>
                // اگر مقدار نداشت یا آرگومان بعدی خودش یک سوییچ بود، پیام استفاده
                // چاپ می‌شود؛ قبلاً خودِ «--report» به‌عنوان نام فایل نوشته می‌شد.
                case "--report":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(
                            "usage: manticore scan <path> [--report <file.json>]  (missing report file path after --report)");
                        return 1;
                    }
                    reportPath = args[i + 1];
                    i++;
                    break;
            }
        }

        if (!File.Exists(path) && !Directory.Exists(path))
        {
            Console.Error.WriteLine($"[error] path not found: {path}");
            return 1;
        }

        var (engine, quarantine) = CreateEngine();
        Console.WriteLine($"[i] scanning {path} (mode: {mode}, action: {act}) …");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); Console.WriteLine("\n[!] cancelling…"); };
        engine.Progress += (s, t) => Console.Write($"\r[scan] {s}/{t} files   ");

        var report = engine.ScanAsync(path, mode, act, quarantine, cts.Token).GetAwaiter().GetResult();
        Console.WriteLine();

        foreach (var t in report.Threats)
        {
            var color = t.Severity is ThreatSeverity.Critical or ThreatSeverity.High
                ? ConsoleColor.Red : ConsoleColor.Yellow;
            Console.ForegroundColor = color;
            Console.WriteLine($"[!] {t.Severity,-8} {t.ThreatName,-40} {t.FilePath}");
            Console.ResetColor();
            Console.WriteLine($"         {t.Details}");
        }
        for (int i = 0; i < report.Errors.Count && i < 5; i++) Console.WriteLine($"[skip] {report.Errors[i]}");

        var seconds = ((report.FinishedAt ?? DateTime.UtcNow) - report.StartedAt).TotalSeconds;
        if (report.ThreatsFound > 0)
        {
            Console.WriteLine("\nfamily breakdown:");
            foreach (var family in report.Families())
            {
                var imphashNote = family.Imphashes.Count > 0 ? $"  imphash: {string.Join(", ", family.Imphashes)}" : string.Empty;
                Console.WriteLine($"  {family.Family,-40} x{family.Count,-3} max:{family.MaxSeverity}{imphashNote}");
            }
        }
        Console.WriteLine(report.ThreatsFound > 0
            ? $"\nresult: {report.ThreatsFound} THREAT(S) FOUND — {report.FilesScanned} files scanned in {seconds:F1}s"
            : $"result: no threats found — {report.FilesScanned} files scanned, {report.FilesSkipped} skipped in {seconds:F1}s");

        if (reportPath is not null)
        {
            try
            {
                WriteScanReport(reportPath, report);
                Console.WriteLine($"[i] report written: {reportPath}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or NotSupportedException or ArgumentException or System.Security.SecurityException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("cli.report", ex);
                Console.Error.WriteLine($"[warn] could not write report: {ex.Message}");
            }
        }

        if (useEngines) RunEngineConsensus(engine, path, act, quarantine, cts.Token);
        return report.ThreatsFound > 0 ? 2 : 0;
    }

    /// <summary>ثبت/حذف اسکن زمان‌بندی‌شده در Task Scheduler ویندوز.</summary>
    private static int CmdSchedule(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: manticore schedule on <path> [--interval <hours>] [--full] | off");
            return 1;
        }
        var enable = string.Equals(args[0], "on", StringComparison.OrdinalIgnoreCase);
        if (!enable && !string.Equals(args[0], "off", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("usage: manticore schedule on <path> [--interval <hours>] [--full] | off");
            return 1;
        }
        // یک عبور روی آرگومان‌ها: مسیر، --interval و --full در همان حلقه.
        string? path = null;
        var hours = 24;
        var type = "smart";
        for (int i = 1; i < args.Length; i++)
        {
            var a = args[i];
            if (a == "--interval")
            {
                if (i + 1 < args.Length && int.TryParse(args[i + 1], out var parsed)) hours = parsed;
                i++;
            }
            else if (a == "--full") type = "full";
            else if (!a.StartsWith("--", StringComparison.Ordinal) && path is null) path = a;
        }
        path ??= "%SystemDrive%";
        var exe = Environment.ProcessPath ?? "manticore.exe";
        // `manticore` اجراشده با `dotnet manticore.dll` مسیر فرایند میزبان (dotnet.exe)
        // است؛ Task Scheduler باید خود dll را با dotnet اجرا کند، نه dotnet بی‌آرگومان.
        if (string.IsNullOrEmpty(Environment.ProcessPath) || !File.Exists(exe))
            exe = Path.Combine(AppContext.BaseDirectory, "manticore.dll");
        else if (!string.Equals(Path.GetFileNameWithoutExtension(exe), "manticore", StringComparison.OrdinalIgnoreCase))
        {
            var cliDll = Path.Combine(AppContext.BaseDirectory, "manticore.dll");
            if (File.Exists(cliDll)) exe = cliDll;
        }
        if (!Manticore.Core.Settings.ScheduledScanTask.TryApply(enable, exe, path, hours, type, out var message))
        {
            Console.Error.WriteLine($"[error] {message}");
            return 1;
        }
        Console.WriteLine($"[i] {message}");
        return 0;
    }

    /// <summary>گزارش JSON نتیجهٔ اسکن (خلاصه + فهرست تهدیدها) برای اسکریپت‌ها و گزارش‌گیری.</summary>
    private static void WriteScanReport(string reportPath, ScanReport report)
    {
        var payload = new
        {
            schema = "manticore.scan-report/1",
            generated_at = DateTime.UtcNow.ToString("O"),
            started_at = report.StartedAt.ToString("O"),
            finished_at = (report.FinishedAt ?? DateTime.UtcNow).ToString("O"),
            mode = report.Mode.ToString(),
            files_scanned = report.FilesScanned,
            files_skipped = report.FilesSkipped,
            threats_found = report.ThreatsFound,
            threats = report.Threats.Select(static t => new
            {
                name = t.ThreatName,
                severity = t.Severity.ToString(),
                detection = t.DetectionType.ToString(),
                path = t.FilePath,
                sha256 = t.Sha256,
                details = t.Details,
            }).ToArray(),
        };
        var json = System.Text.Json.JsonSerializer.Serialize(payload, ReportJsonOptions);
        File.WriteAllText(reportPath, json);
    }

    /// <summary>تأیید چندموتوره روی یک فایل: رأی موتور محلی + گزارش فروشنده‌ها از VirusTotal.</summary>
    private static void RunEngineConsensus(ManticoreEngine engine, string path, ThreatAction act,
        QuarantineManager quarantine, CancellationToken ct)
    {
        if (!File.Exists(path))
        {
            Console.WriteLine("[i] engines: --engines checks a single file; directories are skipped");
            return;
        }

        var engines = new List<IVendorEngine> { new LocalManticoreEngine(engine) };
        VirusTotalEngine? virusTotal = null;
        if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(VirusTotalEngine.ApiKeyEnvironmentVariable)))
        {
            virusTotal = new VirusTotalEngine();
            engines.Add(virusTotal);
        }
        else
        {
            Console.WriteLine($"[i] engines: set {VirusTotalEngine.ApiKeyEnvironmentVariable} to add " +
                              "Bitdefender/Avast/Avira/ESET/Kaspersky votes (VirusTotal hash lookup, no upload)");
        }

        // موتور ابری خودِ Manticore: فقط هش SHA-256 می‌رود، محتوا هرگز.
        ManticoreCloudEngine? cloud = null;
        var cloudKey = Environment.GetEnvironmentVariable(ManticoreCloudEngine.ApiKeyEnvironmentVariable);
        if (!string.IsNullOrWhiteSpace(cloudKey))
        {
            cloud = new ManticoreCloudEngine(cloudKey);
            engines.Add(cloud);
        }
        else
        {
            Console.WriteLine($"[i] engines: set {ManticoreCloudEngine.ApiKeyEnvironmentVariable} to add " +
                              "Manticore cloud reputation votes (hash-only lookup)");
        }

        try
        {
            using (virusTotal)
            using (cloud)
            {
                var consensus = new MultiEngineConsensus(engines, quorum: 2);
                var result = engine.ScanFileWithEnginesAsync(path, consensus, ct).GetAwaiter().GetResult();
                if (result.Threat is { DetectionType: DetectionType.MultiEngine } threat)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"[!] engines: {threat.Severity} {threat.ThreatName} — {string.Join(", ", threat.CorroboratingEngines)}");
                    Console.ResetColor();
                    if (act == ThreatAction.Quarantine && !engine.IsExcluded(path))
                    {
                        var record = quarantine.Quarantine(threat);
                        Console.WriteLine($"[ok] quarantined {record.Id}");
                    }
                }
                else
                {
                    Console.WriteLine("[ok] engines: no consensus reached, file treated as clean");
                }
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException)
        {
            Console.WriteLine($"[i] engines unavailable: {ex.Message}");
        }
    }

    /// <summary>Show or change the protection level (normal | silent | full).</summary>
    private static int CmdProtection(string[] args)
    {
        var file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Manticore", "settings.json");
        var settings = SettingsStore.Load(file);
        if (args.Length == 0)
        {
            Console.WriteLine($"protection level: {ProtectionLevelPolicy.Name(settings.Level)}");
            Console.WriteLine("usage: manticore protection <normal|silent|full>");
            Console.WriteLine("  normal  background protection, heuristics, notifications, asks before sensitive actions");
            Console.WriteLine("  silent  everything normal does, plus automatic containment without prompts");
            Console.WriteLine("  full    adds sandbox emulation, memory analysis, USB auto-scan, EDR self-response");
            return 0;
        }
        var requested = args[0].Trim().ToLowerInvariant();
        if (requested is not ("normal" or "silent" or "full"))
        {
            Console.Error.WriteLine($"[error] unknown level '{requested}' (use normal, silent or full)");
            return 1;
        }
        settings.Level = ProtectionLevelPolicy.Parse(requested);
        SettingsStore.Save(file, settings);
        Console.WriteLine($"[ok] protection level set to {requested}");
        return 0;
    }
    /// <summary>Scan a removable device (USB stick, memory card) on demand.</summary>
    private static int CmdUsbScan(string[] args)
    {
        var autoQuarantine = !args.Contains("--no-quarantine");
        // فهرست دستگاه‌های دستی: بدون LINQ (هر آرگومان یک بار بررسی می‌شود).
        var drives = new List<string>(args.Length);
        foreach (var a in args)
        {
            if (a.EndsWith(':') || a.EndsWith(@":\") || Directory.Exists(a)) drives.Add(a);
        }
        if (drives.Count == 0)
        {
            foreach (var d in RemovableDeviceScanner.GetRemovableDrives()) drives.Add(d);
        }
        if (drives.Count == 0)
        {
            Console.WriteLine("[ok] no removable devices mounted");
            return 0;
        }

        var (engine, quarantine) = CreateEngine();
        var scanner = new RemovableDeviceScanner(engine, quarantine);
        var totalThreats = 0;
        foreach (var drive in drives)
        {
            Console.WriteLine($"[i] scanning {drive} …");
            var result = scanner.ScanDrive(drive, autoQuarantine);
            Console.WriteLine($"[done] {drive}: {result.Summary}");
            foreach (var t in result.Threats)
                Console.WriteLine($"[!] {t.Severity,-8} {t.ThreatName,-40} {t.FilePath}");
            foreach (var q in result.Quarantined) Console.WriteLine($"[ok] quarantined {q}");
            totalThreats += result.Threats.Count;
        }
        return totalThreats > 0 ? 2 : 0;
    }

    private static async Task<int> CmdMonitorAsync()
    {
        var (engine, quarantine) = CreateEngine();
        var threats = new ThreatManager();
        var executor = new ThreatResponseExecutor(engine, quarantine, allowProcessTermination: false);
        executor.Completed += outcome => Console.WriteLine($"[{ (outcome.Executed ? "ok" : "warn") }] response {outcome.Action} {outcome.Target}: {outcome.Detail}");
        threats.ResponseRequested += req => executor.Handle(req);
        using var refreshCts = new CancellationTokenSource();
        var refresher = SignatureRefresherAsync(engine, refreshCts.Token);
        using var monitor = new NetworkConnectionBehaviorMonitor(threats);
        monitor.Error += msg => Console.Error.WriteLine($"[monitor] {msg}");
        monitor.Start();
        using var rt = new RealTimeProtector(engine, quarantine, threats);
        rt.ThreatDetected += t => Console.WriteLine($"[!!] BLOCKED {t.ThreatName} → quarantine ({t.FilePath})");
        rt.AnomalyDetected += f => Console.WriteLine($"[!] ANOMALY {f.Severity} {f.Title}: {f.Evidence}");
        rt.Error += msg => Console.Error.WriteLine($"[monitor] {msg}");
        rt.StartDefaultScope();
        Console.WriteLine("[i] real-time protection, behavioural analysis and connection monitoring are RUNNING. Ctrl+C to stop.");
        var reset = new ManualResetEvent(false);
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; reset.Set(); };
        reset.WaitOne();
        refreshCts.Cancel();
        try { await refresher.ConfigureAwait(false); }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
            // خروج از حالت مانیتور: تازه‌ساز امضا باید با لغو متوقف شود.
        }
        return 0;
    }

    /// <summary>
    /// تازه‌سازی دوره‌ای امضاها در حالت مانیتور: بلافاصله یک بار، سپس هر ۶ ساعت
    /// (هم‌تراز با زمان‌بند به‌روزرسانی خودکار برنامه گرافیکی) روی همان موتور زنده.
    /// </summary>
    private static async Task SignatureRefresherAsync(ManticoreEngine engine, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(6));
        try
        {
            do
            {
                try
                {
                    using var svc = new AutomaticUpdateService(ResolveWritableDataDir());
                    var res = await svc.UpdateAsync(SignatureUpdateSources.Primary, engine, allowFallback: true, ct).ConfigureAwait(false);
                    if (res.Success) Console.WriteLine($"[i] signature refresh: {res.Message}");
                    else Console.Error.WriteLine($"[monitor] signature refresh failed: {res.Message}");
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                    or InvalidOperationException or System.Text.Json.JsonException or TimeoutException
                    or System.ComponentModel.Win32Exception)
                {
                    Manticore.Core.Diagnostics.AppLog.Swallow("cli.monitor.refresh", ex);
                    Console.Error.WriteLine($"[monitor] signature refresh: {ex.Message}");
                }
            }
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
        }
        catch (OperationCanceledException) { }
    }

    private static string ResolveWritableDataDir()
    {
        var dataDir = FindDataDir();
        if (IsWritable(dataDir)) return dataDir;
        var local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
        Directory.CreateDirectory(local);
        var localDb = ResolveDatabaseFile(local);
        var currentDb = ResolveDatabaseFile(dataDir);
        if (localDb is null && currentDb is not null)
            File.Copy(currentDb, Path.Combine(local, Path.GetFileName(currentDb)), overwrite: true);
        var keysSource = Path.Combine(dataDir, "keys");
        if (Directory.Exists(keysSource))
        {
            var keysTarget = Path.Combine(local, "keys");
            Directory.CreateDirectory(keysTarget);
            foreach (var keyFile in Directory.GetFiles(keysSource))
                File.Copy(keyFile, Path.Combine(keysTarget, Path.GetFileName(keyFile)), overwrite: true);
        }
        return local;
    }

    private static int CmdThreat(string[] args)
    {
        var sub = args.Length > 0 ? args[0].ToLowerInvariant() : "posture";
        var analyzer = new VulnerabilityPostureAnalyzer();
        var snapshot = OperatingSystem.IsWindows()
            ? WindowsPostureCollector.Collect()
            : new SecurityPostureSnapshot { CollectionError = "Windows-only posture collection." };
        KevCatalog? kev = null;
        // INTENTIONAL-CATCH: نبود/خرابی فید KEV نباید ارزیابی وضعیت را متوقف کند؛
        // در آن حالت گزارش مثل قبل بدون برچسب KEV ساخته می‌شود.
        // INTENTIONAL-CATCH: KEV فقط دادهٔ کمکیِ نمایش است؛ نبود/خرابی آن نباید
        // فرمان CLI را بشکند.
        try { kev = KevCatalog.Load(FindDataDir()); } catch (Exception) { }
        var report = analyzer.Analyze(snapshot, kev);
        if (sub == "posture")
        {
            Console.WriteLine($"[i] posture score {report.Score:0}/100 grade {report.Grade} controls {report.PassedControls}/{report.EvaluatedControls}");
            // «--json» خروجی ماشین‌خوان برای اسکریپت‌ها/داشبورد؛ پیش‌تر این سوییچ
            // نادیده گرفته می‌شد و همیشه متن انسانی چاپ می‌شد.
            if (args.Any(a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase)))
            {
                var payload = new
                {
                    score = report.Score,
                    grade = report.Grade,
                    evaluated = report.EvaluatedControls,
                    passed = report.PassedControls,
                    summary = report.Summary,
                    findings = report.Findings.Select(f => new
                    {
                        id = f.Id,
                        title = f.Title,
                        severity = f.Severity.ToString(),
                        category = f.Category,
                        evidence = f.Evidence,
                        remediation = f.Remediation,
                        control = f.ControlReference,
                        autoRemediable = f.AutoRemediable,
                    }).ToList(),
                };
                Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(payload,
                    new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
                return 0;
            }
            if (!string.IsNullOrEmpty(snapshot.CollectionError)) Console.WriteLine($"[i] {snapshot.CollectionError}");
            // «Title» یک ادعای مثبت است («TLS 1.0 is disabled»، «UEFI Secure Boot
            // is enabled»)، ولی در فهرست یافته‌ها همان کنترلی است که رد شده. چاپ
            // عنوان بدون قید «FAILED» به کاربر پیام اشتباه می‌داد (مثلاً روی
            // سیستمی که Secure Boot خاموش است «Secure Boot is enabled» دیده
            // می‌شد). پیشوند و قید «شکست خورد» اضافه می‌شود تا گزارش گمراه‌کننده نباشد.
            foreach (var f in report.CriticalOrHigh)
                Console.WriteLine($"  [{f.Severity}] FAILED: {f.Title} — {f.Evidence}");
            return 0;
        }
        if (sub == "harden")
        {
            if (!OperatingSystem.IsWindows()) { Console.WriteLine("[!] Windows-only hardening. Here: not supported."); return 0; }
            var ids = new List<string>();
            foreach (var f in report.Findings)
                if (f.AutoRemediable) ids.Add(f.Id);
            var result = new WindowsHardeningService().Apply(ids);
            Console.WriteLine(result.Success ? "[ok] hardening applied" : $"[fail] {result.Error}");
            return result.Success ? 0 : 1;
        }
        Console.Error.WriteLine("usage: manticore threat posture|harden");
        return 1;
    }

    private static int CmdQuarantine(string[] args)
    {
        var q = new QuarantineManager();
        if (args.Length == 0 || args[0] == "list")
        {
            // Records هر بار یک کپی تازه از فهرست زیر قفل برمی‌گرداند؛ یک بار می‌گیریم.
            var records = q.Records;
            if (records.Count == 0) { Console.WriteLine("[i] quarantine is empty."); return 0; }
            foreach (var r in records)
                Console.WriteLine($"  {r.Id}  {r.ThreatName,-35} {r.Severity,-8} {r.QuarantinedAt:u}  {r.OriginalPath}");
            return 0;
        }
        if (args[0] == "restore" && args.Length > 1)
        {
            try { q.Restore(args[1]); Console.WriteLine($"[ok] restored {args[1]}"); return 0; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
                or InvalidOperationException or ArgumentException or NotSupportedException
                or System.Security.SecurityException or System.Text.Json.JsonException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("cli.quarantine", ex);
                Console.Error.WriteLine($"[fail] {ex.Message}");
                return 1;
            }
        }
        if (args[0] == "restore-all")
        {
            var results = q.RestoreAll();
            if (results.Count == 0) { Console.WriteLine("[i] quarantine is empty."); return 0; }
            foreach (var r in results)
                Console.WriteLine(r.Success ? $"[ok] restored {r.Record.Id} → {r.Record.OriginalPath}" : $"[fail] {r.Record.Id}: {r.Error}");
            var failed = CountFailed(results);
            Console.WriteLine($"[i] restored {results.Count - failed}/{results.Count}");
            return failed == 0 ? 0 : 1;
        }
        if (args[0] == "restore-folder" && args.Length > 1)
        {
            IReadOnlyList<QuarantineRestoreResult> results;
            try { results = q.RestoreFolder(args[1]); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                Console.Error.WriteLine($"[fail] invalid folder path: {ex.Message}");
                return 1;
            }
            if (results.Count == 0) { Console.WriteLine($"[i] no quarantined file belongs to {args[1]}"); return 0; }
            foreach (var r in results)
                Console.WriteLine(r.Success ? $"[ok] restored {r.Record.Id} → {r.Record.OriginalPath}" : $"[fail] {r.Record.Id}: {r.Error}");
            var failed = CountFailed(results);
            Console.WriteLine($"[i] restored {results.Count - failed}/{results.Count}");
            return failed == 0 ? 0 : 1;
        }
        if (args[0] == "delete" && args.Length > 1) { q.Delete(args[1]); Console.WriteLine($"[ok] deleted {args[1]}"); return 0; }
        Console.Error.WriteLine("usage: manticore quarantine list|restore <id>|restore-all|restore-folder <folder>|delete <id>");
        return 1;
    }

    /// <summary>
    /// SHA-256 یک فایل به‌صورت جریانی (بدون خواندن کل دیتابیس در حافظه).
    /// قبلاً File.ReadAllBytes کل signatures.json را در یک آرایه می‌خواند.
    /// </summary>
    internal static string HashFileHex(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 81920, FileOptions.SequentialScan);
        var hash = System.Security.Cryptography.SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static int CountFailed(IReadOnlyList<QuarantineRestoreResult> results)
    {
        var failed = 0;
        for (int i = 0; i < results.Count; i++)
            if (!results[i].Success) failed++;
        return failed;
    }

    /// <summary>
    /// امضای دوباره‌ی manifest.json با کلید خصوصی ECDSA P-256 کاربر، بعد از
    /// هر تغییری در signatures.json. کلید خصوصی هیچ‌وقت از این ماشین بیرون نمی‌رود.
    /// </summary>
    /// <summary>
    /// نوشتن اتمیک فایل (نوشتن در .tmp و rename) تا خواننده هرگز فایل نیمه‌نوشته
    /// نبیند و اگر برنامه وسط کار کشته شد فایل قبلی سالم بماند.
    /// </summary>
    private static void WriteFileAtomic(string path, string content)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var temp = path + ".tmp";
        File.WriteAllText(temp, content);
        File.Move(temp, path, overwrite: true);
    }

    private static int CmdSignManifest(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: manticore sign-manifest <private-key.pem> <key-id> [data-dir]");
            Console.Error.WriteLine("  مثال: manticore sign-manifest mykey.pem manticore-master-2026q4v2 data");
            return 1;
        }
        var keyPath = args[0];
        var keyId = args[1];
        var dataDir = args.Length > 2 ? args[2] : FindDataDir();
        var dbPath = ResolveDatabaseFile(dataDir);
        var manifestPath = Path.Combine(dataDir, "manifest.json");
        if (!File.Exists(keyPath)) { Console.Error.WriteLine($"[error] private key not found: {keyPath}"); return 1; }
        if (dbPath is null) { Console.Error.WriteLine($"[error] database not found in {dataDir}"); return 1; }
        try
        {
            var hash = HashFileHex(dbPath);
            var db = Manticore.Core.Signatures.SignatureDatabase.LoadFromFile(dbPath);
            // اگر فایل مدل ML در پوشهٔ داده باشد، هش آن در مانیفست ثبت می‌شود تا
            // دست‌کاری وزن‌ها پس از انتشار قابل تشخیص باشد.
            var mlPath = Path.Combine(dataDir, "ml-model.json");
            var mlHash = File.Exists(mlPath) ? HashFileHex(mlPath) : null;
            var manifest = new SignatureManifest
            {
                Version = db.Version,
                PublishedAt = db.UpdatedAt.ToUniversalTime(),
                DatabaseSha256 = hash,
                SigningKeyId = keyId,
                // v3: هش مدل ML هم زیر امضا می‌رود (پیش‌تر فقط کنار مانیفست نوشته
                // می‌شد و مانیفست امضاشدهٔ قدیمی می‌توانست مدل دیگری را معتبر جلوه دهد).
                ManifestVersion = 3,
                EntryCount = db.Entries.Count,
                MlModelSha256 = mlHash
            };
            var payload = SignatureUpdateService.CanonicalPayload(manifest);
            using var ecdsa = System.Security.Cryptography.ECDsa.Create();
            ecdsa.ImportFromPem(File.ReadAllText(keyPath));
            manifest.SignatureBase64 = Convert.ToBase64String(ecdsa.SignData(
                payload, System.Security.Cryptography.HashAlgorithmName.SHA256));

            var json = System.Text.Json.JsonSerializer.Serialize(manifest, ManifestJsonOptions);
            WriteFileAtomic(manifestPath, json);

            // کلید عمومی را کنار بقیه‌ی کلیدها می‌نویسیم تا تأیید امضا در همان پوشه کار کند.
            var keysDir = Path.Combine(dataDir, "keys");
            Directory.CreateDirectory(keysDir);
            WriteFileAtomic(Path.Combine(keysDir, keyId + ".pub"),
                Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo()));

            Console.WriteLine($"[ok] manifest.json signed for v{manifest.Version} ({manifest.EntryCount} entries, key {keyId})");
            Console.WriteLine($"     sha256={hash}");
            Console.WriteLine($"     public key: {Path.Combine(keysDir, keyId + ".pub")}");
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            Console.Error.WriteLine($"[error] sign-manifest failed: {ex.Message}");
            return 1;
        }
    }

    /// <summary>
    /// ساخت و امضای <c>release.json</c> برای به‌روزرسانی باینری برنامه.
    /// پیش از این هیچ ابزاری در مخزن این فایل را نمی‌ساخت و مسیر به‌روزرسانی
    /// خودکار (ProductUpdateService) عملاً بی‌مصرف بود: فایل باید دستی ساخته و
    /// امضا می‌شد. امضا روی همان <see cref="ProductUpdateService.CanonicalPayload"/>
    /// زده می‌شود تا بررسی سمت کاربر دقیقاً همین رشته را بازسازی کند.
    /// </summary>
    private static int CmdSignRelease(string[] args)
    {
        if (args.Length < 5)
        {
            Console.Error.WriteLine(
                "usage: manticore sign-release <private-key.pem> <key-id> <version> <url> <package.zip> [--notes <text>] [--min-version <v>] [--out release.json]");
            return 1;
        }
        var keyPath = args[0];
        var keyId = args[1];
        var version = args[2];
        var url = args[3];
        var packagePath = args[4];
        var notes = "";
        var minVersion = "";
        var outPath = "release.json";
        for (var i = 5; i < args.Length; i++)
        {
            var a = args[i];
            var next = i + 1 < args.Length ? args[i + 1] : null;
            switch (a)
            {
                case "--notes" when next is not null: notes = next; i++; break;
                case "--min-version" when next is not null: minVersion = next; i++; break;
                case "--out" when next is not null: outPath = next; i++; break;
            }
        }
        if (!File.Exists(keyPath)) { Console.Error.WriteLine($"[error] private key not found: {keyPath}"); return 1; }
        if (!File.Exists(packagePath)) { Console.Error.WriteLine($"[error] package not found: {packagePath}"); return 1; }
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            Console.Error.WriteLine($"[error] url must be absolute http(s): {url}");
            return 1;
        }
        try
        {
            var release = new ProductRelease
            {
                Version = version.Trim().TrimStart('v'),
                PublishedAt = DateTime.UtcNow,
                Url = url,
                Sha256 = HashFileHex(packagePath),
                Notes = notes,
                MinVersion = minVersion,
                SigningKeyId = keyId,
            };
            var payload = ProductUpdateService.CanonicalPayload(release);
            using var ecdsa = System.Security.Cryptography.ECDsa.Create();
            ecdsa.ImportFromPem(File.ReadAllText(keyPath));
            release.Signature = Convert.ToBase64String(ecdsa.SignData(
                payload, System.Security.Cryptography.HashAlgorithmName.SHA256));

            // بررسی فوری: همان چیزی که کاربر می‌بیند دوباره تأیید شود تا فایل
            // امضاشده‌ای که خودش نمی‌خواند منتشر نشود.
            var pub = ecdsa.ExportSubjectPublicKeyInfo();
            if (!ProductUpdateService.Verify(pub, ProductUpdateService.CanonicalPayload(release), release.Signature))
            {
                Console.Error.WriteLine("[error] self-check failed: signature does not verify");
                return 1;
            }

            WriteFileAtomic(outPath, System.Text.Json.JsonSerializer.Serialize(release, ManifestJsonOptions));
            Console.WriteLine($"[ok] {outPath} signed for {release.Version} ({release.SigningKeyId})");
            Console.WriteLine($"     sha256={release.Sha256}");
            Console.WriteLine($"     url={release.Url}");
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            Console.Error.WriteLine($"[error] sign-release failed: {ex.Message}");
            return 1;
        }
    }

    /// <summary>
    /// تبدیل پایگاه امضای JSON به قالب فشردهٔ <c>.mcd</c> و (با ‎--intel‎)
    /// اینتل تهدید به <c>MCI1</c>. فایل JSON اصلی دست‌نخورده می‌ماند تا بازگشت
    /// آسان باشد؛ از این پس همهٔ مسیرهای بارگذاری <c>signatures.mcd</c> را ترجیح
    /// می‌دهند. خروجی: ۰ موفق.
    /// </summary>
    private static int CmdCompactDb(string[] args)
    {
        var compactIntel = false;
        var dataDir = FindDataDir();
        foreach (var arg in args)
        {
            if (arg is "--intel") { compactIntel = true; continue; }
            dataDir = arg;
        }
        var jsonDb = Path.Combine(dataDir, "signatures.json");
        var mcdDb = Path.Combine(dataDir, "signatures.mcd");
        try
        {
            if (!File.Exists(jsonDb))
            {
                if (File.Exists(mcdDb))
                {
                    Console.WriteLine($"[i] already compact: {mcdDb}");
                    return 0;
                }
                Console.Error.WriteLine($"[error] database not found: {jsonDb}");
                return 1;
            }
            var db = Manticore.Core.Signatures.SignatureDatabase.LoadFromFile(jsonDb);
            db.SaveCompact(mcdDb);
            var before = new FileInfo(jsonDb).Length;
            var after = new FileInfo(mcdDb).Length;
            Console.WriteLine($"[ok] compacted {db.Entries.Count} signatures: {before} -> {after} bytes ({Percent(before, after)} smaller)");
            Console.WriteLine($"     {mcdDb}");

            if (compactIntel)
            {
                var intelPath = Path.Combine(dataDir, "threat-intel.json");
                if (!File.Exists(intelPath))
                {
                    Console.WriteLine("[i] no threat-intel.json to compact");
                    return 0;
                }
                var jsonBytes = File.ReadAllBytes(intelPath);
                if (ThreatIntelCodec.IsCompact(jsonBytes))
                {
                    Console.WriteLine("[i] threat intel is already compact");
                    return 0;
                }
                var store = System.Text.Json.JsonSerializer.Deserialize<ThreatIntelStore>(jsonBytes,
                                new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true, MaxDepth = 32 });
                if (store is null)
                {
                    Console.Error.WriteLine("[error] threat-intel.json is not valid");
                    return 1;
                }
                var bytes = ThreatIntelCodec.ToBytes(store);
                File.WriteAllBytes(intelPath + ".compact", bytes);
                File.Move(intelPath + ".compact", intelPath, overwrite: true);
                Console.WriteLine($"[ok] compacted threat intel: {jsonBytes.Length} -> {bytes.Length} bytes ({Percent(jsonBytes.Length, bytes.Length)} smaller)");
            }
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
            or System.Text.Json.JsonException or ArgumentException)
        {
            Console.Error.WriteLine($"[error] compact-db failed: {ex.Message}");
            return 1;
        }

        static string Percent(long before, long after)
        {
            if (before <= 0) return "0%";
            var saved = (int)Math.Round(100.0 * (before - after) / before);
            return saved + "%";
        }
    }

    /// <summary>
    /// بررسی سلامت جفت manifest.json/signatures.json در یک پوشهٔ داده: هش دیتابیس،
    /// تعداد ورودی‌ها، نسخه و امضای ECDSA با کلید pin‌شده. خروجی ۰ یعنی سالم.
    /// </summary>
    private static int CmdCheckManifest(string[] args)
    {
        var dataDir = args.Length > 0 ? args[0] : FindDataDir();
        var dbPath = ResolveDatabaseFile(dataDir);
        var manifestPath = Path.Combine(dataDir, "manifest.json");
        if (dbPath is null) { Console.Error.WriteLine($"[error] database not found in {dataDir}"); return 1; }
        if (!File.Exists(manifestPath)) { Console.Error.WriteLine($"[error] manifest not found: {manifestPath}"); return 1; }
        try
        {
            var manifest = System.Text.Json.JsonSerializer.Deserialize<Manticore.Update.SignatureManifest>(
                               File.ReadAllBytes(manifestPath),
                               ManifestReadOptions);
            if (manifest is null) { Console.Error.WriteLine("[error] manifest is not valid JSON"); return 1; }
            var hash = HashFileHex(dbPath);
            var db = Manticore.Core.Signatures.SignatureDatabase.LoadFromFile(dbPath);
            var ok = true;
            void Check(bool condition, string label)
            {
                Console.WriteLine($"  {(condition ? "ok  " : "FAIL")} {label}");
                if (!condition) ok = false;
            }
            Check(string.Equals(hash, manifest.DatabaseSha256, StringComparison.OrdinalIgnoreCase),
                $"database hash ({hash[..12]}… vs manifest {manifest.DatabaseSha256[..12]}…)");
            Check(manifest.EntryCount == db.Entries.Count, $"entry count ({db.Entries.Count} vs {manifest.EntryCount})");
            Check(string.Equals(manifest.Version, db.Version, StringComparison.OrdinalIgnoreCase),
                $"version ({db.Version} vs {manifest.Version})");
            // v3: هش مدل ML هم زیر امضا رفته، پس باید با فایل مدل کنارش بخواند.
            if (manifest.ManifestVersion >= 3)
            {
                var mlPath = Path.Combine(dataDir, "ml-model.json");
                var mlOk = File.Exists(mlPath)
                    && !string.IsNullOrWhiteSpace(manifest.MlModelSha256)
                    && string.Equals(HashFileHex(mlPath), manifest.MlModelSha256, StringComparison.OrdinalIgnoreCase);
                Check(mlOk, $"ml model hash ({(File.Exists(mlPath) ? "file present" : "no ml-model.json")}, " +
                            $"manifest {(string.IsNullOrWhiteSpace(manifest.MlModelSha256) ? "none" : manifest.MlModelSha256[..12] + "…")})");
            }
            if (!SignatureUpdateService.PinnedKeys.TryGetValue(manifest.SigningKeyId, out var pub))
            {
                Console.WriteLine($"  FAIL signing key '{manifest.SigningKeyId}' is not pinned");
                ok = false;
            }
            else
            {
                using var ecdsa = System.Security.Cryptography.ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(pub), out _);
                var payload = SignatureUpdateService.CanonicalPayload(manifest);
                var sig = Convert.FromBase64String(manifest.SignatureBase64);
                var valid = ecdsa.VerifyData(payload, sig,
                                  System.Security.Cryptography.HashAlgorithmName.SHA256)
                              || ecdsa.VerifyData(payload, sig,
                                  System.Security.Cryptography.HashAlgorithmName.SHA256,
                                  System.Security.Cryptography.DSASignatureFormat.Rfc3279DerSequence);
                Check(valid, $"signature ({manifest.SigningKeyId})");
            }
            Console.WriteLine(ok ? "[ok] manifest and database are consistent" : "[error] manifest check failed");
            return ok ? 0 : 1;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException
            or System.Security.Cryptography.CryptographicException or FormatException or ArgumentException)
        {
            Console.Error.WriteLine($"[error] check-manifest failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> CmdUpdateAsync(string[] args)
    {
        // گزینه‌های خط لوله (قبل از شناسهٔ منبع):
        //   --feeds-only           فقط فیدها؛ به‌روزرسانی امضاشده اجرا نمی‌شود
        //   --merge-feeds          امضاهای فید داخل پایگاه اصلی نوشته می‌شوند (برای انتشار امضاشده)
        //   --no-feeds             فقط به‌روزرسانی امضاشده
        //   --feed <id> (تکرارشدنی) فقط همان فیدها اجرا شوند
        var feedsOnly = false;
        var mergeFeeds = false;
        var noFeeds = false;
        var feedIds = new List<string>();
        var positional = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--feeds-only": feedsOnly = true; break;
                case "--merge-feeds": mergeFeeds = true; break;
                case "--no-feeds": noFeeds = true; break;
                case "--feed":
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("--feed needs an id"); return 1; }
                    feedIds.Add(args[++i]);
                    break;
                default:
                    // اگر --feed قبلاً دیده شده، مقدارهای بدون سوییچ بعدی هم شناسهٔ
                    // فیدند (مثل «--feed id1 id2 id3» در اسکریپت‌ها)؛ قبلاً usage
                    // برمی‌گرداند و اجرای شبانهٔ فیدها را می‌شکست.
                    if (feedIds.Count > 0) feedIds.Add(args[i]);
                    else positional.Add(args[i]);
                    break;
            }
        }
        var requested = positional.Count > 0 ? positional[0] : "auto";
        var source = requested.Equals("auto", StringComparison.OrdinalIgnoreCase)
            ? SignatureUpdateSources.Primary
            : requested;
        var dataDir = ResolveWritableDataDir();
        ManticoreEngine engine;
        try
        {
            engine = ManticoreEngine.LoadDefault(dataDir);
        }
        catch (FileNotFoundException)
        {
            // پوشهٔ داده می‌تواند بدون پایگاه باشد (مثلاً کلون تازه در CI که
            // signatures.json در آن نیست، یا نسخهٔ نصب‌شدهٔ ناقص). پیش‌تر این
            // حالت با «signature database not found» کل اجرا را می‌شکست؛ حالا
            // با پایگاه خالی شروع می‌کنیم تا فیدها/به‌روزرسانی امضا بتوانند
            // پایگاه را بسازند.
            Console.Error.WriteLine($"[warn] no signature database in {dataDir}; starting from an empty database");
            engine = new ManticoreEngine(new SignatureDatabase());
        }
        using var svc = new AutomaticUpdateService(dataDir)
        {
            MergeFeedIntoDatabase = mergeFeeds,
            OnlyFeedIds = feedIds.Count > 0 ? feedIds : null
        };
        AutomaticUpdateResult res;
        if (feedsOnly || noFeeds)
        {
            // «فقط فید» یا «فقط امضا»: AutomaticUpdateService همیشه هر دو مرحله را
            // اجرا می‌کند، پس برای حالت تک‌مرحله‌ای مستقیم سرویس مربوطه را صدا می‌زنیم.
            if (feedsOnly)
            {
                using var feeds = new ThreatFeedUpdater(dataDir)
                {
                    MergeFeedIntoDatabase = mergeFeeds,
                    OnlySourceIds = feedIds.Count > 0 ? feedIds : null
                };
                var feedResult = await feeds.UpdateAsync(engine);
                res = new AutomaticUpdateResult(feedResult.Success, feedResult.Message,
                    feedResult.Version, feedResult.TotalSignatures, feedResult.AddedSignatures,
                    null, feedResult);
            }
            else
            {
                using var signed = new SignatureUpdateService(dataDir);
                var signedResult = await signed.UpdateWithFallbackAsync(source, engine);
                res = new AutomaticUpdateResult(signedResult.Success, signedResult.Message,
                    signedResult.NewVersion ?? engine.Database.Version,
                    signedResult.NewCount > 0 ? signedResult.NewCount : engine.SignatureCount,
                    0, signedResult, null);
            }
        }
        else
        {
            res = await svc.UpdateAsync(source, engine,
                allowFallback: requested.Equals("auto", StringComparison.OrdinalIgnoreCase) || source == SignatureUpdateSources.Primary);
        }
        if (res.FeedResult is { } feed)
        {
            foreach (var outcome in feed.Sources)
                Console.WriteLine(outcome.Success
                    ? $"  [feed ok] {outcome.Id}: +{outcome.ImportedSignatures} sigs, {outcome.Indicators} indicators, {outcome.Vulnerabilities} vulns"
                    : $"  [feed --] {outcome.Id}: {outcome.Message}");
            // نام منبع‌های ناموفق یک بار جمع می‌شود؛ قبلاً برای هر هشدار یک پیمایش
            // کامل Sources.Any(...) با ساخت رشتهٔ "Name:" انجام می‌شد.
            var failedPrefixes = new List<string>();
            foreach (var s in feed.Sources)
                if (!s.Success && !string.IsNullOrEmpty(s.Name)) failedPrefixes.Add(s.Name + ":");
            foreach (var warning in feed.Warnings)
            {
                var fromFailedSource = false;
                foreach (var prefix in failedPrefixes)
                {
                    if (warning.StartsWith(prefix, StringComparison.Ordinal)) { fromFailedSource = true; break; }
                }
                if (fromFailedSource) continue;
                Console.WriteLine($"  [warn] {warning}");
            }
        }
        Console.WriteLine(res.Success ? $"[ok] {res.Message} ({res.TotalSignatures} signatures, v{res.Version})" : $"[fail] {res.Message}");
        return res.Success ? 0 : 1;
    }

    /// <summary>
    /// فهرست شناسهٔ فیدها برای خط لوله/اسکریپت‌ها:
    ///   بدون گزینه → همه · <c>--public</c> → فقط فیدهای بدون کلید ·
    ///   <c>--keyed</c> → فقط فیدهای کلیددار (abuse.ch/OTX) ·
    ///   <c>--keyed-ready</c> → فقط کلیددارهایی که رازشان در محیط هست.
    /// </summary>
    private static int CmdFeedIds(string[] args)
    {
        var publicOnly = args.Length > 0 && args[0] == "--public";
        var keyedOnly = args.Length > 0 && args[0] == "--keyed";
        var keyedReady = args.Length > 0 && args[0] == "--keyed-ready";
        IReadOnlyList<string> ids;
        if (publicOnly)
            ids = ThreatFeedSources.PublicIdsWithoutAuth();
        else if (keyedOnly)
            ids = ThreatFeedSources.All.Where(s => s.RequiresAuthKey).Select(s => s.Id).ToList();
        else if (keyedReady)
        {
            // فیدهای کلیددار که کلیدشان واقعاً در محیط تنظیم شده است.
            var missing = ThreatFeedUpdater.SourcesMissingAuthKey(ThreatFeedSources.All)
                .Select(s => s.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            ids = ThreatFeedSources.All.Where(s => s.RequiresAuthKey && !missing.Contains(s.Id))
                .Select(s => s.Id).ToList();
        }
        else
            ids = ThreatFeedSources.AllIds();
        foreach (var id in ids) Console.WriteLine(id);
        return 0;
    }

    /// <summary>
    /// ثبت گزارش مثبت/منفی کاذب در سرور شهرت ابری. فقط هش و فرادادهٔ کوتاه فرستاده
    /// می‌شود؛ محتوا، نام و مسیر فایل هرگز. کلید از MANTICORE_CLOUD_API_KEY.
    /// </summary>
    private static async Task<int> CmdCloudReportAsync(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: manticore cloud-report <sha256> <false_positive|false_negative|suspicious> [threat-name] [--note <text>]");
            return 1;
        }
        var hash = args[0];
        if (!Enum.TryParse<ManticoreCloudEngine.CloudReportKind>(NormalizeKind(args[1]), ignoreCase: true, out var kind))
        {
            Console.Error.WriteLine($"[!] unknown report kind '{args[1]}'");
            return 1;
        }
        string? threatName = null, note = null;
        for (var i = 2; i < args.Length; i++)
        {
            if (args[i] == "--note" && i + 1 < args.Length) { note = args[++i]; continue; }
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) threatName = args[i];
        }
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(ManticoreCloudEngine.ApiKeyEnvironmentVariable)))
        {
            Console.Error.WriteLine($"[!] set {ManticoreCloudEngine.ApiKeyEnvironmentVariable} first");
            return 2;
        }
        try
        {
            using var cloud = new ManticoreCloudEngine();
            var ok = await cloud.ReportAsync(hash, kind, threatName, note).ConfigureAwait(false);
            Console.WriteLine(ok ? "[ok] report accepted (queued for review)" : "[!] report was not accepted");
            return ok ? 0 : 1;
        }
        catch (Exception ex) when (ex is ArgumentException or HttpRequestException or InvalidOperationException
            or TaskCanceledException or IOException)
        {
            Console.Error.WriteLine($"[!] cloud report failed: {ex.Message}");
            return 1;
        }
    }

    private static string NormalizeKind(string raw) => raw.Trim().ToLowerInvariant() switch
    {
        "false_positive" or "fp" => nameof(ManticoreCloudEngine.CloudReportKind.FalsePositive),
        "false_negative" or "fn" => nameof(ManticoreCloudEngine.CloudReportKind.FalseNegative),
        "suspicious" => nameof(ManticoreCloudEngine.CloudReportKind.Suspicious),
        _ => raw
    };

    private static int CmdSelfTest(string[] args)
    {
        // آرگومان اختیاری: پوشهٔ داده. بدون آن، FindDataDir پوشهٔ کاربر
        // (%LOCALAPPDATA%\Manticore\data) را ترجیح می‌دهد؛ روی رانر CI که چنین
        // پوشه‌ای ندارد، پایگاه خالی بارگذاری می‌شد و selftest بی‌دلیل EICAR را
        // نمی‌دید. گام «Verify the shipped database» در nightly-feed اکنون
        // `selftest data` را اجرا می‌کند تا دقیقاً همان پایگاهی که تازه ساخته
        // شده آزموده شود.
        var explicitDataDir = args.Length > 0 ? args[0] : null;
        ManticoreEngine engine;
        QuarantineManager quarantine;
        if (explicitDataDir is null) (engine, quarantine) = CreateEngine();
        else
        {
            var resolved = Path.GetFullPath(explicitDataDir);
            engine = ManticoreEngine.LoadDefault(resolved);
            quarantine = new QuarantineManager();
            Console.WriteLine($"[i] signatures loaded: {engine.SignatureCount} (db v{engine.Database.Version}) from {resolved}");
        }
        _ = quarantine;
        var workDir = Path.Combine(Path.GetTempPath(), "manticore-selftest-" + Guid.NewGuid().ToString("N"));
        try
        {
            Console.WriteLine("running periodic penetration self-test (EICAR, clean file, script, PDF, exploit, phishing)…");
            var report = Manticore.Core.Detection.PenetrationSelfTest.Run(engine, workDir);
            foreach (var check in report.Checks)
                Console.WriteLine($"  [{(check.Passed ? "ok" : "FAIL")}] {check.Name}: {check.Detail}");
            Console.WriteLine("ATT&CK coverage matrix:");
            foreach (var entry in Manticore.Core.Detection.PenetrationSelfTest.AttackCoverage())
                Console.WriteLine($"  {entry.TechniqueId} {entry.Technique} ← {entry.CheckName} ({entry.Layer})");
            Console.WriteLine(report.AllPassed ? "[ok] all self-test checks passed" : "[fail] self-test detected a gap");
            return report.AllPassed ? 0 : 1;
        }
        finally
        {
            try { Directory.Delete(workDir, true); } catch (IOException) { }
        }
    }

    private static int CmdFirewall(string[] args)
    {
        var fw = new SmartFirewall();
        var sub = args.Length > 0 ? args[0].ToLowerInvariant() : "status";
        switch (sub)
        {
            case "status":
            {
                var st = fw.GetStatus();
                if (!st.Supported) { Console.WriteLine("[!] Windows Firewall management is only available on Windows. Here: not supported."); return 0; }
                foreach (var p in st.Profiles)
                    Console.WriteLine($"  {p.Profile,-12} {(p.Enabled ? "ON " : "OFF")}  in:{p.InboundPolicy} out:{p.OutboundPolicy}");
                Console.WriteLine($"  rules: {st.Rules.Count}");
                return 0;
            }
            case "on": Console.WriteLine(fw.SetEnabled(true) ? "[ok] firewall ON (all profiles)" : "[fail]"); return 0;
            case "off": Console.WriteLine(fw.SetEnabled(false) ? "[ok] firewall OFF" : "[fail]"); return 0;
            case "secure": Console.WriteLine(fw.ApplySecureDefaults() ? "[ok] secure defaults applied (block inbound, allow outbound, ON)" : "[fail]"); return 0;
            case "block" when args.Length > 1: Console.WriteLine(fw.BlockApplication(args[1]) ? $"[ok] blocked {args[1]}" : "[fail]"); return 0;
            case "unblock" when args.Length > 1: Console.WriteLine(fw.UnblockApplication(args[1]) ? $"[ok] unblocked {args[1]}" : "[fail]"); return 0;
            default: Console.Error.WriteLine("usage: manticore firewall status|on|off|secure|block <exe>|unblock <exe>"); return 1;
        }
    }

    // ─── مجوز تجاری (آفلاین، امضاشده با ECDSA) ────────────────────────────────

    /// <summary>نمایش سطح‌های مجوز و قابلیت‌های هر سطح (برای مقایسه و تصمیم خرید).</summary>
    private static int CmdFeatures(string[] args)
    {
        var status = Manticore.Update.LicenseService.Load();
        Console.WriteLine($"current tier : {status.Tier} ({(status.Valid ? "licensed" : "free")})");
        Console.WriteLine();
        Console.WriteLine("tier        max seats  features");
        foreach (var tier in new[] { Manticore.Update.LicenseTier.Community, Manticore.Update.LicenseTier.Pro, Manticore.Update.LicenseTier.Enterprise })
        {
            var features = Manticore.Update.LicenseService.FeaturesFor(tier);
            Console.WriteLine($"{tier,-11} {Manticore.Update.LicenseService.MaxSeatsFor(tier),9}  {string.Join(", ", features)}");
        }
        Console.WriteLine();
        Console.WriteLine("Community: full core protection for free (1 seat).");
        Console.WriteLine("Pro / Enterprise add commercial features: EDR auto-response, TLS inspection,");
        Console.WriteLine("priority updates, multi-seat licensing and support.");
        Console.WriteLine();
        Console.WriteLine("What is enforced in code today: seats (max per tier), multi-seat lease");
        Console.WriteLine("(one signed lease per device in %LOCALAPPDATA%\\Manticore\\seats, 6h heartbeat),");
        Console.WriteLine("edr-auto-response, tls-inspection and priority-updates (interval 6h -> 1h).");
        Console.WriteLine("central-policy, sso and sla-24h are contract/SLA items, not enforced flags.");
        return 0;
    }

    private static int CmdLicense(string[] args)
    {
        var path = args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal)
            ? args[0] : LicenseService.DefaultLicensePath;
        var status = LicenseService.Load(path);
        Console.WriteLine($"[i] license file : {path}");
        Console.WriteLine($"[{(status.Valid ? "ok" : "info")}] {status.Message}");
        Console.WriteLine($"    tier     : {status.Tier}");
        if (status.Payload is { } p)
        {
            Console.WriteLine($"    holder   : {p.Holder} <{p.Email}>");
            Console.WriteLine($"    id       : {p.LicenseId}");
            Console.WriteLine($"    seats    : {p.Seats}");
            Console.WriteLine($"    issued   : {p.IssuedAt:yyyy-MM-dd}");
            Console.WriteLine($"    expires  : {(p.ExpiresAt is null ? "never (perpetual)" : p.ExpiresAt.Value.ToString("yyyy-MM-dd"))}");
            Console.WriteLine($"    features : {(p.Features.Count == 0 ? "*" : string.Join(", ", p.Features))}");
            Console.WriteLine(p.DeviceFingerprint is null
                ? "    binding  : none (portable license)"
                : $"    binding  : device {p.DeviceFingerprint}" +
                  (status.DeviceMismatch ? "  ← this device does not match" : ""));
        }
        Console.WriteLine($"    key id   : {(status.KeyId.Length == 0 ? "-" : status.KeyId)}");
        if (status.Valid)
        {
            // سیاست سطح: seats مؤثر و فاصلهٔ به‌روزرسانی همان چیزی است که برنامه اعمال می‌کند.
            Console.WriteLine($"    seats max: {Manticore.Update.LicenseService.EffectiveSeats(status)}/{Manticore.Update.LicenseService.MaxSeatsFor(status.Tier)}");
            Console.WriteLine($"    update   : every {Manticore.Update.LicenseService.UpdateIntervalHours(status)}h");
        }
        return status.Valid ? 0 : 2;
    }

    /// <summary>
    /// رزرو/نمایش نشست‌های هم‌زمان مجوز (multi-seat).
    /// <para>
    /// نشست‌ها فایل‌های امضاشده در پوشهٔ داده هستند؛ سقف مؤثر از سطح مجوز می‌آید و
    /// برای مجوز بدون <c>multi-seat</c> به ۱ محدود می‌شود. برای رزرو کردن نشست،
    /// کلید خصوصی فروشنده لازم است (فقط ابزار داخلی فروشنده؛ کاربر عادی هرگز آن را
    /// ندارد). بدون کلید، فقط وضعیت نشان داده می‌شود.
    /// </para>
    /// </summary>
    private static int CmdSeat(string[] args)
    {
        var sub = args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal)
            ? args[0].ToLowerInvariant() : "status";
        string? dir = null, licensePath = null, keyPath = null;
        for (var i = 1; i < args.Length; i++)
        {
            var a = args[i];
            var next = i + 1 < args.Length ? args[i + 1] : null;
            switch (a)
            {
                case "--dir" when next is not null: dir = next; i++; break;
                case "--license" when next is not null: licensePath = next; i++; break;
                case "--key" when next is not null: keyPath = next; i++; break;
            }
        }
        var status = LicenseService.Load(licensePath);
        var seatDir = dir ?? Manticore.Update.SeatLeaseService.DefaultSeatDir;
        if (sub == "list")
        {
            if (!status.Valid || status.Payload is not { } lp)
            {
                Console.Error.WriteLine($"[error] {status.Message}");
                return 2;
            }
            var leases = Manticore.Update.SeatLeaseService.LiveLeases(seatDir, lp.LicenseId, DateTime.UtcNow, out var bad);
            Console.WriteLine($"[i] seats dir : {seatDir}");
            Console.WriteLine($"[i] license   : {lp.LicenseId} ({status.Tier})");
            Console.WriteLine($"[i] live      : {leases.Count}/{Manticore.Update.LicenseService.EffectiveSeats(status)}");
            foreach (var l in leases)
                Console.WriteLine($"    {l.MachineId,-24} {l.Holder,-20} last seen {l.LastSeen:u}");
            if (bad > 0) Console.WriteLine($"[!] {bad} unreadable/unsigned lease file(s) ignored");
            return 0;
        }
        if (sub == "release")
        {
            var released = Manticore.Update.SeatLeaseService.Release(status, seatDir);
            Console.WriteLine($"[{(released ? "ok" : "info")}] {(released ? "seat lease released for this device" : "no seat lease held by this device")}");
            return released ? 0 : 0;
        }
        if (sub == "reserve")
        {
            if (keyPath is not null && !File.Exists(keyPath))
            {
                Console.Error.WriteLine($"[error] private key not found: {keyPath}");
                return 1;
            }
            var pem = keyPath is null ? null : File.ReadAllText(keyPath);
            var r = Manticore.Update.SeatLeaseService.Reserve(status, seatDir, privateKeyPem: pem);
            Console.WriteLine($"[{(r.Allowed ? "ok" : "deny")}] {r.Message}");
            return r.Allowed ? 0 : 3;
        }
        // status (پیش‌فرض)
        Console.WriteLine($"[i] seats dir : {seatDir}");
        Console.WriteLine($"[{(status.Valid ? "ok" : "info")}] {status.Message}");
        if (status.Valid)
        {
            var effective = Manticore.Update.LicenseService.EffectiveSeats(status);
            var multi = Manticore.Update.LicenseService.HasFeature(status, Manticore.Update.LicenseService.FeatureNames.MultiSeat);
            Console.WriteLine($"    seats    : {effective} (multi-seat: {(multi ? "yes" : "no")})");
            if (status.Payload is { } lp2)
            {
                var leases = Manticore.Update.SeatLeaseService.LiveLeases(seatDir, lp2.LicenseId, DateTime.UtcNow, out var bad);
                Console.WriteLine($"    in use   : {leases.Count}/{effective}");
                foreach (var l in leases)
                    Console.WriteLine($"      {l.MachineId,-24} last seen {l.LastSeen:u}");
                if (bad > 0) Console.WriteLine($"[!] {bad} unreadable/unsigned lease file(s) ignored");
            }
        }
        return 0;
    }

    /// <summary>
    /// SSO/SAML (سطح Enterprise): تولید متادیتای SP، ساخت AuthnRequest و بررسی
    /// Assertion امضاشده با گواهی IdP. خروجی ماشین‌خوان برای استفاده در کنسول/اسکریپت.
    /// </summary>
    private static int CmdSso(string[] args)
    {
        var sub = args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal)
            ? args[0].ToLowerInvariant() : "";
        if (sub == "metadata" && args.Length >= 3)
        {
            Console.WriteLine(SamlService.BuildSpMetadata(args[1], args[2]));
            return 0;
        }
        if (sub == "request" && args.Length >= 4)
        {
            var xml = SamlService.BuildAuthnRequest(args[1], args[2], args[3], Guid.NewGuid().ToString("N"), DateTime.UtcNow);
            Console.WriteLine($"[i] redirect url: {args[1]}?SAMLRequest={SamlService.EncodeAuthnRequest(xml)}");
            Console.WriteLine(xml);
            return 0;
        }
        if (sub == "verify" && args.Length >= 3)
        {
            if (!File.Exists(args[1]))
            {
                Console.Error.WriteLine($"[error] assertion file not found: {args[1]}");
                return 1;
            }
            var cert = args[2];
            if (File.Exists(cert)) cert = File.ReadAllText(cert).Trim();
            var result = SamlService.ValidateAssertion(File.ReadAllText(args[1]), cert, DateTime.UtcNow);
            Console.WriteLine($"[{(result.Valid ? "ok" : "fail")}] {result.Message}");
            if (result.Valid) Console.WriteLine($"    subject: {result.Subject}\n    issuer : {result.Issuer}");
            return result.Valid ? 0 : 1;
        }
        Console.Error.WriteLine("usage: manticore sso metadata <entity-id> <acs-url> | request <idp-url> <acs-url> <sp-entity-id> | verify <assertion.xml> <idp-cert.b64>");
        return 1;
    }

    /// <summary>
    /// کنسول مدیریت مرکزی: سیاست سازمان (<c>central-policy.json</c>) را می‌بیند و
    /// اعمال می‌کند، گزارش وضعیت دستگاه را می‌سازد و گزارش چند دستگاه را جمع می‌زند.
    /// سیاست فقط با قابلیت <c>central-policy</c> (سطح Enterprise) اعمال می‌شود.
    /// </summary>
    private static int CmdCentral(string[] args)
    {
        var sub = args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal)
            ? args[0].ToLowerInvariant() : "status";
        string? dataDir = null, licensePath = null, outPath = null;
        for (var i = 1; i < args.Length; i++)
        {
            var a = args[i];
            var next = i + 1 < args.Length ? args[i + 1] : null;
            switch (a)
            {
                case "--data-dir" when next is not null: dataDir = next; i++; break;
                case "--license" when next is not null: licensePath = next; i++; break;
                case "--out" when next is not null: outPath = next; i++; break;
            }
        }
        dataDir ??= FindDataDir();
        var settingsPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "settings.json");
        var status = LicenseService.Load(licensePath);
        var policyPath = Manticore.Core.Policy.CentralPolicy.PolicyPathFor(dataDir);
        var policy = Manticore.Core.Policy.CentralPolicy.LoadFromFile(policyPath);
        var allowed = LicenseService.HasFeature(status, Manticore.Core.Policy.CentralPolicy.FeatureName);

        if (sub == "status")
        {
            Console.WriteLine($"[i] policy file : {policyPath}");
            if (!policy.IsLoaded)
            {
                Console.WriteLine("[info] no central policy is applied on this device");
            }
            else
            {
                Console.WriteLine($"[ok] policy loaded: {policy.Name} ({policy.Organization})");
                Console.WriteLine($"     exclusions: {policy.Exclusions.Count}, update sources: {policy.ExtraUpdateSources.Count}");
            }
            Console.WriteLine($"[{(allowed ? "ok" : "info")}] central-policy feature: {(allowed ? "licensed" : "not licensed (Enterprise)")}");
            return 0;
        }

        if (sub == "apply")
        {
            if (!policy.IsLoaded)
            {
                Console.Error.WriteLine("[error] no central-policy.json in the data folder");
                return 1;
            }
            if (!allowed)
            {
                Console.Error.WriteLine("[deny] the central-policy feature is not licensed (Enterprise tier required)");
                return 3;
            }
            var settings = SettingsStore.Load(settingsPath);
            policy.Apply(settings);
            SettingsStore.Save(settingsPath, settings);
            Console.WriteLine($"[ok] central policy applied to {settingsPath}");
            Console.WriteLine($"     protection level: {Manticore.Core.Settings.ProtectionLevelPolicy.Name(settings.Level)}");
            Console.WriteLine($"     exclusions: {settings.Exclusions.Count}, update sources: {settings.ExtraUpdateSources.Count}");
            return 0;
        }

        if (sub == "report")
        {
            var settings = SettingsStore.Load(settingsPath);
            var applied = policy.IsLoaded && allowed;
            if (applied) policy.Apply(settings);
            var id = DeviceIdentity.Current();
            var features = status.Valid ? LicenseService.FeaturesFor(status.Tier).ToList() : new List<string>();
            var report = Manticore.Core.Policy.CentralReport.Build(
                settings, applied ? policy : null, id.MachineId, id.UserName, ProductVersion,
                status.Payload?.LicenseId ?? string.Empty, status.Tier.ToString(), status.Valid,
                status.ExpiresAt, features);
            var json = report.ToJson();
            if (outPath is not null)
            {
                File.WriteAllText(outPath, json);
                Console.WriteLine($"[ok] report written to {outPath}");
            }
            else
            {
                Console.WriteLine(json);
            }
            return 0;
        }

        if (sub == "aggregate")
        {
            var dir = args.Length > 1 && !args[1].StartsWith("--", StringComparison.Ordinal)
                ? args[1] : Environment.CurrentDirectory;
            if (!Directory.Exists(dir))
            {
                Console.Error.WriteLine($"[error] report folder not found: {dir}");
                return 1;
            }
            var reports = new List<Manticore.Core.Policy.CentralReport>();
            var skipped = 0;
            foreach (var file in Directory.EnumerateFiles(dir, "*.json", SearchOption.TopDirectoryOnly))
            {
                var r = Manticore.Core.Policy.CentralReport.FromJson(File.ReadAllText(file));
                if (r is null) { skipped++; continue; }
                reports.Add(r);
            }
            Console.WriteLine($"[i] reports: {reports.Count} (skipped {skipped} unreadable)");
            Console.WriteLine("machine                   user              tier        level   policy  exclusions  license");
            foreach (var r in reports.OrderBy(r => r.MachineId, StringComparer.OrdinalIgnoreCase))
            {
                Console.WriteLine($"{r.MachineId,-25} {r.User,-17} {r.LicenseTier,-11} {r.ProtectionLevel,-7} " +
                                  $"{(r.PolicyApplied ? "yes" : "no"),-7} {r.ExclusionsCount,10}  " +
                                  $"{(r.LicenseValid ? "valid" : "invalid")}");
            }
            var aggregate = new
            {
                generated_at = DateTime.UtcNow,
                devices = reports.Count,
                licensed = reports.Count(r => r.LicenseValid),
                policy_applied = reports.Count(r => r.PolicyApplied),
                by_tier = reports.GroupBy(r => r.LicenseTier).ToDictionary(g => g.Key, g => g.Count()),
                by_level = reports.GroupBy(r => r.ProtectionLevel).ToDictionary(g => g.Key, g => g.Count()),
            };
            var aggregateJson = System.Text.Json.JsonSerializer.Serialize(aggregate,
                new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
            if (outPath is not null)
            {
                File.WriteAllText(outPath, aggregateJson);
                Console.WriteLine($"[ok] aggregate written to {outPath}");
            }
            return 0;
        }

        Console.Error.WriteLine("usage: manticore central status | apply | report | aggregate <dir> [--out <file.json>]");
        return 1;
    }

    /// <summary>
    /// چاپ شناسهٔ دستگاه و اثر انگشت «دستگاه + کاربر» این رایانه. خروجی اثر انگشت
    /// برای گره‌زدن مجوز به این دستگاه به <c>license-issue --device</c> داده می‌شود.
    /// </summary>
    private static int CmdLicenseDevice(string[] args)
    {
        var id = DeviceIdentity.Current();
        if (args.Contains("--fingerprint", StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine(id.Fingerprint);
            return 0;
        }
        Console.WriteLine($"machine    : {id.MachineId}");
        Console.WriteLine($"user       : {id.UserName}");
        Console.WriteLine($"fingerprint: {id.Fingerprint}");
        Console.WriteLine("[i] به‌روزرسانی: manticore license-issue <private.pem> <holder> --device " + id.Fingerprint);
        return 0;
    }

    private static int CmdLicenseKeygen(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("usage: manticore license-keygen <private.pem>");
            return 1;
        }
        var (pem, pub) = LicenseService.GenerateKeyPair();
        WriteFileAtomic(args[0], pem);
        // کلید خصوصی فروشنده: هر کسی که این فایل را بخواند می‌تواند مجوز جعل کند.
        // روی ویندوز ACL فایل به کاربر جاری/Administrators/System محدود می‌شود و
        // اگر این کار ممکن نباشد صریح هشدار داده می‌شود.
        var locked = Manticore.Core.Settings.DataFolderAcl.ApplyToFile(args[0]);
        Console.WriteLine($"[ok] private key written to {args[0]} (keep it secret, never commit)");
        if (!locked && OperatingSystem.IsWindows())
            Console.WriteLine("[warn] could not restrict the key file ACL; check permissions manually.");
        Console.WriteLine($"[i] pin this public key in LicenseService.VendorPublicKeyBase64:");
        Console.WriteLine($"    {pub}");
        return 0;
    }

    private static int CmdLicenseIssue(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: manticore license-issue <private.pem> <holder> [--tier pro] [--email <e>] [--days <n>] [--seats <n>] [--features a,b] [--device <fingerprint>] [--out <license.json>]");
            Console.Error.WriteLine("  --device <fingerprint>  مجوز را به دستگاه/کاربر با این اثر انگشت گره می‌زند (خروجی `manticore license device`).");
            return 1;
        }
        var keyPath = args[0];
        var holder = args[1];
        var payload = new LicensePayload
        {
            LicenseId = "MAN-" + Guid.NewGuid().ToString("N")[..12].ToUpperInvariant(),
            Holder = holder,
            Tier = "pro",
            IssuedAt = DateTime.UtcNow,
            Seats = 1,
        };
        string outPath = LicenseService.DefaultLicensePath;
        for (var i = 2; i < args.Length; i++)
        {
            var a = args[i];
            string? next = i + 1 < args.Length ? args[i + 1] : null;
            switch (a)
            {
                case "--tier" when next is not null: payload.Tier = next; i++; break;
                case "--email" when next is not null: payload.Email = next; i++; break;
                case "--seats" when next is not null && int.TryParse(next, out var seats): payload.Seats = seats; i++; break;
                case "--days" when next is not null && int.TryParse(next, out var days):
                    payload.ExpiresAt = DateTime.UtcNow.AddDays(days); i++; break;
                case "--features" when next is not null:
                    payload.Features = next.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(); i++; break;
                case "--device" when next is not null:
                    payload.DeviceFingerprint = next.Trim();
                    payload.MachineId = next.StartsWith(DeviceIdentity.IdPrefix, StringComparison.Ordinal)
                        ? next.Trim() : null;
                    i++; break;
                case "--out" when next is not null: outPath = next; i++; break;
            }
        }
        if (!File.Exists(keyPath)) { Console.Error.WriteLine($"[error] private key not found: {keyPath}"); return 1; }
        var file = LicenseService.Issue(payload, File.ReadAllText(keyPath));
        WriteFileAtomic(outPath, LicenseService.Serialize(file));
        Console.WriteLine($"[ok] license {payload.LicenseId} issued for {holder} ({payload.Tier})");
        Console.WriteLine(payload.DeviceFingerprint is null
            ? "     binding: none (portable license)"
            : $"     binding: device {payload.DeviceFingerprint}");
        Console.WriteLine($"     written to {outPath}");
        return 0;
    }

    // ─── به‌روزرسانی باینری برنامه ─────────────────────────────────────────────

    private static async Task<int> CmdAppUpdateAsync(string[] args)
    {
        var sub = args.Length > 0 ? args[0].ToLowerInvariant() : "check";
        var source = args.Length > 1 ? args[1] : SignatureUpdateSources.Primary;
        using var svc = new ProductUpdateService();
        var check = await svc.CheckAsync(source, ProductVersion).ConfigureAwait(false);
        Console.WriteLine($"[i] current version: {check.CurrentVersion}");
        Console.WriteLine($"[i] source: {source}");
        Console.WriteLine($"[{(check.UpdateAvailable ? "!" : "ok")}] {check.Message}");
        if (!check.UpdateAvailable || check.Release is null) return check.UpdateAvailable ? 0 : 0;
        Console.WriteLine($"    release : {check.Release.Version} ({check.Release.PublishedAt:yyyy-MM-dd})");
        Console.WriteLine($"    url     : {check.Release.Url}");
        Console.WriteLine($"    sha256  : {check.Release.Sha256}");
        if (sub != "download") return 0;
        var dir = Path.Combine(Path.GetTempPath(), "manticore-app-update");
        var (path, message) = await svc.DownloadAsync(check.Release, dir).ConfigureAwait(false);
        Console.WriteLine($"[{(path is null ? "fail" : "ok")}] {message}");
        if (path is null) return 1;
        Console.WriteLine($"    package : {path}");

        // نصب (یا فقط آزمایش) بستهٔ دانلودشده در پوشهٔ برنامه.
        var installDir = args.Length > 2 ? args[2] : AppContext.BaseDirectory;
        var dryRun = sub == "download" && args.Contains("--dry-run", StringComparer.OrdinalIgnoreCase);
        var installer = new ProductUpdateInstaller(installDir);
        var result = installer.Install(check.Release, path, dryRun);
        Console.WriteLine($"[{(result.Success ? "ok" : "fail")}] {result.Message}");
        return result.Success ? 0 : 1;
    }
}
