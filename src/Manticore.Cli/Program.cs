using Manticore.Core;
using Manticore.Core.Engines;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.Settings;
using Manticore.Core.ThreatManagement;
using Manticore.Firewall;
using Manticore.Realtime;
using Manticore.Update;

namespace Manticore.Cli;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        try { Console.OutputEncoding = System.Text.Encoding.UTF8; }
        catch (Exception ex) when (ex is IOException or PlatformNotSupportedException or UnauthorizedAccessException) { }
        Banner();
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
                case "sign-manifest": return CmdSignManifest(args[1..]);
                case "check-manifest": return CmdCheckManifest(args[1..]);
                case "firewall": return CmdFirewall(args[1..]);
                case "threat": return CmdThreat(args[1..]);
                case "schedule": return CmdSchedule(args[1..]);
                case "selftest": return CmdSelfTest();
                case "version": return 0;
                case "diagnose-startup": return DiagnoseStartupCommand.Run(args[1..]);
                case "netdoctor": return NetDoctorCommand.Run(args[1..]);
                case "layers": return await LayersCommand.RunAsync(args[1..]);
                default: Help(); return 1;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[error] {ex.Message}");
            return 1;
        }
    }

    private static void Banner()
    {
        Console.WriteLine("┌──────────────────────────────────────────────┐");
        Console.WriteLine("│  Manticore Security Suite  ·  engine 2.28.0   │");
        Console.WriteLine("└──────────────────────────────────────────────┘");
    }

    private static void Help()
    {
        Console.WriteLine("usage:");
        Console.WriteLine("  manticore scan <path> [--quick|--full] [--quarantine] [--engines] [--report <file.json>]");
        Console.WriteLine("  manticore schedule on <path> [--interval <hours>] [--full] | off");
        Console.WriteLine("  manticore monitor");
        Console.WriteLine("  manticore quarantine list | restore <id> | restore-all | restore-folder <folder> | delete <id>");
        Console.WriteLine("  manticore update [auto|<source-folder-or-url>]");
        Console.WriteLine("  manticore sign-manifest <private-key.pem> <key-id> [data-dir]");
        Console.WriteLine("  manticore check-manifest [data-dir]");
        Console.WriteLine("  manticore layers [all|amsi|etw|wfp|minifilter|rawsocket|windivert]");
        Console.WriteLine("  manticore firewall status | on | off | secure | block <exe> | unblock <exe>");
        Console.WriteLine("  manticore threat posture | harden");
        Console.WriteLine("  manticore selftest");
        Console.WriteLine("  manticore diagnose-startup [startup-log-path]");
        Console.WriteLine("  manticore netdoctor check | fix | run");
    }

    private static string FindDataDir()
    {
        var baseDir = AppContext.BaseDirectory;
        var local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "data");
        var candidates = new[]
        {
            local,
            Path.Combine(baseDir, "data"),
            Path.Combine(Path.GetFullPath(Path.Combine(baseDir, "..")), "data"),
            "data"
        };
        var found = candidates
            .Where(Directory.Exists)
            .Select(d => Path.Combine(d, "signatures.json"))
            .Select(f => (Dir: Path.GetDirectoryName(f)!, Stamp: File.Exists(f) ? File.GetLastWriteTimeUtc(f) : DateTime.MinValue))
            .OrderByDescending(x => x.Stamp)
            .ToList();
        return found.Count > 0 ? found[0].Dir : Path.Combine(baseDir, "data");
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
                engine.Exclusions = SettingsStore.Load(localSettings).Exclusions;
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
        var mode = args.Contains("--full") ? ScanMode.Full
                 : args.Contains("--quick") ? ScanMode.Quick : ScanMode.Custom;
        var act = args.Contains("--quarantine") ? ThreatAction.Quarantine : ThreatAction.LogOnly;
        var useEngines = args.Contains("--engines");
        // گزارش ماشین‌خوان اسکن برای اتوماسیون: --report <file.json>
        var reportIndex = Array.IndexOf(args, "--report");
        var reportPath = reportIndex >= 0 && reportIndex + 1 < args.Length ? args[reportIndex + 1] : null;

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
        foreach (var err in report.Errors.Take(5)) Console.WriteLine($"[skip] {err}");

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
            catch (Exception ex)
            {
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
        var path = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal)) ?? "%SystemDrive%";
        var hours = 24;
        var idx = Array.IndexOf(args, "--interval");
        if (idx >= 0 && idx + 1 < args.Length && int.TryParse(args[idx + 1], out var parsed)) hours = parsed;
        var type = args.Contains("--full") ? "full" : "smart";
        var exe = Environment.ProcessPath ?? "manticore.exe";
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
            threats = report.Threats.Select(t => new
            {
                name = t.ThreatName,
                severity = t.Severity.ToString(),
                detection = t.DetectionType.ToString(),
                path = t.FilePath,
                sha256 = t.Sha256,
                details = t.Details,
            }).ToArray(),
        };
        var json = System.Text.Json.JsonSerializer.Serialize(payload,
            new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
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

        try
        {
            using (virusTotal)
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
        var drives = args.Where(a => a.EndsWith(':') || a.EndsWith(@":\") || Directory.Exists(a)).ToList();
        if (drives.Count == 0) drives = RemovableDeviceScanner.GetRemovableDrives().ToList();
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
        try { await refresher.ConfigureAwait(false); } catch { }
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
                catch (Exception ex) { Console.Error.WriteLine($"[monitor] signature refresh: {ex.Message}"); }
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
        var localDb = Path.Combine(local, "signatures.json");
        var currentDb = Path.Combine(dataDir, "signatures.json");
        if (!File.Exists(localDb) && File.Exists(currentDb)) File.Copy(currentDb, localDb, overwrite: true);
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
        var report = analyzer.Analyze(snapshot);
        if (sub == "posture")
        {
            Console.WriteLine($"[i] posture score {report.Score:0}/100 grade {report.Grade} controls {report.PassedControls}/{report.EvaluatedControls}");
            if (!string.IsNullOrEmpty(snapshot.CollectionError)) Console.WriteLine($"[i] {snapshot.CollectionError}");
            foreach (var f in report.CriticalOrHigh)
                Console.WriteLine($"  [{f.Severity}] {f.Title} — {f.Evidence}");
            return 0;
        }
        if (sub == "harden")
        {
            if (!OperatingSystem.IsWindows()) { Console.WriteLine("[!] Windows-only hardening. Here: not supported."); return 0; }
            var ids = report.Findings.Where(f => f.AutoRemediable).Select(f => f.Id).ToArray();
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
            if (q.Records.Count == 0) { Console.WriteLine("[i] quarantine is empty."); return 0; }
            foreach (var r in q.Records)
                Console.WriteLine($"  {r.Id}  {r.ThreatName,-35} {r.Severity,-8} {r.QuarantinedAt:u}  {r.OriginalPath}");
            return 0;
        }
        if (args[0] == "restore" && args.Length > 1)
        {
            try { q.Restore(args[1]); Console.WriteLine($"[ok] restored {args[1]}"); return 0; }
            catch (Exception ex) { Console.Error.WriteLine($"[fail] {ex.Message}"); return 1; }
        }
        if (args[0] == "restore-all")
        {
            var results = q.RestoreAll();
            if (results.Count == 0) { Console.WriteLine("[i] quarantine is empty."); return 0; }
            foreach (var r in results)
                Console.WriteLine(r.Success ? $"[ok] restored {r.Record.Id} → {r.Record.OriginalPath}" : $"[fail] {r.Record.Id}: {r.Error}");
            var failed = results.Count(r => !r.Success);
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
            var failed = results.Count(r => !r.Success);
            Console.WriteLine($"[i] restored {results.Count - failed}/{results.Count}");
            return failed == 0 ? 0 : 1;
        }
        if (args[0] == "delete" && args.Length > 1) { q.Delete(args[1]); Console.WriteLine($"[ok] deleted {args[1]}"); return 0; }
        Console.Error.WriteLine("usage: manticore quarantine list|restore <id>|restore-all|restore-folder <folder>|delete <id>");
        return 1;
    }

    /// <summary>
    /// امضای دوباره‌ی manifest.json با کلید خصوصی ECDSA P-256 کاربر، بعد از
    /// هر تغییری در signatures.json. کلید خصوصی هیچ‌وقت از این ماشین بیرون نمی‌رود.
    /// </summary>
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
        var dbPath = Path.Combine(dataDir, "signatures.json");
        var manifestPath = Path.Combine(dataDir, "manifest.json");
        if (!File.Exists(keyPath)) { Console.Error.WriteLine($"[error] private key not found: {keyPath}"); return 1; }
        if (!File.Exists(dbPath)) { Console.Error.WriteLine($"[error] database not found: {dbPath}"); return 1; }
        try
        {
            var dbBytes = File.ReadAllBytes(dbPath);
            var db = Manticore.Core.Signatures.SignatureDatabase.LoadFromFile(dbPath);
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(dbBytes)).ToLowerInvariant();
            var manifest = new SignatureManifest
            {
                Version = db.Version,
                PublishedAt = db.UpdatedAt.ToUniversalTime(),
                DatabaseSha256 = hash,
                SigningKeyId = keyId,
                ManifestVersion = 2,
                EntryCount = db.Entries.Count
            };
            var payload = SignatureUpdateService.CanonicalPayload(manifest);
            using var ecdsa = System.Security.Cryptography.ECDsa.Create();
            ecdsa.ImportFromPem(File.ReadAllText(keyPath));
            manifest.SignatureBase64 = Convert.ToBase64String(ecdsa.SignData(
                payload, System.Security.Cryptography.HashAlgorithmName.SHA256));

            var json = System.Text.Json.JsonSerializer.Serialize(manifest, new System.Text.Json.JsonSerializerOptions
            {
                WriteIndented = true,
                Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            });
            File.WriteAllText(manifestPath, json);

            // کلید عمومی را کنار بقیه‌ی کلیدها می‌نویسیم تا تأیید امضا در همان پوشه کار کند.
            var keysDir = Path.Combine(dataDir, "keys");
            Directory.CreateDirectory(keysDir);
            File.WriteAllText(Path.Combine(keysDir, keyId + ".pub"),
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
    /// بررسی سلامت جفت manifest.json/signatures.json در یک پوشهٔ داده: هش دیتابیس،
    /// تعداد ورودی‌ها، نسخه و امضای ECDSA با کلید pin‌شده. خروجی ۰ یعنی سالم.
    /// </summary>
    private static int CmdCheckManifest(string[] args)
    {
        var dataDir = args.Length > 0 ? args[0] : FindDataDir();
        var dbPath = Path.Combine(dataDir, "signatures.json");
        var manifestPath = Path.Combine(dataDir, "manifest.json");
        if (!File.Exists(dbPath)) { Console.Error.WriteLine($"[error] database not found: {dbPath}"); return 1; }
        if (!File.Exists(manifestPath)) { Console.Error.WriteLine($"[error] manifest not found: {manifestPath}"); return 1; }
        try
        {
            var manifest = System.Text.Json.JsonSerializer.Deserialize<Manticore.Update.SignatureManifest>(
                               File.ReadAllBytes(manifestPath),
                               new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (manifest is null) { Console.Error.WriteLine("[error] manifest is not valid JSON"); return 1; }
            var dbBytes = File.ReadAllBytes(dbPath);
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(dbBytes)).ToLowerInvariant();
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
        if (args.Length > 1) { Console.Error.WriteLine("usage: manticore update [auto|<source-folder-or-url>]"); return 1; }
        var requested = args.Length > 0 ? args[0] : "auto";
        var source = requested.Equals("auto", StringComparison.OrdinalIgnoreCase)
            ? SignatureUpdateSources.Primary
            : requested;
        var dataDir = ResolveWritableDataDir();
        var engine = ManticoreEngine.LoadDefault(dataDir);
        using var svc = new AutomaticUpdateService(dataDir);
        var res = await svc.UpdateAsync(source, engine,
            allowFallback: requested.Equals("auto", StringComparison.OrdinalIgnoreCase) || source == SignatureUpdateSources.Primary);
        if (res.FeedResult is { } feed)
        {
            foreach (var outcome in feed.Sources)
                Console.WriteLine(outcome.Success
                    ? $"  [feed ok] {outcome.Id}: +{outcome.ImportedSignatures} sigs, {outcome.Indicators} indicators, {outcome.Vulnerabilities} vulns"
                    : $"  [feed --] {outcome.Id}: {outcome.Message}");
            foreach (var warning in feed.Warnings)
            {
                if (feed.Sources.Any(s => !s.Success && warning.StartsWith(s.Name + ":", StringComparison.Ordinal)))
                    continue;
                Console.WriteLine($"  [warn] {warning}");
            }
        }
        Console.WriteLine(res.Success ? $"[ok] {res.Message} ({res.TotalSignatures} signatures, v{res.Version})" : $"[fail] {res.Message}");
        return res.Success ? 0 : 1;
    }

    private static int CmdSelfTest()
    {
        var (engine, _) = CreateEngine();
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
}
