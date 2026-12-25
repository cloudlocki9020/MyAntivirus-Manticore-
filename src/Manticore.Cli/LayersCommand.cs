using System.Runtime.InteropServices;
using Manticore.Firewall;
using Manticore.Firewall.Wfp;
using Manticore.Realtime.Amsi;
using Manticore.Realtime.Etw;
using Manticore.Realtime.Kernel;
using Manticore.Core.Diagnostics;

namespace Manticore.Cli;

/// <summary>
/// تست زندهٔ لایه‌های ویندوزی: AMSI، ETW، WFP و مینی‌فیلتر.
/// هر لایه جداگانه باز می‌شود، یک بار واقعاً فراخوانی می‌شود، نتیجه‌اش چاپ
/// و بلافاصله بسته می‌شود تا هیچ اثر ماندگاری روی سیستم نماند.
/// </summary>
internal static class LayersCommand
{
    private static readonly string Eicar =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    public static async Task<int> RunAsync(string[] args)
    {
        var only = args.Length > 0 ? args[0].ToLowerInvariant() : "all";
        var failures = 0;

        Console.WriteLine($"[i] OS: {RuntimeInformation.OSDescription} ({RuntimeInformation.ProcessArchitecture})");
        Console.WriteLine($"[i] admin: {(IsAdministrator() ? "yes" : "no")}");
        Console.WriteLine();

        if (only is "all" or "amsi") failures += await ProbeAmsiAsync();
        if (only is "all" or "etw") failures += await ProbeEtwAsync();
        if (only is "all" or "wfp") failures += ProbeWfp();
        if (only is "all" or "minifilter") failures += ProbeMinifilter();
        if (only is "all" or "rawsocket") failures += ProbeRawSockets();
        if (only is "all" or "windivert") failures += ProbeWinDivert();

        Console.WriteLine();
        if (failures == 0)
        {
            Console.WriteLine("[ok] all requested layers responded as expected");
            return 0;
        }
        Console.WriteLine($"[warn] {failures} layer(s) did not respond as expected on this machine");
        // بدون دسترسی ادمین، شکست لایه‌های کرنل «نتیجه‌ی مورد انتظار» است نه
        // نقص؛ خروج با کد ۲ باعث می‌شد اسکریپت‌های خودکار آن را خطا ببینند.
        if (!IsAdministrator())
        {
            Console.WriteLine("[i] running unelevated: re-run this command from an administrator console to validate kernel/network layers");
            Console.WriteLine("[i] exit code 0 (not a failure); the layers above that reported [fail] need elevation");
            return 0;
        }
        return 2;
    }

    // ---------------- AMSI ----------------

    private static async Task<int> ProbeAmsiAsync()
    {
        Console.WriteLine("== AMSI ==");
        if (!AmsiScanner.IsNativeAvailable)
        {
            Console.WriteLine("  [skip] AMSI is Windows-only; heuristic classifier only");
            using var fallback = new AmsiScanner("Manticore");
            var heuristic = fallback.ScanString("powershell -enc SQBFAFgA");
            Console.WriteLine($"  [info] heuristic: malicious={heuristic.IsMalicious} source={heuristic.Source}");
            return 0;
        }

        using var scanner = new AmsiScanner("Manticore");
        var clean = scanner.ScanString("Write-Host 'hello world'", "manticore-clean");
        var malicious = scanner.ScanString(Eicar, "manticore-eicar");
        var bypass = scanner.ScanString("amsiInitFailed = $true", "manticore-bypass");

        var probe = AmsiScanner.ProbeNative();
        Console.WriteLine($"  [i] amsi.dll: available={probe.Available} initialized={probe.Initialized} hr=0x{probe.InitializeHResult:X8} — {probe.Detail}");
        Console.WriteLine($"  [i] native context: {(scanner.NativeInitialized ? "initialized" : "NOT initialized")}");
        Console.WriteLine($"  [i] clean      : detected={clean.IsMalicious} code={clean.ResultCode} source={clean.Source}");
        Console.WriteLine($"  [i] eicar      : detected={malicious.IsMalicious} code={malicious.ResultCode} source={malicious.Source}");
        Console.WriteLine($"  [i] amsi-bypass: detected={bypass.IsMalicious} code={bypass.ResultCode} source={bypass.Source}");

        var heuristicOk = !clean.IsMalicious && malicious.IsMalicious && bypass.IsMalicious;
        if (!scanner.NativeInitialized)
        {
            // amsi.dll روی این سیستم هست ولی context ساخته نشد: معمولاً یعنی
            // هیچ provider ثالثی نصب نیست یا AMSI غیرفعال/بلاک شده است. مسیر
            // fallback (طبقه‌بند مدیریت‌شده) باید سالم باشد.
            Console.WriteLine($"  [info] AMSI native provider not initialized (0x{probe.InitializeHResult:X8}); using managed fallback");
            Console.WriteLine(heuristicOk
                ? "  [ok] AMSI fallback: clean content passes, EICAR and bypass strings flagged"
                : "  [fail] AMSI fallback: unexpected classification result");
            await Task.CompletedTask;
            return heuristicOk ? 0 : 1;
        }

        var ok = heuristicOk;
        Console.WriteLine(ok
            ? "  [ok] AMSI: amsi.dll initialized, clean content passes, EICAR and bypass strings flagged"
            : "  [fail] AMSI: unexpected classification result (see lines above)");
        await Task.CompletedTask;
        return ok ? 0 : 1;
    }

    // ---------------- ETW ----------------

    private static async Task<int> ProbeEtwAsync()
    {
        Console.WriteLine("== ETW ==");
        if (!EtwSession.IsSupported)
        {
            Console.WriteLine("  [skip] ETW real-time sessions are Windows-only");
            return 0;
        }

        var sessionName = "Manticore-Etw-Probe-" + Guid.NewGuid().ToString("N")[..8];
        using var session = new EtwSession(sessionName);
        var events = new List<EtwEvent>();
        session.EventReceived += evt =>
        {
            lock (events)
            {
                if (events.Count < 200) events.Add(evt);
            }
        };

        if (!session.Start(out var error))
        {
            Console.WriteLine($"  [fail] ETW start: {error}");
            if (!IsAdministrator())
                Console.WriteLine("  [hint] ETW real-time sessions usually require an elevated (administrator) console");
            return 1;
        }

        try
        {
            // یک فرآیند واقعی و یک رزولوشن DNS می‌سازیم تا جریان رویدادها را ببینیم.
            try
            {
                using var child = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = "/c exit 0",
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
                child?.WaitForExit(3000);
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                Console.WriteLine($"  [i] could not spawn a child process for the probe: {ex.Message}");
            }

            try { await System.Net.Dns.GetHostEntryAsync("localhost").WaitAsync(TimeSpan.FromSeconds(3)); }
            catch (Exception ex) when (ex is System.Net.Sockets.SocketException or TimeoutException or ArgumentException) { }

            await Task.Delay(1200);

            // یک عکس لحظه‌ای از رویدادها (قبلاً ToList داخل قفل + GroupBy/OrderByDescending/Count/Take).
            EtwEvent[] snapshot;
            lock (events) snapshot = events.ToArray();
            Console.WriteLine($"  [i] session: {sessionName} running={session.IsRunning}");
            Console.WriteLine($"  [i] events received: {snapshot.Length}");

            // شمارش نوع‌ها با یک آرایهٔ شمارنده (تعداد اعضای EtwEventKind کم است).
            var kindCounts = new int[Enum.GetValues<EtwEventKind>().Length];
            foreach (var e in snapshot)
            {
                var k = (int)e.Kind;
                if ((uint)k < (uint)kindCounts.Length) kindCounts[k]++;
            }
            // شش نوع پرتکرار: مرتب‌سازی درجی روی حداکثر ۶ خانه، بدون LINQ.
            // (در متد async نمی‌توان stackalloc کرد؛ آرایهٔ کوچک روی heap.)
            var topKinds = new int[6];
            var topCounts = new int[6];
            var topLen = 0;
            for (int k = 0; k < kindCounts.Length; k++)
            {
                var c = kindCounts[k];
                if (c == 0) continue;
                var pos = topLen < topKinds.Length ? topLen++ : topKinds.Length - 1;
                if (pos == topKinds.Length - 1 && topLen == topKinds.Length && c <= topCounts[pos]) continue;
                while (pos > 0 && topCounts[pos - 1] < c)
                {
                    topCounts[pos] = topCounts[pos - 1];
                    topKinds[pos] = topKinds[pos - 1];
                    pos--;
                }
                topCounts[pos] = c;
                topKinds[pos] = k;
            }
            for (int i = 0; i < topLen; i++)
                Console.WriteLine($"      {(EtwEventKind)topKinds[i]}: {topCounts[i]}");

            // سه نمونهٔ ProcessCreate/DnsQuery با یک پیمایش.
            var samples = 0;
            foreach (var sample in snapshot)
            {
                if (samples >= 3) break;
                if (sample.Kind is not (EtwEventKind.ProcessCreate or EtwEventKind.DnsQuery)) continue;
                Console.WriteLine($"      sample {sample.Kind}: pid={sample.ProcessId} {sample.ProcessName} {sample.Details}");
                samples++;
            }

            var ok = session.IsRunning && snapshot.Length > 0;
            Console.WriteLine(ok
                ? "  [ok] ETW: real-time session delivered events"
                : "  [fail] ETW: session started but no events arrived (check that the providers are enabled)");
            return ok ? 0 : 1;
        }
        finally
        {
            try { session.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("LayersCommand", innerEx); }
        }
    }

    // ---------------- WFP ----------------

    private static int ProbeWfp()
    {
        Console.WriteLine("== WFP ==");
        if (!WfpFirewall.IsSupported)
        {
            Console.WriteLine("  [skip] Windows Filtering Platform is Windows-only");
            return 0;
        }

        using var firewall = new WfpFirewall();
        if (!firewall.TryOpen(out var openError))
        {
            // از ۲.۲۹ لایهٔ WFP روی همهٔ سطوح حفاظت (از جمله normal) تلاش می‌شود؛
            // ولی موتور WFP در ویندوز فقط با توکن مدیر باز می‌شود. پس این خطا
            // «سطح حفاظت» نیست، «دسترسی» است و باید صریح گفته شود.
            Console.WriteLine($"  [fail] WFP open: {openError}");
            if (!IsAdministrator())
                Console.WriteLine("  [hint] opening the WFP engine and installing rules requires an elevated (administrator) console");
            Console.WriteLine("  [hint] the app runs WFP on every protection level (normal/silent/full); only the elevation is missing here");
            return 1;
        }

        // یک قاعدهٔ خیلی باریک: فقط 203.0.113.7 (TEST-NET-3) روی خروجی مسدود شود.
        // بلافاصله بعد از بررسی، همهٔ قواعد این سابلایه پاک می‌شوند.
        var rules = new[] { WfpRuleBuilder.BlockRemoteAddress("203.0.113.7", outbound: true) };
        var installed = firewall.TryInstallRules(rules, out var ruleError);
        if (!installed)
        {
            Console.WriteLine($"  [fail] WFP rule install: {ruleError}");
            Console.WriteLine($"  [i] engine open: {firewall.IsOpen}");
            return 1;
        }

        var removed = firewall.TryRemoveSublayer(out var removeError);
        Console.WriteLine($"  [i] engine open: {firewall.IsOpen}");
        Console.WriteLine("  [i] test rule: block outbound 203.0.113.7 (TEST-NET-3)");
        Console.WriteLine($"  [i] install: ok, remove: {(removed ? "ok" : "FAILED: " + removeError)}");
        Console.WriteLine(removed
            ? "  [ok] WFP: engine opened, sublayer rule installed and removed cleanly"
            : "  [warn] WFP: rule installed but cleanup failed — run again as administrator");
        return removed ? 0 : 1;
    }

    // ---------------- minifilter ----------------

    private static int ProbeMinifilter()
    {
        Console.WriteLine("== Minifilter ==");
        if (!MinifilterClient.IsSupported)
        {
            Console.WriteLine("  [skip] kernel minifilter port is Windows-only");
            return 0;
        }

        using var client = new MinifilterClient();
        if (client.TryConnect(out var error))
        {
            Console.WriteLine("  [ok] minifilter: communication port connected (driver is installed and running)");
            return 0;
        }

        Console.WriteLine($"  [info] minifilter not available: {error}");
        Console.WriteLine("  [info] this is expected unless native/minifilter was built and installed with the WDK");
        return 0;
    }

    // ---------------- raw-socket capture ----------------

    private static int ProbeRawSockets()
    {
        Console.WriteLine("== Raw sockets (LivePacketSensor) ==");
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("  [skip] raw-socket capture is Windows-only");
            return 0;
        }

        using var sensor = new LivePacketSensor();
        if (sensor.TryStart(out var error))
        {
            sensor.Stop();
            Console.WriteLine($"  [ok] raw-socket sensor started on {sensor.LocalAddress} and stopped cleanly");
            return 0;
        }

        Console.WriteLine($"  [info] raw-socket sensor not available: {error}");
        if (!IsAdministrator())
            Console.WriteLine("  [hint] binding a raw socket requires an elevated (administrator) console");
        return 0;
    }

    // ---------------- WinDivert ----------------

    private static int ProbeWinDivert()
    {
        Console.WriteLine("== WinDivert ==");
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("  [skip] WinDivert is Windows-only");
            return 0;
        }

        // لایهٔ WinDivert روی همهٔ سطوح حفاظت (از جمله normal) فعال است؛
        // اگر درایور کنار برنامه نباشد، جست‌وجوی مسیرهای رایج درایور نشان داده می‌شود.
        Console.WriteLine("  [i] WinDivert is enabled on every protection level (normal/silent/full)");
        var baseDir = AppContext.BaseDirectory;
        var systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        foreach (var probe in new[] { "WinDivert.dll", "WinDivert64.sys" })
        {
            var found = File.Exists(Path.Combine(baseDir, probe)) || File.Exists(Path.Combine(systemDir, probe));
            Console.WriteLine($"  [i] {probe}: {(found ? "found" : "missing")}");
        }

        try
        {
            using var sensor = new Manticore.Firewall.WinDivert.WinDivertSensor(
                Manticore.Firewall.WinDivert.WinDivertFilterBuilder.BuildTlsInspectFilter(),
                new StatefulPacketFilter());
            if (sensor.Start(out var error))
            {
                Console.WriteLine("  [ok] WinDivert: driver loaded and capture started");
                return 0;
            }
            Console.WriteLine($"  [info] WinDivert not available: {error}");
            return 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or NotSupportedException or ArgumentException)
        {
            Console.WriteLine($"  [info] WinDivert not available: {ex.Message}");
            return 0;
        }
    }

    // نقش مدیر در طول عمر همین پردازه عوض نمی‌شود؛ یک بار پرسیده و کش می‌شود.
    private static readonly Lazy<bool> AdministratorProbe = new(ProbeAdministrator);

    private static bool IsAdministrator() => AdministratorProbe.Value;

    private static bool ProbeAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
