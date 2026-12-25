using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Manticore.Firewall;
using Manticore.Firewall.Tls;
using Manticore.Firewall.Wfp;
using Manticore.Firewall.WinDivert;
using Manticore.Realtime.Amsi;
using Manticore.Realtime.Etw;
using Manticore.Realtime.Kernel;

namespace Manticore.Cli;

/// <summary>
/// <c>manticore probe</c> — کاوشگر لایه‌های سطح-کرنل. هر لایه جداگانه باز می‌شود،
/// یک فراخوانی واقعی می‌زند، نتیجه‌اش چاپ و بلافاصله بسته می‌شود تا اثری روی سیستم
/// نماند. اگر با دسترسی مدیر اجرا شود، لایه‌هایی که به elevation نیاز دارند
/// (WFP، ETW، raw socket، WinDivert، Windows Firewall) واقعاً تست می‌شوند.
///
/// این دستور جانشین <c>manticore layers</c> است (که حالا فقط یک نام مستعار برای
/// همین دستور است، با همان خروجی و همان کد خروج) و علاوه بر آن دو لایهٔ
/// <c>tls</c> و <c>firewall</c> و خروجی <c>--json</c> را هم دارد.
///
/// کد خروج: ۰ = همه ok · ۲ = با مدیر و شکست · ۳ = بدون مدیر و شکست (یعنی برای
/// تست کامل باید مدیر باشی).
/// </summary>
internal static class ProbeCommand
{
    private const string Eicar =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    private sealed record LayerResult(string Layer, string Status, string Detail);

    private static readonly System.Text.Json.JsonSerializerOptions JsonOptions =
        new() { WriteIndented = true };

    /// <summary>
    /// <paramref name="legacyName"/> = true یعنی از راه نام قدیمی (<c>manticore layers</c>)
    /// صدا زده شده‌ایم. خروجی و کد خروج یکی است؛ فقط در حالت غیرمدیر و شکست، کد ۰
    /// برگردانده می‌شود تا اسکریپت‌های قدیمی (و تست <c>CliLayersExitTests</c>) که انتظار
    /// «شکست بدون ادمین = خطای اسکریپت نیست» را دارند نشکنند.
    /// </summary>
    public static int Run(string[] args, bool legacyName = false)
    {
        var only = "all";
        var json = false;
        foreach (var a in args)
        {
            if (a.Equals("--json", StringComparison.OrdinalIgnoreCase)) { json = true; continue; }
            if (a.StartsWith("--", StringComparison.Ordinal)) continue;
            only = a.ToLowerInvariant();
        }

        var results = new List<LayerResult>();

        Console.WriteLine($"[i] OS: {RuntimeInformation.OSDescription} ({RuntimeInformation.ProcessArchitecture})");
        Console.WriteLine($"[i] admin: {(IsAdministrator() ? "yes" : "no")}");
        Console.WriteLine();

        if (only is "all" or "amsi") results.Add(ProbeAmsi());
        if (only is "all" or "etw") results.Add(ProbeEtw());
        if (only is "all" or "wfp") results.Add(ProbeWfp());
        if (only is "all" or "minifilter") results.Add(ProbeMinifilter());
        if (only is "all" or "rawsocket") results.Add(ProbeRawSockets());
        if (only is "all" or "windivert") results.Add(ProbeWinDivert());
        if (only is "all" or "tls") results.Add(ProbeTlsProxy());
        if (only is "all" or "firewall") results.Add(ProbeSmartFirewall());

        if (json)
        {
            var payload = new
            {
                schema = "manticore.probe/1",
                os = RuntimeInformation.OSDescription,
                architecture = RuntimeInformation.ProcessArchitecture.ToString(),
                admin = IsAdministrator(),
                results
            };
            Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(payload, JsonOptions));
            return LegacyAdjusted(ExitCode(results), legacyName);
        }

        Console.WriteLine();
        var ok = 0;
        var fail = 0;
        var info = 0;
        foreach (var r in results)
        {
            switch (r.Status)
            {
                case "ok": ok++; break;
                case "fail": fail++; break;
                default: info++; break;
            }
        }
        Console.WriteLine($"[i] summary: {ok} ok, {fail} failed, {info} informational");
        if (fail == 0)
        {
            Console.WriteLine("[ok] all requested layers responded as expected");
            return 0;
        }
        if (!IsAdministrator())
        {
            Console.WriteLine("[i] running unelevated: re-run from an administrator console to validate kernel/network layers");
            return LegacyAdjusted(3, legacyName);
        }
        Console.WriteLine($"[warn] {fail} layer(s) did not respond as expected on this machine");
        return LegacyAdjusted(2, legacyName);
    }

    // نام قدیمی (layers) هرگز کد ۳ نمی‌دهد: شکست لایه‌های کرنل بدون ادمین
    // «نتیجهٔ مورد انتظار» است نه خطای اسکریپت.
    private static int LegacyAdjusted(int code, bool legacyName) =>
        legacyName && code == 3 ? 0 : code;

    private static int ExitCode(List<LayerResult> results)
    {
        if (results.Any(r => r.Status == "fail"))
            return IsAdministrator() ? 2 : 3;
        return 0;
    }

    // ---------------- AMSI ----------------

    private static LayerResult ProbeAmsi()
    {
        Console.WriteLine("== AMSI ==");
        var probe = AmsiScanner.ProbeNative();
        Console.WriteLine($"  native: available={probe.Available} initialized={probe.Initialized} hr=0x{probe.InitializeHResult:X8}");
        using var scanner = new AmsiScanner("Manticore-Probe");
        var clean = scanner.ScanString("Write-Host 'hello'", "probe-clean");
        var eicar = scanner.ScanString(Eicar, "probe-eicar");
        var bypass = scanner.ScanString("amsiInitFailed = $true", "probe-bypass");
        var ok = !clean.IsMalicious && eicar.IsMalicious && bypass.IsMalicious;
        Console.WriteLine($"  clean={clean.IsMalicious} eicar={eicar.IsMalicious} bypass={bypass.IsMalicious} native={scanner.NativeInitialized}");
        Console.WriteLine(ok ? "  [ok] AMSI" : "  [fail] AMSI");
        return new LayerResult("amsi", ok ? "ok" : "fail",
            $"available={probe.Available} initialized={probe.Initialized} hr=0x{probe.InitializeHResult:X8}");
    }

    // ---------------- ETW ----------------

    private static LayerResult ProbeEtw()
    {
        Console.WriteLine("== ETW ==");
        if (!EtwSession.IsSupported) return Skip("etw", "not Windows");

        var name = "Manticore-Probe-" + Guid.NewGuid().ToString("N")[..8];
        using var session = new EtwSession(name);
        var count = 0;
        session.EventReceived += _ => Interlocked.Increment(ref count);
        var errors = new List<string>();
        session.Error += msg => { lock (errors) errors.Add(msg); };

        if (!session.Start(out var error))
        {
            Console.WriteLine($"  [fail] start: {error}");
            if (!IsAdministrator()) Console.WriteLine("  [hint] ETW real-time session needs an elevated console");
            return new LayerResult("etw", "fail", error);
        }
        try
        {
            // چند فعالیت واقعی: ساخت پردازه و رزولوشن DNS.
            for (var i = 0; i < 3; i++)
            {
                try
                {
                    using var child = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c exit 0")
                    { CreateNoWindow = true, UseShellExecute = false });
                    child?.WaitForExit(3000);
                }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
                Thread.Sleep(400);
            }
            try { System.Net.Dns.GetHostAddressesAsync("localhost").Wait(TimeSpan.FromSeconds(3)); }
            catch (Exception ex) when (ex is AggregateException or TimeoutException) { }
            Thread.Sleep(1200);

            var events = Volatile.Read(ref count);
            Console.WriteLine($"  session={name} running={session.IsRunning} events={events}");
            lock (errors) { foreach (var e in errors) Console.WriteLine($"  [err] {e}"); }
            var ok = session.IsRunning && events > 0;
            Console.WriteLine(ok ? "  [ok] ETW delivered events" : "  [fail] ETW: no events arrived");
            return new LayerResult("etw", ok ? "ok" : "fail",
                $"running={session.IsRunning} events={events}" + (errors.Count > 0 ? " err=" + errors[0] : string.Empty));
        }
        finally
        {
            try { session.Dispose(); } catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException) { }
        }
    }

    // ---------------- WFP ----------------

    private static LayerResult ProbeWfp()
    {
        Console.WriteLine("== WFP ==");
        if (!WfpFirewall.IsSupported) return Skip("wfp", "not Windows");

        using var firewall = new WfpFirewall();
        if (!firewall.TryOpen(out var openError))
        {
            Console.WriteLine($"  [fail] open: {openError}");
            if (!IsAdministrator()) Console.WriteLine("  [hint] FwpmEngineOpen0 requires an elevated token");
            return new LayerResult("wfp", "fail", openError);
        }
        var rules = new[] { WfpRuleBuilder.BlockRemoteAddress("203.0.113.7", outbound: true) };
        if (!firewall.TryInstallRules(rules, out var ruleError))
        {
            Console.WriteLine($"  [fail] install: {ruleError}");
            return new LayerResult("wfp", "fail", ruleError);
        }
        Console.WriteLine("  test rule: block outbound 203.0.113.7 (TEST-NET-3) installed");
        var removed = firewall.TryRemoveSublayer(out var removeError);
        Console.WriteLine($"  cleanup: {(removed ? "ok" : "FAILED: " + removeError)}");
        Console.WriteLine(removed ? "  [ok] WFP" : "  [warn] WFP cleanup failed");
        return new LayerResult("wfp", removed ? "ok" : "fail",
            removed ? "engine opened, sublayer rule installed and removed" : "cleanup failed: " + removeError);
    }

    // ---------------- minifilter ----------------

    private static LayerResult ProbeMinifilter()
    {
        Console.WriteLine("== Minifilter ==");
        if (!MinifilterClient.IsSupported) return Skip("minifilter", "not Windows");
        using var client = new MinifilterClient();
        if (client.TryConnect(out var error))
        {
            Console.WriteLine($"  connected={client.IsConnected}");
            var ping = client.TryPing(out var pingError);
            Console.WriteLine(ping ? "  [ok] minifilter port connected and ping succeeded" : $"  [warn] connected but ping failed: {pingError}");
            return new LayerResult("minifilter", ping ? "ok" : "info", ping ? "connected, ping ok" : "connected, ping failed: " + pingError);
        }
        Console.WriteLine($"  [info] port not connected: {error}");
        Console.WriteLine("  [info] expected unless native/minifilter (WDK) is built and installed; see native/minifilter/README.md");
        return new LayerResult("minifilter", "info", error);
    }

    // ---------------- raw sockets ----------------

    private static LayerResult ProbeRawSockets()
    {
        Console.WriteLine("== Raw sockets ==");
        if (!OperatingSystem.IsWindows()) return Skip("rawsocket", "not Windows");
        using var sensor = new LivePacketSensor();
        if (sensor.TryStart(out var error))
        {
            var addr = sensor.LocalAddress;
            sensor.Stop();
            Console.WriteLine($"  started on {addr} and stopped");
            Console.WriteLine("  [ok] raw socket");
            return new LayerResult("rawsocket", "ok", "started on " + addr);
        }
        Console.WriteLine($"  [info] {error}");
        if (!IsAdministrator()) Console.WriteLine("  [hint] raw socket needs an elevated console");
        return new LayerResult("rawsocket", IsAdministrator() ? "fail" : "info", error);
    }

    // ---------------- WinDivert ----------------

    private static LayerResult ProbeWinDivert()
    {
        Console.WriteLine("== WinDivert ==");
        if (!OperatingSystem.IsWindows()) return Skip("windivert", "not Windows");
        var baseDir = AppContext.BaseDirectory;
        var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
        foreach (var f in new[] { "WinDivert.dll", "WinDivert64.sys" })
            Console.WriteLine($"  {f}: {(File.Exists(Path.Combine(baseDir, f)) || File.Exists(Path.Combine(sys, f)) ? "found" : "missing")}");
        try
        {
            using var sensor = new WinDivertSensor(WinDivertFilterBuilder.BuildTlsInspectFilter(), new StatefulPacketFilter());
            if (sensor.Start(out var error))
            {
                Console.WriteLine("  [ok] WinDivert started");
                return new LayerResult("windivert", "ok", "driver loaded and capture started");
            }
            Console.WriteLine($"  [info] {error}");
            if (!IsAdministrator()) Console.WriteLine("  [hint] loading WinDivert64.sys requires an elevated console");
            return new LayerResult("windivert", "info", error);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException
            or BadImageFormatException or NotSupportedException or ArgumentException)
        {
            Console.WriteLine($"  [info] {ex.Message}");
            return new LayerResult("windivert", "info", ex.Message);
        }
    }

    // ---------------- TLS inspection proxy ----------------

    private static LayerResult ProbeTlsProxy()
    {
        Console.WriteLine("== TLS inspection proxy ==");
        if (!OperatingSystem.IsWindows()) return Skip("tls", "not Windows");
        try
        {
            using var proxy = new TlsInspectionProxy(new TlsInspectorOptions
            {
                BlockedDomains = new[] { "probe.invalid" },
                ListenPort = 0
            });
            proxy.Start();
            Console.WriteLine($"  listening on 127.0.0.1:{proxy.LocalPort} root={proxy.RootCertificate.Subject}");
            Console.WriteLine("  [ok] TLS proxy started and stopped cleanly");
            return new LayerResult("tls", "ok", $"127.0.0.1:{proxy.LocalPort} root={proxy.RootCertificate.Subject}");
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or IOException
            or System.Security.SecurityException or System.Net.Sockets.SocketException or InvalidOperationException)
        {
            Console.WriteLine($"  [fail] {ex.Message}");
            return new LayerResult("tls", "fail", ex.Message);
        }
    }

    // ---------------- Windows Firewall ----------------

    private static LayerResult ProbeSmartFirewall()
    {
        Console.WriteLine("== Windows Firewall ==");
        if (!OperatingSystem.IsWindows()) return Skip("firewall", "not Windows");
        var fw = new SmartFirewall();
        var status = fw.GetStatus();
        Console.WriteLine($"  supported={status.Supported} profiles={status.Profiles.Count} rules={status.Rules.Count}");
        foreach (var p in status.Profiles)
            Console.WriteLine($"  {p.Profile,-10} {(p.Enabled ? "ON " : "OFF")} in:{p.InboundPolicy} out:{p.OutboundPolicy}");
        if (!status.Supported) return new LayerResult("firewall", "info", "management not available");
        if (status.Profiles.Count == 0)
        {
            Console.WriteLine("  [warn] no profiles read (needs elevation)");
            return new LayerResult("firewall", "info", "no profiles read (needs elevation)");
        }
        var allOn = status.Profiles.All(p => p.Enabled);
        Console.WriteLine(allOn ? "  [ok] all profiles enabled" : "  [warn] some profiles disabled");
        return new LayerResult("firewall", allOn ? "ok" : "info",
            $"profiles={status.Profiles.Count} rules={status.Rules.Count} allOn={allOn}");
    }

    // ---------------- helpers ----------------

    private static LayerResult Skip(string layer, string why)
    {
        Console.WriteLine($"  [skip] {why}");
        return new LayerResult(layer, "info", why);
    }

    private static readonly Lazy<bool> AdministratorProbe = new(ProbeAdministrator);

    private static bool IsAdministrator() => AdministratorProbe.Value;

    private static bool ProbeAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
