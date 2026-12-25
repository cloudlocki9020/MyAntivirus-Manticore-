using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Manticore.Firewall;
using Manticore.Firewall.Packets;
using Manticore.Firewall.Tls;
using Manticore.Firewall.Wfp;
using Manticore.Firewall.WinDivert;
using Manticore.Realtime.Amsi;
using Manticore.Realtime.Etw;
using Manticore.Realtime.Kernel;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// کاوشگر لایه‌های سطح-کرنل برای اجرا در کنسول «مدیر».
///
/// این کلاس خودش تست xUnit نیست تا اجرای معمولی `dotnet test` روی دستگاه
/// بدون دسترسی مدیر شکست نخورد. با متغیر محیطی `MANTICORE_ELEVATED_PROBE=1`
/// فعال می‌شود و یک تست واقعی می‌سازد (فقط در همان اجرا) که هر لایه را باز
/// می‌کند، یک فراخوانی واقعی می‌زند، نتیجه را چاپ می‌کند و بلافاصله می‌بندد
/// تا اثری روی سیستم نماند.
///
/// اجرا:
///   set MANTICORE_ELEVATED_PROBE=1
///   dotnet test tests/Manticore.Tests -c Release --filter "FullyQualifiedName~ElevatedLayerProbe"
/// </summary>
public static class ElevatedLayerProbe
{
    public const string EnvVar = "MANTICORE_ELEVATED_PROBE";

    public static bool Requested =>
        string.Equals(Environment.GetEnvironmentVariable(EnvVar), "1", StringComparison.OrdinalIgnoreCase);

    public static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>گزارش کامل همهٔ لایه‌ها. هر لایه مستقل است: شکست یکی بقیه را متوقف نمی‌کند.</summary>
    public static string RunAll(Action<string>? log = null)
    {
        var output = new StringBuilder();
        void Write(string line) { output.AppendLine(line); log?.Invoke(line); }

        Write($"[probe] admin={(IsAdministrator() ? "yes" : "no")} os={RuntimeInformation.OSDescription}");
        Write($"[probe] elevated={(IsAdministrator() ? "yes" : "no")} arch={RuntimeInformation.ProcessArchitecture}");
        Write("");

        Write(ProbeAmsi());
        Write(ProbeEtw());
        Write(ProbeWfp());
        Write(ProbeMinifilter());
        Write(ProbeRawSockets());
        Write(ProbeWinDivert());
        Write(ProbeTlsProxy());
        Write(ProbeSmartFirewall());
        return output.ToString();
    }

    // ---------------- AMSI ----------------

    public static string ProbeAmsi()
    {
        var sb = new StringBuilder();
        sb.AppendLine("== AMSI ==");
        var probe = AmsiScanner.ProbeNative();
        sb.AppendLine($"  native: available={probe.Available} initialized={probe.Initialized} hr=0x{probe.InitializeHResult:X8}");
        using var scanner = new AmsiScanner("Manticore-Probe");
        var clean = scanner.ScanString("Write-Host 'hello'", "probe-clean");
        var eicar = scanner.ScanString("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*", "probe-eicar");
        var bypass = scanner.ScanString("amsiInitFailed = $true", "probe-bypass");
        sb.AppendLine($"  clean={clean.IsMalicious} eicar={eicar.IsMalicious} bypass={bypass.IsMalicious} native={scanner.NativeInitialized}");
        var ok = !clean.IsMalicious && eicar.IsMalicious && bypass.IsMalicious;
        sb.AppendLine(ok ? "  [ok] AMSI" : "  [fail] AMSI");
        return sb.ToString();
    }

    // ---------------- ETW ----------------

    public static string ProbeEtw()
    {
        var sb = new StringBuilder();
        sb.AppendLine("== ETW ==");
        if (!EtwSession.IsSupported) { sb.AppendLine("  [skip] not Windows"); return sb.ToString(); }
        var name = "Manticore-Probe-" + Guid.NewGuid().ToString("N")[..8];
        using var session = new EtwSession(name, new[] { EtwProviders.KernelProcess });
        var count = 0;
        var kinds = new Dictionary<string, int>(StringComparer.Ordinal);
        session.EventReceived += e =>
        {
            Interlocked.Increment(ref count);
            lock (kinds) kinds[e.Kind.ToString()] = kinds.TryGetValue(e.Kind.ToString(), out var n) ? n + 1 : 1;
        };
        var errors = new List<string>();
        session.Error += msg => { lock (errors) errors.Add(msg); };
        Console.Error.WriteLine("[etw-probe] debug: about to Start()");

        if (!session.Start(out var error))
        {
            sb.AppendLine($"  [fail] start: {error}");
            if (!IsAdministrator()) sb.AppendLine("  [hint] ETW real-time session needs an elevated console");
            return sb.ToString();
        }
        // ProcessTrace مسدودکننده است: کل کار را روی یک نخ جدا انجام می‌دهیم تا
        // خودِ تست مسدود نشود (همان الگویی که EtwSession.Pump استفاده می‌کند).
        var work = Task.Run(() =>
        {
            for (var i = 0; i < 3; i++)
            {
                try
                {
                    using var child = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit 0")
                    { CreateNoWindow = true, UseShellExecute = false });
                    child?.WaitForExit(3000);
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { }
                Thread.Sleep(400);
            }
            try { Dns.GetHostAddressesAsync("localhost").Wait(TimeSpan.FromSeconds(3)); }
            catch (Exception ex) when (ex is AggregateException or TimeoutException) { }
            Thread.Sleep(1200);
        });
        work.Wait(TimeSpan.FromSeconds(15));

        var events = Volatile.Read(ref count);
        sb.AppendLine($"  session={name} running={session.IsRunning} events={events}");
        lock (kinds)
        {
            foreach (var kv in kinds) sb.AppendLine($"    {kv.Key}: {kv.Value}");
        }
        lock (errors)
        {
            foreach (var e in errors) sb.AppendLine($"  [err] {e}");
        }
        if (!session.IsRunning) sb.AppendLine("  [warn] session.IsRunning is false after Start (the pump may have exited)");
        sb.AppendLine(session.IsRunning && events > 0 ? "  [ok] ETW delivered events" : "  [fail] ETW: no events arrived");
        try { session.Dispose(); } catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException) { }
        return sb.ToString();
    }

    // ---------------- WFP ----------------

    public static string ProbeWfp()
    {
        var sb = new StringBuilder();
        sb.AppendLine("== WFP ==");
        if (!WfpFirewall.IsSupported) { sb.AppendLine("  [skip] not Windows"); return sb.ToString(); }
        using var firewall = new WfpFirewall();
        if (!firewall.TryOpen(out var openError))
        {
            sb.AppendLine($"  [fail] open: {openError}");
            if (!IsAdministrator()) sb.AppendLine("  [hint] FwpmEngineOpen0 requires an elevated token");
            return sb.ToString();
        }
        sb.AppendLine($"  engine open={firewall.IsOpen}");
        var rules = new[] { WfpRuleBuilder.BlockRemoteAddress("203.0.113.7", outbound: true) };
        if (!firewall.TryInstallRules(rules, out var ruleError))
        {
            sb.AppendLine($"  [fail] install: {ruleError}");
            return sb.ToString();
        }
        sb.AppendLine("  test rule: block outbound 203.0.113.7 (TEST-NET-3) installed");
        var removed = firewall.TryRemoveSublayer(out var removeError);
        sb.AppendLine($"  cleanup: {(removed ? "ok" : "FAILED: " + removeError)}");
        sb.AppendLine(removed ? "  [ok] WFP" : "  [warn] WFP cleanup failed");
        return sb.ToString();
    }

    // ---------------- minifilter ----------------

    public static string ProbeMinifilter()
    {
        var sb = new StringBuilder();
        sb.AppendLine("== Minifilter ==");
        if (!MinifilterClient.IsSupported) { sb.AppendLine("  [skip] not Windows"); return sb.ToString(); }
        using var client = new MinifilterClient();
        if (client.TryConnect(out var error))
        {
            sb.AppendLine($"  connected={client.IsConnected}");
            sb.AppendLine(client.TryPing(out var pingError)
                ? "  [ok] minifilter port connected and ping succeeded"
                : $"  [warn] connected but ping failed: {pingError}");
            return sb.ToString();
        }
        sb.AppendLine($"  [info] port not connected: {error}");
        sb.AppendLine("  [info] expected unless native/minifilter (WDK) is built and installed; see native/minifilter/README.md");
        return sb.ToString();
    }

    // ---------------- raw sockets ----------------

    public static string ProbeRawSockets()
    {
        var sb = new StringBuilder();
        sb.AppendLine("== Raw sockets ==");
        if (!OperatingSystem.IsWindows()) { sb.AppendLine("  [skip] not Windows"); return sb.ToString(); }
        using var sensor = new LivePacketSensor();
        if (sensor.TryStart(out var error))
        {
            var addr = sensor.LocalAddress;
            sensor.Stop();
            sb.AppendLine($"  started on {addr} and stopped");
            sb.AppendLine("  [ok] raw socket");
            return sb.ToString();
        }
        sb.AppendLine($"  [info] {error}");
        if (!IsAdministrator()) sb.AppendLine("  [hint] raw socket needs an elevated console");
        return sb.ToString();
    }

    // ---------------- WinDivert ----------------

    public static string ProbeWinDivert()
    {
        var sb = new StringBuilder();
        sb.AppendLine("== WinDivert ==");
        if (!OperatingSystem.IsWindows()) { sb.AppendLine("  [skip] not Windows"); return sb.ToString(); }
        var baseDir = AppContext.BaseDirectory;
        var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
        foreach (var f in new[] { "WinDivert.dll", "WinDivert64.sys" })
            sb.AppendLine($"  {f}: {(File.Exists(Path.Combine(baseDir, f)) || File.Exists(Path.Combine(sys, f)) ? "found" : "missing")}");
        try
        {
            using var sensor = new WinDivertSensor(WinDivertFilterBuilder.BuildTlsInspectFilter(), new StatefulPacketFilter());
            if (sensor.Start(out var error))
            {
                sb.AppendLine("  [ok] WinDivert started");
                return sb.ToString();
            }
            sb.AppendLine($"  [info] {error}");
            if (!IsAdministrator()) sb.AppendLine("  [hint] loading WinDivert64.sys requires an elevated console");
            return sb.ToString();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException
            or BadImageFormatException or NotSupportedException or ArgumentException)
        {
            sb.AppendLine($"  [info] {ex.Message}");
            return sb.ToString();
        }
    }

    // ---------------- TLS inspection proxy ----------------

    public static string ProbeTlsProxy()
    {
        var sb = new StringBuilder();
        sb.AppendLine("== TLS inspection proxy ==");
        if (!OperatingSystem.IsWindows()) { sb.AppendLine("  [skip] not Windows"); return sb.ToString(); }
        try
        {
            using var proxy = new TlsInspectionProxy(new TlsInspectorOptions
            {
                BlockedDomains = new[] { "probe.invalid" },
                ListenPort = 0
            });
            proxy.Start();
            sb.AppendLine($"  listening on 127.0.0.1:{proxy.LocalPort} root={proxy.RootCertificate.Subject}");
            sb.AppendLine("  [ok] TLS proxy started and stopped cleanly");
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or IOException
            or System.Security.SecurityException or SocketException or InvalidOperationException)
        {
            sb.AppendLine($"  [fail] {ex.Message}");
        }
        return sb.ToString();
    }

    // ---------------- Windows Firewall (SmartFirewall) ----------------

    public static string ProbeSmartFirewall()
    {
        var sb = new StringBuilder();
        sb.AppendLine("== Windows Firewall ==");
        if (!OperatingSystem.IsWindows()) { sb.AppendLine("  [skip] not Windows"); return sb.ToString(); }
        var fw = new SmartFirewall();
        var status = fw.GetStatus();
        sb.AppendLine($"  supported={status.Supported} profiles={status.Profiles.Count} rules={status.Rules.Count}");
        foreach (var p in status.Profiles)
            sb.AppendLine($"  {p.Profile,-10} {(p.Enabled ? "ON " : "OFF")} in:{p.InboundPolicy} out:{p.OutboundPolicy}");
        if (!status.Supported) { sb.AppendLine("  [info] firewall management not available"); return sb.ToString(); }
        if (status.Profiles.Count == 0) { sb.AppendLine("  [warn] no profiles read (needs elevation)"); return sb.ToString(); }
        var allOn = status.Profiles.All(p => p.Enabled);
        sb.AppendLine(allOn ? "  [ok] all profiles enabled" : "  [warn] some profiles disabled");
        return sb.ToString();
    }
}

/// <summary>
/// تست xUnit که فقط وقتی <see cref="ElevatedLayerProbe.Requested"/> روشن باشد
/// کار می‌کند؛ در غیر این صورت Skip می‌شود تا `dotnet test` عادی دست‌نخورده بماند.
/// </summary>
public class ElevatedLayerProbeTests
{
    [Fact]
    public void Probe_RunsWhenRequested()
    {
        if (!ElevatedLayerProbe.Requested) return; // no-op in normal test runs
        var report = ElevatedLayerProbe.RunAll();
        Console.WriteLine(report);
        Assert.True(ElevatedLayerProbe.IsAdministrator(),
            "این کاوشگر باید از کنسول مدیر اجرا شود؛ بدون آن لایه‌های کرنل باز نمی‌شوند.\n" + report);
    }
}
