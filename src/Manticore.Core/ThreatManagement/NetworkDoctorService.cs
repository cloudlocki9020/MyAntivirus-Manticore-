using System.Text;
using System.Text.RegularExpressions;

namespace Manticore.Core.ThreatManagement;

/// <summary>یک یافتهٔ تشخیصی در «دکتر وب»: چه چیزی شبکه را خراب کرده و آیا قابل ترمیم خودکار است.</summary>
public sealed record NetworkFinding(
    string Id,
    string Title,
    string Detail,
    bool Fixable,
    bool IsProblem);

/// <summary>نتیجهٔ یک اقدام ترمیم: شناسه، عنوان و اینکه انجام شد یا نه.</summary>
public sealed record NetworkFixResult(string Id, string Title, bool Success, string Detail);

/// <summary>گزارش کامل یک عیب‌یابی: یافته‌ها + وضعیت اتصال + نتیجهٔ ترمیم‌ها.</summary>
public sealed record NetworkDiagnosis(
    bool InternetReachable,
    string Summary,
    IReadOnlyList<NetworkFinding> Findings,
    IReadOnlyList<NetworkFixResult> Fixes);

/// <summary>
/// «دکتر وب» — تشخیص و ترمیم خودکار خرابی‌های شبکه‌ای که یک نرم‌افزار (بدافزار،
/// VPN، پروکسی، فایروال شخص ثالث) روی ویندوز باقی می‌گذارد: DNS دست‌کاری‌شده،
/// پروکسی سیستمی فعال، Kill Switch (مسدودسازی خروجی فایروال)، پشتهٔ TCP/IP یا
/// Winsock خراب، مسیر پیش‌فرض حذف‌شده و فایل hosts آلوده.
///
/// عمداً روی <c>netsh</c>/<c>ipconfig</c>/<c>reg</c> بنا شده و نه روی cmdletهای
/// <c>NetTCPIP</c>/<c>NetSecurity</c>: همان cmdletها روی ویندوزی که مشکل شبکه
/// دارد (یا WMI از کار افتاده) خطای «Invalid namespace» می‌دهند و آن‌وقت ابزار
/// درست همان‌جا که لازم است کار نمی‌کند. خروجی netsh هم locale-محور نیست.
/// </summary>
public sealed class NetworkDoctorService
{
    private static bool IsWindows => OperatingSystem.IsWindows();

    // الگوهای ثابت به‌صورت Regex کامپایل‌شده: قبلاً هر فراخوانی Regex.Match/IsMatch
    // با رشتهٔ الگو، جست‌وجو در کش عمومی Regex و پارس دوباره را داشت.
    private static readonly Regex InterfaceNamePattern = new(
        "interface\\s+\"(?<n>[^\"]+)\"", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex ProfileSettingsPattern = new(
        "(?im)^\\s*(Domain|Private|Public) Profile Settings\\s*:", RegexOptions.Compiled);

    private static readonly Regex BlockOutboundPattern = new(
        "(?i)(Firewall Policy|Policy).*?BlockOutbound", RegexOptions.Compiled);

    private static readonly Regex AnyBlockOutboundPattern = new(
        "(?i)BlockOutbound", RegexOptions.Compiled);

    private static readonly Regex DefaultRoutePattern = new(
        @"(?m)^\s*\S+\s+\S+\s+\d+\s+0\.0\.0\.0/0\b", RegexOptions.Compiled);

    private static readonly Regex RegValuePattern = new(
        @"^(?<n>\w+)\s+REG_(?<t>DWORD|SZ|EXPAND_SZ)\s+(?<v>.*)$", RegexOptions.Compiled);

    // ---------------- تشخیص ----------------

    /// <summary>وضعیت فعلی شبکه را می‌خواند و فهرست مشکلات را برمی‌گرداند.</summary>
    public IReadOnlyList<NetworkFinding> Diagnose() => DiagnoseCore(Run);

    /// <summary>
    /// هستهٔ تشخیص با تزریق اجراکنندهٔ فرمان — برای تست بدون ویندوز.
    /// اجراکننده: (نام فایل اجرایی، آرگومان‌ها) → (کد خروج، خروجی، خطا).
    /// </summary>
    public static IReadOnlyList<NetworkFinding> DiagnoseCore(Func<string, string[], (int ExitCode, string StdOut, string StdErr)> run)
    {
        var findings = new List<NetworkFinding>();

        // ---- DNS هر آداپتور ----
        var (dnsCode, dnsOut, _) = run("netsh", new[] { "interface", "ipv4", "show", "dnsservers" });
        foreach (var (name, servers) in ParseDnsServers(dnsOut))
        {
            // آداپتور Loopback هرگز DNS ندارد؛ نبودِ آن نقص نیست.
            if (name.Contains("Loopback", StringComparison.OrdinalIgnoreCase)) continue;
            List<string>? suspicious = null;
            foreach (var server in servers)
            {
                if (!IsSuspiciousDns(server)) continue;
                suspicious ??= new List<string>();
                suspicious.Add(server);
            }
            if (suspicious is { Count: > 0 })
                findings.Add(new NetworkFinding("dns." + name, $"DNS دست‌کاری‌شده روی «{name}»",
                    "سرور DNS غیرمعمول: " + string.Join("، ", suspicious), true, true));
            else if (servers.Count == 0 && dnsCode == 0)
                findings.Add(new NetworkFinding("dns." + name, $"DNS تنظیم‌نشده روی «{name}»",
                    "هیچ سرور DNS تنظیمی وجود ندارد؛ نام‌ها حل نمی‌شوند.", true, true));
        }

        // ---- پروکسی سیستمی و PAC ----
        var proxy = ReadProxy(run);
        if (proxy.Enabled && proxy.Server.Length > 0)
            findings.Add(new NetworkFinding("proxy.enabled", "پروکسی سیستمی فعال است",
                $"ترافیک از {proxy.Server} عبور می‌کند؛ اگر آن پروکسی دیگر وجود ندارد اینترنت قطع است.", true, true));
        if (proxy.AutoConfig.Length > 0)
            findings.Add(new NetworkFinding("proxy.pac", "پیکربندی خودکار پروکسی (PAC) فعال است",
                $"آدرس PAC: {proxy.AutoConfig}", true, true));

        // ---- Kill Switch / مسدودسازی خروجی فایروال ----
        var (fwCode, fwOut, _) = run("netsh", new[] { "advfirewall", "show", "allprofiles", "state" });
        var blockedProfiles = ParseOutboundBlockedProfiles(fwOut);
        if (fwCode == 0 && blockedProfiles.Count > 0)
            findings.Add(new NetworkFinding("firewall.killswitch", "سیاست خروجی فایروال مسدود است (Kill Switch)",
                "پروفایل‌های با خروجی مسدود: " + string.Join("، ", blockedProfiles)
                + " — تا وقتی این حالت باشد هیچ برنامه‌ای به اینترنت وصل نمی‌شود.", true, true));

        // ---- مسیر پیش‌فرض ----
        var (routeCode, routeOut, _) = run("netsh", new[] { "interface", "ipv4", "show", "route" });
        if (routeCode == 0 && !HasDefaultRoute(routeOut))
            findings.Add(new NetworkFinding("route.default", "مسیر پیش‌فرض (Gateway) وجود ندارد",
                "بدون مسیر 0.0.0.0/0 هیچ ترافیکی از کارت شبکه خارج نمی‌شود.", true, true));

        // ---- فایل hosts ----
        var hostsHijack = ReadHostsHijacks(run);
        if (hostsHijack.Count > 0)
            findings.Add(new NetworkFinding("hosts.hijack", "فایل hosts دست‌کاری شده است",
                "ورودی‌های مشکوک: " + string.Join("، ", hostsHijack.Take(5))
                + (hostsHijack.Count > 5 ? $" و {hostsHijack.Count - 5} مورد دیگر" : ""), true, true));

        // ---- اتصال به اینترنت ----
        if (!PingSucceeds(run, "1.1.1.1"))
            findings.Add(new NetworkFinding("internet.down", "اتصال به اینترنت برقرار نیست",
                "تست اتصال به 1.1.1.1 ناموفق بود؛ پس از ترمیم دوباره بررسی می‌شود.", false, true));

        return findings;
    }

    /// <summary>پارس خروجی <c>netsh interface ipv4 show dnsservers</c> → (نام آداپتور، سرورها).</summary>
    public static List<(string Name, List<string> Servers)> ParseDnsServers(string output)
    {
        var result = new List<(string, List<string>)>();
        if (string.IsNullOrWhiteSpace(output)) return result;
        string? current = null;
        var servers = new List<string>();
        void Flush()
        {
            if (current is not null) result.Add((current, servers));
            current = null;
            servers = new List<string>();
        }
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) { Flush(); continue; }
            // «Configuration for interface "Ethernet"»
            var m = InterfaceNamePattern.Match(line);
            if (m.Success)
            {
                Flush();
                current = m.Groups["n"].Value;
                continue;
            }
            if (current is null) continue;
            if (line.Contains("DNS servers", StringComparison.OrdinalIgnoreCase)
                || line.Contains("Statically Configured", StringComparison.OrdinalIgnoreCase)
                || line.Contains("servers configured", StringComparison.OrdinalIgnoreCase)
                || line.Contains("Register with", StringComparison.OrdinalIgnoreCase))
            {
                // خط سربرگ: ممکن است خودش آدرس داشته باشد («... :  1.1.1.1»)
                var afterColon = line[(line.LastIndexOf(':') + 1)..].Trim();
                if (afterColon.Length > 0 && System.Net.IPAddress.TryParse(afterColon, out _)) servers.Add(afterColon);
                continue;
            }
            if (System.Net.IPAddress.TryParse(line, out _)) servers.Add(line);
        }
        Flush();
        return result;
    }

    /// <summary>پارس خروجی <c>netsh advfirewall show allprofiles state</c> → نام پروفایل‌هایی که خروجی‌شان مسدود است.</summary>
    public static List<string> ParseOutboundBlockedProfiles(string output)
    {
        var blocked = new List<string>();
        if (string.IsNullOrWhiteSpace(output)) return blocked;
        // خروجی netsh از یک خط «Firewall Policy   BlockInbound,AllowOutbound» برای هر پروفایل
        // و از یک سربرگ «Domain Profile Settings:» استفاده می‌کند. اگر سیاست خروجی Block باشد
        // («BlockInbound,BlockOutbound» یا «BlockOutbound»)، آن پروفایل در فهرست می‌آید.
        var segments = ProfileSettingsPattern.Split(output);
        for (var i = 1; i < segments.Length; i += 2)
        {
            var profile = segments[i];
            var body = i + 1 < segments.Length ? segments[i + 1] : string.Empty;
            if (BlockOutboundPattern.IsMatch(body))
                blocked.Add(profile);
        }
        // حالت تک‌خطی بدون سربرگ
        if (blocked.Count == 0 && AnyBlockOutboundPattern.IsMatch(output))
            blocked.Add("All");
        return blocked;
    }

    /// <summary>آیا جدول مسیر شامل مسیر پیش‌فرض است؟</summary>
    public static bool HasDefaultRoute(string output) =>
        !string.IsNullOrWhiteSpace(output) && DefaultRoutePattern.IsMatch(output);

    /// <summary>پارس خروجی رجیستری پروکسی (خطوط کلید=مقدار).</summary>
    private static (bool Enabled, string Server, string AutoConfig) ReadProxy(
        Func<string, string[], (int ExitCode, string StdOut, string StdErr)> run)
    {
        var (_, out1, _) = run("reg", new[]
        {
            "query", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        });
        var enabled = false;
        var server = string.Empty;
        var autoCfg = string.Empty;
        foreach (var raw in out1.Split('\n'))
        {
            var line = raw.Trim();
            var m = RegValuePattern.Match(line);
            if (!m.Success) continue;
            var n = m.Groups["n"].Value;
            var v = m.Groups["v"].Value.Trim();
            if (n.Equals("ProxyEnable", StringComparison.OrdinalIgnoreCase))
                enabled = v != "0x0" && v != "0";
            else if (n.Equals("ProxyServer", StringComparison.OrdinalIgnoreCase))
                server = v;
            else if (n.Equals("AutoConfigURL", StringComparison.OrdinalIgnoreCase))
                autoCfg = v;
        }
        return (enabled, server, autoCfg);
    }

    /// <summary>ورودی‌های مشکوک فایل hosts: نام‌های مهمی که به 127.0.0.1 یا آدرس‌های داخلی اشاره می‌کنند.</summary>
    private static List<string> ReadHostsHijacks(
        Func<string, string[], (int ExitCode, string StdOut, string StdErr)> run)
    {
        var hijacks = new List<string>();
        var hosts = System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
        // فایل hosts مستقیم خوانده می‌شود (نه با `cmd /c type`): نه فرایند فرزند
        // لازم است، نه الگوی «پوستهٔ فرمان» که ابزارهای EDR روی آن حساس‌اند، و
        // خواندن مستقیم همان محتوا را می‌دهد. قلاب تستی HostsReadOverride برای
        // تست‌های بدون فایل واقعی hosts است.
        string content;
        if (HostsReadOverride is { } readOverride)
        {
            var (code, text, _) = readOverride();
            if (code != 0) return hijacks;
            content = text;
        }
        else
        {
            try
            {
                if (!System.IO.File.Exists(hosts)) return hijacks;
                content = System.IO.File.ReadAllText(hosts);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or System.Security.SecurityException or ArgumentException or NotSupportedException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("NetworkDoctor.ReadHosts", ex);
                return hijacks;
            }
        }
        foreach (var raw in content.Split('\n'))
        {
            // BOM در آغاز فایل (که cmd type ممکن است بدهد) باعث می‌شود آدرس
            // 127.0.0.1 با یک کاراکتر اضافه پارس شود و خط hijack نادیده برود.
            var bomStripped = raw.TrimStart('\uFEFF').TrimEnd('\r');
            // بدون Split('#') و Split(فاصله/تب) برای هر خط: اکثر خطوط hosts نظر یا خالی‌اند.
            var hash = bomStripped.IndexOf('#');
            var line = (hash >= 0 ? bomStripped.AsSpan(0, hash) : bomStripped.AsSpan()).Trim();
            if (line.Length == 0) continue;
            var space = line.IndexOfAny(' ', '\t');
            if (space <= 0) continue;
            var addressPart = line[..space];
            var rest = line[(space + 1)..].TrimStart();
            if (rest.Length == 0) continue;
            if (!System.Net.IPAddress.TryParse(addressPart, out _)) continue;
            // یک خط hosts می‌تواند چند نام داشته باشد («127.0.0.1 a.com b.com»)؛
            // پیش‌تر فقط نام اول بررسی می‌شد و بقیهٔ نام‌های hijack‌شده نادیده
            // می‌ماندند. حالا همهٔ نام‌های همان خط بررسی می‌شوند.
            var names = rest.ToString().Split(new[] { ' ', '\t' },
                StringSplitOptions.RemoveEmptyEntries);
            foreach (var rawName in names)
            {
                var host = rawName.Trim();
                if (host.Length == 0) continue;
                if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                    || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
                    || host.StartsWith("localhost.", StringComparison.OrdinalIgnoreCase)) continue;
                // ورودی hosts برای نام‌های عمومی (دارای نقطه) = احتمالاً تغییر مسیر DNS
                if (host.Contains('.')) hijacks.Add($"{host} → {addressPart}");
            }
        }
        return hijacks;
    }

    /// <summary>آیا این DNS نشانهٔ دست‌کاری است؟</summary>
    public static bool IsSuspiciousDns(string? server)
    {
        if (string.IsNullOrWhiteSpace(server)) return false;
        var s = server.Trim();
        // آدرس‌های حلقوی/رزروشده که نام‌ها را حل نمی‌کنند یا همه‌چیز را به خود سیستم می‌فرستند.
        if (s is "0.0.0.0" or "127.0.0.1" or "::1" or "255.255.255.255") return true;
        // 169.254.x.x آدرس خودکار لینک-لوکال است، یعنی هیچ DNS واقعی تنظیم نشده.
        if (s.StartsWith("169.254.", StringComparison.Ordinal)) return true;
        // DNS روی آدرس داخلی شبکهٔ محلی، همان چیزی است که مودم‌ها به DHCP می‌دهند
        // (مثل 192.168.1.1 یا 10.0.0.1) و طبیعی است؛ فقط آدرس خودِ رایانه (127.x) مشکوک است.
        return false;
    }

    private static bool PingSucceeds(
        Func<string, string[], (int ExitCode, string StdOut, string StdErr)> run, string host)
    {
        var (code, output, _) = run("ping", new[] { "-n", "1", "-w", "3000", host });
        if (code == 0) return true;
        return output.Contains("TTL=", StringComparison.OrdinalIgnoreCase);
    }

    // ---------------- ترمیم ----------------

    /// <summary>همهٔ ترمیم‌های ممکن را به‌صورت خودکار اعمال می‌کند و نتیجهٔ هر گام را برمی‌گرداند.</summary>
    public IReadOnlyList<NetworkFixResult> RepairAll() => RepairCore(Run);

    /// <summary>
    /// جایگزین‌ساز تست برای نوشتن فایل hosts: اگر مقدار داشته باشد، به‌جای نوشتن
    /// روی فایل واقعی سیستم، همان تابع صدا زده می‌شود و نتیجهٔ آن استفاده می‌شود.
    /// تست‌ها با این قلاب اطمینان می‌دهند که هیچ‌کدام فایل hosts واقعی را عوض
    /// نمی‌کنند (روی CI لینوکس/ویندوز هم امن است).
    /// </summary>
    internal static Func<(int ExitCode, string StdOut, string StdErr)>? HostsResetOverride { get; set; }

    /// <summary>
    /// جایگزین‌ساز تست برای خواندن محتوای hosts: اگر مقدار داشته باشد، به‌جای
    /// خواندن فایل واقعی سیستم همان صدا زده می‌شود (تست‌ها به فایل hosts واقعی
    /// وابسته نمی‌مانند و روی CI لینوکس هم کار می‌کنند).
    /// </summary>
    internal static Func<(int ExitCode, string StdOut, string StdErr)>? HostsReadOverride { get; set; }

    public static IReadOnlyList<NetworkFixResult> RepairCore(Func<string, string[], (int ExitCode, string StdOut, string StdErr)> run)
    {
        var results = new List<NetworkFixResult>();

        // ۱) DNS همهٔ آداپتورها → DHCP/خودکار
        var (_, dnsOut, _) = run("netsh", new[] { "interface", "ipv4", "show", "dnsservers" });
        var adapters = new List<string>();
        foreach (var (name, _) in ParseDnsServers(dnsOut))
            if (!name.Contains("Loopback", StringComparison.OrdinalIgnoreCase)) adapters.Add(name);
        if (adapters.Count == 0) adapters.Add("Ethernet");
        foreach (var adapter in adapters)
        {
            var r = run("netsh", new[] { "interface", "ipv4", "set", "dnsservers", adapter, "source=dhcp" });
            results.Add(new NetworkFixResult("dns.reset." + adapter, $"بازنشانی DNS «{adapter}» به خودکار",
                r.ExitCode == 0, Truncate(r.StdErr, 200)));
        }
        // ۲) حذف پروکسی سیستمی و PAC
        // حذف مقداری که وجود ندارد خطای reg است؛ پس «موفق» یعنی مقدار دیگر آنجا نیست.
        var proxyKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        var p1 = run("reg", new[] { "add", proxyKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f" });
        var p2 = run("reg", new[] { "delete", proxyKey, "/v", "ProxyServer", "/f" });
        var p3 = run("reg", new[] { "delete", proxyKey, "/v", "AutoConfigURL", "/f" });
        var p2Ok = p2.ExitCode == 0 || p2.StdErr.Contains("unable to find", StringComparison.OrdinalIgnoreCase);
        var p3Ok = p3.ExitCode == 0 || p3.StdErr.Contains("unable to find", StringComparison.OrdinalIgnoreCase);
        results.Add(new NetworkFixResult("proxy.reset", "حذف پروکسی سیستمی و PAC",
            p1.ExitCode == 0 && p2Ok && p3Ok,
            Truncate(p1.StdErr + (p2Ok ? string.Empty : p2.StdErr) + (p3Ok ? string.Empty : p3.StdErr), 200)));

        // ۳) سیاست خروجی فایروال → Allow
        var fw = run("netsh", new[] { "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound" });
        results.Add(new NetworkFixResult("firewall.outbound", "برگرداندن سیاست خروجی فایروال به Allow",
            fw.ExitCode == 0, Truncate(fw.StdErr, 200)));

        // ۴) Winsock و پشتهٔ TCP/IP
        // این دو گام در ویندوز گاهی با کد خروج ناموفق تمام می‌شوند در حالی که کار انجام
        // شده و فقط ری‌استارت لازم است؛ پیام «restart» را موفق حساب می‌کنیم.
        var w1 = run("netsh", new[] { "winsock", "reset" });
        var w2 = run("netsh", new[] { "int", "ip", "reset" });
        var w1Ok = w1.ExitCode == 0 || MentionsRestart(w1.StdOut + w1.StdErr);
        var w2Ok = w2.ExitCode == 0 || MentionsRestart(w2.StdOut + w2.StdErr);
        results.Add(new NetworkFixResult("winsock.reset", "بازنشانی Winsock و پشتهٔ TCP/IP (نیاز به ری‌استارت)",
            w1Ok && w2Ok, Truncate((w1Ok ? string.Empty : w1.StdErr) + (w2Ok ? string.Empty : w2.StdErr), 200)));

        // ۵) مسیر پیش‌فرض: اگر نیست، از طریق DHCP بگیر
        var (_, routeOut, _) = run("netsh", new[] { "interface", "ipv4", "show", "route" });
        if (!HasDefaultRoute(routeOut))
        {
            var renew = run("ipconfig", new[] { "/renew" });
            results.Add(new NetworkFixResult("route.default", "گرفتن مسیر پیش‌فرض از DHCP (ipconfig /renew)",
                renew.ExitCode == 0, Truncate(renew.StdErr, 200)));
        }
        else
        {
            results.Add(new NetworkFixResult("route.default", "مسیر پیش‌فرض موجود است", true, string.Empty));
        }

        // ۶) فایل hosts → پیش‌فرض
        // محتوای پیش‌فرض را مستقیم می‌نویسیم، نه با `powershell -Command <رشته>`:
        // همان کار بدون فرایند فرزند انجام می‌شود و «powershell -Command» الگویی است
        // که ابزارهای EDR/AV روی آن هشدار می‌دهند و ScriptDeobfuscator هم آن را
        // نشانهٔ اجرای مخفی می‌شمارد. تست‌ها با HostsResetOverride جلوی نوشتن روی
        // فایل hosts واقعی را می‌گیرند.
        (int ExitCode, string StdOut, string StdErr) hosts = (0, string.Empty, string.Empty);
        if (HostsResetOverride is { } overrideRun)
        {
            hosts = overrideRun();
        }
        else
        {
            try
            {
                var hostsPath = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    "drivers", "etc", "hosts");
                var defaultHosts =
                    "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n" +
                    "# Default hosts file restored by Manticore Web Doctor.\r\n";
                File.WriteAllText(hostsPath, defaultHosts, new System.Text.ASCIIEncoding());
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                                           or NotSupportedException or System.Security.SecurityException)
            {
                Manticore.Core.Diagnostics.AppLog.Swallow("NetworkDoctorService.ResetHosts", ex);
                hosts = (-1, string.Empty, ex.Message);
            }
        }
        results.Add(new NetworkFixResult("hosts.reset", "بازگرداندن فایل hosts به حالت پیش‌فرض",
            hosts.ExitCode == 0, Truncate(hosts.StdErr, 200)));

        // ۷) کش DNS
        var flush = run("ipconfig", new[] { "/flushdns" });
        results.Add(new NetworkFixResult("dns.flush", "پاک‌سازی کش DNS", flush.ExitCode == 0, Truncate(flush.StdErr, 200)));

        return results;
    }

    /// <summary>یک ترمیم واحد با شناسهٔ گام.</summary>
    public NetworkFixResult RepairOne(string id)
    {
        var all = RepairAll();
        return all.FirstOrDefault(x => string.Equals(x.Id, id, StringComparison.OrdinalIgnoreCase))
            ?? new NetworkFixResult(id, id, false, "شناسهٔ ترمیم ناشناخته است.");
    }

    /// <summary>تشخیص + ترمیم در یک فراخوانی؛ خروجی شامل گزارش پیش و پس از ترمیم است.</summary>
    public NetworkDiagnosis RunFull(bool repair)
    {
        var before = Diagnose();
        var fixes = repair ? RepairAll() : new List<NetworkFixResult>();
        var after = repair ? Diagnose() : before;
        var stillDown = false;
        foreach (var finding in after)
            if (finding.Id == "internet.down") { stillDown = true; break; }
        var summary = !repair
            ? (before.Count == 0 ? "شبکه سالم است." : $"{before.Count} مشکل شبکه‌ای پیدا شد.")
            : stillDown
                ? "ترمیم انجام شد اما اتصال به اینترنت هنوز برقرار نیست؛ احتمالاً مشکل از مودم/سیم‌کارت یا DNS سرور است."
                : (before.Count == 0 ? "شبکه سالم بود؛ تغییری لازم نبود." : "مشکلات شبکه ترمیم شد و اتصال به اینترنت برقرار است.");
        return new NetworkDiagnosis(!stillDown, summary, after, fixes);
    }

    /// <summary>اجرای واقعی یک فرمان ویندوز و برگرداندن کد خروج و خروجی‌ها.</summary>
    private static (int ExitCode, string StdOut, string StdErr) Run(string fileName, string[] args)
    {
        if (!IsWindows) return (-1, string.Empty, "Network repair is only available on Windows.");
        // مهلت و خواندن هم‌زمان لوله‌ها در ChildProcess؛ اینجا فقط نگاشت نتیجه است.
        var result = Manticore.Core.Diagnostics.ChildProcess.Run(
            fileName, args, TimeSpan.FromSeconds(120));
        if (result.TimedOut) return (-2, result.StdOut, "Timed out after 120 seconds.");
        return (result.ExitCode, result.StdOut, result.StdErr);
    }

    private static bool MentionsRestart(string output) =>
        output.Contains("restart", StringComparison.OrdinalIgnoreCase)
        || output.Contains("reboot", StringComparison.OrdinalIgnoreCase);

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max] + "…";
}
