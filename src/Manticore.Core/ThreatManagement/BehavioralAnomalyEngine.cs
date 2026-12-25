using System.Text;
using System.Text.RegularExpressions;
using Manticore.Core.Models;

namespace Manticore.Core.ThreatManagement;

/// <summary>
/// Behavioural threat-analysis engine. It combines a per-metric EWMA baseline
/// (dynamic system abnormality) with explainable, MITRE-mapped behaviour rules
/// for ransomware, credential theft, LOLBin abuse, persistence, C2/beaconing,
/// data exfiltration and DNS tunnelling. Every signal is deterministic and
/// carries its evidence so a verdict can be audited.
/// </summary>
public sealed class BehavioralAnomalyEngine
{
    private const int WarmupSamples = 8;
    private const double Alpha = 0.15;
    private static readonly TimeSpan BurstWindow = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan NetworkWindow = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan Cooldown = TimeSpan.FromSeconds(5);

    private sealed class MetricState
    {
        public int Count;
        public double Mean;
        public double Variance;
        public double Last;
    }

    private readonly object _gate = new();
    private readonly Dictionary<SystemMetricKind, MetricState> _baselines = new();
    private readonly Dictionary<string, DateTimeOffset> _lastEmitted = new(StringComparer.Ordinal);

    private readonly Queue<FileTouch> _writes = new();
    private readonly Queue<FileTouch> _renames = new();
    private readonly Queue<DateTimeOffset> _deletes = new();
    private readonly Queue<ProcessTouch> _processStarts = new();
    private readonly Dictionary<string, List<NetworkTouch>> _network = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<DnsTouch> _dns = new();

    private readonly record struct FileTouch(DateTimeOffset Time, string Path, double Entropy, string Process, int Pid);
    private readonly record struct ProcessTouch(DateTimeOffset Time, string Name, string Parent, string CommandLine, string Path, int Pid, bool Signed);
    private readonly record struct NetworkTouch(DateTimeOffset Time, string Host, int Port, long Bytes);
    private readonly record struct DnsTouch(DateTimeOffset Time, string Host, string Process, int Pid);

    private static readonly Dictionary<SystemMetricKind, double> MinimumStdDev = new()
    {
        [SystemMetricKind.CpuPercent] = 8,
        [SystemMetricKind.MemoryPercent] = 5,
        [SystemMetricKind.DiskWriteBytesPerSecond] = 1_000_000,
        [SystemMetricKind.NetworkOutBytesPerSecond] = 250_000,
        [SystemMetricKind.NetworkInBytesPerSecond] = 250_000,
        [SystemMetricKind.ProcessCount] = 6,
        [SystemMetricKind.ThreadCount] = 30,
        [SystemMetricKind.FileWritesPerMinute] = 4,
        [SystemMetricKind.FileRenamesPerMinute] = 3,
        [SystemMetricKind.FailedLogonsPerMinute] = 1,
        [SystemMetricKind.ListenerCount] = 4,
    };

    private static readonly HashSet<string> EncryptedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".locked", ".encrypted", ".crypt", ".crypto", ".enc", ".ransom", ".ryk", ".wncry",
        ".locky", ".zepto", ".cerber", ".aes", ".bit", ".makop", ".phobos", ".conti",
        ".lockbit", ".revil", ".djvu", ".stop", ".lol", ".kraken", ".basta", ".esxi"
    };

    private static readonly HashSet<string> OfficeOrBrowserParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe",
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "operagx.exe", "acrord32.exe",
        "wordpad.exe", "wps.exe", "et.exe", "wpp.exe"
    };

    private static readonly HashSet<string> SuspiciousChildProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "installutil.exe",
        "msbuild.exe", "curl.exe", "wmic.exe", "schtasks.exe", "sc.exe"
    };

    private static readonly HashSet<int> SuspiciousC2Ports = new() { 4444, 4445, 1337, 31337, 6667, 6660, 6661, 6662, 6663, 6664, 6665, 6666, 6668, 6669, 9050 };
    private static readonly string[] SuspiciousExtensionsText = Array.Empty<string>();

    private static readonly Regex ShadowCopyDeletion = new(
        @"(vssadmin(\.exe)?\s+delete\s+(shadows|shadowstorage)|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+(catalog|backup)|bcdedit(\.exe)?.*recoveryenabled\s+no|wevtutil(\.exe)?\s+cl\b|fsutil(\.exe)?\s+usn\s+deletejournal)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex SecurityTampering = new(
        @"(set-mppreference.*-disable|add-mppreference.*-exclusion|netsh(\.exe)?\s+advfirewall\s+set\b.*\boff\b|sc(\.exe)?\s+(stop|config)\s+(windefend|mpssvc|wscsvc|sense|wdnissvc)|net(\.exe)?\s+stop\s+(windefend|mpssvc|wscsvc)|reg(\.exe)?\s+add\b.*(disableantispyware|disableantivirus|disablebehaviormonitoring|disableioavprotection)|setx\s+.*__compat_layer|taskkill.*\b(msmpeng|windefend|mssense)\b)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex CredentialAccess = new(
        @"(mimikatz|sekurlsa|kerberos::golden|lsass\.exe.*(dump|minidump|comsvcs)|procdump(64)?(\.exe)?.*lsass|comsvcs\.dll.*minidump|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|ntdsutil|esentutl(\.exe)?.*ntds\.dit|vaultcmd.*creds)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex SuspiciousScript = new(
        @"(powershell(pwsh)?(\.exe)?.*(-enc\b|-encodedcommand|-e\s+[A-Za-z0-9+/=]{16,})|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\s*[\(.]|certutil(\.exe)?\s+.*-urlcache|bitsadmin(\.exe)?\s+.*/transfer|mshta(\.exe)?\s+https?://|regsvr32(\.exe)?\s+.*/i:https?://|rundll32(\.exe)?\s+.*(javascript:|url\.dll)|wmic(\.exe)?\s+process\s+call\s+create)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex Persistence = new(
        @"(reg(\.exe)?\s+add\b.*currentversion\\run\b|schtasks(\.exe)?\s+/create\b|sc(\.exe)?\s+create\b|new-service\b|copia?.*\\start menu\\programs\\startup|wscript.*\.vbs|mshta\s+.*\.hta|reg(\.exe)?\s+add\b.*currentversion\\windows\\currentversion\\run)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public IReadOnlyList<AnomalyFinding> ObserveSnapshot(SystemMetricSnapshot snapshot)
    {
        var findings = new List<AnomalyFinding>();
        if (snapshot.Metrics.Count == 0) return findings;

        lock (_gate)
        {
            foreach (var (kind, value) in snapshot.Metrics)
            {
                if (double.IsNaN(value) || double.IsInfinity(value)) continue;
                if (value < 0) continue;
                if (!_baselines.TryGetValue(kind, out var state))
                {
                    state = new MetricState { Count = 1, Mean = value, Variance = 0, Last = value };
                    _baselines[kind] = state;
                    continue;
                }

                if (state.Count >= WarmupSamples)
                {
                    var floor = MinimumStdDev.TryGetValue(kind, out var f) ? f : 1.0;
                    var stddev = Math.Max(Math.Sqrt(state.Variance), floor);
                    var z = (value - state.Mean) / stddev;
                    if (z >= 5.0)
                    {
                        var severity = z >= 12 ? ThreatSeverity.Critical : z >= 8 ? ThreatSeverity.High : ThreatSeverity.Medium;
                        var key = $"Metric.{kind}";
                        if (ReadyToEmit(key, "system", snapshot.Timestamp))
                        {
                            findings.Add(new AnomalyFinding
                            {
                                Code = $"Anomaly.Metric.{kind}",
                                Title = $"Dynamic {kind} deviation ({z:0.0} sigma above baseline)",
                                Severity = severity,
                                Score = Math.Clamp(z / 15.0, 0.0, 1.0),
                                MitreTechnique = TechniqueForMetric(kind),
                                Evidence = $"observed={value:0.##}, baseline mean={state.Mean:0.##}, stddev={stddev:0.##}, z={z:0.##}",
                                ProcessName = "system",
                                Timestamp = snapshot.Timestamp,
                                RecommendedAction = severity >= ThreatSeverity.High
                                    ? ThreatResponseAction.IsolateHost
                                    : ThreatResponseAction.Alert
                            });
                        }
                    }
                }

                state.Count++;
                var diff = value - state.Mean;
                state.Mean += Alpha * diff;
                state.Variance = (1 - Alpha) * (state.Variance + Alpha * diff * diff);
                state.Last = value;
            }
        }
        return findings;
    }

    public IReadOnlyList<AnomalyFinding> Record(BehavioralEvent evt)
    {
        var findings = new List<AnomalyFinding>();
        lock (_gate)
        {
            Prune(evt.Timestamp);
            switch (evt.Type)
            {
                case BehavioralEventType.FileWrite:
                case BehavioralEventType.FileRename:
                case BehavioralEventType.FileDelete:
                    DetectFileBehaviour(evt, findings);
                    break;
                case BehavioralEventType.ProcessStart:
                case BehavioralEventType.ScriptExecution:
                    DetectProcessBehaviour(evt, findings);
                    break;
                case BehavioralEventType.NetworkConnect:
                    DetectNetworkBehaviour(evt, findings);
                    break;
                case BehavioralEventType.DnsQuery:
                    DetectDnsBehaviour(evt, findings);
                    break;
                case BehavioralEventType.RegistryChange:
                case BehavioralEventType.ServiceInstall:
                case BehavioralEventType.AutorunChange:
                case BehavioralEventType.PrivilegeEscalation:
                case BehavioralEventType.CredentialAccess:
                case BehavioralEventType.DefenseEvasion:
                    DetectDirectEvent(evt, findings);
                    break;
            }
            DetectCommandLine(evt, findings);
        }
        return findings;
    }

    public void Reset()
    {
        lock (_gate)
        {
            _baselines.Clear();
            _lastEmitted.Clear();
            _writes.Clear();
            _renames.Clear();
            _deletes.Clear();
            _processStarts.Clear();
            _network.Clear();
            _dns.Clear();
        }
    }

    private void DetectFileBehaviour(BehavioralEvent evt, List<AnomalyFinding> findings)
    {
        if (evt.Type == BehavioralEventType.FileWrite)
        {
            _writes.Enqueue(new FileTouch(evt.Timestamp, evt.FilePath, evt.Entropy, evt.ProcessName, evt.ProcessId));
        }
        else if (evt.Type == BehavioralEventType.FileRename)
        {
            _renames.Enqueue(new FileTouch(evt.Timestamp, evt.FilePath, evt.Entropy, evt.ProcessName, evt.ProcessId));
        }
        else
        {
            _deletes.Enqueue(evt.Timestamp);
        }

        // یک پیمایش روی هر صف به‌جای پنج پیمایش LINQ جدا (Distinct/Count/Select) —
        // این تابع روی هر نوشتن فایل در سیستم اجرا می‌شود و صف‌ها در انفجار فایل
        // صدها ورودی دارند.
        var distinctWrites = 0;
        var highEntropy = 0;
        var encryptedExt = 0;
        var distinctPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var w in _writes)
        {
            if (evt.Timestamp - w.Time > BurstWindow) break;
            if (w.Entropy >= 7.0) highEntropy++;
            if (w.Path.Length > 0 && distinctPaths.Add(w.Path)) distinctWrites++;
            if (w.Path.Length > 0 && EncryptedExtensions.Contains(Path.GetExtension(w.Path))) encryptedExt++;
        }
        var renames = 0;
        foreach (var r in _renames)
        {
            if (evt.Timestamp - r.Time > BurstWindow) break;
            renames++;
        }
        var deletes = 0;
        foreach (var t in _deletes)
        {
            if (evt.Timestamp - t > BurstWindow) break;
            deletes++;
        }

        if ((highEntropy >= 8 && distinctWrites >= 8) || renames >= 12 || encryptedExt >= 5)
        {
            Emit(findings, evt, "Behavior.RansomwareMassEncryption",
                "Mass file encryption pattern (ransomware behaviour)", ThreatSeverity.Critical, 0.96,
                "T1486", $"writes={distinctWrites}, highEntropyWrites={highEntropy}, encryptedExtensions={encryptedExt}, renames={renames}",
                ThreatResponseAction.IsolateHost);
        }
        else if (distinctWrites >= 40)
        {
            Emit(findings, evt, "Behavior.FileModificationBurst",
                "Abnormal burst of file writes", ThreatSeverity.High, 0.78,
                "T1486", $"distinctWrites={distinctWrites} in {BurstWindow.TotalSeconds:0}s",
                ThreatResponseAction.Alert);
        }
        if (deletes >= 40)
        {
            Emit(findings, evt, "Behavior.FileDeletionBurst",
                "Mass file deletion / wiper pattern", ThreatSeverity.High, 0.82,
                "T1485", $"deletes={deletes} in {BurstWindow.TotalSeconds:0}s",
                ThreatResponseAction.IsolateHost);
        }
    }

    private void DetectProcessBehaviour(BehavioralEvent evt, List<AnomalyFinding> findings)
    {
        _processStarts.Enqueue(new ProcessTouch(evt.Timestamp, evt.ProcessName, evt.ParentProcessName,
            evt.CommandLine, evt.ProcessPath, evt.ProcessId, evt.IsSigned));

        var burst = 0;
        foreach (var p in _processStarts)
        {
            if (evt.Timestamp - p.Time > TimeSpan.FromSeconds(5)) break;
            burst++;
        }
        if (burst >= 60)
        {
            Emit(findings, evt, "Behavior.ProcessSpawnBurst",
                "Abnormal process creation burst (fork bomb / script storm)", ThreatSeverity.High, 0.8,
                "T1059", $"processStarts={burst} in 5s",
                ThreatResponseAction.BlockProcess);
        }

        if (evt.Type == BehavioralEventType.ScriptExecution || evt.ProcessName.Length > 0 || evt.CommandLine.Length > 0)
        {
            var parent = Path.GetFileName(evt.ParentProcessName);
            var child = Path.GetFileName(evt.ProcessName);
            if (OfficeOrBrowserParents.Contains(parent) && SuspiciousChildProcesses.Contains(child))
            {
                Emit(findings, evt, "Behavior.OfficeSpawnedShell",
                    "Document or browser spawned a shell/LOLBin (phishing execution chain)",
                    ThreatSeverity.Critical, 0.94, "T1204.002",
                    $"parent={parent} -> child={child}; command={Truncate(evt.CommandLine, 220)}",
                    ThreatResponseAction.BlockProcess);
            }
            if ((!evt.IsSigned && SuspiciousScript.IsMatch(evt.CommandLine)) ||
                (SuspiciousScript.IsMatch(evt.CommandLine) && child.Contains("powershell", StringComparison.OrdinalIgnoreCase)))
            {
                Emit(findings, evt, "Behavior.SuspiciousPowerShell",
                    "Encoded/obfuscated PowerShell or signed-script proxy execution",
                    ThreatSeverity.High, 0.88, "T1059.001",
                    $"process={child}; command={Truncate(evt.CommandLine, 260)}",
                    ThreatResponseAction.BlockProcess);
            }
        }
    }

    private void DetectNetworkBehaviour(BehavioralEvent evt, List<AnomalyFinding> findings)
    {
        var key = $"{evt.ProcessName}:{evt.ProcessId}";
        if (!_network.TryGetValue(key, out var list))
        {
            list = new List<NetworkTouch>();
            _network[key] = list;
        }
        list.Add(new NetworkTouch(evt.Timestamp, evt.RemoteHost, evt.RemotePort, evt.Bytes));
        list.RemoveAll(t => evt.Timestamp - t.Time > TimeSpan.FromMinutes(2));

        if (evt.Bytes >= 50L * 1024 * 1024)
        {
            Emit(findings, evt, "Behavior.LargeOutboundTransfer",
                "Large outbound data transfer (possible exfiltration)", ThreatSeverity.High, 0.84,
                "T1048", $"process={evt.ProcessName}, remote={evt.RemoteHost}:{evt.RemotePort}, bytes={evt.Bytes}",
                ThreatResponseAction.BlockNetworkAddress);
        }
        // یک پیمایش: مجموع بایت‌ها و میزبان‌های یکتا (قبلاً دو ToList/Sum/Distinct
        // جدا بود و در هر اتصال شبکه کپی کامل لیست ساخته می‌شد).
        long outBytes = 0;
        var uniqueHosts = 0;
        var seenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in list)
        {
            if (evt.Timestamp - t.Time > NetworkWindow) continue;
            outBytes += t.Bytes;
            if (t.Host.Length > 0 && seenHosts.Add(t.Host)) uniqueHosts++;
        }
        if (outBytes >= 100L * 1024 * 1024)
        {
            Emit(findings, evt, "Behavior.ExfiltrationVolumeBurst",
                "Sustained high-volume outbound traffic from one process", ThreatSeverity.High, 0.86,
                "T1048", $"process={evt.ProcessName}, outbound={outBytes} bytes in {NetworkWindow.TotalSeconds:0}s",
                ThreatResponseAction.BlockNetworkAddress);
        }
        if (evt.RemotePort > 0 && SuspiciousC2Ports.Contains(evt.RemotePort))
        {
            Emit(findings, evt, "Behavior.SuspiciousC2Port",
                "Connection to a common command-and-control / proxy port", ThreatSeverity.High, 0.72,
                "T1571", $"process={evt.ProcessName}, remote={evt.RemoteHost}:{evt.RemotePort}",
                ThreatResponseAction.BlockNetworkAddress);
        }
        if (uniqueHosts >= 30)
        {
            Emit(findings, evt, "Behavior.ConnectionSpray",
                "Single process contacting many remote hosts (scanning/exfiltration)", ThreatSeverity.High, 0.8,
                "T1046", $"process={evt.ProcessName}, uniqueHosts={uniqueHosts} in {NetworkWindow.TotalSeconds:0}s",
                ThreatResponseAction.BlockProcess);
        }

        if (evt.RemoteHost.Length > 0)
        {
            // یک پیمایش روی همان لیست (بدون Where/ToList/List<double> اضافه).
            var sameCount = 0;
            var intervalSum = 0.0;
            var intervalSumSq = 0.0;
            DateTimeOffset previous = default;
            foreach (var t in list)
            {
                if (!string.Equals(t.Host, evt.RemoteHost, StringComparison.OrdinalIgnoreCase)) continue;
                if (sameCount > 0)
                {
                    var interval = (t.Time - previous).TotalSeconds;
                    intervalSum += interval;
                    intervalSumSq += interval * interval;
                }
                previous = t.Time;
                sameCount++;
            }
            if (sameCount >= 4)
            {
                var n = sameCount - 1;
                var mean = intervalSum / n;
                var variance = Math.Max(0, intervalSumSq / n - mean * mean);
                var cv = mean > 0 ? Math.Sqrt(variance) / mean : 1;
                if (mean >= 1 && mean <= 600 && cv <= 0.25)
                {
                    Emit(findings, evt, "Behavior.BeaconingC2",
                        "Periodic beacon-like callback pattern (C2)", ThreatSeverity.High, 0.86,
                        "T1071", $"process={evt.ProcessName}, host={evt.RemoteHost}, samples={sameCount}, meanInterval={mean:0.##}s, cv={cv:0.00}",
                        ThreatResponseAction.BlockNetworkAddress);
                }
            }
        }
    }

    private void DetectDnsBehaviour(BehavioralEvent evt, List<AnomalyFinding> findings)
    {
        _dns.Enqueue(new DnsTouch(evt.Timestamp, evt.RemoteHost, evt.ProcessName, evt.ProcessId));
        while (_dns.Count > 0 && evt.Timestamp - _dns.Peek().Time > TimeSpan.FromMinutes(2)) _dns.Dequeue();

        var host = evt.RemoteHost;
        if (string.IsNullOrWhiteSpace(host)) return;
        var normalized = host.Trim().TrimEnd('.');
        var labels = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var longest = labels.Length > 0 ? labels.Max(l => l.Length) : 0;
        var entropy = ShannonEntropy(normalized);
        if (normalized.Length > 100 || longest > 50 || (longest > 30 && entropy > 4.0))
        {
            Emit(findings, evt, "Behavior.DnsTunneling",
                "Abnormally long or high-entropy DNS query (DNS tunnelling)", ThreatSeverity.High, 0.85,
                "T1071.004", $"host={Truncate(normalized, 120)}, longestLabel={longest}, entropy={entropy:0.00}",
                ThreatResponseAction.BlockNetworkAddress);
            return;
        }

        if (labels.Length >= 2 && !IsIpAddress(normalized) && !IsReputableDomain(normalized))
        {
            var domainLabel = labels[^2];
            if (domainLabel.Length >= 12)
            {
                var labelEntropy = ShannonEntropy(domainLabel);
                var vowels = domainLabel.Count(c => "aeiou".Contains(char.ToLowerInvariant(c)));
                var vowelRatio = (double)vowels / domainLabel.Length;
                if (labelEntropy >= 3.5 && vowelRatio < 0.25)
                {
                    Emit(findings, evt, "Behavior.DgaDomain",
                        "Algorithmically generated domain pattern (DGA)", ThreatSeverity.Medium, 0.66,
                        "T1568.002", $"domain={normalized}, labelEntropy={labelEntropy:0.00}, vowelRatio={vowelRatio:0.00}",
                        ThreatResponseAction.Alert);
                }
            }
        }
    }

    private void DetectDirectEvent(BehavioralEvent evt, List<AnomalyFinding> findings)
    {
        switch (evt.Type)
        {
            case BehavioralEventType.PrivilegeEscalation:
                Emit(findings, evt, "Behavior.PrivilegeEscalation",
                    "Unexpected privilege escalation", ThreatSeverity.High, 0.82, "T1068",
                    $"process={evt.ProcessName}, user={evt.UserName}", ThreatResponseAction.BlockProcess);
                break;
            case BehavioralEventType.CredentialAccess:
                Emit(findings, evt, "Behavior.CredentialAccess",
                    "Credential memory or registry access", ThreatSeverity.Critical, 0.93, "T1003",
                    $"process={evt.ProcessName}, target={evt.FilePath}", ThreatResponseAction.BlockProcess);
                break;
            case BehavioralEventType.DefenseEvasion:
                Emit(findings, evt, "Behavior.DefenseEvasion",
                    "Attempt to disable or weaken security controls", ThreatSeverity.Critical, 0.92, "T1562",
                    $"process={evt.ProcessName}, detail={Truncate(evt.CommandLine, 220)}", ThreatResponseAction.BlockProcess);
                break;
            case BehavioralEventType.ServiceInstall:
                Emit(findings, evt, "Behavior.ServicePersistence",
                    "New service installed (persistence/privilege abuse)", ThreatSeverity.High, 0.78, "T1543.003",
                    $"process={evt.ProcessName}, service={evt.FilePath}", ThreatResponseAction.Alert);
                break;
            case BehavioralEventType.AutorunChange:
                Emit(findings, evt, "Behavior.AutorunPersistence",
                    "Autorun/startup persistence modification", ThreatSeverity.High, 0.76, "T1547.001",
                    $"process={evt.ProcessName}, key={evt.FilePath}", ThreatResponseAction.Alert);
                break;
            case BehavioralEventType.RegistryChange:
                if (Persistence.IsMatch(evt.CommandLine) || Persistence.IsMatch(evt.FilePath))
                {
                    Emit(findings, evt, "Behavior.RegistryPersistence",
                        "Registry Run key modification", ThreatSeverity.High, 0.8, "T1547.001",
                        $"process={evt.ProcessName}, key={evt.FilePath}", ThreatResponseAction.Alert);
                }
                break;
        }
    }

    private void DetectCommandLine(BehavioralEvent evt, List<AnomalyFinding> findings)
    {
        var text = $"{evt.ProcessName} {evt.CommandLine}";
        if (text.Trim().Length == 0) return;

        if (ShadowCopyDeletion.IsMatch(text))
        {
            Emit(findings, evt, "Behavior.BackupDestruction",
                "Shadow copies or backup catalog destruction (ransomware precursor)", ThreatSeverity.Critical, 0.95,
                "T1490", $"command={Truncate(evt.CommandLine, 240)}", ThreatResponseAction.BlockProcess);
        }
        if (SecurityTampering.IsMatch(text) || (evt.Type == BehavioralEventType.DefenseEvasion && evt.CommandLine.Length > 0))
        {
            Emit(findings, evt, "Behavior.SecurityTampering",
                "Security product or firewall tampering", ThreatSeverity.Critical, 0.93,
                "T1562.001", $"command={Truncate(evt.CommandLine, 240)}", ThreatResponseAction.BlockProcess);
        }
        if (CredentialAccess.IsMatch(text) || evt.Type == BehavioralEventType.CredentialAccess)
        {
            Emit(findings, evt, "Behavior.CredentialTheft",
                "Credential dumping tooling or LSASS access", ThreatSeverity.Critical, 0.96,
                "T1003.001", $"command={Truncate(evt.CommandLine, 240)}", ThreatResponseAction.BlockProcess);
        }
        if (Persistence.IsMatch(text) && evt.Type is not (BehavioralEventType.ServiceInstall or BehavioralEventType.AutorunChange))
        {
            Emit(findings, evt, "Behavior.PersistenceCommand",
                "Command-line persistence mechanism", ThreatSeverity.High, 0.8,
                "T1053.005", $"command={Truncate(evt.CommandLine, 240)}", ThreatResponseAction.Alert);
        }
        if (SuspiciousScript.IsMatch(text) && evt.Type is not (BehavioralEventType.ProcessStart or BehavioralEventType.ScriptExecution))
        {
            Emit(findings, evt, "Behavior.ScriptProxyExecution",
                "Suspicious script or LOLBin execution", ThreatSeverity.High, 0.86,
                "T1059.001", $"command={Truncate(evt.CommandLine, 240)}", ThreatResponseAction.BlockProcess);
        }
    }

    private void Emit(List<AnomalyFinding> findings, BehavioralEvent evt, string code, string title,
        ThreatSeverity severity, double score, string technique, string evidence, ThreatResponseAction action)
    {
        if (!ReadyToEmit(code, $"{evt.ProcessId}:{evt.ProcessName}", evt.Timestamp)) return;
        if (findings.Any(f => f.Code == code)) return;
        findings.Add(new AnomalyFinding
        {
            Code = code,
            Title = title,
            Severity = severity,
            Score = score,
            MitreTechnique = technique,
            Evidence = evidence,
            ProcessName = evt.ProcessName,
            ProcessPath = evt.ProcessPath,
            ProcessId = evt.ProcessId,
            FilePath = evt.FilePath,
            RemoteHost = evt.RemoteHost,
            Timestamp = evt.Timestamp,
            RecommendedAction = action,
            IsZeroDayHeuristic = !evt.IsSigned && severity >= ThreatSeverity.High
        });
    }

    private long _emitCalls;

    private bool ReadyToEmit(string code, string key, DateTimeOffset timestamp)
    {
        var fullKey = $"{code}|{key}";
        if (_lastEmitted.TryGetValue(fullKey, out var last) && timestamp >= last && timestamp - last < Cooldown)
            return false;
        _lastEmitted[fullKey] = timestamp;
        // پاک‌سازی دوره‌ای (نه در هر درج پس از سقف): قبلاً هر رکورد تازه یک
        // زنجیرهٔ LINQ (Where/Select/Take/ToList) روی ۲۰۰۰ ورودی می‌ساخت.
        if (_lastEmitted.Count > 2000 && (++_emitCalls & 0xFF) == 0)
        {
            var cutoff = timestamp - TimeSpan.FromMinutes(10);
            List<string>? stale = null;
            foreach (var kv in _lastEmitted)
            {
                if (kv.Value >= cutoff) continue;
                (stale ??= new List<string>()).Add(kv.Key);
            }
            if (stale is not null)
            {
                foreach (var k in stale) _lastEmitted.Remove(k);
            }
        }
        return true;
    }

    private long _pruneCalls;

    private void Prune(DateTimeOffset now)
    {
        while (_writes.Count > 0 && now - _writes.Peek().Time > BurstWindow) _writes.Dequeue();
        while (_renames.Count > 0 && now - _renames.Peek().Time > BurstWindow) _renames.Dequeue();
        while (_deletes.Count > 0 && now - _deletes.Peek() > BurstWindow) _deletes.Dequeue();
        while (_processStarts.Count > 0 && now - _processStarts.Peek().Time > TimeSpan.FromSeconds(5)) _processStarts.Dequeue();
        // پاک‌سازی _network بدون ToList در هر رخداد: فقط وقتی لازم است (هر ۲۵۶
        // رخداد یا وقتی تعداد کلیدها زیاد شود) و با لیست موقت از کلیدهای مرده.
        if (_network.Count > 0 && (++_pruneCalls & 0xFF) == 0)
        {
            List<string>? dead = null;
            foreach (var kv in _network)
            {
                var list = kv.Value;
                list.RemoveAll(t => now - t.Time > TimeSpan.FromMinutes(2));
                if (list.Count == 0) (dead ??= new List<string>()).Add(kv.Key);
            }
            if (dead is not null)
            {
                foreach (var key in dead) _network.Remove(key);
            }
        }
        while (_dns.Count > 0 && now - _dns.Peek().Time > TimeSpan.FromMinutes(2)) _dns.Dequeue();
    }

    private static string TechniqueForMetric(SystemMetricKind kind) => kind switch
    {
        SystemMetricKind.CpuPercent or SystemMetricKind.MemoryPercent or SystemMetricKind.ThreadCount => "T1496",
        SystemMetricKind.NetworkOutBytesPerSecond => "T1048",
        SystemMetricKind.FailedLogonsPerMinute => "T1110",
        SystemMetricKind.ProcessCount => "T1059",
        SystemMetricKind.FileWritesPerMinute or SystemMetricKind.FileRenamesPerMinute => "T1486",
        SystemMetricKind.ListenerCount => "T1571",
        _ => string.Empty,
    };

    private static double ShannonEntropy(string value)
    {
        if (value.Length == 0) return 0;
        // رشته‌های کوتاه (نام دامنه/لیبل DNS) معمولاً ASCII هستند؛ شمارش با
        // span روی پشته به‌جای Dictionary<char,int> در هر پرس‌وجو.
        Span<int> counts = stackalloc int[128];
        var ascii = true;
        foreach (var c in value)
        {
            if (c >= 128) { ascii = false; break; }
            counts[c]++;
        }
        if (!ascii)
        {
            var dict = new Dictionary<char, int>();
            foreach (var c in value) dict[c] = dict.GetValueOrDefault(c) + 1;
            double entropyNonAscii = 0;
            foreach (var count in dict.Values)
            {
                var p = (double)count / value.Length;
                entropyNonAscii -= p * Math.Log2(p);
            }
            return entropyNonAscii;
        }
        double entropy = 0;
        for (var i = 0; i < counts.Length; i++)
        {
            var count = counts[i];
            if (count == 0) continue;
            var p = (double)count / value.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static bool IsIpAddress(string value) =>
        System.Net.IPAddress.TryParse(value, out _);

    private static readonly string[] ReputableDomainSuffixes =
    {
        "microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com", "msftncsi.com",
        "google.com", "gstatic.com", "googleapis.com", "github.com", "githubusercontent.com",
        "mozilla.org", "apple.com", "icloud.com", "cloudflare.com", "amazonaws.com",
        "ubuntu.com", "debian.org", "digicert.com", "verisign.com", "letsencrypt.org"
    };

    private static bool IsReputableDomain(string host)
    {
        // آرایهٔ ثابت: قبلاً در هر پرس‌وجوی DNS یک آرایهٔ تازه ساخته می‌شد.
        foreach (var suffix in ReputableDomainSuffixes)
        {
            if (host.Equals(suffix, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max] + "…";
}
