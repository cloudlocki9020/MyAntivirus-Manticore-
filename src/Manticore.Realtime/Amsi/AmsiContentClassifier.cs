using System.Text;
using System.Text.RegularExpressions;

namespace Manticore.Realtime.Amsi;

public sealed record AmsiClassification(bool IsMalicious, int RiskScore, string ThreatName, string Reason)
{
    public static AmsiClassification Clean { get; } = new(false, 0, string.Empty, string.Empty);
}

/// <summary>
/// Content heuristics that mirror what an AMSI provider would flag in
/// PowerShell, VBScript, JScript and macro payloads. Deterministic and
/// platform independent so it works both as a fallback for Windows AMSI and
/// as a secondary opinion next to the native scan.
/// </summary>
public static class AmsiContentClassifier
{
    public const int MaliciousThreshold = 50;

    /// <summary>سقف زمان تطبیق: محتوای اسکریپت از مهاجم است و ورودی بدساز می‌تواند الگوی regex را قفل کند (ReDoS).</summary>
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);

    private static readonly (string Name, int Score, Regex Pattern)[] Rules =
    {
        ("Amsi.Eicar", 100, new Regex(@"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE", RegexOptions.Compiled | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.AmsiBypass", 80, new Regex(@"amsiInitFailed|AmsiScanBuffer|System\.Management\.Automation\.AmsiUtils|AMSI_RESULT", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.Mimikatz", 90, new Regex(@"\b(Invoke-Mimikatz|mimikatz|sekurlsa::|lsass\.dmp|MiniDumpWriteDump)\b", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.ShadowCopyDeletion", 85, new Regex(@"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit\s+/set\s+\{default\}\s+recoveryenabled\s+no|wevtutil\s+cl\b", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.DownloadCradle", 60, new Regex(@"DownloadString|DownloadFile|Net\.WebClient|Start-BitsTransfer|certutil(\.exe)?\s+-urlcache|bitsadmin\s+/transfer", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.EncodedPayload", 55, new Regex(@"powershell(\.exe)?\s+[^\r\n]*-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,}|FromBase64String\s*\(", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.RegistryPersistence", 65, new Regex(@"CurrentVersion\\Run|schtasks(\.exe)?\s+/create|Register-ScheduledTask|New-Service\s+-|sc(\.exe)?\s+create\s+\S+\s+binpath", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.ScriptletExecution", 70, new Regex(@"regsvr32(\.exe)?\s+/s\s+/n\s+/u\s+/i:|mshta(\.exe)?\s+https?://|rundll32(\.exe)?\s+javascript:", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.InvokeExpression", 30, new Regex(@"\b(Invoke-Expression|IEX)\b", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.ReflectionAssembly", 35, new Regex(@"\[Ref\]\.Assembly|GetType\(\s*['""]System\.Management\.Automation|VirtualProtect\s*\(|Marshal\.Copy\s*\(", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
        ("Amsi.LolbinShell", 40, new Regex(@"\|\s*(cmd|powershell|pwsh|bash)(\.exe)?\s+-c\s+|shell_exec\s*\(|WScript\.Shell", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                RegexTimeout)),
    };

    private static readonly Regex Base64Blob = new(@"[A-Za-z0-9+/]{60,}={0,2}", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static AmsiClassification Classify(string? content)
    {
        if (string.IsNullOrWhiteSpace(content)) return AmsiClassification.Clean;
        return ClassifyInternal(content, depth: 0);
    }

    private static AmsiClassification ClassifyInternal(string content, int depth)
    {
        var bestName = string.Empty;
        var bestScore = 0;
        // حداکثر ۴ دلیل نگه داشته می‌شود؛ فهرست ثابت (بدون List + Distinct در هر فراخوانی).
        var reasonCount = 0;
        var reason0 = string.Empty;
        var reason1 = string.Empty;
        var reason2 = string.Empty;
        var reason3 = string.Empty;
        var total = 0;

        foreach (var (name, score, pattern) in Rules)
        {
            if (!pattern.IsMatch(content)) continue;
            total += score;
            if (score > bestScore)
            {
                bestScore = score;
                bestName = name;
            }
            switch (reasonCount)
            {
                case 0: reason0 = name; break;
                case 1: reason1 = name; break;
                case 2: reason2 = name; break;
                case 3: reason3 = name; break;
            }
            if (reasonCount < 4) reasonCount++;
        }

        if (depth < 1)
        {
            foreach (Match match in Base64Blob.Matches(content))
            {
                if (match.Length > 8192) continue;
                byte[] decoded;
                try { decoded = Convert.FromBase64String(PadBase64(match.Value)); }
                catch (FormatException) { continue; }
                var text = Encoding.UTF8.GetString(decoded);
                // شمارش کاراکترهای کنترلی با حلقه (قبلاً Count(predicate) روی کل متن دیکودشده).
                var control = 0;
                foreach (var ch in text)
                    if (char.IsControl(ch) && ch is not ('\r' or '\n' or '\t')) control++;
                if (control > text.Length / 4) continue;
                var nested = ClassifyInternal(text, depth + 1);
                if (!nested.IsMalicious) continue;
                total += Math.Max(nested.RiskScore, 55);
                if (bestScore < 60)
                {
                    bestScore = 60;
                    bestName = nested.ThreatName;
                }
                if (reasonCount < 4)
                {
                    switch (reasonCount)
                    {
                        case 0: reason0 = "Base64:" + nested.ThreatName; break;
                        case 1: reason1 = "Base64:" + nested.ThreatName; break;
                        case 2: reason2 = "Base64:" + nested.ThreatName; break;
                        case 3: reason3 = "Base64:" + nested.ThreatName; break;
                    }
                    reasonCount++;
                }
                break;
            }
        }

        if (total == 0) return AmsiClassification.Clean;
        var scoreValue = Math.Min(100, total);
        var malicious = total >= MaliciousThreshold;
        return new AmsiClassification(malicious, scoreValue, bestName, BuildReason(reason0, reason1, reason2, reason3, reasonCount));
    }

    private static string PadBase64(string value)
    {
        var remainder = value.Length % 4;
        return remainder switch
        {
            0 => value,
            2 => value + "==",
            3 => value + "=",
            _ => value
        };
    }

    private static string BuildReason(string r0, string r1, string r2, string r3, int count)
    {
        if (count == 0) return string.Empty;
        var sb = new StringBuilder(64);
        Append(r0);
        if (count > 1) Append(r1);
        if (count > 2) Append(r2);
        if (count > 3) Append(r3);
        return sb.ToString();

        void Append(string reason)
        {
            if (reason.Length == 0) return;
            if (sb.Length > 0) sb.Append(", ");
            sb.Append(reason);
        }
    }
}
