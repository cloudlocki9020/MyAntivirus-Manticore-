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

    private static readonly (string Name, int Score, Regex Pattern)[] Rules =
    {
        ("Amsi.Eicar", 100, new Regex(@"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE", RegexOptions.Compiled)),
        ("Amsi.AmsiBypass", 80, new Regex(@"amsiInitFailed|AmsiScanBuffer|System\.Management\.Automation\.AmsiUtils|AMSI_RESULT", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.Mimikatz", 90, new Regex(@"\b(Invoke-Mimikatz|mimikatz|sekurlsa::|lsass\.dmp|MiniDumpWriteDump)\b", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.ShadowCopyDeletion", 85, new Regex(@"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit\s+/set\s+\{default\}\s+recoveryenabled\s+no|wevtutil\s+cl\b", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.DownloadCradle", 60, new Regex(@"DownloadString|DownloadFile|Net\.WebClient|Start-BitsTransfer|certutil(\.exe)?\s+-urlcache|bitsadmin\s+/transfer", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.EncodedPayload", 55, new Regex(@"powershell(\.exe)?\s+[^\r\n]*-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,}|FromBase64String\s*\(", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.RegistryPersistence", 65, new Regex(@"CurrentVersion\\Run|schtasks(\.exe)?\s+/create|Register-ScheduledTask|New-Service\s+-|sc(\.exe)?\s+create\s+\S+\s+binpath", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.ScriptletExecution", 70, new Regex(@"regsvr32(\.exe)?\s+/s\s+/n\s+/u\s+/i:|mshta(\.exe)?\s+https?://|rundll32(\.exe)?\s+javascript:", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.InvokeExpression", 30, new Regex(@"\b(Invoke-Expression|IEX)\b", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.ReflectionAssembly", 35, new Regex(@"\[Ref\]\.Assembly|GetType\(\s*['""]System\.Management\.Automation|VirtualProtect\s*\(|Marshal\.Copy\s*\(", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("Amsi.LolbinShell", 40, new Regex(@"\|\s*(cmd|powershell|pwsh|bash)(\.exe)?\s+-c\s+|shell_exec\s*\(|WScript\.Shell", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
    };

    private static readonly Regex Base64Blob = new(@"[A-Za-z0-9+/]{60,}={0,2}", RegexOptions.Compiled);

    public static AmsiClassification Classify(string? content)
    {
        if (string.IsNullOrWhiteSpace(content)) return AmsiClassification.Clean;
        return ClassifyInternal(content, depth: 0);
    }

    private static AmsiClassification ClassifyInternal(string content, int depth)
    {
        var bestName = string.Empty;
        var bestScore = 0;
        var reasons = new List<string>();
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
            if (reasons.Count < 4) reasons.Add(name);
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
                if (text.Count(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t')) > text.Length / 4) continue;
                var nested = ClassifyInternal(text, depth + 1);
                if (!nested.IsMalicious) continue;
                total += Math.Max(nested.RiskScore, 55);
                if (bestScore < 60)
                {
                    bestScore = 60;
                    bestName = nested.ThreatName;
                }
                reasons.Add("Base64:" + nested.ThreatName);
                break;
            }
        }

        if (total == 0) return AmsiClassification.Clean;
        var scoreValue = Math.Min(100, total);
        var malicious = total >= MaliciousThreshold;
        return new AmsiClassification(malicious, scoreValue, bestName,
            string.Join(", ", reasons.Distinct(StringComparer.Ordinal)));
    }

    private static string PadBase64(string value)
    {
        var remainder = value.Length % 4;
        return remainder == 0 ? value : value + new string('=', 4 - remainder);
    }
}
