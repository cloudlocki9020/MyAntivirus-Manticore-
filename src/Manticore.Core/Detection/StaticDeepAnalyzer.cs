using System.Text;
using Manticore.Core.Models;

namespace Manticore.Core.Detection;

public sealed record StaticDeepAnalysis(
    string File,
    ThreatSeverity Severity,
    int Score,
    IReadOnlyList<string> Findings,
    IReadOnlyList<string> DecodedPayloads,
    bool SandboxRan,
    string? SandboxStopReason)
{
    public bool IsMalicious => Severity >= ThreatSeverity.High;
}

/// <summary>
/// Deep static + dynamic-style analysis used by the Full protection level.
/// Combines four sensors into one verdict:
///   1. AMSI-style script deobfuscation (PowerShell, JS, VBScript, batch),
///   2. batch/cmd command semantics (without executing anything),
///   3. static PE analysis (headers, sections, imports, packers),
///   4. bounded x86 sandbox emulation of the entry-point region.
/// Designed for executables (.exe/.dll), scripts (.bat/.cmd/.ps1/.js/.vbs)
/// and anything else the engine hands it; it never runs the sample on the
/// host — "dynamic" here means emulated, not executed.
/// </summary>
public static class StaticDeepAnalyzer
{
    private static readonly string[] ExecutableExtensions =
    {
        ".exe", ".dll", ".scr", ".com", ".ocx", ".cpl", ".sys", ".efi",
    };

    private static readonly string[] ScriptExtensions =
    {
        ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk",
    };

    public static bool Handles(string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        return Array.IndexOf(ExecutableExtensions, ext) >= 0
            || Array.IndexOf(ScriptExtensions, ext) >= 0;
    }

    /// <summary>ارسال محتوایی: فایل‌های تغییرنام‌یافته هم با تشخیص PE/اسکریپت از روی محتوا پوشش داده می‌شوند.</summary>
    public static bool HandlesContent(string path, byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (Handles(path)) return true;
        if (bytes.Length >= 2 && bytes[0] == (byte)'M' && bytes[1] == (byte)'Z') return true;
        return LooksLikeScriptContent(bytes);
    }

    public static bool LooksLikeScriptContent(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        var text = DecodeScriptText(bytes);
        return text is not null && (LooksLikeScript(text) || LooksLikeBatchScript(text));
    }

    private static readonly string[] BatchMarkers =
    {
        "@echo off", "vssadmin delete shadows", "wbadmin delete catalog", "bcdedit /set",
        "certutil -urlcache", "certutil -split", "bitsadmin /transfer", "schtasks /create",
        "sc create", "reg add", "net user", "net localgroup", "netsh advfirewall",
        "powershell -e", "powershell -enc", "frombase64string", "del /f /s /q", "rd /s /q",
        "cipher /w",
    };

    private static bool LooksLikeBatchScript(string text) =>
        BatchMarkers.Any(m => text.Contains(m, StringComparison.OrdinalIgnoreCase));

    private static string? DecodeScriptText(byte[] bytes)
    {
        if (bytes.Length < 8) return null;
        var slice = bytes.AsSpan(0, Math.Min(bytes.Length, 4 * 1024 * 1024));
        if (slice.Length >= 2 && slice[0] == 0xFF && slice[1] == 0xFE)
        {
            var decoded = Encoding.Unicode.GetString(slice[2..]);
            return IsMostlyPrintable(decoded) ? decoded : null;
        }
        var printable = 0;
        var sample = slice[..Math.Min(slice.Length, 4096)];
        foreach (var b in sample)
            if (b is 0x09 or 0x0A or 0x0D or >= 0x20 and <= 0x7E or >= 0xC0) printable++;
        if (printable < sample.Length * 0.85) return null;
        return Encoding.UTF8.GetString(slice);
    }

    private static bool IsMostlyPrintable(string text)
    {
        if (text.Length == 0) return false;
        var sample = text[..Math.Min(text.Length, 2048)];
        var printable = 0;
        foreach (var ch in sample)
            if (ch is '\t' or '\n' or '\r' || ch >= 0x20) printable++;
        return printable >= sample.Length * 0.85;
    }

    public static StaticDeepAnalysis Analyze(string path, byte[] bytes, bool runSandbox = true)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        var findings = new List<string>();
        var decoded = new List<string>();
        var score = 0;

        var ext = Path.GetExtension(path).ToLowerInvariant();
        var isExecutable = Array.IndexOf(ExecutableExtensions, ext) >= 0
            || (bytes.Length >= 2 && bytes[0] == (byte)'M' && bytes[1] == (byte)'Z');
        var isScript = Array.IndexOf(ScriptExtensions, ext) >= 0
            || LooksLikeScriptContent(bytes);

        // --- 1. script / deobfuscation layer ---------------------------------
        var text = TryDecodeText(bytes);
        if (isScript || (text is not null && LooksLikeScript(text)))
        {
            var inspect = ScriptDeobfuscator.Inspect(bytes);
            decoded.AddRange(inspect.Findings.Take(8).Select(f => f.Snippet));
            if (inspect.IsMalicious)
            {
                findings.Add($"Script payload detected after deobfuscation in {inspect.Findings.Count} finding(s).");
                score += 50;
            }
            else if (inspect.Findings.Count > 0)
            {
                findings.Add($"Suspicious script constructs in {inspect.Findings.Count} finding(s).");
                score += 25;
            }

            if (text is not null) score += ScoreBatchCommands(text, findings);
        }

        // --- 2. static PE layer ----------------------------------------------
        if (isExecutable)
        {
            var pe = Signatures.PeAnalyzer.Analyze(bytes);
            if (!pe.IsPe)
            {
                findings.Add("Executable extension but the file is not a valid PE (masquerading).");
                score += 40;
            }
            else
            {
                if (pe.HasWritableExecutableSection && pe.MaxSectionEntropy >= 7.2)
                { findings.Add($"Packed / high-entropy writable-executable section (entropy {pe.MaxSectionEntropy:F2})."); score += 18; }
                if (pe.SuspiciousImports.Count > 0)
                {
                    findings.Add($"Import table mixes injection/evasion APIs ({string.Join(", ", pe.SuspiciousImports.Take(4))}).");
                    score += 25;
                }
                // آنتروپی بالا به‌تنهایی (بدون بسته‌بندی یا تزریق) در بخش‌های داده و
                // منابع برنامه‌های سالم هم دیده می‌شود؛ وزنش کم شد.
                if (!pe.HasAuthenticode && pe.MaxSectionEntropy >= 7.5)
                {
                    findings.Add($"Unsigned binary with abnormal section entropy ({pe.MaxSectionEntropy:F2}).");
                    score += 8;
                }
                if (pe.EntryPointOutsideSections)
                {
                    findings.Add("Entry point lies outside any declared section (tampered header).");
                    score += 20;
                }
                if (pe.PackerSectionNames.Count > 0)
                {
                    findings.Add($"Known packer section name(s): {string.Join(", ", pe.PackerSectionNames)}.");
                    score += 20;
                }
                if (pe.HasTlsCallbacks)
                {
                    findings.Add("TLS callback registered before entry point (loader/anti-debug technique).");
                    score += 15;
                }
                if (pe.OverlaySize > 4096)
                {
                    findings.Add($"Appended overlay data after last section ({pe.OverlaySize} bytes).");
                    score += 10;
                }
            }
        }

        // --- 3. sandbox emulation layer ---------------------------------------
        SandboxVerdict? sandbox = null;
        if (runSandbox && isExecutable)
        {
            sandbox = SandboxEmulator.Run(bytes);
            if (sandbox.InstructionCount > 0)
            {
                findings.Add($"Emulated {sandbox.InstructionCount} instructions ({sandbox.StopReason}).");
                if (sandbox.IsMalicious) { findings.Add("Sandbox verdict: malicious."); score += 45; }
                else if (sandbox.IsSuspicious) { findings.Add("Sandbox verdict: suspicious."); score += 20; }
                decoded.AddRange(sandbox.IoCalls.Where(s => s.Length >= 6).Take(8));
            }
        }

        var finalScore = Math.Min(score, 100);
        // آستانه‌ها بالا رفتند تا «تجزیه‌ی عمیق» یک برنامه‌ی سالم را با دو-سه
        // ویژگی رایج تهدید اعلام نکند.
        var severity = finalScore switch
        {
            >= 75 => ThreatSeverity.Critical,
            >= 55 => ThreatSeverity.High,
            >= 30 => ThreatSeverity.Medium,
            > 0 => ThreatSeverity.Low,
            _ => ThreatSeverity.Low,
        };
        if (findings.Count == 0) severity = ThreatSeverity.Low;

        return new StaticDeepAnalysis(path, severity, finalScore, findings, decoded,
            sandbox is not null, sandbox?.StopReason);
    }

    /// <summary>
    /// Scores batch command semantics. This is what makes .bat/.cmd files
    /// detectable even when every line is plain ASCII: the dangerous part of
    /// a batch file is the command set, not obfuscation.
    /// </summary>
    internal static int ScoreBatchCommands(string text, List<string> findings)
    {
        var score = 0;
        var lines = text.Split('\n');
        foreach (var raw in lines)
        {
            var line = raw.TrimStart(' ', '\t', '@').TrimEnd('\r');
            if (line.Length == 0 || line.StartsWith("rem ", StringComparison.OrdinalIgnoreCase)) continue;

            if (Matches(line, "reg add", "HKLM\\SYSTEM\\CurrentControlSet\\Services", "CurrentVersion\\Run"))
            {
                findings.Add("Batch modifies registry persistence or service keys.");
                score += 25;
            }
            if (Matches(line, "vssadmin delete shadows", "wbadmin delete catalog", "bcdedit /set"))
            {
                findings.Add("Batch deletes shadow copies or alters boot configuration (ransomware pattern).");
                score += 45;
            }
            if (Matches(line, "bitsadmin /transfer", "certutil -urlcache", "certutil -split", "curl -o", "wget "))
            {
                findings.Add("Batch downloads a payload using a LOLBin.");
                score += 30;
            }
            if (Matches(line, "schtasks /create", "sc create"))
            {
                findings.Add("Batch creates a scheduled task or service.");
                score += 20;
            }
            if (Matches(line, "net user", "net localgroup", "netsh advfirewall"))
            {
                findings.Add("Batch alters users, groups or the host firewall.");
                score += 25;
            }
            if (Matches(line, "powershell -e", "powershell -enc", "-nop -w hidden", "frombase64string"))
            {
                findings.Add("Batch launches encoded/hidden PowerShell.");
                score += 35;
            }
            if (Matches(line, "del /f /s /q", "rd /s /q", "cipher /w", "format "))
            {
                findings.Add("Batch performs destructive file or disk operations.");
                score += 35;
            }
            if (Matches(line, "attrib +h", "attrib -s"))
            {
                score += 5;
            }
        }

        if (score > 0 && findings.Count == 0)
            findings.Add("Batch file contains commands matching no single known-bad class but scored on combination.");

        return Math.Min(score, 100);

        static bool Matches(string line, params string[] needles)
            => needles.Any(n => line.Contains(n, StringComparison.OrdinalIgnoreCase));
    }

    private static bool LooksLikeScript(string text) =>
        text.Contains("cmd", StringComparison.OrdinalIgnoreCase)
        || text.Contains("powershell", StringComparison.OrdinalIgnoreCase)
        || text.Contains("reg add", StringComparison.OrdinalIgnoreCase);

    private static string? TryDecodeText(byte[] bytes)
    {
        if (bytes.Length == 0) return null;
        try
        {
            // strip a UTF-8/UTF-16 BOM if present, then read as UTF-8
            var start = 0;
            if (bytes[0] == 0xEF && bytes[1] == 0xBB) start = 3;
            if (bytes[0] == 0xFF && bytes[1] == 0xFE)
                return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
            return Encoding.UTF8.GetString(bytes, start, bytes.Length - start);
        }
        catch (Exception ex) when (ex is ArgumentException or System.Text.DecoderFallbackException) { return null; }
    }
}
