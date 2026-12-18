using System.IO.Compression;
using System.Text;
using Manticore.Core.Models;

namespace Manticore.Core.Detection;

public sealed record DocumentVerdict(
    bool IsMalicious,
    ThreatSeverity Severity,
    int Score,
    string ThreatName,
    IReadOnlyList<string> Findings);

/// <summary>
/// Analyzer for the document and shortcut vectors used by trojan droppers
/// and zero-day phishing chains: macro-enabled Office files (OOXML with
/// vbaProject.bin or legacy OLE with VBA streams), LNK shortcuts that launch
/// script interpreters, .hta applications, .reg persistence files and .url
/// internet shortcuts. Never executes anything and never opens Office.
/// </summary>
public static class DocumentAnalyzer
{
    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".docm", ".xlsm", ".pptm", ".doc", ".xls", ".ppt", ".dotm", ".xltm",
        ".lnk", ".hta", ".reg", ".url", ".scf", ".wsf", ".wsh", ".pdf", ".rtf",
    };

    private static readonly string[] MacroAutoExec =
    {
        "AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open", "AutoExec", "AutoClose",
    };

    private static readonly string[] MacroPayloadApis =
    {
        "WScript.Shell", "Shell.Application", "CreateObject", "URLDownloadToFile",
        "Microsoft.XMLHTTP", "PowerShell", "StrReverse", "ChrW(", "Environ(",
        "Win32_Process", "ADODB.Stream",
    };

    private static readonly string[] ShortcutPayload =
    {
        "powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32",
        "certutil", "bitsadmin", "regsvr32", "http://", "https://",
    };

    public static bool Handles(string label) => Extensions.Contains(Path.GetExtension(label));

    public static DocumentVerdict? Analyze(string label, byte[] bytes)
    {
        var ext = Path.GetExtension(label).ToLowerInvariant();
        if (bytes.Length == 0 || bytes.Length > 32 * 1024 * 1024) return null;
        var isPdf = LooksLikePdf(bytes);
        var isRtf = LooksLikeRtf(bytes);
        if (!Extensions.Contains(ext) && !isPdf && !isRtf) return null;
        if (isPdf) return AnalyzePdf(bytes);
        if (isRtf) return AnalyzeRtf(bytes);

        return ext switch
        {
            ".lnk" => AnalyzeLnk(bytes),
            ".reg" => AnalyzeReg(bytes),
            ".url" or ".scf" => AnalyzeUrl(bytes),
            ".hta" or ".wsf" or ".wsh" => AnalyzeHta(bytes),
            ".pdf" => AnalyzePdf(bytes),
            ".rtf" => AnalyzeRtf(bytes),
            _ => AnalyzeOffice(bytes, ext),
        };
    }

    private static bool LooksLikePdf(byte[] bytes)
    {
        if (bytes.Length < 5) return false;
        for (var i = 0; i < Math.Min(bytes.Length - 4, 1024); i++)
            if (bytes[i] == '%' && bytes[i + 1] == 'P' && bytes[i + 2] == 'D' && bytes[i + 3] == 'F' && bytes[i + 4] == '-') return true;
        return false;
    }

    private static bool LooksLikeRtf(byte[] bytes) =>
        bytes.Length >= 5 && bytes[0] == '{' && bytes[1] == '\\' && bytes[2] == 'r' && bytes[3] == 't' && bytes[4] == 'f';

    private static DocumentVerdict? AnalyzePdf(byte[] bytes)
    {
        if (!LooksLikePdf(bytes)) return null;
        var text = Encoding.Latin1.GetString(bytes);
        var findings = new List<string>();
        var score = 0;

        var hasJs = text.Contains("/JavaScript", StringComparison.Ordinal) || text.Contains("/JS", StringComparison.Ordinal);
        if (hasJs)
        {
            score += 30;
            findings.Add("PDF contains JavaScript code.");
        }
        if (text.Contains("/OpenAction", StringComparison.Ordinal) || text.Contains("/AA", StringComparison.Ordinal))
        {
            score += 20;
            findings.Add("PDF declares an automatic action executed when opened.");
        }
        if (text.Contains("/Launch", StringComparison.Ordinal))
        {
            score += 35;
            findings.Add("PDF declares a Launch action that runs a local command.");
        }
        if (text.Contains("/EmbeddedFile", StringComparison.Ordinal))
        {
            score += 25;
            findings.Add("PDF carries an embedded file attachment.");
        }
        if (text.Contains("/RichMedia", StringComparison.Ordinal) || text.Contains("/Flash", StringComparison.Ordinal)
            || text.Contains("/XFA", StringComparison.Ordinal))
        {
            score += 15;
            findings.Add("PDF contains RichMedia/Flash/XFA active content.");
        }
        if (hasJs && (text.Contains("fromCharCode", StringComparison.OrdinalIgnoreCase)
                      || text.Contains("unescape(", StringComparison.OrdinalIgnoreCase)
                      || text.Contains("eval(", StringComparison.OrdinalIgnoreCase)
                      || text.Contains("atob(", StringComparison.OrdinalIgnoreCase)))
        {
            score += 15;
            findings.Add("PDF JavaScript uses decoder/eval obfuscation.");
        }
        if (HasLongHexRun(text, 512))
        {
            score += 15;
            findings.Add("PDF contains a large hex-encoded payload blob.");
        }
        if (score == 0) return null;
        return Verdict(score, "Exploit.PDF.ActiveContent", findings);
    }

    private static DocumentVerdict? AnalyzeRtf(byte[] bytes)
    {
        if (!LooksLikeRtf(bytes)) return null;
        var text = Encoding.Latin1.GetString(bytes);
        var lower = text.ToLowerInvariant();
        var findings = new List<string>();
        var score = 0;

        var objData = lower.Contains("\\objdata");
        if (objData && (lower.Contains("d0cf11e0") || lower.Contains("01050000")))
        {
            score += 35;
            findings.Add("RTF embeds an inline OLE object (\\objdata).");
        }
        else if (objData)
        {
            score += 20;
            findings.Add("RTF contains an \\objdata block.");
        }
        if (lower.Contains("\\objupdate") || lower.Contains("\\objautlink") || lower.Contains("\\objclass"))
        {
            score += 15;
            findings.Add("RTF uses object-update/class directives typical of exploit documents.");
        }
        if (lower.Contains("\\ddeauto") || lower.Contains("\\dde "))
        {
            score += 30;
            findings.Add("RTF uses DDE to invoke a local command.");
        }
        if (lower.Contains("cmd.exe") || lower.Contains("powershell") || lower.Contains("mshta")
            || lower.Contains("rundll32") || lower.Contains("wscript") || lower.Contains("cscript"))
        {
            score += 20;
            findings.Add("RTF references a script/command interpreter.");
        }
        if (lower.Contains("\\field") && (lower.Contains("includepicture") || lower.Contains("includetext"))
            && lower.Contains("http"))
        {
            score += 25;
            findings.Add("RTF field fetches remote content.");
        }
        if (objData && HasLongHexRun(text, 2048))
        {
            score += 15;
            findings.Add("RTF object data contains a large hex payload.");
        }
        if (score == 0) return null;
        return Verdict(score, "Exploit.RTF.EmbeddedObject", findings);
    }

    private static bool HasLongHexRun(string text, int minLength)
    {
        var run = 0;
        foreach (var ch in text)
        {
            if (ch is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F'))
            {
                if (++run >= minLength) return true;
            }
            else run = 0;
        }
        return false;
    }

    private static DocumentVerdict AnalyzeOffice(byte[] bytes, string ext)
    {
        var findings = new List<string>();
        var score = 0;

        if (bytes.Length > 4 && bytes[0] == 'P' && bytes[1] == 'K')
        {
            try
            {
                using var ms = new MemoryStream(bytes, false);
                using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
                foreach (var entry in zip.Entries)
                {
                    if (entry.Length == 0 || entry.Length > 4 * 1024 * 1024) continue;
                    var name = entry.FullName.Replace('\\', '/').ToLowerInvariant();
                    if (name.EndsWith("vbaproject.bin", StringComparison.Ordinal))
                    {
                        score += 30;
                        findings.Add("Office document contains a VBA macro project.");
                        var macro = ReadLimited(entry, 2 * 1024 * 1024);
                        var text = Strings(macro);
                        score += ScoreMacroText(text, findings);
                    }
                    else if (name.EndsWith(".exe", StringComparison.Ordinal)
                             || name.EndsWith(".dll", StringComparison.Ordinal)
                             || name.EndsWith(".scr", StringComparison.Ordinal)
                             || name.EndsWith(".bat", StringComparison.Ordinal))
                    {
                        score += 35;
                        findings.Add($"Office document embeds an executable payload ({Path.GetFileName(name)}).");
                    }
                }
            }
            catch (InvalidDataException) { }
            catch (IOException) { }
        }
        else if (bytes.Length > 8 && bytes[0] == 0xD0 && bytes[1] == 0xCF
                 && bytes[2] == 0x11 && bytes[3] == 0xE0)
        {
            var text = Strings(bytes);
            if (text.Contains("VBA", StringComparison.OrdinalIgnoreCase)
                && (text.Contains("_VBA_PROJECT", StringComparison.OrdinalIgnoreCase)
                    || text.Contains("Macros", StringComparison.OrdinalIgnoreCase)))
            {
                score += 25;
                findings.Add("Legacy Office document contains VBA macro streams.");
                score += ScoreMacroText(text, findings);
            }
        }

        if (score == 0) return null;
        return Verdict(score, "Exploit.Document.Macro", findings);
    }

    private static int ScoreMacroText(string text, List<string> findings)
    {
        var points = 0;
        var autoExec = MacroAutoExec.Count(m => text.Contains(m, StringComparison.OrdinalIgnoreCase));
        if (autoExec > 0)
        {
            points += 20;
            findings.Add($"Macro uses auto-execution entry point(s) ({autoExec} marker(s)).");
        }
        var payload = MacroPayloadApis.Count(m => text.Contains(m, StringComparison.OrdinalIgnoreCase));
        if (payload >= 2)
        {
            points += 25;
            findings.Add($"Macro references {payload} shell/download/obfuscation APIs.");
        }
        return points;
    }

    private static DocumentVerdict? AnalyzeLnk(byte[] bytes)
    {
        if (bytes.Length < 0x4C || bytes[0] != 0x4C || bytes[1] != 0x00 || bytes[2] != 0x00 || bytes[3] != 0x00)
            return null;
        var text = Strings(bytes).ToLowerInvariant();
        var hits = ShortcutPayload.Where(text.Contains).ToList();
        if (hits.Count == 0) return null;
        var score = 0;
        var findings = new List<string>();
        if (hits.Any(h => h is "powershell" or "cmd.exe" or "mshta" or "wscript" or "cscript"
                or "rundll32" or "certutil" or "bitsadmin" or "regsvr32"))
        {
            score += 40;
            findings.Add($"Shortcut launches a script interpreter or LOLBin ({string.Join(", ", hits.Take(4))}).");
        }
        if (hits.Any(h => h.StartsWith("http", StringComparison.Ordinal)))
        {
            score += 20;
            findings.Add("Shortcut references a remote URL.");
        }
        if (score == 0) return null;
        return Verdict(score + 10, "Trojan.Shortcut.LnkPayload", findings);
    }

    private static DocumentVerdict AnalyzeReg(byte[] bytes)
    {
        var text = Encoding.UTF8.GetString(bytes);
        var findings = new List<string>();
        var score = 0;
        if (text.Contains("CurrentVersion\\Run", StringComparison.OrdinalIgnoreCase)
            || text.Contains("CurrentVersion\\RunOnce", StringComparison.OrdinalIgnoreCase))
        {
            score += 30;
            findings.Add("Registry file installs a Run/RunOnce persistence entry.");
        }
        if (text.Contains("DisableAntiSpyware", StringComparison.OrdinalIgnoreCase)
            || text.Contains("DisableRealtimeMonitoring", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Windows Defender\\Exclusions", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Add-MpPreference", StringComparison.OrdinalIgnoreCase))
        {
            score += 40;
            findings.Add("Registry file attempts to disable or exclude antivirus protection.");
        }
        if (text.Contains("ActiveX", StringComparison.OrdinalIgnoreCase)
            || text.Contains("InprocServer32", StringComparison.OrdinalIgnoreCase))
        {
            score += 10;
            findings.Add("Registry file registers a COM/ActiveX server.");
        }
        if (score == 0) return null;
        return Verdict(score, "Trojan.Registry.Persistence", findings);
    }

    private static DocumentVerdict AnalyzeUrl(byte[] bytes)
    {
        var text = Encoding.UTF8.GetString(bytes).ToLowerInvariant();
        if (!text.Contains("http") && !text.Contains("file://")) return null;
        var findings = new List<string> { "Internet shortcut points to an external or local executable source." };
        var score = 30;
        if (text.Contains(".exe") || text.Contains(".scr") || text.Contains(".bat") || text.Contains(".cmd"))
        {
            score += 25;
            findings.Add("Shortcut URL targets an executable/script file.");
        }
        return Verdict(score, "Trojan.Shortcut.UrlPayload", findings);
    }

    private static DocumentVerdict? AnalyzeHta(byte[] bytes)
    {
        var text = Encoding.UTF8.GetString(bytes);
        var findings = new List<string>();
        var score = 0;
        if (text.Contains("ActiveXObject", StringComparison.OrdinalIgnoreCase)
            || text.Contains("WScript.Shell", StringComparison.OrdinalIgnoreCase))
        {
            score += 25;
            findings.Add("HTML application creates ActiveX/WScript objects.");
        }
        if (text.Contains("Run(", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Exec(", StringComparison.OrdinalIgnoreCase)
            || text.Contains("powershell", StringComparison.OrdinalIgnoreCase)
            || text.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase))
        {
            score += 30;
            findings.Add("HTML application launches a command interpreter.");
        }
        if (text.Contains("http://", StringComparison.OrdinalIgnoreCase)
            || text.Contains("https://", StringComparison.OrdinalIgnoreCase)
            || text.Contains("XMLHTTP", StringComparison.OrdinalIgnoreCase)
            || text.Contains("ADODB.Stream", StringComparison.OrdinalIgnoreCase))
        {
            score += 20;
            findings.Add("HTML application downloads or decodes remote content.");
        }
        if (score == 0) return null;
        return Verdict(score, "Trojan.HTA.Dropper", findings);
    }

    private static DocumentVerdict Verdict(int score, string name, List<string> findings)
    {
        var capped = Math.Min(score, 100);
        var severity = capped >= 50 ? ThreatSeverity.High : capped >= 25 ? ThreatSeverity.Medium : ThreatSeverity.Low;
        return new DocumentVerdict(severity >= ThreatSeverity.High, severity, capped, name, findings);
    }

    private static string Strings(byte[] data)
    {
        var sb = new StringBuilder(data.Length / 2 + 16);
        var run = new StringBuilder();
        foreach (var b in data)
        {
            if (b >= 0x20 && b <= 0x7E) run.Append((char)b);
            else
            {
                if (run.Length >= 4) sb.Append(run).Append(' ');
                run.Clear();
            }
        }
        if (run.Length >= 4) sb.Append(run);
        run.Clear();
        // UTF-16 strings (macro sources are often UTF-16LE)
        if (data.Length > 4)
        {
            for (var i = 0; i + 1 < data.Length; i += 2)
            {
                if (data[i] >= 0x20 && data[i] <= 0x7E && data[i + 1] == 0) run.Append((char)data[i]);
                else
                {
                    if (run.Length >= 4) sb.Append(run).Append(' ');
                    run.Clear();
                }
            }
            if (run.Length >= 4) sb.Append(run);
        }
        return sb.ToString();
    }

    private static byte[] ReadLimited(ZipArchiveEntry entry, int max)
    {
        using var s = entry.Open();
        using var ms = new MemoryStream();
        var buf = new byte[8192];
        int read;
        while (ms.Length < max && (read = s.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, read);
        return ms.ToArray();
    }
}
