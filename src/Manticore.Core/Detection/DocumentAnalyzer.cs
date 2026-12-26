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

    /// <summary>
    /// مسیر span: هیچ کپی‌ای از کل بافر ساخته نمی‌شود. قبلاً <see cref="Analyze(string, byte[])"/>
    /// در مسیر داغ اسکن با ToArray() صدا زده می‌شد و برای هر فایلِ چند مگابایتی یک
    /// کپی کامل حافظه می‌گرفت (و ۹۸٪ فایل‌ها که پسوندشان جزو این خانواده نیست
    /// همین اول برمی‌گشتند).
    /// </summary>
    public static DocumentVerdict? Analyze(string label, ReadOnlySpan<byte> bytes)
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

    /// <summary>سازگاری: آرایه هم به مسیر span می‌رود (بدون کپی).</summary>
    public static DocumentVerdict? Analyze(string label, byte[] bytes)
        => Analyze(label, new ReadOnlySpan<byte>(bytes ?? Array.Empty<byte>()));

    private static bool LooksLikePdf(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 5) return false;
        for (var i = 0; i < Math.Min(bytes.Length - 4, 1024); i++)
            if (bytes[i] == '%' && bytes[i + 1] == 'P' && bytes[i + 2] == 'D' && bytes[i + 3] == 'F' && bytes[i + 4] == '-') return true;
        return false;
    }

    private static bool LooksLikeRtf(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 5 && bytes[0] == '{' && bytes[1] == '\\' && bytes[2] == 'r' && bytes[3] == 't' && bytes[4] == 'f';

    private static DocumentVerdict? AnalyzePdf(ReadOnlySpan<byte> bytes)
    {
        if (!LooksLikePdf(bytes)) return null;
        var text = PdfSearchableText(bytes);
        var findings = new List<string>();
        var score = 0;

        var hasJs = HasPdfToken(text, "/JavaScript") || HasPdfToken(text, "/JS");
        if (hasJs)
        {
            score += 30;
            findings.Add("PDF contains JavaScript code.");
        }
        if (HasPdfToken(text, "/OpenAction") || HasPdfToken(text, "/AA"))
        {
            score += 20;
            findings.Add("PDF declares an automatic action executed when opened.");
        }
        if (HasPdfToken(text, "/Launch"))
        {
            score += 35;
            findings.Add("PDF declares a Launch action that runs a local command.");
        }
        if (HasPdfToken(text, "/EmbeddedFile"))
        {
            score += 25;
            findings.Add("PDF carries an embedded file attachment.");
        }
        if (HasPdfToken(text, "/RichMedia") || HasPdfToken(text, "/Flash")
            || HasPdfToken(text, "/XFA"))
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

    private static DocumentVerdict? AnalyzeRtf(ReadOnlySpan<byte> bytes)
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

    private static string PdfSearchableText(ReadOnlySpan<byte> bytes)
    {
        // بدون تبدیل کل فایل به رشته: جست‌وجوی «stream» مستقیم روی بایت‌ها انجام
        // می‌شود و فقط بخش‌های لازم رمزگشایی/رشته می‌شوند. (پیش‌تر کل فایل
        // دوبار به رشته تبدیل می‌شد: یک بار این‌جا و یک بار در StringBuilder.)
        var text = Encoding.Latin1.GetString(bytes);
        if (!text.Contains("stream", StringComparison.Ordinal)) return text;
        var sb = new StringBuilder(text.Length);
        sb.Append(text);
        const int maxStreams = 128, maxPerStream = 4 * 1024 * 1024, maxTotal = 16 * 1024 * 1024;
        var streams = 0;
        var total = 0;
        var pos = 0;
        while (streams < maxStreams && total < maxTotal)
        {
            var s = text.IndexOf("stream", pos, StringComparison.Ordinal);
            if (s < 0) break;
            if (s >= 3 && string.CompareOrdinal(text, s - 3, "end", 0, 3) == 0) { pos = s + 6; continue; }
            pos = s + 6;
            var dictStart = Math.Max(0, s - 512);
            if (!text.AsSpan(dictStart, s - dictStart).Contains("/FlateDecode", StringComparison.Ordinal)) continue;
            var dataStart = s + 6;
            if (dataStart < bytes.Length && bytes[dataStart] == '\r') dataStart++;
            if (dataStart < bytes.Length && bytes[dataStart] == '\n') dataStart++;
            var dataEnd = text.IndexOf("endstream", dataStart, StringComparison.Ordinal);
            if (dataEnd <= dataStart) continue;
            streams++;
            var decoded = TryInflateStream(bytes, dataStart, dataEnd - dataStart,
                Math.Min(maxPerStream, maxTotal - total));
            if (decoded is null || decoded.Length == 0) continue;
            sb.Append('\n').Append(Encoding.Latin1.GetString(decoded));
            total += decoded.Length;
        }
        return sb.ToString();
    }

    // بافرهای مشترک inflate: هر استریم پیش‌تر یک بافر ۱۶ کیلوبایتی تازه می‌ساخت
    // (تا ۱۲۸ استریم در هر PDF). این‌ها thread-local هستند تا رقابت نداشته باشند.
    [ThreadStatic] private static byte[]? _inflateBuffer;
    [ThreadStatic] private static MemoryStream? _inflateCollector;

    private static byte[]? TryInflateStream(ReadOnlySpan<byte> bytes, int offset, int count, int limit)
    {
        if (count <= 0 || limit <= 0) return null;
        foreach (var zlib in new[] { true, false })
        {
            try
            {
                using var input = new MemoryStream(bytes.Slice(offset, count).ToArray(), writable: false);
                using Stream decoder = zlib
                    ? new ZLibStream(input, CompressionMode.Decompress)
                    : new DeflateStream(input, CompressionMode.Decompress);
                var buffer = _inflateBuffer ??= new byte[16 * 1024];
                var collected = _inflateCollector ??= new MemoryStream(16 * 1024);
                collected.SetLength(0);
                collected.Position = 0;
                while (collected.Length < limit)
                {
                    var read = decoder.Read(buffer, 0, Math.Min(buffer.Length, (int)(limit - collected.Length)));
                    if (read <= 0) break;
                    collected.Write(buffer, 0, read);
                }
                return collected.ToArray();
            }
            catch (InvalidDataException) { }
        }
        return null;
    }

    private static bool HasPdfToken(string text, string token)
    {
        var idx = 0;
        while ((idx = text.IndexOf(token, idx, StringComparison.Ordinal)) >= 0)
        {
            var end = idx + token.Length;
            var prevOk = idx == 0 || !(char.IsLetterOrDigit(text[idx - 1]) || text[idx - 1] == '_');
            var nextOk = end >= text.Length || !(char.IsLetterOrDigit(text[end]) || text[end] == '_');
            if (prevOk && nextOk) return true;
            idx = end;
        }
        return false;
    }

    private static bool HasLongHexRun(string text, int minLength)
    {
        // یک عبور ساده روی span: از foreach روی رشته (که برای هر نویسه یک
        // Enumerator می‌سازد) سریع‌تر است و برای PDF/RTF چند مگابایتی محسوس است.
        var run = 0;
        var span = text.AsSpan();
        for (var i = 0; i < span.Length; i++)
        {
            var ch = span[i];
            if (ch is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F'))
            {
                if (++run >= minLength) return true;
            }
            else run = 0;
        }
        return false;
    }

    private static DocumentVerdict? AnalyzeOffice(ReadOnlySpan<byte> bytes, string ext)
    {
        var findings = new List<string>();
        var score = 0;

        if (bytes.Length > 4 && bytes[0] == 'P' && bytes[1] == 'K')
        {
            try
            {
                using var ms = new MemoryStream(bytes.ToArray(), false);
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

    private static DocumentVerdict? AnalyzeLnk(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 0x4C || bytes[0] != 0x4C || bytes[1] != 0x00 || bytes[2] != 0x00 || bytes[3] != 0x00)
            return null;
        var text = Strings(bytes).ToLowerInvariant();
        // بدون LINQ: این متد روی هر فایل .lnk (که کاربر ممکن است ده‌ها تای آن
        // داشته باشد) اجرا می‌شود و Where+ToList دو تخصیص بی‌دلیل می‌ساخت.
        var hits = new List<string>(ShortcutPayload.Length);
        foreach (var marker in ShortcutPayload)
            if (text.Contains(marker, StringComparison.Ordinal)) hits.Add(marker);
        if (hits.Count == 0) return null;
        // «هدف» میان‌بر مهم است، نه هر رشته‌ای در فایل. توضیح یا مسیر آیکونِ یک
        // میان‌بر سالم هم می‌تواند نام cmd.exe یا یک نشانی اینترنتی داشته باشد.
        var interpreter = hits.Any(h => h is "powershell" or "cmd.exe" or "mshta" or "wscript" or "cscript"
            or "rundll32" or "certutil" or "bitsadmin" or "regsvr32");
        var remote = hits.Any(h => h.StartsWith("http", StringComparison.Ordinal));
        var scriptArg = text.Contains(".ps1") || text.Contains(".vbs") || text.Contains(".js")
            || text.Contains(".bat") || text.Contains(".hta") || text.Contains("-enc")
            || text.Contains(" -w hidden") || text.Contains("bypass");

        if (interpreter && (remote || scriptArg))
            return Verdict(60, "Trojan.Shortcut.LnkPayload", new List<string>
            {
                $"Shortcut launches a script interpreter ({string.Join(", ", hits.Take(4))}) with a script or remote payload.",
            });
        if (interpreter)
            return Verdict(25, "Trojan.Shortcut.LnkPayload", new List<string>
            {
                $"Shortcut launches a script interpreter ({string.Join(", ", hits.Take(4))}).",
            });
        if (remote)
            return Verdict(25, "Trojan.Shortcut.LnkPayload", new List<string>
            {
                "Shortcut references a remote URL.",
            });
        return null;
    }

    private static DocumentVerdict? AnalyzeReg(ReadOnlySpan<byte> bytes)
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

    private static DocumentVerdict? AnalyzeUrl(ReadOnlySpan<byte> bytes)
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

    private static DocumentVerdict? AnalyzeHta(ReadOnlySpan<byte> bytes)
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

    private static string Strings(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder(data.Length / 2 + 16);
        var run = new StringBuilder();
        // رشته‌های ASCII: یک عبور روی بایت‌ها با span (بدون boxing/Enumerator).
        var span = data;
        for (var i = 0; i < span.Length; i++)
        {
            var b = span[i];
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
