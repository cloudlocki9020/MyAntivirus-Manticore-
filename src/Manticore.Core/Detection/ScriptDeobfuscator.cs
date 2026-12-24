using System.Text;

namespace Manticore.Core.Detection;

/// <summary>
/// AMSI-style script inspection: PowerShell/JS/VBScript payloads are decoded
/// layer by layer (base64, hex, char codes, URL escapes) and every decoded
/// layer is matched against a catalogue of known-malicious behaviours —
/// downloaders, hidden execution, encoded one-liners, credential dumpers.
/// </summary>
public static class ScriptDeobfuscator
{
    public sealed record Finding(int Layer, string Marker, string Snippet);

    public sealed record Result(bool IsMalicious, IReadOnlyList<Finding> Findings, int LayersDecoded);

    private const int MaxLayers = 5;
    private const int MaxDecodeBytes = 512 * 1024;
    private const int MinBase64Length = 32;

    private static readonly (string Marker, string Rule)[] Markers =
    {
        ("Invoke-Expression", "PowerShell iex execution"),
        ("iex (", "PowerShell iex execution"),
        ("Invoke-Command", "PowerShell remote execution"),
        ("DownloadString", "web downloader"),
        ("DownloadFile", "web downloader"),
        ("DownloadData", "web downloader"),
        ("Net.WebClient", "web downloader"),
        ("Invoke-Mimikatz", "credential dumper"),
        ("MiniDumpWriteDump", "credential dumper (LSASS)"),
        ("SE_DEBUG_PRIVILEGE", "privilege escalation"),
        ("FromBase64String", "encoded payload staging"),
        ("FromBase64Chars", "encoded payload staging"),
        ("-EncodedCommand", "encoded command line"),
        ("Start-Process -WindowStyle Hidden", "hidden process execution"),
        ("-WindowStyle Hidden", "hidden process execution"),
        ("Add-Type -MemberDefinition", "Win32 API via .NET interop"),
        ("WScript.Shell", "script shell execution"),
        ("regsvr32", "COM registration abuse"),
        ("schtasks /create", "scheduled-task persistence"),
        ("CurrentVersion\\Run", "registry run-key persistence"),
        ("Set-MpPreference -Disable", "defender tampering"),
        ("Win32_Process.Create", "process creation via WMI"),
        ("document.write(unescape(", "JS unescape loader"),
        ("eval(function(p,a,c,k", "JS packer payload"),
        ("ActiveXObject(\"Shell", "JS shell automation"),
    };

    private static readonly (string Marker, string Rule)[] EncodedLineMarkers =
    {
        ("-enc ", "encoded command line"),
        ("-w hidden", "hidden process execution"),
        ("-nop -w hidden", "hidden process execution"),
    };

    /// <summary>Heuristic: does this buffer look like a script we should inspect?</summary>
    public static bool LooksLikeScript(ReadOnlySpan<byte> data)
    {
        if (data.Length < 8 || data.Length > MaxDecodeBytes) return false;
        // printable-ish text?
        int printable = 0, sample = Math.Min(data.Length, 4096);
        for (var i = 0; i < sample; i++)
        {
            var b = data[i];
            if (b is 0x09 or 0x0A or 0x0D or >= 0x20 and <= 0x7E or >= 0xC0) printable++;
        }
        if (printable < sample * 0.9) return false;
        var text = Encoding.ASCII.GetString(data[..Math.Min(data.Length, 4096)]);
        return text.Contains("powershell", StringComparison.OrdinalIgnoreCase)
            || text.Contains("wscript", StringComparison.OrdinalIgnoreCase)
            || text.Contains("cscript", StringComparison.OrdinalIgnoreCase)
            || text.Contains("function ", StringComparison.OrdinalIgnoreCase)
            || text.Contains("$" , StringComparison.Ordinal) && text.Contains("Set-StrictMode", StringComparison.OrdinalIgnoreCase)
            || text.Contains("var ", StringComparison.Ordinal) && text.Contains("function", StringComparison.OrdinalIgnoreCase)
            || text.TrimStart().StartsWith("<script", StringComparison.OrdinalIgnoreCase)
            || text.Contains("On Error Resume Next", StringComparison.OrdinalIgnoreCase);
    }

    public static Result Inspect(ReadOnlySpan<byte> data)
    {
        var text = Encoding.UTF8.GetString(data[..Math.Min(data.Length, MaxDecodeBytes)]);
        var all = new List<Finding>();
        var current = text;
        var decoded = 0;

        for (var layer = 0; layer <= MaxLayers; layer++)
        {
            ScanLayer(current, layer, all);
            if (layer == MaxLayers || !TryDecode(current, out current)) break;
            decoded++;
        }

        // یک نشانه‌ی تنها (مثل FromBase64String یا WScript.Shell) در اسکریپت‌های
        // مدیریتی سالم هم هست. «مخرب» یعنی چند نشانه‌ی مستقل، یا یک نشانه‌ی
        // منحصراً مخرب (بارگذاری داده، دامپ اعتبارنامه، دورزدن دفاع).
        var strong = all.Any(f => IsUniquelyMalicious(f.Marker));
        // نشانه‌ای که فقط پس از بازگشایی یک لایه (base64/Chr()/hex) آشکار شد،
        // خودش مدرکِ مبهم‌سازی است — حتی اگر یک نشانه باشد.
        var revealed = all.Any(f => f.Layer >= 1);
        var malicious = strong || revealed || all.Count >= 2;
        return new Result(malicious, all, decoded);
    }

    /// <summary>نشانه‌هایی که تقریباً فقط در کد مخرب دیده می‌شوند.</summary>
    private static bool IsUniquelyMalicious(string marker) =>
        marker.Contains("credential dumper", StringComparison.Ordinal)
        || marker.Contains("web downloader", StringComparison.Ordinal)
        || marker.Contains("defender tampering", StringComparison.Ordinal)
        || marker.Contains("encoded payload staging", StringComparison.Ordinal)
        || marker.Contains("JS packer payload", StringComparison.Ordinal)
        || marker.Contains("privilege escalation", StringComparison.Ordinal);

    private static void ScanLayer(string text, int layer, List<Finding> findings)
    {
        foreach (var (marker, rule) in Markers)
        {
            var at = text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (at < 0) continue;
            var snippet = text[Math.Max(0, at - 20)..Math.Min(text.Length, at + marker.Length + 40)];
            findings.Add(new Finding(layer, rule, snippet.ReplaceLineEndings(" ")));
        }

        // short command-line variants appear on the raw layer too (-w hidden, -enc)
        foreach (var (marker, rule) in EncodedLineMarkers)
        {
            var at = text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (at < 0) continue;
            var snippet = text[Math.Max(0, at - 20)..Math.Min(text.Length, at + marker.Length + 40)];
            findings.Add(new Finding(layer, rule, snippet.ReplaceLineEndings(" ")));
        }
    }

    /// <summary>Decode one obfuscation layer if the buffer is dominated by one encoding.</summary>
    private static bool TryDecode(string text, out string decoded)
    {
        decoded = text;
        var trimmed = text.TrimStart();

        // PowerShell -EncodedCommand / large base64 blobs
        var b64 = ExtractBase64Candidate(trimmed);
        if (b64 is not null)
        {
            var b64Chars = b64.Select(c => (char)c).ToArray();
            var raw = new byte[b64Chars.Length];
            if (Convert.TryFromBase64Chars(b64Chars, raw, out var written) && written >= MinBase64Length / 2)
            {
                var candidate = Encoding.UTF8.GetString(raw, 0, written);
                if (LooksLikeText(candidate)) { decoded = candidate; return true; }
            }
        }

        // [char][char]36 + 116 + ... / Chr(36)&Chr(116) chains
        var chars = MatchCharCodeChain(trimmed);
        if (chars.Length >= 8 && LooksLikeText(chars)) { decoded = chars; return true; }

        // percent-encoding
        if (trimmed.Contains("%3", StringComparison.OrdinalIgnoreCase) || trimmed.Contains("%2", StringComparison.OrdinalIgnoreCase))
        {
            var unescaped = Uri.UnescapeDataString(trimmed);
            if (unescaped != trimmed && LooksLikeText(unescaped)) { decoded = unescaped; return true; }
        }

        // \x hex escapes (JS/PS strings)
        if (trimmed.Contains("\\x", StringComparison.Ordinal))
        {
            var hexed = UnescapeHex(trimmed);
            if (hexed != trimmed && LooksLikeText(hexed)) { decoded = hexed; return true; }
        }

        return false;
    }

    private static byte[]? ExtractBase64Candidate(string text)
    {
        var at = text.IndexOf("-EncodedCommand", StringComparison.OrdinalIgnoreCase);
        if (at >= 0) text = text[(at + 15)..];
        var sb = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            if (char.IsWhiteSpace(c) || c is '\'' or '"' or ';') continue;
            if (c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '+' or '/' or '=' or '-') sb.Append(c);
            else if (sb.Length >= MinBase64Length) break;
        }
        return sb.Length >= MinBase64Length && IsMostlyBase64(sb) ? Encoding.ASCII.GetBytes(sb.ToString()) : null;
    }

    private static bool IsMostlyBase64(StringBuilder sb)
    {
        int alnum = 0, odd = 0;
        foreach (var c in sb.ToString())
        {
            if (c is '+' or '/' or '-' or '_') odd++;
            else if (char.IsLetterOrDigit(c) || c == '=') alnum++;
        }
        return alnum >= sb.Length * 0.9 && odd <= sb.Length * 0.2;
    }

    private static string MatchCharCodeChain(string text)
    {
        var sb = new StringBuilder();
        var span = text.AsSpan();
        for (var i = 0; i < span.Length;)
        {
            if (span[i..].StartsWith("[char]", StringComparison.OrdinalIgnoreCase))
            {
                var end = i + 6;
                while (end < span.Length && char.IsDigit(span[end])) end++;
                if (end > i + 6 && end < span.Length
                    && span[end] is '+' or ')' or ',' or ' ' or '&')
                {
                    if (int.TryParse(span[(i + 6)..end], out var code) && code is >= 9 and <= 0x10FFFF)
                        sb.Append((char)code);
                    i = end;
                    continue;
                }
            }
            if (span[i..].StartsWith("Chr(", StringComparison.OrdinalIgnoreCase))
            {
                var end = i + 4;
                while (end < span.Length && char.IsDigit(span[end])) end++;
                if (end < span.Length && span[end] == ')' && int.TryParse(span[(i + 4)..end], out var code))
                {
                    sb.Append((char)code);
                    i = end + 1;
                    continue;
                }
            }
            i++;
        }
        return sb.ToString();
    }

    private static string UnescapeHex(string text)
    {
        var sb = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length;)
        {
            if (text[i] == '\\' && i + 3 < text.Length && text[i + 1] == 'x'
                && Uri.IsHexDigit(text[i + 2]) && Uri.IsHexDigit(text[i + 3]))
            {
                sb.Append((char)Convert.ToInt32(text.Substring(i + 2, 2), 16));
                i += 4;
                continue;
            }
            sb.Append(text[i]);
            i++;
        }
        return sb.ToString();
    }

    private static bool LooksLikeText(string s)
    {
        if (s.Length == 0) return false;
        int printable = 0;
        foreach (var c in s) if (char.IsLetterOrDigit(c) || char.IsPunctuation(c) || char.IsWhiteSpace(c) || c is '(' or ')' or '-' or '$' or '.' or '/') printable++;
        return printable >= s.Length * 0.85;
    }
}
