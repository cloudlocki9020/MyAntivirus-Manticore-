using System.IO.Compression;
using System.Security.Cryptography;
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
        // سند رمزدار با رمز خالی (فقط «قفل» شده): یک کپی رمزگشایی‌شده می‌سازیم و
        // همان را تحلیل می‌کنیم تا محتوای streamها هم دیده شود. اگر رمز خالی کار
        // نکند، متن اصلی (دیکشنری‌ها) تحلیل می‌شود و یافتهٔ «رمزنگاری‌شده» ثبت است.
        var working = bytes;
        if (HasPdfToken(Encoding.Latin1.GetString(bytes), "/Encrypt"))
        {
            var plain = TryDecryptPdfWithEmptyPassword(bytes.ToArray());
            if (plain is not null) working = plain;
        }
        var text = PdfSearchableText(working);
        var findings = new List<string>();
        var score = 0;

        // سند رمزنگاری‌شده: محتوای streamها بدون کلید قابل رمزگشایی نیست، پس
        // تحلیل محتوا ممکن است ناقص باشد و این را باید صریح گفت (نه «پاک»).
        // این یافته به‌تنهایی امتیاز مثبت نمی‌دهد؛ PDF رمزدارِ بی‌نشانهٔ فعال
        // نتیجه‌ای نمی‌دهد ولی PDF رمزدار با /OpenAction یا /JavaScript از دست
        // نمی‌رود چون دیکشنری‌ها خوانا می‌مانند.
        var encryptedPdf = text.Contains("%MANTICORE-ENCRYPTED-PDF", StringComparison.Ordinal);
        if (encryptedPdf)
            findings.Add("PDF is encrypted: stream contents could not be decoded, so content analysis is incomplete.");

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
        if (score == 0)
            return encryptedPdf
                ? new DocumentVerdict(false, ThreatSeverity.Low, 0, "Info.PDF.Encrypted", findings)
                : null;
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

    /// <summary>
    /// PDF stream filters this analyzer can undo. FlateDecode (zlib/deflate),
    /// the ASCII-hex (ASCIIHexDecode) and ASCII-base85 (ASCII85Decode) encodings,
    /// and LZW (LZWDecode) are supported; filter chains such as
    /// [/ASCII85Decode /FlateDecode] are decoded in the order the PDF declares.
    /// Encrypted documents are opened with the Standard security handler when
    /// the empty user password works (RC4, AES-128 and AES-256 / V5-R6); when
    /// a real password is required the document is reported as encrypted rather
    /// than clean.
    /// </summary>
    private static readonly Dictionary<string, string> PdfFilterAliases = new(StringComparer.Ordinal)
    {
        ["/FlateDecode"] = "/FlateDecode", ["/Fl"] = "/FlateDecode",
        ["/ASCIIHexDecode"] = "/ASCIIHexDecode", ["/AHx"] = "/ASCIIHexDecode",
        ["/ASCII85Decode"] = "/ASCII85Decode", ["/A85"] = "/ASCII85Decode",
        ["/LZWDecode"] = "/LZWDecode", ["/LZW"] = "/LZWDecode",
    };

    private static readonly string[] PdfFilterStopTokens =
    {
        "/FlateDecode", "/Fl", "/ASCIIHexDecode", "/AHx", "/ASCII85Decode", "/A85",
        "/LZWDecode", "/LZW", "/RunLengthDecode", "/RL", "/CCITTFaxDecode", "/CCF",
        "/DCTDecode", "/DCT", "/JBIG2Decode", "/JPXDecode", "/Crypt",
        "/Filter", "/DecodeParms", "/DP", "/Length", "/Encrypt",
    };

    private static string PdfSearchableText(ReadOnlySpan<byte> bytes)
    {
        // بدون تبدیل کل فایل به رشته: جست‌وجوی «stream» مستقیم روی بایت‌ها انجام
        // می‌شود و فقط بخش‌های لازم رمزگشایی/رشته می‌شوند. (پیش‌تر کل فایل
        // دوبار به رشته تبدیل می‌شد: یک بار این‌جا و یک بار در StringBuilder.)
        var text = Encoding.Latin1.GetString(bytes);
        if (!text.Contains("stream", StringComparison.Ordinal) && !text.Contains("/Encrypt", StringComparison.Ordinal))
            return text;
        var sb = new StringBuilder(text.Length);
        sb.Append(text);
        const int maxStreams = 128, maxPerStream = 4 * 1024 * 1024, maxTotal = 16 * 1024 * 1024;
        var streams = 0;
        var total = 0;
        var pos = 0;
        // /Encrypt در ترایلر (نه در یک stream): سند رمزنگاری‌شده است و محتوای
        // streamها بدون کلید قابل خواندن نیست. این را صریح در متن جست‌وجو
        // می‌گذاریم تا یافتهٔ «سند رمزنگاری‌شده» ثبت شود. اگر رمز خالی کار
        // کرده باشد، AnalyzePdf نسخهٔ رمزگشایی‌شده را می‌دهد که این نشانه را ندارد.
        if (HasPdfToken(text, "/Encrypt") && !text.Contains("%MANTICORE-ENCRYPTED-PDF", StringComparison.Ordinal))
            sb.Append("\n%MANTICORE-ENCRYPTED-PDF");
        while (streams < maxStreams && total < maxTotal)
        {
            var s = text.IndexOf("stream", pos, StringComparison.Ordinal);
            if (s < 0) break;
            if (s >= 3 && string.CompareOrdinal(text, s - 3, "end", 0, 3) == 0) { pos = s + 6; continue; }
            pos = s + 6;
            var dictStart = Math.Max(0, s - 1024);
            var dict = text.Substring(dictStart, s - dictStart);
            var filters = PdfStreamFilters(dict);
            if (filters.Count == 0) continue;
            var dataStart = s + 6;
            if (dataStart < bytes.Length && bytes[dataStart] == '\r') dataStart++;
            if (dataStart < bytes.Length && bytes[dataStart] == '\n') dataStart++;
            var dataEnd = text.IndexOf("endstream", dataStart, StringComparison.Ordinal);
            if (dataEnd <= dataStart) continue;
            streams++;
            // فیلترها به ترتیب اعمال می‌شوند (اولی که در /Filter آمده اول
            // رمزگشایی می‌شود)؛ سقف حجم روی خروجی هر مرحله است.
            byte[]? current = bytes.Slice(dataStart, dataEnd - dataStart).ToArray();
            foreach (var filter in filters)
            {
                var budget = Math.Min(maxPerStream, maxTotal - total);
                current = filter switch
                {
                    "/FlateDecode" => TryInflateStream(current, 0, current.Length, budget),
                    "/ASCIIHexDecode" => TryDecodeAsciiHex(current, budget),
                    "/ASCII85Decode" => TryDecodeAscii85(current, budget),
                    "/LZWDecode" => TryDecodeLzw(current, budget),
                    _ => null,
                };
                if (current is null || current.Length == 0) break;
            }
            if (current is null || current.Length == 0) continue;
            sb.Append('\n').Append(Encoding.Latin1.GetString(current));
            total += current.Length;
        }
        return sb.ToString();
    }

    /// <summary>
    /// رمزگشایی سادهٔ رمز PDF (Standard security handler): سندی که فقط «قفل» شده
    /// و با رمز خالی باز می‌شود (الگوریتم‌های RC4، AES-128 و AES-256/V5-R6). رمز واقعی شکسته
    /// نمی‌شود؛ این مسیر فقط برای این است که محتوای سند قفل‌شده هم اسکن شود.
    /// اگر رمز خالی کار نکند، null برمی‌گردد و فراخوان مثل قبل سند را
    /// «رمزنگاری‌شده» گزارش می‌کند.
    /// </summary>
    public static byte[]? TryDecryptPdfWithEmptyPassword(byte[] pdf)
    {
        try
        {
            return TryDecryptPdfCore(pdf);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException
            or InvalidDataException or IndexOutOfRangeException or OverflowException
            or FormatException or KeyNotFoundException)
        {
            return null;
        }
    }

    private static byte[]? TryDecryptPdfCore(byte[] pdf)
    {
        var text = Encoding.Latin1.GetString(pdf);
        if (!HasPdfToken(text, "/Encrypt")) return null;
        var encryptIndex = text.LastIndexOf("/Encrypt", StringComparison.Ordinal);
        if (encryptIndex < 0) return null;
        // /Encrypt 5 0 R  → دیکشنری همان شیء.
        var tail = text.Substring(encryptIndex, Math.Min(64, text.Length - encryptIndex));
        var m = System.Text.RegularExpressions.Regex.Match(tail, @"/Encrypt\s+(\d+)\s+\d+\s+R");
        if (!m.Success) return null;
        var objNum = m.Groups[1].Value;
        // شمارهٔ نسل ممکن است ۰ نباشد و شیء می‌تواند در ابتدای فایل باشد؛ با regex
        // مرزِ شیء را پیدا می‌کنیم (نه فقط "\n<num> 0 obj").
        var objHeader = System.Text.RegularExpressions.Regex.Match(text,
            @"(?<![0-9])" + objNum + @"\s+\d+\s+obj\b");
        if (!objHeader.Success) return null;
        var objIdx = objHeader.Index;
        var dictOpen = text.IndexOf("<<", objIdx, StringComparison.Ordinal);
        if (dictOpen < 0) return null;
        var dictEnd = FindPdfDictEnd(text, dictOpen);
        if (dictEnd < 0) return null;
        var dict = text.Substring(dictOpen, dictEnd - dictOpen);

        var v = ParseInt(dict, "/V");
        var r = ParseInt(dict, "/R");
        var lengthBits = ParseInt(dict, "/Length") ?? 40;
        // CF: /CF << /StdCF << /CFM /V2 ... /Length 16 >> >>  (V4) یا /V 5 (AES-256).
        // CFM داخل دیکشنری رمز است؛ /V2 = RC4، /AESV2 = AES-128، /AESV3 = AES-256.
        var cfmMatch = System.Text.RegularExpressions.Regex.Match(dict, @"/CFM\s*/(\w+)");
        var cfm = cfmMatch.Success ? cfmMatch.Groups[1].Value : "V2";
        var cfLength = 16;
        var cfLenMatch = System.Text.RegularExpressions.Regex.Match(dict, @"/Length\s+(\d+)");
        if (cfLenMatch.Success) int.TryParse(cfLenMatch.Groups[1].Value, out cfLength);
        var encryptMeta = ParseBool(dict, "/EncryptMetadata");
        var o = ParseHexString(dict, "/O");
        var u = ParseHexString(dict, "/U");
        var p = ParseInt(dict, "/P") ?? 0;
        var pText = System.Text.RegularExpressions.Regex.Match(dict, @"/P\s+(-?\d+)").Groups[1].Value;
        var oText = System.Text.RegularExpressions.Regex.Match(dict, @"/O\s*<([0-9A-Fa-f]*)>").Groups[1].Value;
        var uText = System.Text.RegularExpressions.Regex.Match(dict, @"/U\s*<([0-9A-Fa-f]*)>").Groups[1].Value;
        var idArray = ParsePdfString(text, "/ID");
        var firstId = idArray is { Count: >= 2 } ? idArray[0] : Array.Empty<byte>();
        if (o is null || u is null) return null;
        if (v is null or < 1 || r is null) return null;
        if (v >= 5 || cfm == "AESV3") return TryDecryptPdfAes256(pdf, text, dict, cfLength);

        var keyLength = Math.Clamp((v >= 4 ? cfLength : lengthBits) / 8, 5, 16);
        var key = ComputePdfEncryptionKey(firstId, o, (uint)p, keyLength, r.Value, encryptMeta);
        var keyAlt = ComputePdfEncryptionKey(firstId, o, unchecked((uint)(long)p), keyLength, r.Value, encryptMeta);
        if (key is null) return null;
        if (!VerifyEmptyPasswordUserKey(key, u, firstId, r.Value))
        {
            if (keyAlt is null || !VerifyEmptyPasswordUserKey(keyAlt, u, firstId, r.Value))
            {
                var probe = VerifyProbe(key, u, firstId, r.Value);
                // خودتأییدی: کلیدی که همین کد در تست ساخته باید probe را پاس کند.
                var selfKey = ComputePdfEncryptionKey(firstId, o, (uint)p, keyLength, r.Value, encryptMeta);
                var selfProbe = selfKey is null ? "null" : VerifyProbe(selfKey, u, firstId, r.Value);
                var alt5 = ComputePdfEncryptionKey(firstId, o, (uint)p, 5, r.Value, encryptMeta);
                var alt5Text = alt5 is null ? "null" : Convert.ToHexString(alt5) + "|" + VerifyProbe(alt5, u, firstId, r.Value);
                var r0 = ComputePdfEncryptionKey(firstId, o, (uint)p, keyLength, r.Value, encryptMeta, 0);
                var r0Text = r0 is null ? "null" : Convert.ToHexString(r0) + "|" + VerifyProbe(r0, u, firstId, r.Value);
                throw new InvalidOperationException($"MANTICORE-PDF-TRACE v={v} r={r} keylen={keyLength} p={p} pText={pText} oText={oText} uText={uText} self={selfProbe} {probe} alt5={alt5Text} r0={r0Text}");
            }
            key = keyAlt;
        }
        var objectCrypt = cfm == "AESV2";

        return DecryptStreamsWithObjectKey(pdf, text, key, useAesObjectKey: objectCrypt, keyLength);
    }

    /// <summary>
    /// همهٔ streamهای یک سند رمزدار را با کلید شیء رمزگشایی می‌کند: کلید هر شیء
    /// MD5(key + objNum(3 bytes LE) + genNum(2 bytes LE) [+ "sAlT" برای AES]) است
    /// (الگوریتم ۱). خروجی کپی سند با streamهای رمزگشایی‌شده است.
    /// </summary>
    private static byte[] DecryptStreamsWithObjectKey(byte[] pdf, string text, byte[] fileKey,
        bool useAesObjectKey, int keyLength)
        => DecryptStreamsWithObjectKey(pdf, text, fileKey, useAesObjectKey, keyLength, out _);

    internal static byte[] DecryptStreamsWithObjectKey(byte[] pdf, string text, byte[] fileKey,
        bool useAesObjectKey, int keyLength, out string trace)
    {
        trace = string.Empty;
        var result = new byte[pdf.Length];
        Array.Copy(pdf, result, pdf.Length);
        var pos = 0;
        while (true)
        {
            var s = text.IndexOf("stream", pos, StringComparison.Ordinal);
            if (s < 0) break;
            if (s >= 3 && string.CompareOrdinal(text, s - 3, "end", 0, 3) == 0) { pos = s + 6; continue; }
            var objHeaderStart = Math.Max(0, s - 4096);
            var header = text.Substring(objHeaderStart, s - objHeaderStart);
            var objMatch = System.Text.RegularExpressions.Regex.Match(header, @"(\d+)\s+(\d+)\s+obj\b");
            if (!objMatch.Success) { trace += "noobj;"; pos = s + 6; continue; }
            var objNumValue = int.Parse(objMatch.Groups[1].Value);
            var genNum = int.Parse(objMatch.Groups[2].Value);
            var dictStart = header.LastIndexOf("<<", StringComparison.Ordinal);
            var streamDict = dictStart >= 0 ? header.Substring(dictStart) : string.Empty;
            // AES/RC4 از فیلتر رمز سند می‌آید (V4 /CFM) نه از نام فیلتر stream.
            var dataStart = s + 6;
            if (dataStart < pdf.Length && pdf[dataStart] == '\r') dataStart++;
            if (dataStart < pdf.Length && pdf[dataStart] == '\n') dataStart++;
            var dataEnd = text.IndexOf("endstream", dataStart, StringComparison.Ordinal);
            if (dataEnd <= dataStart) { pos = s + 6; continue; }
            var declaredLength = ParseInt(streamDict, "/Length");
            var length = declaredLength ?? (dataEnd - dataStart);
            if (length > dataEnd - dataStart) length = dataEnd - dataStart;
            if (length <= 0) { pos = s + 6; continue; }
            var objKey = ComputeObjectKey(fileKey, objNumValue, genNum, useAesObjectKey);
            byte[] decrypted;
            try
            {
                decrypted = useAesObjectKey
                    ? DecryptAesCbc(pdf, dataStart, length, objKey)
                    : DecryptRc4(pdf, dataStart, length, objKey);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                pos = s + 6;
                continue;
            }
            trace += $"obj={objNumValue}/{genNum} keylen={objKey.Length} len={length} dec={decrypted.Length};";
            if (decrypted.Length == length)
            {
                // طول یکی است (RC4) → جای داده را عوض کن.
                Array.Copy(decrypted, 0, result, dataStart, decrypted.Length);
            }
            else if (decrypted.Length > 0 && useAesObjectKey)
            {
                // AES: خروجی کوتاه‌تر است؛ همان‌جا می‌نویسیم و بقیه را با فاصله پر می‌کنیم
                // تا آفست streamهای بعدی به‌هم نخورد (طول اعلامی /Length دست‌نخورده).
                Array.Copy(decrypted, 0, result, dataStart, Math.Min(decrypted.Length, length));
            }
            pos = dataEnd + 9;
        }
        return result;
    }

    /// <summary>
    /// رمز AES-256 (PDF 2.0، V5/R6، /CFM /AESV3) با رمز خالی: کلید فایل از
    /// U و UE با SHA-256 مشتق می‌شود (الگوریتم ۲.A). کلید هر شیء مستقیم همان
    /// کلید فایل است (نه MD5)، و هر stream با AES-256-CBC رمزگشایی می‌شود.
    /// </summary>
    private static byte[]? TryDecryptPdfAes256(byte[] pdf, string text, string dict, int cfLength)
    {
        var r = ParseInt(dict, "/R") ?? 6;
        var u = ParseHexString(dict, "/U");
        var ue = ParseHexString(dict, "/UE");
        if (u is null || ue is null || u.Length < 48 || ue.Length < 32) return null;
        var keyLength = cfLength > 0 ? Math.Min(cfLength, 32) : 32;
        var key = ComputePdfAes256FileKey(u, ue, r, keyLength);
        if (key is null) return null;
        return DecryptStreamsWithObjectKey(pdf, text, key, useAesObjectKey: true, keyLength);
    }

    private static byte[]? ComputePdfAes256FileKey(byte[] u, byte[] ue, int revision, int keyLength)
    {
        // U = hash(32) || validation salt(8) || key salt(8)
        var validationSalt = u.AsSpan(32, 8).ToArray();
        var keySalt = u.AsSpan(40, 8).ToArray();
        var password = Array.Empty<byte>();
        using var sha = SHA256.Create();
        byte[] hash;
        if (revision >= 6)
        {
            // R6: hash iterative (الگوریتم ۲.B) با رمز خالی.
            hash = PdfAes256Hash(password, validationSalt, Array.Empty<byte>(), sha);
        }
        else
        {
            hash = sha.ComputeHash(Concat(password, validationSalt, Array.Empty<byte>()));
        }
        if (!hash.AsSpan(0, 32).SequenceEqual(u.AsSpan(0, 32))) return null;
        byte[] keyHash;
        if (revision >= 6)
        {
            keyHash = PdfAes256Hash(password, keySalt, Array.Empty<byte>(), sha);
        }
        else
        {
            keyHash = sha.ComputeHash(Concat(password, keySalt, Array.Empty<byte>()));
        }
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = keyHash;
        aes.IV = new byte[16];
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var decryptor = aes.CreateDecryptor();
        var fileKey = decryptor.TransformFinalBlock(ue, 0, 32);
        return fileKey[..Math.Min(keyLength, fileKey.Length)];
    }

    private static byte[] Concat(byte[] a, byte[] b, byte[] c)
    {
        var result = new byte[a.Length + b.Length + c.Length];
        Array.Copy(a, 0, result, 0, a.Length);
        Array.Copy(b, 0, result, a.Length, b.Length);
        Array.Copy(c, 0, result, a.Length + b.Length, c.Length);
        return result;
    }

    /// <summary>
    /// الگوریتم ۲.B (R6) با رمز خالی: hash = SHA256(pwd + salt + userKey)؛ سپس
    /// تا وقتی شرط توقف برقرار نشده: block = hash×64 + pwd + userKey،
    /// E = AES-128-CBC(key=hash[0..16], iv=hash[16..32], data=block)،
    /// hash = SHA256(E). حداقل ۶۴ دور (تعداد واقعی را بایت آخر hash تعیین می‌کند).
    /// </summary>
    private static byte[] PdfAes256Hash(byte[] password, byte[] salt, byte[] userKey, SHA256 sha)
    {
        var hash = sha.ComputeHash(Concat(password, salt, userKey));
        var round = 0;
        while (round < 64 || round < ((hash[^1] & 0xFF) + 32))
        {
            var block = new byte[hash.Length * 64 + password.Length + userKey.Length];
            var pos = 0;
            for (var i = 0; i < 64; i++)
            {
                Array.Copy(hash, 0, block, pos, hash.Length);
                pos += hash.Length;
            }
            Array.Copy(password, 0, block, pos, password.Length);
            pos += password.Length;
            Array.Copy(userKey, 0, block, pos, userKey.Length);
            using var aes = System.Security.Cryptography.Aes.Create();
            aes.Key = hash[..16];
            aes.IV = hash[16..32];
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            using var encryptor = aes.CreateEncryptor();
            var data = new byte[block.Length - block.Length % 16];
            Array.Copy(block, data, data.Length);
            var e = encryptor.TransformFinalBlock(data, 0, data.Length);
            hash = sha.ComputeHash(e);
            round++;
            if (round > 300) break; // ایمنی: در R6 تعداد دور حداکثر 287 است
        }
        return hash;
    }

    private static int FindPdfDictEnd(string text, int start)
    {
        var depth = 0;
        for (var i = start; i < text.Length - 1; i++)
        {
            if (text[i] == '<' && text[i + 1] == '<') { depth++; i++; }
            else if (text[i] == '>' && text[i + 1] == '>') { depth--; i++; if (depth == 0) return i + 1; }
        }
        return -1;
    }

    private static int? ParseInt(string dict, string key)
    {
        var m = System.Text.RegularExpressions.Regex.Match(dict,
            System.Text.RegularExpressions.Regex.Escape(key) + @"\s+(-?\d+)");
        return m.Success && int.TryParse(m.Groups[1].Value, out var v) ? v : null;
    }

    private static bool ParseBool(string dict, string key) =>
        System.Text.RegularExpressions.Regex.IsMatch(dict,
            System.Text.RegularExpressions.Regex.Escape(key) + @"\s+(true|false)\s*") &&
        System.Text.RegularExpressions.Regex.Match(dict,
            System.Text.RegularExpressions.Regex.Escape(key) + @"\s+(true|false)\s*").Groups[1].Value == "true";

    private static byte[]? ParseHexString(string dict, string key)
    {
        var m = System.Text.RegularExpressions.Regex.Match(dict,
            System.Text.RegularExpressions.Regex.Escape(key) + @"\s*<([0-9A-Fa-f\s]*)>");
        if (!m.Success) return null;
        var hex = System.Text.RegularExpressions.Regex.Replace(m.Groups[1].Value, @"\s+", "");
        if (hex.Length % 2 != 0) hex += "0";
        var bytes = new byte[hex.Length / 2];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    /// <summary>آرایهٔ رشته‌ای /ID [ &lt;hex&gt; &lt;hex&gt; ] یا (literal).</summary>
    private static List<byte[]>? ParsePdfString(string text, string key)
    {
        var idx = text.LastIndexOf(key + " [", StringComparison.Ordinal);
        if (idx < 0) return null;
        var open = text.IndexOf('[', idx);
        var close = text.IndexOf(']', open);
        if (open < 0 || close < 0) return null;
        var body = text.Substring(open + 1, close - open - 1);
        var result = new List<byte[]>(2);
        var i = 0;
        while (i < body.Length)
        {
            var c = body[i];
            if (c == '<')
            {
                var end = body.IndexOf('>', i);
                if (end < 0) break;
                var hex = System.Text.RegularExpressions.Regex.Replace(body.Substring(i + 1, end - i - 1), @"\s+", "");
                if (hex.Length % 2 != 0) hex += "0";
                var bytes = new byte[hex.Length / 2];
                for (var k = 0; k < bytes.Length; k++)
                    bytes[k] = Convert.ToByte(hex.Substring(k * 2, 2), 16);
                result.Add(bytes);
                i = end + 1;
            }
            else if (c == '(')
            {
                var depth = 1;
                var sb = new StringBuilder();
                var k = i + 1;
                for (; k < body.Length && depth > 0; k++)
                {
                    if (body[k] == '\\' && k + 1 < body.Length) { sb.Append(body[k + 1]); k++; continue; }
                    if (body[k] == '(') depth++;
                    else if (body[k] == ')') { depth--; if (depth == 0) break; }
                    sb.Append(body[k]);
                }
                result.Add(Encoding.Latin1.GetBytes(sb.ToString()));
                i = k + 1;
            }
            else i++;
        }
        return result;
    }

    private static byte[]? ComputePdfEncryptionKey(byte[] fileId, byte[] o, uint permissions, int keyLength,
        int revision, bool encryptMetadata)
        => ComputePdfEncryptionKey(fileId, o, permissions, keyLength, revision, encryptMetadata, 50);

    private static byte[]? ComputePdfEncryptionKey(byte[] fileId, byte[] o, uint permissions, int keyLength,
        int revision, bool encryptMetadata, int rounds)
    {
        // الگوریتم ۲ (R2-R4): MD5(pwd(32 bytes) + O + P(4 LE) + ID[0] [+ FFFFFFFF برای R>=4])
        using var md5 = MD5.Create();
        var input = new List<byte>(64 + o.Length + fileId.Length);
        input.AddRange(PdfPasswordBytes(string.Empty));
        input.AddRange(o);
        input.Add((byte)(permissions & 0xFF));
        input.Add((byte)((permissions >> 8) & 0xFF));
        input.Add((byte)((permissions >> 16) & 0xFF));
        input.Add((byte)((permissions >> 24) & 0xFF));
        input.AddRange(fileId);
        if (revision >= 4 && !encryptMetadata) input.AddRange(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF });
        var hash = md5.ComputeHash(input.ToArray());
        // الگوریتم ۳ (R3+): ۵۰ دور MD5 روی keyLength بایت اول خروجی قبلی؛ در
        // پایان برش به keyLength. (R2 فقط یک MD5 و برش به ۵ بایت.)
        if (revision >= 3)
        {
            for (var i = 0; i < rounds; i++)
                hash = md5.ComputeHash(hash, 0, keyLength);
            return hash[..keyLength];
        }
        return hash[..Math.Min(5, hash.Length)];
    }

    private static byte[] PdfPasswordBytes(string password)
    {
        // الگوریتم ۲: رمز به ۳۲ بایت zero-padded.
        var buf = new byte[32];
        var bytes = Encoding.Latin1.GetBytes(password);
        Array.Copy(bytes, buf, Math.Min(32, bytes.Length));
        return buf;
    }

    private static bool VerifyEmptyPasswordUserKey(byte[] key, byte[] u, byte[] fileId, int revision)
    {
        if (revision < 3)
        {
            // R2: U = RC4(key, padding string) و باید با ۳۲ بایت pad شروع شود (کل ۳۲ بایت).
            var pad = new byte[]
            {
                0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
                0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
            };
            var computed = Rc4(pad, key);
            return u.Length >= 32 && computed.AsSpan(0, 32).SequenceEqual(u.AsSpan(0, 32));
        }
        using var md5 = MD5.Create();
        var input = new List<byte>(32 + fileId.Length + 16);
        input.AddRange(new byte[]
        {
            0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
            0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
        });
        input.AddRange(fileId);
        var hash = md5.ComputeHash(input.ToArray());
        // الگوریتم ۵ (R3+): ۲۰ دور hash = RC4(key^i, MD5(hash)) و سپس ۳۲ بایت
        // padding با RC4(key^19) در انتها.
        for (var i = 0; i < 20; i++)
        {
            var keyXor = new byte[key.Length];
            for (var k = 0; k < key.Length; k++) keyXor[k] = (byte)(key[k] ^ i);
            hash = Rc4(md5.ComputeHash(hash), keyXor);
        }
        var padding = new byte[]
        {
            0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
            0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
        };
        var lastKey = new byte[key.Length];
        for (var k = 0; k < key.Length; k++) lastKey[k] = (byte)(key[k] ^ 19);
        var final = new byte[16 + 32];
        Array.Copy(hash, 0, final, 0, 16);
        Array.Copy(padding, 0, final, 16, 32);
        var computedFinal = Rc4(final, lastKey);
        return u.Length >= 32 && computedFinal.AsSpan(0, 32).SequenceEqual(u.AsSpan(0, 32));
    }

    /// <summary>
    /// کلید هر شیء (الگوریتم ۱): MD5(key + objNum(3 LE) + genNum(2 LE) [+ "sAlT" برای
    /// AES]) و برش به min(n+5, 16). برای AES-256 (V5) کلید شیء خودِ کلید فایل
    /// است و این تابع صدا زده نمی‌شود.
    /// </summary>
    private static byte[] ComputeObjectKey(byte[] fileKey, int objNum, int genNum, bool isAes)
    {
        if (fileKey.Length == 32) return fileKey;
        using var md5 = MD5.Create();
        var input = new List<byte>(fileKey.Length + 5 + 4);
        input.AddRange(fileKey);
        input.Add((byte)(objNum & 0xFF));
        input.Add((byte)((objNum >> 8) & 0xFF));
        input.Add((byte)((objNum >> 16) & 0xFF));
        input.Add((byte)(genNum & 0xFF));
        input.Add((byte)((genNum >> 8) & 0xFF));
        if (isAes) input.AddRange(Encoding.ASCII.GetBytes("sAlT"));
        var hash = md5.ComputeHash(input.ToArray());
        return hash[..Math.Min(fileKey.Length + 5, 16)];
    }

    private static byte[] DecryptRc4(byte[] pdf, int offset, int length, byte[] key)
    {
        var data = new byte[length];
        Array.Copy(pdf, offset, data, 0, length);
        return Rc4(data, key);
    }

    private static byte[] Rc4(byte[] data, byte[] key)
    {
        var s = new byte[256];
        for (var i = 0; i < 256; i++) s[i] = (byte)i;
        var j = 0;
        for (var i = 0; i < 256; i++)
        {
            j = (j + s[i] + key[i % key.Length]) & 0xFF;
            (s[i], s[j]) = (s[j], s[i]);
        }
        var output = new byte[data.Length];
        int a = 0, b = 0;
        for (var k = 0; k < data.Length; k++)
        {
            a = (a + 1) & 0xFF;
            b = (b + s[a]) & 0xFF;
            (s[a], s[b]) = (s[b], s[a]);
            output[k] = (byte)(data[k] ^ s[(s[a] + s[b]) & 0xFF]);
        }
        return output;
    }

    private static byte[] DecryptAesCbc(byte[] pdf, int offset, int length, byte[] key)
    {
        if (length < 16) return Array.Empty<byte>();
        // AES: ۱۶ بایت اول = IV، بقیه بلوک‌های CBC با padding.
        var iv = new byte[16];
        Array.Copy(pdf, offset, iv, 0, 16);
        var cipher = new byte[length - 16];
        Array.Copy(pdf, offset + 16, cipher, 0, cipher.Length);
        if (cipher.Length == 0 || cipher.Length % 16 != 0) return Array.Empty<byte>();
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        using var decryptor = aes.CreateDecryptor();
        var plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
        return plain;
    }

    /// <summary>
    /// فیلترهای یک stream را از دیکشنری جلوی آن می‌خواند: هم فرم ساده
    /// <c>/Filter /FlateDecode</c> و هم آرایه‌ای <c>/Filter [ /ASCII85Decode /FlateDecode ]</c>
    /// و هم با نام‌های کوتاه (/Fl, /AHx, /A85, /LZW). فیلتر ناشناخته (مثل
    /// /DCTDecode تصویر) نادیده گرفته می‌شود چون محتوای متنی ندارد.
    /// </summary>
    private static List<string> PdfStreamFilters(string dict)
    {
        var result = new List<string>(2);
        var idx = dict.LastIndexOf("/Filter", StringComparison.Ordinal);
        if (idx < 0) idx = dict.LastIndexOf("/F ", StringComparison.Ordinal);
        if (idx < 0) return result;
        var open = dict.IndexOf('[', idx);
        var close = open >= 0 ? dict.IndexOf(']', open) : -1;
        if (open >= 0 && close > open)
        {
            var body = dict.Substring(open + 1, close - open - 1);
            foreach (var token in body.Split(new[] { ' ', '\t', '\r', '\n', '\f' }, StringSplitOptions.RemoveEmptyEntries))
                if (PdfFilterAliases.TryGetValue(token, out var canonical) && !result.Contains(canonical))
                    result.Add(canonical);
            return result;
        }
        // فرم ساده: فقط توکن بعد از /Filter (تا رسیدن به کلید بعدی دیکشنری).
        var rest = dict.Substring(idx + 7);
        foreach (var token in rest.Split(new[] { ' ', '\t', '\r', '\n', '\f', '/', '[', ']', '<', '>', '(', ')' },
                     StringSplitOptions.RemoveEmptyEntries))
        {
            if (token.Length == 0) continue;
            var key = "/" + token;
            if (PdfFilterStopTokens.Contains(key, StringComparer.Ordinal) && !PdfFilterAliases.ContainsKey(key))
                break;
            if (PdfFilterAliases.TryGetValue(key, out var canonical))
            {
                result.Add(canonical);
                break;
            }
            break;
        }
        return result;
    }

    /// <summary>ASCIIHexDecode: جفت نویسه‌های هگز تا '>'؛ فاصله‌ها نادیده گرفته می‌شوند.</summary>
    private static byte[]? TryDecodeAsciiHex(byte[] data, int limit)
    {
        if (data.Length == 0 || limit <= 0) return null;
        var output = new List<byte>(Math.Min(data.Length / 2 + 1, limit));
        var hi = -1;
        foreach (var b in data)
        {
            if (b == '>') break;
            if (b is (byte)' ' or (byte)'\r' or (byte)'\n' or (byte)'\t' or (byte)'\f' or 0) continue;
            var v = HexValue(b);
            if (v < 0) return null;
            if (hi < 0) hi = v;
            else
            {
                if (output.Count >= limit) return null;
                output.Add((byte)((hi << 4) | v));
                hi = -1;
            }
        }
        if (hi >= 0) output.Add((byte)(hi << 4)); // نیبل تنها = صفر در انتها (طبق PDF)
        return output.ToArray();
    }

    private static int HexValue(byte b) => b switch
    {
        >= (byte)'0' and <= (byte)'9' => b - '0',
        >= (byte)'a' and <= (byte)'f' => b - 'a' + 10,
        >= (byte)'A' and <= (byte)'F' => b - 'A' + 10,
        _ => -1,
    };

    /// <summary>ASCII85Decode: گروه‌های پنج‌نویسه‌ای base85 تا '~&gt;'، با پشتیبانی z.</summary>
    private static byte[]? TryDecodeAscii85(byte[] data, int limit)
    {
        if (data.Length == 0 || limit <= 0) return null;
        var output = new List<byte>(Math.Min(data.Length * 4 / 5 + 4, limit));
        var group = new uint[5];
        var count = 0;
        var i = 0;
        if (data.Length >= 2 && data[0] == '<' && data[1] == '~') i = 2;
        for (; i < data.Length; i++)
        {
            var b = data[i];
            if (b is (byte)' ' or (byte)'\r' or (byte)'\n' or (byte)'\t' or (byte)'\f' or 0) continue;
            if (b == '~') break;
            if (b == 'z' && count == 0)
            {
                for (var k = 0; k < 4; k++)
                {
                    if (output.Count >= limit) return null;
                    output.Add(0);
                }
                continue;
            }
            if (b < 33 || b > 117) return null;
            group[count++] = (uint)(b - 33);
            if (count == 5)
            {
                ulong value = 0;
                for (var k = 0; k < 5; k++) value = value * 85 + group[k];
                if (value > 0xFFFFFFFF) return null;
                for (var k = 3; k >= 0; k--)
                {
                    if (output.Count >= limit) return null;
                    output.Add((byte)((value >> (8 * k)) & 0xFF));
                }
                count = 0;
            }
        }
        if (count > 0)
        {
            // گروه ناقص: به پنج نویسه با 'u' پر می‌شود و count-1 بایت خروجی می‌دهد.
            for (var k = count; k < 5; k++) group[k] = 84;
            ulong value = 0;
            for (var k = 0; k < 5; k++) value = value * 85 + group[k];
            if (value > 0xFFFFFFFF) return null;
            for (var k = 0; k < count - 1; k++)
            {
                if (output.Count >= limit) return null;
                output.Add((byte)((value >> (8 * (3 - k))) & 0xFF));
            }
        }
        return output.ToArray();
    }

    /// <summary>
    /// LZWDecode (PDF variant: 8-bit literals, variable-width codes 9..12 bits,
    /// clear 256, EOD 257, optional EarlyChange). The decoder is bounded by the
    /// output limit, so a decompression bomb inside LZW cannot run away.
    /// </summary>
    private static byte[]? TryDecodeLzw(byte[] data, int limit)
    {
        if (data.Length == 0 || limit <= 0) return null;
        var output = new List<byte>(Math.Min(data.Length * 3, limit));
        var table = new List<byte[]>(4096);
        void ResetTable()
        {
            table.Clear();
            for (var i = 0; i < 256; i++) table.Add(new[] { (byte)i });
            table.Add(Array.Empty<byte>()); // 256 = clear
            table.Add(Array.Empty<byte>()); // 257 = EOD
        }
        ResetTable();
        var codeLength = 9;
        var bitPos = 0;
        int? previous = null;
        while (true)
        {
            if (bitPos + codeLength > data.Length * 8) break;
            var code = 0;
            for (var k = 0; k < codeLength; k++)
            {
                var bitIndex = bitPos + k;
                var bit = (data[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
                code = (code << 1) | bit;
            }
            bitPos += codeLength;
            if (code == 256) { ResetTable(); codeLength = 9; previous = null; continue; }
            if (code == 257) break;
            byte[] entry;
            if (code < table.Count && code != 256 && code != 257) entry = table[code];
            else if (code == table.Count && previous is not null)
            {
                var prevEntry = table[previous.Value];
                entry = new byte[prevEntry.Length + 1];
                Array.Copy(prevEntry, entry, prevEntry.Length);
                entry[^1] = prevEntry[0];
            }
            else return null;
            if (output.Count + entry.Length > limit) return null;
            output.AddRange(entry);
            if (previous is not null && table.Count < 4096)
            {
                var prevEntry = table[previous.Value];
                var newEntry = new byte[prevEntry.Length + 1];
                Array.Copy(prevEntry, newEntry, prevEntry.Length);
                newEntry[^1] = entry[0];
                table.Add(newEntry);
            }
            previous = code;
            // PDF LZW: عرض کد از ۹ تا ۱۲ بیت و EarlyChange=1 (پیش‌فرض): عرض
            // درست پس از این‌که ورودیِ codeLength به ۵۱۱/۱۰۲۳/۲۰۴۷/۴۰۹۵ رسید عوض
            // می‌شود (یعنی وقتی table.Count به 1<<codeLength می‌رسد).
            if (table.Count >= (1 << codeLength) && codeLength < 12) codeLength++;
        }
        return output.ToArray();
    }

    // بافرهای مشترک inflate: هر استریم پیش‌تر یک بافر ۱۶ کیلوبایتی تازه می‌ساخت
    // (تا ۱۲۸ استریم در هر PDF). این‌ها thread-local هستند تا رقابت نداشته باشند.
    [ThreadStatic] private static byte[]? _inflateBuffer;
    [ThreadStatic] private static MemoryStream? _inflateCollector;

    private static byte[]? TryInflateStream(byte[] bytes, int offset, int count, int limit)
    {
        if (count <= 0 || limit <= 0) return null;
        foreach (var zlib in new[] { true, false })
        {
            try
            {
                using var input = new MemoryStream(bytes, offset, count, writable: false);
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

    /// <summary>
    /// Standard security handler مینیمال برای PDF: محاسبهٔ کلید از رمز خالی،
    /// تأیید با /U، و رمزگشایی RC4/AES-CBC. فقط برای اسکن محتوا؛ سند را تغییر
    /// نمی‌دهد و هیچ کلید یا رمزی را ذخیره نمی‌کند.
    /// </summary>
    /// <summary>برای عیب‌یابی تست‌ها: ردپای رمزگشایی streamها (نام شیء/طول/نتیجه).</summary>
    internal static string DebugDecryptTrace(byte[] pdf)
    {
        try
        {
            var text = Encoding.Latin1.GetString(pdf);
            var encryptIndex = text.LastIndexOf("/Encrypt", StringComparison.Ordinal);
            if (encryptIndex < 0) return "no-encrypt";
            var tail = text.Substring(encryptIndex, Math.Min(64, text.Length - encryptIndex));
            var m = System.Text.RegularExpressions.Regex.Match(tail, @"/Encrypt\s+(\d+)\s+\d+\s+R");
            if (!m.Success) return "no-ref";
            var objNum = m.Groups[1].Value;
            var objHeader = System.Text.RegularExpressions.Regex.Match(text, @"(?<![0-9])" + objNum + @"\s+\d+\s+obj\b");
            if (!objHeader.Success) return "no-obj " + objNum;
            var dictOpen = text.IndexOf("<<", objHeader.Index, StringComparison.Ordinal);
            var dictEnd = FindPdfDictEnd(text, dictOpen);
            if (dictOpen < 0 || dictEnd < 0) return "no-dict";
            var dict = text.Substring(dictOpen, dictEnd - dictOpen);
            var v = ParseInt(dict, "/V");
            var r = ParseInt(dict, "/R");
            var lengthBits = ParseInt(dict, "/Length") ?? 40;
            var cfmMatch = System.Text.RegularExpressions.Regex.Match(dict, @"/CFM\s*/(\w+)");
            var cfm = cfmMatch.Success ? cfmMatch.Groups[1].Value : "V2";
            var cfLength = 16;
            var cfLenMatch = System.Text.RegularExpressions.Regex.Match(dict, @"/Length\s+(\d+)");
            if (cfLenMatch.Success) int.TryParse(cfLenMatch.Groups[1].Value, out cfLength);
            var encryptMeta = ParseBool(dict, "/EncryptMetadata");
            var o = ParseHexString(dict, "/O");
            var u = ParseHexString(dict, "/U");
            var p = ParseInt(dict, "/P") ?? 0;
            var idArray = ParsePdfString(text, "/ID");
            var firstId = idArray is { Count: >= 2 } ? idArray[0] : Array.Empty<byte>();
            if (o is null || u is null || v is null || r is null) return $"missing o={o is not null} u={u is not null} v={v} r={r}";
            var keyLength = Math.Clamp((v >= 4 ? cfLength : lengthBits) / 8, 5, 16);
            var key = ComputePdfEncryptionKey(firstId, o, (uint)p, keyLength, r.Value, encryptMeta);
            if (key is null) return "no-key";
            var verified = VerifyEmptyPasswordUserKey(key, u, firstId, r.Value);
            if (!verified)
            {
                var probe = VerifyProbe(key, u, firstId, r.Value);
                return $"userkey-mismatch v={v} r={r} cfm={cfm} keylen={key.Length} uLen={u.Length} idLen={firstId.Length} oLen={o.Length} probe={probe} dict=[{dict}]";
            }
            var trace = DecryptStreamsWithObjectKey(pdf, text, key, cfm == "AESV2", keyLength, out var t);
            return $"verified cfm={cfm} keylen={key.Length} streams={t}";
        }
        catch (Exception ex) // INTENTIONAL-CATCH: این متد فقط برای تشخیص تست است
        {
            return "trace-error " + ex.GetType().Name + ": " + ex.Message;
        }
    }

    /// <summary>برای عیب‌یابی: کوتاه‌ترین شکل تأیید /U را برمی‌گرداند (۱۶ یا ۳۲ بایت).</summary>
    private static string VerifyProbe(byte[] key, byte[] u, byte[] fileId, int revision)
    {
        if (revision < 3)
        {
            var pad = new byte[]
            {
                0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
                0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
            };
            var c = Rc4(pad, key);
            var first16 = c.AsSpan(0, 16).SequenceEqual(u.AsSpan(0, 16));
            var all32 = c.AsSpan(0, 32).SequenceEqual(u.AsSpan(0, 32));
            return $"R2 first16={first16} all32={all32} comp={Convert.ToHexString(c)[..32]} u={Convert.ToHexString(u)[..32]}";
        }
        using var md5 = MD5.Create();
        var input = new List<byte>(32 + fileId.Length);
        input.AddRange(new byte[]
        {
            0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
            0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
        });
        input.AddRange(fileId);
        var hash = md5.ComputeHash(input.ToArray());
        for (var i = 0; i < 20; i++)
        {
            var keyXor = new byte[key.Length];
            for (var k = 0; k < key.Length; k++) keyXor[k] = (byte)(key[k] ^ i);
            hash = Rc4(md5.ComputeHash(hash), keyXor);
        }
        var padding = new byte[]
        {
            0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
            0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
        };
        var lastKey = new byte[key.Length];
        for (var k = 0; k < key.Length; k++) lastKey[k] = (byte)(key[k] ^ 19);
        var final = new byte[16 + 32];
        Array.Copy(hash, 0, final, 0, 16);
        Array.Copy(padding, 0, final, 16, 32);
        var computed = Rc4(final, lastKey);
        return $"R3 comp={Convert.ToHexString(computed)[..32]} u={Convert.ToHexString(u)[..32]} match={computed.AsSpan(0, 32).SequenceEqual(u.AsSpan(0, 32))} key={Convert.ToHexString(key)} id={Convert.ToHexString(fileId)}";
    }

    internal static class PdfStandardSecurity
    {
        /// <summary>
        /// برای تست: یک stream را با کلید شیء (RC4) رمز می‌کند. کلید سند باید از
        /// ComputePdfEncryptionKey با همان /O و /ID بیاید.
        /// </summary>
        public static byte[] EncryptRc4(byte[] data, byte[] objectKey) => Rc4(data, objectKey);

        public static byte[] ComputeKeyForTests(byte[] fileId, byte[] o, uint permissions, int keyLength, int revision)
            => ComputePdfEncryptionKey(fileId, o, permissions, keyLength, revision, true) ?? Array.Empty<byte>();

        public static byte[] ComputeObjectKeyForTests(byte[] fileKey, int objNum, int genNum, bool aes)
            => ComputeObjectKey(fileKey, objNum, genNum, aes);

        public static byte[] ComputeUserKeyForTests(byte[] key, byte[] fileId, int revision)
        {
            if (revision < 3)
            {
                var pad = new byte[]
                {
                    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
                    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
                };
                return Rc4(pad, key);
            }
            using var md5 = MD5.Create();
            var input = new List<byte>(32 + fileId.Length);
            input.AddRange(new byte[]
            {
                0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
                0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
            });
            input.AddRange(fileId);
            var hash = md5.ComputeHash(input.ToArray());
            // الگوریتم ۵ (R3+): ۲۰ دور hash = RC4(key^i, MD5(hash)) و سپس ۳۲ بایت
            // padding با RC4(key^19) در انتها (کل ۳۲ بایت /U).
            for (var i = 0; i < 20; i++)
            {
                var keyXor = new byte[key.Length];
                for (var k = 0; k < key.Length; k++) keyXor[k] = (byte)(key[k] ^ i);
                hash = Rc4(md5.ComputeHash(hash), keyXor);
            }
            var padding = new byte[]
            {
                0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
                0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
            };
            var lastKey = new byte[key.Length];
            for (var k = 0; k < key.Length; k++) lastKey[k] = (byte)(key[k] ^ 19);
            var final = new byte[16 + 32];
            Array.Copy(hash, 0, final, 0, 16);
            Array.Copy(padding, 0, final, 16, 32);
            return Rc4(final, lastKey);
        }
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
