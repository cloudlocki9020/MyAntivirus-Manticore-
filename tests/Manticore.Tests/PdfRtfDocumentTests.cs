using System.Text;
using Manticore.Core;
using Manticore.Core.Detection;
using Xunit;

namespace Manticore.Tests;

public class PdfRtfDocumentTests
{
    [Fact]
    public void Pdf_WithAutoActionAndJavaScript_IsMalicious()
    {
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.4\n1 0 obj <</Type /Catalog /OpenAction 2 0 R>> endobj\n" +
            "2 0 obj <</S /JavaScript /JS (app.alert\\(1\\); this.exportDataObject\\(\\{cName:'x.exe'\\}\\);)>> endobj\n%%EOF");
        var verdict = DocumentAnalyzer.Analyze("invoice.pdf", pdf);
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Equal("Exploit.PDF.ActiveContent", verdict.ThreatName);
        Assert.Contains(verdict.Findings, f => f.Contains("automatic action"));
    }

    [Fact]
    public void Pdf_BenignDocument_ReturnsNull()
    {
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.4\n1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n2 0 obj <</Type /Pages /Kids [] /Count 0>> endobj\n%%EOF");
        Assert.Null(DocumentAnalyzer.Analyze("report.pdf", pdf));
    }

    [Fact]
    public void Pdf_CompressedStreamWithJavaScript_IsDetected()
    {
        var inner = Encoding.Latin1.GetBytes(
            "2 0 obj <</Type /Catalog /OpenAction 3 0 R>> endobj 3 0 obj <</S /JavaScript /JS (eval\\(unescape\\('%41'\\)\\); app.alert\\(1\\); app.launchURL\\('http://evil'\\);)>> endobj");
        using var compressed = new MemoryStream();
        using (var z = new System.IO.Compression.ZLibStream(compressed, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
            z.Write(inner);
        var body = compressed.ToArray();
        var pdf = new List<byte>();
        pdf.AddRange(Encoding.Latin1.GetBytes(
            $"%PDF-1.5\n1 0 obj <</Filter /FlateDecode /Length {body.Length}>>\nstream\n"));
        pdf.AddRange(body);
        pdf.AddRange(Encoding.Latin1.GetBytes("\nendstream\nendobj\n%%EOF"));
        var verdict = DocumentAnalyzer.Analyze("invoice.pdf", pdf.ToArray());
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("JavaScript"));
        Assert.Contains(verdict.Findings, f => f.Contains("automatic action"));
    }

    [Fact]
    public void Pdf_AsciiHexEncodedStreamWithJavaScript_IsDecoded()
    {
        var inner = Encoding.Latin1.GetBytes(
            "2 0 obj <</Type /Catalog /OpenAction 3 0 R>> endobj 3 0 obj <</S /JavaScript /JS (app.alert\\(1\\);)>> endobj");
        var hex = Convert.ToHexString(inner) + ">";
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.5\n1 0 obj <</Filter /ASCIIHexDecode /Length " + hex.Length + ">>\nstream\n" + hex +
            "\nendstream\nendobj\n%%EOF");
        var verdict = DocumentAnalyzer.Analyze("invoice.pdf", pdf);
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("JavaScript"));
    }

    [Fact]
    public void Pdf_Ascii85EncodedStreamWithLaunchAction_IsDecoded()
    {
        var inner = Encoding.Latin1.GetBytes(
            "2 0 obj <</Type /Catalog /OpenAction 3 0 R>> endobj 3 0 obj <</S /Launch /F (cmd.exe)>> endobj");
        var encoded = Ascii85Encode(inner);
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.5\n1 0 obj <</Filter /ASCII85Decode /Length " + encoded.Length + ">>\nstream\n" + encoded +
            "\nendstream\nendobj\n%%EOF");
        var verdict = DocumentAnalyzer.Analyze("invoice.pdf", pdf);
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("Launch"));
    }

    [Fact]
    public void Pdf_ChainedFilters_AreAppliedInDeclaredOrder()
    {
        var inner = Encoding.Latin1.GetBytes(
            "2 0 obj <</Type /Catalog /OpenAction 3 0 R>> endobj 3 0 obj <</S /JavaScript /JS (eval\\('x'\\);)>> endobj");
        using var compressed = new MemoryStream();
        using (var z = new System.IO.Compression.ZLibStream(compressed, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
            z.Write(inner);
        var encoded = Ascii85Encode(compressed.ToArray()).TrimEnd('\n');
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.5\n1 0 obj <</Filter [ /ASCII85Decode /FlateDecode ] /Length " + encoded.Length + ">>\nstream\n" +
            encoded + "\nendstream\nendobj\n%%EOF");
        var verdict = DocumentAnalyzer.Analyze("invoice.pdf", pdf);
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("JavaScript"));
    }

    [Fact]
    public void Pdf_EncryptedDocument_IsReportedAsEncryptedNotClean()
    {
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.4\n1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n" +
            "2 0 obj <</Filter /Standard /V 2 /R 3 /Length 128 /O <" + new string('A', 64) +
            "> /U <" + new string('B', 64) + "> /P -3904>> endobj\n" +
            "3 0 obj <</Filter /FlateDecode /Length 4>>\nstream\nabcd\nendstream\nendobj\n" +
            "trailer <</Encrypt 2 0 R /ID [<0102030405060708> <0102030405060708>]>>\n%%EOF");
        var verdict = DocumentAnalyzer.Analyze("secret.pdf", pdf);
        Assert.NotNull(verdict);
        Assert.False(verdict!.IsMalicious);
        Assert.Equal("Info.PDF.Encrypted", verdict.ThreatName);
        Assert.Contains(verdict.Findings, f => f.Contains("encrypted"));
    }

    [Fact]
    public void Pdf_EncryptedWithEmptyPassword_IsDecryptedAndAnalyzed()
    {
        // سند رمزدار با رمز خالی، الگوریتم RC4 (R3, 128-bit): همان چیزی که
        // «قفل PDF» با رمز خالی می‌سازد. محتوای رمزگشایی‌شده باید پیدا شود.
        var fileId = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        var o = new byte[32];
        for (var i = 0; i < o.Length; i++) o[i] = (byte)(0x40 + i);
        const uint permissions = 0xFFFFFFC0;
        var fileKey = DocumentAnalyzer.PdfStandardSecurity.ComputeKeyForTests(fileId, o, permissions, 16, 3);
        var userKey = DocumentAnalyzer.PdfStandardSecurity.ComputeUserKeyForTests(fileKey, fileId, 3);
        var objectKey = DocumentAnalyzer.PdfStandardSecurity.ComputeObjectKeyForTests(fileKey, 4, 0, aes: false);
        var plain = Encoding.Latin1.GetBytes(
            "2 0 obj <</Type /Catalog /OpenAction 3 0 R>> endobj 3 0 obj <</S /JavaScript /JS (app.alert\\(1\\);)>> endobj");
        var cipher = DocumentAnalyzer.PdfStandardSecurity.EncryptRc4(plain, objectKey);
        var pdf = new List<byte>();
        pdf.AddRange(Encoding.Latin1.GetBytes("%PDF-1.4\n1 0 obj <</Filter /Standard /V 2 /R 3 /Length 128 /O <"));
        pdf.AddRange(Encoding.Latin1.GetBytes(Convert.ToHexString(o)));
        pdf.AddRange(Encoding.Latin1.GetBytes("> /U <"));
        pdf.AddRange(Encoding.Latin1.GetBytes(Convert.ToHexString(userKey)));
        pdf.AddRange(Encoding.Latin1.GetBytes("> /P -64>> endobj\n"));
        pdf.AddRange(Encoding.Latin1.GetBytes("4 0 obj <</Length " + cipher.Length + ">>\nstream\n"));
        pdf.AddRange(cipher);
        pdf.AddRange(Encoding.Latin1.GetBytes("\nendstream\nendobj\n"));
        pdf.AddRange(Encoding.Latin1.GetBytes("trailer <</Encrypt 1 0 R /ID [<" + Convert.ToHexString(fileId) + "> <" +
            Convert.ToHexString(fileId) + ">]>>\n%%EOF"));
        var verdict = DocumentAnalyzer.Analyze("locked.pdf", pdf.ToArray());
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict!.Findings, f => f.Contains("JavaScript"));
        Assert.Contains(verdict.Findings, f => f.Contains("automatic action"));
    }

    [Fact]
    public void Pdf_WrongUserKey_IsNotDecrypted()
    {
        // اگر /U با کلید سند هم‌خوان نباشد (رمز واقعی)، رمزگشایی نباید انجام شود و
        // سند باید «رمزنگاری‌شده» گزارش شود.
        var fileId = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        var o = new byte[32];
        var wrongU = Enumerable.Repeat((byte)0x5A, 32).ToArray();
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.4\n1 0 obj <</Filter /Standard /V 2 /R 3 /Length 128 /O <" + Convert.ToHexString(o) +
            "> /U <" + Convert.ToHexString(wrongU) + "> /P -64>> endobj\n" +
            "2 0 obj <</Filter /FlateDecode /Length 4>>\nstream\nabcd\nendstream\nendobj\n" +
            "trailer <</Encrypt 1 0 R /ID [<" + Convert.ToHexString(fileId) + "> <" + Convert.ToHexString(fileId) + ">]>>\n%%EOF");
        var verdict = DocumentAnalyzer.Analyze("locked-wrong.pdf", pdf);
        Assert.NotNull(verdict);
        Assert.False(verdict!.IsMalicious);
        Assert.Equal("Info.PDF.Encrypted", verdict.ThreatName);
    }

    [Fact]
    public void Pdf_AesV2EncryptedWithEmptyPassword_IsDecryptedAndAnalyzed()
    {
        // رمز AES-128 (V4/R4، /CFM /AESV2) با رمز خالی: stream با AES-CBC و
        // کلید شیء (MD5 + "sAlT") رمز شده و باید رمزگشایی و پیدا شود.
        var fileId = new byte[] { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6 };
        var o = new byte[32];
        for (var i = 0; i < o.Length; i++) o[i] = (byte)(0x20 + i);
        const uint permissions = 0xFFFFFFC0;
        var fileKey = DocumentAnalyzer.PdfStandardSecurity.ComputeKeyForTests(fileId, o, permissions, 16, 4);
        var userKey = DocumentAnalyzer.PdfStandardSecurity.ComputeUserKeyForTests(fileKey, fileId, 4);
        var objectKey = DocumentAnalyzer.PdfStandardSecurity.ComputeObjectKeyForTests(fileKey, 4, 0, aes: true);
        var plain = Encoding.Latin1.GetBytes(
            "2 0 obj <</Type /Catalog /OpenAction 3 0 R>> endobj 3 0 obj <</S /JavaScript /JS (app.alert\\(1\\);)>> endobj");
        var iv = new byte[16];
        for (var i = 0; i < 16; i++) iv[i] = (byte)(0xA0 + i);
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = objectKey;
        aes.IV = iv;
        aes.Mode = System.Security.Cryptography.CipherMode.CBC;
        aes.Padding = System.Security.Cryptography.PaddingMode.PKCS7;
        using var enc = aes.CreateEncryptor();
        var cipherBody = enc.TransformFinalBlock(plain, 0, plain.Length);
        var cipher = iv.Concat(cipherBody).ToArray();
        var pdf = new List<byte>();
        pdf.AddRange(Encoding.Latin1.GetBytes("%PDF-1.6\n1 0 obj <</Filter /Standard /V 4 /R 4 /Length 128 /CF << /StdCF << /CFM /AESV2 /Length 16 >> >> /O <"));
        pdf.AddRange(Encoding.Latin1.GetBytes(Convert.ToHexString(o)));
        pdf.AddRange(Encoding.Latin1.GetBytes("> /U <"));
        pdf.AddRange(Encoding.Latin1.GetBytes(Convert.ToHexString(userKey)));
        pdf.AddRange(Encoding.Latin1.GetBytes("> /P -64>> endobj\n"));
        pdf.AddRange(Encoding.Latin1.GetBytes("4 0 obj <</Length " + cipher.Length + ">>\nstream\n"));
        pdf.AddRange(cipher);
        pdf.AddRange(Encoding.Latin1.GetBytes("\nendstream\nendobj\n"));
        pdf.AddRange(Encoding.Latin1.GetBytes("trailer <</Encrypt 1 0 R /ID [<" + Convert.ToHexString(fileId) + "> <" +
            Convert.ToHexString(fileId) + ">]>>\n%%EOF"));
        var verdict = DocumentAnalyzer.Analyze("locked-aes.pdf", pdf.ToArray());
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("JavaScript"));
    }

    [Fact]
    public void Pdf_LzwEncodedStreamWithJavaScript_IsDecoded()
    {
        var inner = Encoding.Latin1.GetBytes(
            "2 0 obj <</Type /Catalog /OpenAction 3 0 R>> endobj 3 0 obj <</S /JavaScript /JS (app.alert\\(1\\);)>> endobj");
        var encoded = LzwEncode(inner);
        var pdf = new List<byte>();
        pdf.AddRange(Encoding.Latin1.GetBytes("%PDF-1.5\n1 0 obj <</Filter /LZWDecode /Length " + encoded.Length + ">>\nstream\n"));
        pdf.AddRange(encoded);
        pdf.AddRange(Encoding.Latin1.GetBytes("\nendstream\nendobj\n%%EOF"));
        var verdict = DocumentAnalyzer.Analyze("invoice.pdf", pdf.ToArray());
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("JavaScript"));
    }

    [Fact]
    public void Pdf_RunLengthEncodedStreamWithJavaScript_IsDecoded()
    {
        var inner = Encoding.Latin1.GetBytes(
            "2 0 obj <</Type /Catalog /OpenAction 3 0 R>> endobj 3 0 obj <</S /JavaScript /JS (app.alert\(1\);)>> endobj");
        var encoded = RunLengthEncode(inner);
        var pdf = new List<byte>();
        pdf.AddRange(Encoding.Latin1.GetBytes("%PDF-1.5\n1 0 obj <</Filter /RunLengthDecode /Length " + encoded.Length + ">>\nstream\n"));
        pdf.AddRange(encoded);
        pdf.AddRange(Encoding.Latin1.GetBytes("\nendstream\nendobj\n%%EOF"));
        var verdict = DocumentAnalyzer.Analyze("rl.pdf", pdf.ToArray());
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("JavaScript"));
    }

    /// <summary>RunLength encoder (PDF): runs of equal bytes become (257-n, byte), literals (n-1, bytes), 128 = EOD.</summary>
    private static byte[] RunLengthEncode(byte[] data)
    {
        var output = new List<byte>(data.Length + 8);
        var i = 0;
        while (i < data.Length)
        {
            var run = 1;
            while (i + run < data.Length && data[i + run] == data[i] && run < 127) run++;
            if (run >= 3)
            {
                output.Add((byte)(257 - run));
                output.Add(data[i]);
                i += run;
            }
            else
            {
                var start = i;
                var len = 0;
                while (i < data.Length && len < 128)
                {
                    var nextRun = 1;
                    while (i + nextRun < data.Length && data[i + nextRun] == data[i] && nextRun < 127) nextRun++;
                    if (nextRun >= 3) break;
                    i++; len++;
                }
                if (len == 0) { i = start + 1; len = 1; }
                output.Add((byte)(len - 1));
                for (var k = 0; k < len; k++) output.Add(data[start + k]);
            }
        }
        output.Add(128);
        return output.ToArray();
    }

    /// <summary>LZW encoder (PDF variant) for the test above: 9..12-bit codes, clear=256, EOD=257.</summary>
    private static byte[] LzwEncode(byte[] data)
    {
        var output = new List<byte>();
        var bitBuffer = 0;
        var bitCount = 0;
        void Emit(int code, int width)
        {
            for (var i = width - 1; i >= 0; i--)
            {
                bitBuffer = (bitBuffer << 1) | ((code >> i) & 1);
                if (++bitCount == 8)
                {
                    output.Add((byte)bitBuffer);
                    bitBuffer = 0;
                    bitCount = 0;
                }
            }
        }
        var table = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < 256; i++) table[((char)i).ToString()] = i;
        var nextCode = 258;
        var width = 9;
        var current = string.Empty;
        foreach (var b in data)
        {
            var candidate = current + (char)b;
            if (table.ContainsKey(candidate)) { current = candidate; continue; }
            Emit(table[current], width);
            // انکدر استاندارد PDF LZW (EarlyChange=1): هر بار که یک ورودی به
            // جدول اضافه می‌شود، اگر nextCode به 1<<width رسید عرض بعدی ۱۰
            // (و سپس ۱۱ و ۱۲) می‌شود.
            if (nextCode < 4096)
            {
                table[candidate] = nextCode++;
                if (nextCode >= (1 << width) && width < 12) width++;
            }
            current = ((char)b).ToString();
        }
        if (current.Length > 0) Emit(table[current], width);
        Emit(257, width);
        if (bitCount > 0) output.Add((byte)(bitBuffer << (8 - bitCount)));
        return output.ToArray();
    }

    private static string Ascii85Encode(byte[] data)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < data.Length; i += 4)
        {
            var chunk = new byte[4];
            var n = Math.Min(4, data.Length - i);
            Array.Copy(data, i, chunk, 0, n);
            uint value = 0;
            for (var k = 0; k < 4; k++) value = (value << 8) | chunk[k];
            if (value == 0 && n == 4) { sb.Append('z'); continue; }
            var digits = new char[5];
            for (var k = 4; k >= 0; k--) { digits[k] = (char)('!' + value % 85); value /= 85; }
            sb.Append(digits, 0, n + 1);
        }
        sb.Append("~>");
        return sb.ToString();
    }

    [Fact]
    public void Pdf_SubstringLookalikeTokens_DoNotTriggerFalsePositive()
    {
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.4\n1 0 obj <</Type /Catalog /Pages 2 0 R /Note (/AAB and /OpenActionX and /LaunchX)>> endobj\n" +
            "2 0 obj <</Type /Pages /Kids [] /Count 0>> endobj\n%%EOF");
        Assert.Null(DocumentAnalyzer.Analyze("notes.pdf", pdf));
    }

    [Fact]
    public void Pdf_RenamedExtension_StillAnalyzedByMagic()
    {
        var pdf = Encoding.Latin1.GetBytes(
            "%PDF-1.7\n/OpenAction <</S /Launch /F (cmd.exe)>>\n/JavaScript /JS eval\\(unescape\\('%41'\\)\\)");
        var verdict = DocumentAnalyzer.Analyze("attachment.dat", pdf);
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("Launch"));
    }

    [Fact]
    public void Rtf_WithInlineOleObject_IsMalicious()
    {
        var rtf = Encoding.Latin1.GetBytes(
            "{\\rtf1\\ansi{\\object\\objemb\\objupdate{\\*\\objclass Equation.3}{\\*\\objdata 0105000002000000d0cf11e0a1b11ae1" +
            new string('a', 2500) + "}}}");
        var verdict = DocumentAnalyzer.Analyze("resume.rtf", rtf);
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Equal("Exploit.RTF.EmbeddedObject", verdict.ThreatName);
        Assert.Contains(verdict.Findings, f => f.Contains("OLE"));
    }

    [Fact]
    public void Rtf_BenignDocument_ReturnsNull()
    {
        var rtf = Encoding.Latin1.GetBytes("{\\rtf1\\ansi\\deff0 Hello world, plain formatting.}");
        Assert.Null(DocumentAnalyzer.Analyze("letter.rtf", rtf));
    }

    [Fact]
    public void Rtf_WithDdeCommand_IsFlagged()
    {
        var rtf = Encoding.Latin1.GetBytes("{\\rtf1{\\field{\\*\\fldinst {\\ddeauto cmd.exe /c powershell -enc AAA}}}}");
        var verdict = DocumentAnalyzer.Analyze("invoice.rtf", rtf);
        Assert.NotNull(verdict);
        Assert.True(verdict!.IsMalicious);
        Assert.Contains(verdict.Findings, f => f.Contains("DDE"));
    }

    [Fact]
    public void Engine_ScansMaliciousPdfEndToEnd()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-pdf-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "dropper.pdf");
            File.WriteAllBytes(path, Encoding.Latin1.GetBytes(
                "%PDF-1.4\n/OpenAction <</S /Launch /F (cmd.exe)>>\n/JavaScript /JS app.alert\\(1\\)"));
            var engine = new ManticoreEngine(SignatureDatabaseForTests.Build());
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal("Exploit.PDF.ActiveContent", result.Threat!.ThreatName);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
