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
