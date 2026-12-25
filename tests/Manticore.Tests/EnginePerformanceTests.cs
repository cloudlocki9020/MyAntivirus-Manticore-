using System.Diagnostics;
using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Signatures;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های مسیر داغ موتور اسکن (حذف MD5 بی‌مصرف، بودجهٔ بازدید ایندکس
/// چندالگویی، جدول انتقال DFA، مسیر سریع برای PE باینری). این تست‌ها هم درستی
/// رفتار را می‌سنجند و هم زمان اجرا را چاپ می‌کنند تا رگرسیون عملکرد دیده شود.
/// </summary>
public class EnginePerformanceTests
{
    private readonly ITestOutputHelper _output;
    public EnginePerformanceTests(ITestOutputHelper output) => _output = output;

    private static byte[] RandomBytes(int seed, int length)
    {
        var data = new byte[length];
        var state = (uint)seed;
        for (var i = 0; i < length; i++)
        {
            state = state * 1664525 + 1013904223;
            data[i] = (byte)(state >> 24);
        }
        return data;
    }

    [Fact]
    public void ScanBuffer_TextPayload_MatchesRuleAndPattern()
    {
        var db = new SignatureDatabase { Version = "perf" };
        db.Entries.Add(new SignatureEntry
        {
            Name = "Test.Pattern.Marker",
            Pattern = "SOME_UNIQUE_PATTERN_XYZ",
            Severity = "High"
        });
        var engine = new ManticoreEngine(db);
        var text = Encoding.ASCII.GetBytes(new string('x', 4096) + "SOME_UNIQUE_PATTERN_XYZ" + new string('y', 4096));
        var result = engine.ScanBuffer(text, "marker.txt");
        Assert.True(result.IsThreat);
        Assert.Equal("Test.Pattern.Marker", result.Threat!.ThreatName);
    }

    [Fact]
    public void PlainPatterns_ShortAnchorsOnText_AreBoundedButStillMatch()
    {
        // «a», «aa», «aaa» … ایندکس چندالگویی را وادار می‌کند در هر بایت چند نامزد
        // بدهد؛ بودجهٔ بازدید باید اسکن را خطی نگه دارد و الگوی طولانی را هم پیدا کند.
        var db = new SignatureDatabase { Version = "perf" };
        // الگوهای کوتاهِ پرتکرار روی متن پُر از «a» هر بایت چند نامزد می‌سازند؛
        // باید بدون انفجار زمانی و بدون جا انداختن الگوی طولانی کار کند.
        for (var i = 2; i <= 24; i++)
            db.Entries.Add(new SignatureEntry { Name = $"P{i}", Pattern = new string('a', i), Severity = "Low" });
        db.Entries.Add(new SignatureEntry { Name = "P_LONG", Pattern = "aaabbbccc", Severity = "High" });
        db.RebuildIndex();
        var data = Encoding.ASCII.GetBytes(new string('a', 256 * 1024) + "aaabbbccc");
        var sw = Stopwatch.StartNew();
        var hit = db.MatchPlainPatterns(data);
        sw.Stop();
        var direct = sw.ElapsedMilliseconds;
        // یک اسکن کامل موتور هم روی همان داده: چون «P2» در همان بایت‌های اول
        // تطبیق می‌دهد، اسکن کوتاه می‌شود و زمانش معیار «اسکن سریع» است.
        var engine = new ManticoreEngine(db);
        sw.Restart();
        var result = engine.ScanBuffer(data, "dense.txt");
        sw.Stop();
        _output.WriteLine($"patterns={db.Patterns.Count} indexed={db.IndexedPatternCount} nodes={db.IndexNodeCount}");
        _output.WriteLine($"MatchPlainPatterns 256 KiB dense text: {direct} ms -> {hit?.Name}");
        _output.WriteLine($"ScanBuffer dense text: {sw.ElapsedMilliseconds} ms -> {result.Threat?.ThreatName}");
        Assert.NotNull(hit);
        Assert.True(result.IsThreat);
        // سقف سخاوتمندانه: هدف این تست «انفجار زمانی نکردن» است، نه زمان دقیق.
        Assert.True(sw.ElapsedMilliseconds < 20_000, $"engine took {sw.ElapsedMilliseconds} ms");
        Assert.True(direct < 20_000, $"direct took {direct} ms");
    }

    [Fact]
    public void Rules_ShortAnchorsOnText_AreBoundedButStillMatch()
    {
        var db = new SignatureDatabase { Version = "perf" };
        for (var i = 1; i <= 24; i++)
            db.Entries.Add(new SignatureEntry
            {
                Name = $"R{i}",
                Rule = $"rule R{i} {{ strings: $a = \"{new string('a', i)}\" condition: all of them }}",
                Severity = "Low"
            });
        db.Entries.Add(new SignatureEntry
        {
            Name = "R_LONG",
            Rule = "rule R_LONG { strings: $a = \"aaabbbccc\" $b = \"zzz\" condition: all of them }",
            Severity = "High"
        });
        db.RebuildIndex();
        var data = Encoding.ASCII.GetBytes(new string('a', 256 * 1024) + "aaabbbccczzz");
        var sw = Stopwatch.StartNew();
        var hit = db.MatchRules(data, Array.Empty<byte>());
        sw.Stop();
        _output.WriteLine($"MatchRules 256 KiB dense text: {sw.ElapsedMilliseconds} ms -> {hit?.Source.Name}");
        Assert.NotNull(hit);
        Assert.Equal("R_LONG", hit!.Value.Source.Name);
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ScanBuffer_LargeBinaryWithoutMd5Entries_IsFast()
    {
        // پایگاه بدون مدخل MD5: مسیر اسکن نباید MD5 کل فایل را حساب کند و نباید
        // برای باینری ۸ مگابایتی متن استخراج کند.
        var db = new SignatureDatabase { Version = "perf" };
        db.Entries.Add(new SignatureEntry { Name = "H", Sha256 = new string('0', 64), Severity = "High" });
        db.RebuildIndex();
        var engine = new ManticoreEngine(db);
        var data = RandomBytes(7, 8 * 1024 * 1024);
        var sw = Stopwatch.StartNew();
        var result = engine.ScanBuffer(data, "big.bin");
        sw.Stop();
        _output.WriteLine($"ScanBuffer 8 MiB binary: {sw.ElapsedMilliseconds} ms, status={result.Status}, threat={result.Threat?.ThreatName ?? "none"}");
        Assert.True(sw.ElapsedMilliseconds < 8000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ScanBuffer_RepeatedBinary_IsConsistentlyFast()
    {
        var db = new SignatureDatabase { Version = "perf" };
        db.Entries.Add(new SignatureEntry
        {
            Name = "Rule.Unique",
            Rule = "rule Rule.Unique { strings: $a = \"UNIQUE_BINARY_MARKER_42\" condition: all of them }",
            Severity = "High"
        });
        db.RebuildIndex();
        var engine = new ManticoreEngine(db);
        var data = RandomBytes(11, 4 * 1024 * 1024);
        // پنج بار پشت سر هم: مسیر داغ نباید کندتر شود (کش/ایندکس).
        var times = new List<long>();
        for (var i = 0; i < 5; i++)
        {
            var sw = Stopwatch.StartNew();
            var r = engine.ScanBuffer(data, "big.bin");
            sw.Stop();
            times.Add(sw.ElapsedMilliseconds);
            Assert.False(r.IsThreat);
        }
        _output.WriteLine($"5x 4 MiB binary: {string.Join(", ", times)} ms");
        Assert.True(times.Max() < 8000, $"slowest {times.Max()} ms");
    }

    [Fact]
    public async Task ScanAsync_DirectoryWithRules_UsesDfaAfterFirstScan()
    {
        // رگرسیون: پس از ساخته‌شدن DFA، جدول اسپارس آزاد می‌شود؛ اسکن بعدی نباید
        // NullReferenceException بدهد (در تست زنده روی پوشهٔ src رخ داد).
        var db = new SignatureDatabase { Version = "perf" };
        db.Entries.Add(new SignatureEntry
        {
            Name = "Test.Rule.Marker",
            Rule = "rule R_MARKER { strings: $a = \"RULE_MARKER_ABC\" condition: $a }",
            Severity = "High"
        });
        db.RebuildIndex();
        var engine = new ManticoreEngine(db);
        var dir = Path.Combine(Path.GetTempPath(), "manticore-perf-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            for (var i = 0; i < 4; i++)
                File.WriteAllText(Path.Combine(dir, $"f{i}.txt"), "noise " + new string('z', 2048));
            File.WriteAllText(Path.Combine(dir, "hit.txt"), "prefix RULE_MARKER_ABC suffix");
            var first = await engine.ScanAsync(dir);
            var second = await engine.ScanAsync(dir);
            _output.WriteLine($"first={first.FilesScanned}/{first.ThreatsFound} second={second.FilesScanned}/{second.ThreatsFound}");
            Assert.Equal(5, first.FilesScanned);
            Assert.Equal(1, first.ThreatsFound);
            Assert.Equal(5, second.FilesScanned);
            Assert.Equal(1, second.ThreatsFound);
            Assert.Empty(first.Errors);
            Assert.Empty(second.Errors);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void DocumentAnalyzer_LargePdf_IsFastAndStillDetects()
    {
        // PDF چند مگابایتی با چند استریم Flate: مسیر PdfSearchableText/TryInflateStream
        // نباید انفجار حافظه/زمان بدهد و باید همان تشخیص فعال‌بودن را بدهد.
        var payload = Encoding.ASCII.GetBytes(new string('A', 200_000));
        byte[] deflated;
        using (var ms = new MemoryStream())
        {
            using (var z = new System.IO.Compression.ZLibStream(ms, System.IO.Compression.CompressionLevel.Fastest, true))
                z.Write(payload, 0, payload.Length);
            deflated = ms.ToArray();
        }
        var pdf = new MemoryStream();
        void W(string s) => pdf.Write(Encoding.Latin1.GetBytes(s));
        W("%PDF-1.7\n");
        for (var i = 0; i < 24; i++)
        {
            W($"{i} 0 obj\n<< /Length {deflated.Length} /Filter /FlateDecode >>\nstream\n");
            pdf.Write(deflated, 0, deflated.Length);
            W("\nendstream\nendobj\n");
        }
        W("9 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n");
        W("trailer\n%%EOF\n");
        var bytes = pdf.ToArray();
        var sw = Stopwatch.StartNew();
        var verdict = Manticore.Core.Detection.DocumentAnalyzer.Analyze("invoice.pdf", bytes);
        sw.Stop();
        _output.WriteLine($"DocumentAnalyzer {bytes.Length / 1024} KiB PDF: {sw.ElapsedMilliseconds} ms -> {verdict?.ThreatName}");
        Assert.NotNull(verdict);
        Assert.Equal("Exploit.PDF.ActiveContent", verdict!.ThreatName);
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void YaraLite_NoCaseTextOnLargeBuffer_IsFastAndStillMatches()
    {
        // الگوی متنی noCase روی بافر ۲ مگابایتی: مسیر IndexOfFolded/VerifyAnchorHit
        // باید خطی بماند و همان تطبیق را بدهد.
        var rule = YaraRule.Parse("rule R_NOCASE { strings: $a = \"marker_xyz_123\" nocase condition: $a }");
        Assert.NotNull(rule);
        var data = Encoding.ASCII.GetBytes(new string('Q', 2 * 1024 * 1024) + "MARKER_XYZ_123" + new string('q', 1024));
        var sw = Stopwatch.StartNew();
        var hit = rule!.Matches(data, out var identifier);
        sw.Stop();
        _output.WriteLine($"YaraLite 2 MiB nocase: {sw.ElapsedMilliseconds} ms -> {hit} ({identifier})");
        Assert.True(hit);
        Assert.Equal("$a", identifier);
        Assert.True(sw.ElapsedMilliseconds < 3000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ThreatIntelIndex_NoShortHashes_SkipsMd5AndSha1Work()
    {
        // فید فقط sha256 دارد: Match باید بدون محاسبهٔ MD5/SHA-1 (دو عبور کامل)
        // همان تشخیص را بدهد و برای هش ناشناخته null برگرداند.
        var json = """
        { "Network": [ { "Value": "0000000000000000000000000000000000000000000000000000000000000000",
                          "Kind": "sha256", "Threat": "malware", "Family": "F", "Source": "feed" } ] }
        """;
        var idx = Manticore.Core.Detection.ThreatIntelIndex.FromJson(json);
        Assert.Equal(1, idx.HashCount);
        var data = RandomBytes(7, 512 * 1024);
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 4; i++)
        {
            var hit = idx.Match(data, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            Assert.Null(hit);
        }
        sw.Stop();
        _output.WriteLine($"ThreatIntelIndex 4x512 KiB no-md5/sha1: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 8000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ThreatIntelIndex_DomainInText_StillMatches()
    {
        var json = """
        { "Network": [ { "Value": "evil.example", "Kind": "domain", "Threat": "c2", "Family": "C2", "Source": "feed" } ] }
        """;
        var idx = Manticore.Core.Detection.ThreatIntelIndex.FromJson(json);
        // «evil.example» خودش در فید است؛ regex دامنه «sub.evil.example» را
        // برمی‌گرداند، پس متن دقیقاً دامنهٔ فید را دارد (مثل تست موجود پروژه).
        var text = Encoding.ASCII.GetBytes(new string('x', 4096) + " connect to evil.example now " + new string('y', 4096));
        var hit = idx.Match(text, "");
        Assert.NotNull(hit);
        Assert.Equal("evil.example", hit!.Value);
    }
}
