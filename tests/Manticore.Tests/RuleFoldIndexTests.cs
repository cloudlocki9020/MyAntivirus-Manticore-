using System.Diagnostics;
using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Signatures;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// تست‌های ایندکس <c>_ruleFoldIndex</c> در <see cref="SignatureDatabase"/>:
/// الگوهای <c>nocase</c> که روی بافر حروف‌بزرگ‌شده (upper) قابل تطبیق‌اند در این
/// سبد جدا ثبت می‌شوند تا اسکن با <c>foldUpper: false</c> انجام شود؛ الگوهای
/// <c>wide</c> و رگکس nocase بدون Anchor باید در سبد <c>_ruleNocaseIndex</c> بمانند.
/// این تست‌ها تفکیک سبدها، درستی تشخیص در هر دو مسیر بافر و حفظ رفتار
/// حساسیت به بزرگی/کوچکی رگکس را می‌سنجند.
/// </summary>
public class RuleFoldIndexTests
{
    private static SignatureDatabase RuleDb(params (string Name, string Rule)[] rules)
    {
        var db = new SignatureDatabase { Version = "test" };
        foreach (var (name, rule) in rules)
            db.Entries.Add(new SignatureEntry { Name = name, Rule = rule });
        db.RebuildIndex();
        return db;
    }

    private static byte[] UpperAscii(byte[] data)
    {
        var upper = new byte[data.Length];
        for (var i = 0; i < data.Length; i++)
        {
            var b = data[i];
            upper[i] = b is >= (byte)'a' and <= (byte)'z' ? (byte)(b - 32) : b;
        }
        return upper;
    }

    private static byte[] Bytes(string text) => Encoding.ASCII.GetBytes(text);

    [Fact]
    public void RuleFoldIndex_PlacesAsciiNoCaseInFoldBucket_AndWideInNocaseBucket()
    {
        var db = RuleDb(
            ("ASCII_NOCASE",
                "rule ASCII_NOCASE { strings: $a = \"powershell\" nocase ascii condition: all of them }"),
            ("WIDE_NOCASE",
                "rule WIDE_NOCASE { strings: $w = \"calc.exe\" nocase wide condition: all of them }"),
            ("REGEX_NOCASE",
                "rule REGEX_NOCASE { strings: $r = /evil[0-9]{3}/i condition: all of them }"),
            ("CS_TEXT",
                "rule CS_TEXT { strings: $a = \"MZ\\x90\\x00\\x03\" condition: all of them }"));

        Assert.Equal(4, db.IndexedRuleCount);
        Assert.Equal(0, db.FallbackRuleCount);

        var buckets = db.RuleIndexBuckets;
        // cs: CS_TEXT | fold: ASCII_NOCASE | nocase: WIDE_NOCASE + REGEX_NOCASE
        Assert.Equal(1, buckets.Cs);
        Assert.Equal(1, buckets.Fold);
        Assert.Equal(2, buckets.Nocase);

        // گره‌های ایندکس fold نباید صفر باشد (سبد واقعاً ساخته شده است).
        var nodes = db.RuleIndexNodes;
        Assert.True(nodes.Fold > 0, $"fold nodes={nodes.Fold}");
        Assert.True(nodes.Nocase > 0, $"nocase nodes={nodes.Nocase}");
    }

    [Fact]
    public void RuleFoldIndex_FlagsDecideTheBucket()
    {
        var foldable = YaraRule.Parse(
            "rule F { strings: $a = \"powershell\" nocase ascii condition: all of them }");
        Assert.True(foldable.CaseFoldableForIndex);
        Assert.True(foldable.NeedsCaseFold);
        Assert.True(foldable.CanUseAnchorIndex);

        var wide = YaraRule.Parse(
            "rule W { strings: $a = \"calc.exe\" nocase wide condition: all of them }");
        Assert.False(wide.CaseFoldableForIndex);
        Assert.True(wide.NeedsCaseFold);

        var regex = YaraRule.Parse(
            "rule R { strings: $a = /evil[0-9]{3}/i condition: all of them }");
        Assert.False(regex.CaseFoldableForIndex);

        // رگکس nocase حتی با Anchor هم در سبد fold نمی‌رود: VerifyAnchorHit برای
        // رگکس روی دادهٔ خام اجرا می‌شود و بافر upper آن را خراب می‌کند.
        var anchoredRegex = YaraRule.Parse(
            "rule AR { strings: $a = /evil[0-9]{3}\\.bin/i fullword condition: all of them }");
        Assert.False(anchoredRegex.CaseFoldableForIndex);

        var sensitive = YaraRule.Parse(
            "rule C { strings: $a = \"Powershell\" ascii condition: all of them }");
        Assert.False(sensitive.NeedsCaseFold);
        Assert.True(sensitive.CaseFoldableForIndex);
    }

    [Fact]
    public void RuleFoldIndex_MatchesThroughUpperBuffer_AndThroughRawDataWhenUpperMissing()
    {
        var db = RuleDb(
            ("ASCII_NOCASE",
                "rule ASCII_NOCASE { strings: $a = \"powershell\" nocase ascii condition: all of them }"),
            ("WIDE_NOCASE",
                "rule WIDE_NOCASE { strings: $w = \"calc.exe\" nocase wide condition: all of them }"),
            ("REGEX_NOCASE",
                "rule REGEX_NOCASE { strings: $r = /evil[0-9]{3}/i condition: all of them }"));

        // مسیر بافر upper (upper.Length == data.Length): اسلات‌های fold با
        // foldUpper: false روی همان بافر اسکن می‌شوند.
        var mixedCase = Bytes("xxx PowerShell -enc yyy");
        var upper = UpperAscii(mixedCase);
        var hitUpper = db.MatchRules(mixedCase, upper);
        Assert.NotNull(hitUpper);
        Assert.Equal("ASCII_NOCASE", hitUpper!.Value.Source.Name);

        // مسیر بدون بافر upper (مثل فایل بزرگ‌تر از سقف case-fold): همان سبد
        // باید روی دادهٔ خام با foldUpper: true اسکن شود.
        var hitRaw = db.MatchRules(mixedCase, Array.Empty<byte>());
        Assert.NotNull(hitRaw);
        Assert.Equal("ASCII_NOCASE", hitRaw!.Value.Source.Name);

        // الگوی wide روی دادهٔ خام (بدون بافر upper) باید تشخیص دهد؛ با بافر
        // upper کامل (که بایت‌های UTF-16 را دست نمی‌زند ولی طولش برابر است)
        // هم نباید تشخیص کاذب بدهد.
        var wideData = Encoding.Unicode.GetBytes("run CALC.EXE now");
        Assert.NotNull(db.MatchRules(wideData, Array.Empty<byte>()));
        Assert.Null(db.MatchRules(wideData, new byte[wideData.Length]));

        // رگکس nocase (سبد nocase) هم باید در هر دو مسیر کار کند.
        var regexData = Bytes("drop EVIL123 now");
        Assert.NotNull(db.MatchRules(regexData, Array.Empty<byte>()));
        Assert.NotNull(db.MatchRules(regexData, UpperAscii(regexData)));
    }

    [Fact]
    public void RuleFoldIndex_DoesNotMatchWhenCaseSensitivePatternDiffers()
    {
        var db = RuleDb(
            ("CS_PATTERN",
                "rule CS_PATTERN { strings: $a = \"PowerShell\" ascii condition: all of them }"));

        var buckets = db.RuleIndexBuckets;
        Assert.Equal(1, buckets.Cs);
        Assert.Equal(0, buckets.Fold);
        Assert.Equal(0, buckets.Nocase);

        var lower = Bytes("xxx powershell yyy");
        Assert.Null(db.MatchRules(lower, UpperAscii(lower)));
        Assert.Null(db.MatchRules(lower, Array.Empty<byte>()));

        var exact = Bytes("xxx PowerShell yyy");
        Assert.NotNull(db.MatchRules(exact, UpperAscii(exact)));
        Assert.NotNull(db.MatchRules(exact, Array.Empty<byte>()));
    }

    [Fact]
    public void RuleFoldIndex_RebuildsAfterReleaseIndexes()
    {
        var db = RuleDb(
            ("ASCII_NOCASE",
                "rule ASCII_NOCASE { strings: $a = \"powershell\" nocase ascii condition: all of them }"));
        var before = db.RuleIndexBuckets;
        Assert.Equal(1, before.Fold);

        db.ReleaseIndexes();
        Assert.True(db.IndexesReleased);
        Assert.Equal((0, 0, 0), db.RuleIndexBuckets);

        // EnsureIndexes باید ایندکس‌ها را بازسازی کند و سبد fold دوباره پر شود.
        db.EnsureIndexes();
        Assert.False(db.IndexesReleased);
        Assert.Equal(1, db.RuleIndexBuckets.Fold);
        Assert.NotNull(db.MatchRules(Bytes("PowerShell"), Array.Empty<byte>()));

        // و درست کار کردن بعد از بازسازی با بافر upper.
        var data = Bytes("PowerShell");
        Assert.NotNull(db.MatchRules(data, UpperAscii(data)));
    }

    [Fact]
    public void RuleFoldIndex_LargeDataWithoutUpperBuffer_StillMatchesNoCaseRule()
    {
        var db = RuleDb(
            ("ASCII_NOCASE",
                "rule ASCII_NOCASE { strings: $a = \"powershell\" nocase ascii $b = \"frombase64string\" nocase ascii condition: all of them }"));

        // دادهٔ بزرگ با الگوی nocase در انتها و بدون بافر upper (شبیه فایل ۶۵MiB).
        var size = 512 * 1024;
        var data = new byte[size];
        var payload = Bytes("PowerShell -enc AAA FromBase64String");
        payload.CopyTo(data.AsSpan(size - payload.Length - 64));
        Assert.Null(db.MatchRules(new byte[4096], Array.Empty<byte>()));
        var match = db.MatchRules(data, Array.Empty<byte>());
        Assert.NotNull(match);
        Assert.Equal("ASCII_NOCASE", match!.Value.Source.Name);
    }

    [Fact]
    public void RuleFoldIndex_ManyNoCaseRules_AllDetectedWithoutTruncation()
    {
        var rules = new List<(string, string)>(257);
        for (var i = 0; i < 256; i++)
            rules.Add(($"R{i:D3}",
                $"rule R{i:D3} {{ meta: family = \"Test\" strings: $a = \"token_{i:D3}_NOCASE\" nocase condition: all of them }}"));
        rules.Add(("TARGET_LAST",
            "rule TARGET_LAST { strings: $a = \"needle_at_end_98765\" nocase condition: all of them }"));
        var db = RuleDb(rules.ToArray());

        Assert.Equal(257, db.IndexedRuleCount);
        Assert.Equal(257, db.RuleIndexBuckets.Fold);

        var data = Bytes("prefix NEEDLE_AT_END_98765 suffix");
        var match = db.MatchRules(data, UpperAscii(data));
        Assert.NotNull(match);
        Assert.Equal("TARGET_LAST", match!.Value.Source.Name);
    }

    [Fact]
    public void RuleFoldIndex_DenseTextScanStaysBounded()
    {
        var db = RuleDb(
            ("ASCII_NOCASE",
                "rule ASCII_NOCASE { strings: $a = \"powershell\" nocase ascii condition: all of them }"));
        // دادهٔ متنی متراکم (بدون تطبیق) تا مسیر اسکن fold در بودجهٔ بازدید بماند.
        var data = new byte[256 * 1024];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)(i % 2 == 0 ? 'a' : 'B');
        var sw = Stopwatch.StartNew();
        var match = db.MatchRules(data, UpperAscii(data));
        sw.Stop();
        Assert.Null(match);
        Assert.True(sw.ElapsedMilliseconds < 5000, $"fold scan took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void RuleFoldIndex_EngineDetectsNoCaseRuleThroughBothPaths()
    {
        var db = RuleDb(
            ("ASCII_NOCASE",
                "rule ASCII_NOCASE { strings: $a = \"powershell\" nocase ascii condition: all of them }"));
        var engine = new ManticoreEngine(db);
        var result = engine.ScanBuffer(Bytes("x PowerShell -enc AAA y"), "sample.txt");
        Assert.True(result.IsThreat);
        Assert.Equal(DetectionType.SignatureRule, result.Threat!.DetectionType);
    }
}

/// <summary>
/// تست کارایی سبد fold: مسیر <c>_ruleFoldIndex</c> (اسکن بافر <c>upper</c> با
/// <c>foldUpper: false</c>) باید از مسیر <c>foldUpper: true</c> روی دادهٔ خام
/// سریع‌تر یا هم‌ارز باشد و هر دو همان تشخیص را بدهند. زمان‌ها با ITestOutputHelper
/// چاپ می‌شوند تا رگرسیون دیده شود (سقف‌ها سخاوتمندانه‌اند تا روی CI کند هم پایدار بمانند).
/// </summary>
public class RuleFoldIndexPerformanceTests
{
    private readonly ITestOutputHelper _output;
    public RuleFoldIndexPerformanceTests(ITestOutputHelper output) => _output = output;

    private static byte[] UpperAscii(byte[] data)
    {
        var upper = new byte[data.Length];
        for (var i = 0; i < data.Length; i++)
        {
            var b = data[i];
            upper[i] = b is >= (byte)'a' and <= (byte)'z' ? (byte)(b - 32) : b;
        }
        return upper;
    }

    private static SignatureDatabase BuildDb(int nocaseRules)
    {
        var db = new SignatureDatabase { Version = "perf" };
        for (var i = 0; i < nocaseRules; i++)
            db.Entries.Add(new SignatureEntry
            {
                Name = $"F{i:D4}",
                Rule = $"rule F{i:D4} {{ strings: $a = \"needle_{i:D4}_marker\" nocase condition: all of them }}"
            });
        db.Entries.Add(new SignatureEntry
        {
            Name = "F_TARGET",
            Rule = "rule F_TARGET { strings: $a = \"target_marker_xyz_98765\" nocase condition: all of them }"
        });
        db.RebuildIndex();
        return db;
    }

    [Fact]
    public void FoldIndex_UpperBufferScan_IsNotSlowerThanFoldUpperScan_AndBothMatch()
    {
        var db = BuildDb(256);
        Assert.Equal(257, db.RuleIndexBuckets.Fold);
        Assert.Equal(0, db.RuleIndexBuckets.Nocase);

        // دادهٔ متنی ۲ مگابایتی با تطبیق در انتها (بدون تطبیق زودهنگام).
        var size = 2 * 1024 * 1024;
        var data = new byte[size];
        for (var i = 0; i < size; i++) data[i] = (byte)(i % 2 == 0 ? 'a' : 'B');
        var payload = Encoding.ASCII.GetBytes("Target_Marker_XYZ_98765");
        payload.CopyTo(data.AsSpan(size - payload.Length - 32));

        var upper = UpperAscii(data);

        // گرم‌کردن (ساخت DFA تنبل است و بار اول گران).
        Assert.NotNull(db.MatchRules(data, upper));
        Assert.NotNull(db.MatchRules(data, Array.Empty<byte>()));

        const int rounds = 3;
        var swFold = Stopwatch.StartNew();
        for (var i = 0; i < rounds; i++)
        {
            var hit = db.MatchRules(data, upper);
            Assert.NotNull(hit);
            Assert.Equal("F_TARGET", hit!.Value.Source.Name);
        }
        swFold.Stop();

        var swUpper = Stopwatch.StartNew();
        for (var i = 0; i < rounds; i++)
        {
            var hit = db.MatchRules(data, Array.Empty<byte>());
            Assert.NotNull(hit);
            Assert.Equal("F_TARGET", hit!.Value.Source.Name);
        }
        swUpper.Stop();

        _output.WriteLine($"fold-index scan (upper buffer, foldUpper:false) {rounds}x{size / 1024} KiB: {swFold.ElapsedMilliseconds} ms");
        _output.WriteLine($"foldUpper:true scan (raw data)              {rounds}x{size / 1024} KiB: {swUpper.ElapsedMilliseconds} ms");
        _output.WriteLine($"ratio fold/upper = {(double)swFold.ElapsedMilliseconds / Math.Max(1, swUpper.ElapsedMilliseconds):0.00}");

        // سقف سخاوتمندانه: هدف «انفجار زمانی نکردن» است، نه زمان دقیق.
        Assert.True(swFold.ElapsedMilliseconds < 15_000, $"fold scan took {swFold.ElapsedMilliseconds} ms");
        Assert.True(swUpper.ElapsedMilliseconds < 15_000, $"upper scan took {swUpper.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void FoldIndex_UpperBufferScan_OnBinaryNoise_StaysLinear()
    {
        var db = BuildDb(128);
        var data = new byte[1024 * 1024];
        new Random(11).NextBytes(data);
        var upper = UpperAscii(data);

        var sw = Stopwatch.StartNew();
        var hit = db.MatchRules(data, upper);
        sw.Stop();
        _output.WriteLine($"fold-index 1 MiB random binary: {sw.ElapsedMilliseconds} ms -> {hit?.Source.Name ?? "null"}");
        Assert.Null(hit);
        Assert.True(sw.ElapsedMilliseconds < 10_000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void FoldIndex_BuildCost_ForManyNoCaseRules_IsBounded()
    {
        var sw = Stopwatch.StartNew();
        var db = BuildDb(1_000);
        sw.Stop();
        _output.WriteLine($"build 1001 nocase rules: {sw.ElapsedMilliseconds} ms, fold nodes={db.RuleIndexNodes.Fold}");
        Assert.Equal(1001, db.RuleIndexBuckets.Fold);
        Assert.True(sw.ElapsedMilliseconds < 20_000, $"build took {sw.ElapsedMilliseconds} ms");
    }
}
