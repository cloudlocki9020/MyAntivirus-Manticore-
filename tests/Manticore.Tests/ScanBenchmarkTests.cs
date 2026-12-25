using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;
using Manticore.Core;
using Manticore.Core.Signatures;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بنچمارک «قبل/بعد» مسیر اسکن: همان کاری که موتور در یک اسکن واقعی انجام
/// می‌دهد (ساخت ایندکس، تولید بافر upper، تطبیق قواعد، اسکن بافر با موتور) و
/// مقایسهٔ مسیر بهینه‌شده با مسیر قدیمی (اسکن کل الگوهای nocase روی دادهٔ خام
/// با foldUpper: true و بدون ایندکس fold).
///
/// اعداد چاپ می‌شوند تا رگرسیون دیده شود؛ سقف‌ها سخاوتمندانه‌اند تا روی CI کند هم
/// پایدار بمانند و هدف اصلی «انفجار زمانی نکردن» است.
/// </summary>
public class ScanBenchmarkTests
{
    private readonly ITestOutputHelper _output;
    public ScanBenchmarkTests(ITestOutputHelper output) => _output = output;

    private static string DataFile(string name, [CallerFilePath] string origin = "")
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "data", name),
            Path.GetFullPath(Path.Combine(Path.GetDirectoryName(origin)!, "..", "..", "data", name)),
            Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "data", name)),
        };
        foreach (var candidate in candidates)
            if (File.Exists(candidate)) return candidate;
        return candidates[1];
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

    /// <summary>
    /// «قبل»: اسکن همهٔ لنگرهای nocase یک‌جا روی دادهٔ خام با foldUpper: true —
    /// همان کاری که مسیر قدیمی (بدون سبد fold) برای هر اسلات انجام می‌داد.
    /// </summary>
    private static long ScanAllNoCaseAnchorsOnRaw(SignatureDatabase db, byte[] data)
    {
        var index = new MultiPatternIndex();
        var slot = 0;
        foreach (var (rule, _) in db.Rules)
        {
            if (!rule.CanUseAnchorIndex) continue;
            foreach (var pattern in rule.Patterns)
            {
                if (!pattern.NoCase || pattern.Xor || pattern.Wide || pattern.Kind != YaraPatternKind.Text) continue;
                var anchor = pattern.Anchor!;
                index.Add(anchor.Length > 32 ? anchor.AsSpan(0, 32) : anchor, slot++);
            }
        }
        index.Build();
        var hits = 0;
        index.Scan(data, true, (_, _) => hits++);
        return hits;
    }

    [Fact]
    public void ScanPath_RealSignatureDatabase_BuildsAndScansInBoundedTime()
    {
        var path = DataFile("signatures.json");
        Assert.True(File.Exists(path), $"missing {path}");

        var swBuild = Stopwatch.StartNew();
        var db = SignatureDatabase.LoadFromFile(path);
        var loaded = db.Entries.Count;
        var indexed = db.IndexedRuleCount;
        var fold = db.RuleIndexBuckets.Fold;
        var nocase = db.RuleIndexBuckets.Nocase;
        var cs = db.RuleIndexBuckets.Cs;
        swBuild.Stop();
        _output.WriteLine($"load+build {loaded} entries ({indexed} indexed rules): {swBuild.ElapsedMilliseconds} ms");
        _output.WriteLine($"buckets cs={cs} fold={fold} nocase={nocase} nodes={db.IndexNodeCount}");
        Assert.True(loaded > 0);
        Assert.True(fold > 0, "no nocase rule landed in the fold bucket");

        // دادهٔ متنی ۲ مگابایتی با حروف بزرگ/کوچک درهم (بدون تطبیق زودهنگام).
        var size = 2 * 1024 * 1024;
        var data = new byte[size];
        for (var i = 0; i < size; i++) data[i] = (byte)(i % 2 == 0 ? 'a' : 'B');
        var upper = UpperAscii(data);

        var swMatch = Stopwatch.StartNew();
        var hit = db.MatchRules(data, upper);
        swMatch.Stop();
        _output.WriteLine($"MatchRules 2 MiB mixed-case text (fold index): {swMatch.ElapsedMilliseconds} ms -> {hit?.Source.Name ?? "null"}");

        var swOld = Stopwatch.StartNew();
        var oldHits = ScanAllNoCaseAnchorsOnRaw(db, data);
        swOld.Stop();
        _output.WriteLine($"old path: all nocase anchors on raw data, foldUpper:true: {swOld.ElapsedMilliseconds} ms ({oldHits} anchor hits)");

        Assert.True(swMatch.ElapsedMilliseconds < 10_000, $"MatchRules took {swMatch.ElapsedMilliseconds} ms");
        Assert.True(swOld.ElapsedMilliseconds < 10_000, $"old path took {swOld.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ScanPath_EngineOnRealDatabase_DetectsSeededRuleInBoundedTime()
    {
        var path = DataFile("signatures.json");
        var db = SignatureDatabase.LoadFromFile(path);
        // یک قاعدهٔ nocase با شناسهٔ یکتا به پایگاه اضافه می‌شود تا مسیر کامل
        // Detect (هش → قاعده → الگو → هیوریستیک) با تطبیق واقعی اندازه‌گیری شود.
        db.Entries.Add(new SignatureEntry
        {
            Name = "Bench.Needle",
            Rule = "rule Bench_Needle { strings: $a = \"bench_needle_marker_12345\" nocase ascii condition: all of them }"
        });
        var engine = new ManticoreEngine(db);
        var payload = Encoding.ASCII.GetBytes("Bench_Needle_Marker_12345");
        var data = new byte[1024 * 1024];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)(i % 2 == 0 ? 'x' : 'Y');
        payload.CopyTo(data.AsSpan(data.Length - payload.Length - 16));

        var sw = Stopwatch.StartNew();
        var result = engine.ScanBuffer(data, "bench.bin");
        sw.Stop();
        _output.WriteLine($"ManticoreEngine.ScanBuffer 1 MiB: {sw.ElapsedMilliseconds} ms -> threat={result.Threat?.ThreatName ?? "null"}");
        Assert.True(result.IsThreat);
        Assert.Equal("Bench.Needle", result.Threat!.ThreatName);
        Assert.True(sw.ElapsedMilliseconds < 10_000, $"ScanBuffer took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void ScanPath_SyntheticNoCaseCorpus_OldVsNewPathTiming()
    {
        // پایگاه مصنوعی ۵۰۰ قاعدهٔ nocase: «قبل» (اسکن کل لنگرها با foldUpper)
        // در برابر «بعد» (ایندکس fold روی بافر upper).
        var db = new SignatureDatabase { Version = "bench" };
        for (var i = 0; i < 500; i++)
            db.Entries.Add(new SignatureEntry
            {
                Name = $"B{i:D4}",
                Rule = $"rule B{i:D4} {{ strings: $a = \"corpus_token_{i:D4}_value\" nocase condition: all of them }}"
            });
        db.Entries.Add(new SignatureEntry
        {
            Name = "B_TARGET",
            Rule = "rule B_TARGET { strings: $a = \"target_corpus_marker_42\" nocase condition: all of them }"
        });
        var swBuild = Stopwatch.StartNew();
        db.RebuildIndex();
        swBuild.Stop();
        _output.WriteLine($"build 501 nocase rules: {swBuild.ElapsedMilliseconds} ms, fold={db.RuleIndexBuckets.Fold}");

        var size = 2 * 1024 * 1024;
        var data = new byte[size];
        for (var i = 0; i < size; i++) data[i] = (byte)(i % 3 == 0 ? 'q' : 'Z');
        var payload = Encoding.ASCII.GetBytes("Target_Corpus_Marker_42");
        payload.CopyTo(data.AsSpan(size - payload.Length - 16));
        var upper = UpperAscii(data);

        var swNew = Stopwatch.StartNew();
        var hit = db.MatchRules(data, upper);
        swNew.Stop();
        var swOld = Stopwatch.StartNew();
        var oldHits = ScanAllNoCaseAnchorsOnRaw(db, data);
        swOld.Stop();
        _output.WriteLine($"new path (fold index on upper): {swNew.ElapsedMilliseconds} ms -> {hit?.Source.Name ?? "null"}");
        _output.WriteLine($"old path (all anchors on raw, foldUpper:true): {swOld.ElapsedMilliseconds} ms ({oldHits} anchor hits)");
        _output.WriteLine($"speedup (old/new): {(double)swOld.ElapsedMilliseconds / Math.Max(1, swNew.ElapsedMilliseconds):0.00}x");

        Assert.NotNull(hit);
        Assert.Equal("B_TARGET", hit!.Value.Source.Name);
        Assert.True(swNew.ElapsedMilliseconds < 10_000, $"new path took {swNew.ElapsedMilliseconds} ms");
        Assert.True(swOld.ElapsedMilliseconds < 10_000, $"old path took {swOld.ElapsedMilliseconds} ms");
    }
}
