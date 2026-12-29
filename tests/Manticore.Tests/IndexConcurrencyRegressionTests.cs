using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// رگرسیون باگ واقعی لاگ: <c>IndexOutOfRangeException</c> در <c>MatchRules</c> وقتی
/// چند اسکن هم‌زمان با بازسازی/جایگزینی ایندکس اجرا می‌شوند (۱۱۰ بار در لاگ واقعی
/// کاربر). این تست‌ها باید بدون هیچ استثنایی تمام شوند.
/// </summary>
public class IndexConcurrencyRegressionTests
{
    private static SignatureDatabase BuildDb(int rules)
    {
        var db = new SignatureDatabase { Version = "race" };
        for (var i = 0; i < rules; i++)
            db.Entries.Add(new SignatureEntry
            {
                Name = $"R{i:D4}",
                Rule = $"rule R{i:D4} {{ strings: $a = \"token_{i:D4}_marker\" nocase condition: all of them }}"
            });
        db.Entries.Add(new SignatureEntry
        {
            Name = "TARGET",
            Rule = "rule TARGET { strings: $a = \"needle_target_9876\" nocase condition: all of them }"
        });
        db.RebuildIndex();
        return db;
    }

    [Fact]
    public async Task MatchRules_ConcurrentWithRebuild_DoesNotThrow()
    {
        var db = BuildDb(200);
        var data = new byte[64 * 1024];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)(i % 3 == 0 ? 'a' : 'B');
        var payload = System.Text.Encoding.ASCII.GetBytes("Needle_Target_9876");
        payload.CopyTo(data.AsSpan(data.Length - payload.Length - 8));
        var upper = new byte[data.Length];
        for (var i = 0; i < data.Length; i++)
        {
            var b = data[i];
            upper[i] = b is >= (byte)'a' and <= (byte)'z' ? (byte)(b - 32) : b;
        }

        var stop = DateTime.UtcNow.AddSeconds(3);
        Exception? failure = null;
        var scanners = new Task[4];
        for (var t = 0; t < scanners.Length; t++)
            scanners[t] = Task.Run(() =>
            {
                try
                {
                    while (DateTime.UtcNow < stop)
                    {
                        var hit = db.MatchRules(data, upper);
                        if (hit is null) { failure ??= new Exception("rule not matched during rebuild"); return; }
                    }
                }
                catch (Exception ex) { failure ??= ex; }
            });

        var rebuilder = Task.Run(() =>
        {
            try
            {
                while (DateTime.UtcNow < stop)
                {
                    db.RebuildIndex();
                    Thread.Sleep(1);
                }
            }
            catch (Exception ex) { failure ??= ex; }
        });

        await Task.WhenAll(scanners.Append(rebuilder).ToArray());
        Assert.Null(failure);
    }

    [Fact]
    public async Task MatchPlainPatterns_ConcurrentWithRebuild_DoesNotThrow()
    {
        var db = new SignatureDatabase { Version = "race" };
        for (var i = 0; i < 500; i++)
            db.Entries.Add(new SignatureEntry { Name = $"P{i:D4}", Pattern = $"pattern_token_{i:D4}" });
        db.RebuildIndex();
        var data = new byte[32 * 1024];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)'x';
        System.Text.Encoding.ASCII.GetBytes("pattern_token_0499").CopyTo(data.AsSpan(data.Length - 24));

        var stop = DateTime.UtcNow.AddSeconds(2);
        Exception? failure = null;
        var t1 = Task.Run(() =>
        {
            try
            {
                while (DateTime.UtcNow < stop)
                {
                    var hit = db.MatchPlainPatterns(data);
                    if (hit is null) { failure ??= new Exception("pattern not matched during rebuild"); return; }
                }
            }
            catch (Exception ex) { failure ??= ex; }
        });
        var t2 = Task.Run(() =>
        {
            try { while (DateTime.UtcNow < stop) { db.RebuildIndex(); Thread.Sleep(1); } }
            catch (Exception ex) { failure ??= ex; }
        });
        await Task.WhenAll(t1, t2);
        Assert.Null(failure);
    }

    [Fact]
    public async Task ReleaseIndexes_DuringScan_IsRecoveredWithoutException()
    {
        var db = BuildDb(100);
        var data = new byte[32 * 1024];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)'z';
        System.Text.Encoding.ASCII.GetBytes("Needle_Target_9876").CopyTo(data.AsSpan(data.Length - 24));

        var stop = DateTime.UtcNow.AddSeconds(2);
        Exception? failure = null;
        var scanner = Task.Run(() =>
        {
            try
            {
                while (DateTime.UtcNow < stop)
                {
                    var hit = db.MatchRules(data, Array.Empty<byte>());
                    if (hit is null) { failure ??= new Exception("rule not matched after release"); return; }
                }
            }
            catch (Exception ex) { failure ??= ex; }
        });
        var releaser = Task.Run(() =>
        {
            try { while (DateTime.UtcNow < stop) { db.ReleaseIndexes(); Thread.Sleep(2); } }
            catch (Exception ex) { failure ??= ex; }
        });
        await Task.WhenAll(scanner, releaser);
        Assert.Null(failure);
    }
}
