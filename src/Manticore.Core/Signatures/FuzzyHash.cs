
namespace Manticore.Core.Signatures;

/// <summary>
/// هش فازی مبتنی بر bottom-k sketch از n-gram های ۴ بایتی.
/// برای شناسایی واریانت‌هایی که یک یا چند بایتشان تغییر کرده ساخته شده است.
/// </summary>
public static class FuzzyHash
{
    public const int SketchSize = 128;
    public const int GramSize = 4;
    /// <summary>فایل‌های بزرگ‌تر از این مقدار وارد تحلیل فازی نمی‌شوند تا هزینه محدود بماند.</summary>
    public const int MaxAnalyzedBytes = 8 * 1024 * 1024;
    private const int MaxStored = SketchSize * 17;

    private static ulong Fnv1a(ReadOnlySpan<byte> gram)
    {
        ulong hash = 14695981039346656037UL;
        foreach (var b in gram)
        {
            hash ^= b;
            hash *= 1099511628211UL;
        }
        return hash;
    }

    /// <summary>محاسبه‌ی sketch؛ در صورت رد شدن فایل (بزرگ یا کوچک) رشته‌ی خالی برمی‌گردد.</summary>
    public static string Compute(ReadOnlySpan<byte> data)
    {
        if (data.Length < GramSize || data.Length > MaxAnalyzedBytes) return string.Empty;
        var bottom = new SortedSet<ulong>();
        var gram = new byte[GramSize];
        for (var i = 0; i + GramSize <= data.Length; i++)
        {
            data.Slice(i, GramSize).CopyTo(gram);
            var h = Fnv1a(gram);
            bottom.Add(h);
            if (bottom.Count > SketchSize) bottom.Remove(bottom.Max);
        }
        if (bottom.Count == 0) return string.Empty;
        return string.Join('-', bottom.Select(h => h.ToString("x16")));
    }

    public static string Compute(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var length = (int)Math.Min(stream.Length, MaxAnalyzedBytes);
            var buffer = new byte[length];
            stream.ReadExactly(buffer);
            return Compute(buffer);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return string.Empty;
        }
    }

    /// <summary>تخمین شباهت دو sketch با نسبت اشتراک به کوچک‌ترین مجموعه.</summary>
    public static double Similarity(string? left, string? right)
    {
        var a = Parse(left);
        var b = Parse(right);
        if (a.Count == 0 || b.Count == 0) return 0;
        var shared = 0;
        foreach (var value in a) if (b.Contains(value)) shared++;
        return shared / (double)Math.Min(a.Count, b.Count);
    }

    public static bool IsValidSketch(string? sketch)
    {
        if (string.IsNullOrEmpty(sketch) || sketch.Length > MaxStored) return false;
        var count = 0;
        foreach (var part in sketch.Split('-'))
        {
            if (part.Length != 16 || !part.All(Uri.IsHexDigit)) return false;
            count++;
        }
        return count is > 0 and <= SketchSize;
    }

    private static HashSet<ulong> Parse(string? sketch)
    {
        var set = new HashSet<ulong>();
        if (!IsValidSketch(sketch)) return set;
        foreach (var part in sketch!.Split('-'))
            set.Add(ulong.Parse(part, System.Globalization.NumberStyles.HexNumber));
        return set;
    }
}
