using Manticore.Core.Signatures;

namespace Manticore.Core.Detection;

/// <summary>
/// Lightweight ML-style classifier over static PE features, in the spirit of
/// Defender's on-client ML engine and Symantec's decision-tree file classifier:
/// each observed feature votes with a weight, the sum is squashed to a 0..1
/// maliciousness score. Deterministic and explainable — every finding carries
/// its weight so the verdict can be audited.
/// </summary>
public static class HeuristicClassifier
{
    public sealed record Verdict(double Score, IReadOnlyList<string> Findings)
    {
        // آستانه‌ها بالاتر رفتند: «مشکوک» باید چند نشانه‌ی واقعی داشته باشد، نه
        // یک ویژگی رایج (بخش writable+executable در برنامه‌های .NET و JIT عادی است).
        public bool IsMalicious => Score >= 0.85;
        public bool IsSuspicious => Score >= 0.60;
    }

    private const double PackedEntropy = 7.2;
    private const double HighEntropy = 6.8;

    public static Verdict Score(PeAnalysis analysis)
    {
        if (!analysis.IsPe) return new Verdict(0, Array.Empty<string>());
        var findings = new List<(string Name, double Weight)>();

        // packing indicators (highest single weight: packed code hides everything else)
        // آنتروپی بالا در بخش داده/منابع (فونت، تصویر، فشرده‌سازی) هم عادی است؛
        // وزن‌ها پایین آمدند تا فقط با نشانه‌های دیگر به آستانه برسد.
        if (analysis.MaxSectionEntropy >= PackedEntropy)
            findings.Add(("section entropy >= 7.2 (packed/encrypted body)", 0.30));
        else if (analysis.MaxSectionEntropy >= HighEntropy)
            findings.Add(("section entropy >= 6.8", 0.10));

        // بخش writable+executable در برنامه‌های .NET (JIT)، Delphi، بعضی بازی‌ها و
        // هر برنامه‌ای که کد را در حافظه تولید می‌کند عادی است. وزنش کم شد.
        if (analysis.HasWritableExecutableSection)
            findings.Add(("writable + executable section (self-modifying code)", 0.18));
        if (analysis.EntryPointOutsideSections)
            findings.Add(("entry point outside any mapped section", 0.35));

        // import table shape: a missing table is typical of packers and shellcode
        if (analysis.Imphash is null)
            findings.Add(("no import table (packed or shellcode loader)", 0.20));

        var importSets = analysis.SuspiciousImports.Count;
        if (importSets > 0)
            findings.Add(($"{importSets} suspicious API set(s): {string.Join("; ", analysis.SuspiciousImports)}",
                Math.Min(0.35, 0.18 * importSets)));

        if (!analysis.HasAuthenticode && importSets > 0)
            findings.Add(("unsigned binary with suspicious imports", 0.10));

        if (analysis.PackerSectionNames.Count > 0)
            findings.Add(($"known packer section name(s): {string.Join(", ", analysis.PackerSectionNames)}", 0.22));
        if (analysis.HasTlsCallbacks)
            findings.Add(("TLS callback runs before entry point (loader/anti-debug technique)", 0.25));
        // اورلی در نصب‌کننده‌ها (NSIS/Inno)، برنامه‌های امضاشده و بسته‌های
        // خوداستخراج عادی است؛ تعداد بخش هم در برنامه‌های بزرگ ۱۳-۱۶ طبیعی است.
        if (analysis.OverlaySize > 256 * 1024)
            findings.Add(($"appended overlay data after last section ({analysis.OverlaySize} bytes)", 0.05));
        if (analysis.SectionCount > 16)
            findings.Add(($"abnormal section count ({analysis.SectionCount})", 0.06));

        var raw = findings.Sum(f => f.Weight);
        var score = 1 - Math.Exp(-1.6 * raw);   // logistic squash, saturates near 1
        return new Verdict(Math.Round(score, 3),
            findings.Select(f => $"[{f.Weight:0.00}] {f.Name}").ToList());
    }

    /// <summary>
    /// بردار ویژگی‌های عددی PE برای مدل آموزش‌دیده (همان ویژگی‌هایی که وزن دستی
    /// رویشان اعمال می‌شود). ترتیب این بردار با <c>MlModel.FeatureNames</c> یکی است
    /// و نباید تغییر کند مگر با بازآموزی مدل.
    /// </summary>
    public static double[] Features(PeAnalysis analysis)
    {
        var importSets = analysis.SuspiciousImports.Count;
        return new double[]
        {
            analysis.IsPe ? 1 : 0,
            analysis.MaxSectionEntropy,
            analysis.HasWritableExecutableSection ? 1 : 0,
            analysis.EntryPointOutsideSections ? 1 : 0,
            analysis.Imphash is null ? 1 : 0,
            Math.Min(importSets, 8),
            !analysis.HasAuthenticode ? 1 : 0,
            analysis.PackerSectionNames.Count > 0 ? 1 : 0,
            analysis.HasTlsCallbacks ? 1 : 0,
            analysis.OverlaySize > 256 * 1024 ? 1 : 0,
            Math.Min(analysis.SectionCount, 64),
            analysis.IsPe && !analysis.HasAuthenticode && importSets > 0 ? 1 : 0,
        };
    }

    public static readonly string[] FeatureNames =
    {
        "is_pe", "max_section_entropy", "writable_executable", "entry_outside_sections",
        "no_import_table", "suspicious_import_sets", "unsigned", "packer_section_name",
        "tls_callbacks", "large_overlay", "section_count", "unsigned_suspicious_imports"
    };
}
