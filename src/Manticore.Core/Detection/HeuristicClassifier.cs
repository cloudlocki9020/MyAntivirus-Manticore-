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
        public bool IsMalicious => Score >= 0.75;
        public bool IsSuspicious => Score >= 0.45;
    }

    private const double PackedEntropy = 7.2;
    private const double HighEntropy = 6.8;

    public static Verdict Score(PeAnalysis analysis)
    {
        if (!analysis.IsPe) return new Verdict(0, Array.Empty<string>());
        var findings = new List<(string Name, double Weight)>();

        // packing indicators (highest single weight: packed code hides everything else)
        if (analysis.MaxSectionEntropy >= PackedEntropy)
            findings.Add(("section entropy >= 7.2 (packed/encrypted body)", 0.40));
        else if (analysis.MaxSectionEntropy >= HighEntropy)
            findings.Add(("section entropy >= 6.8", 0.15));

        if (analysis.HasWritableExecutableSection)
            findings.Add(("writable + executable section (self-modifying code)", 0.30));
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
        if (analysis.OverlaySize > 4096)
            findings.Add(($"appended overlay data after last section ({analysis.OverlaySize} bytes)", 0.08));
        if (analysis.SectionCount > 12)
            findings.Add(($"abnormal section count ({analysis.SectionCount})", 0.10));

        var raw = findings.Sum(f => f.Weight);
        var score = 1 - Math.Exp(-1.6 * raw);   // logistic squash, saturates near 1
        return new Verdict(Math.Round(score, 3),
            findings.Select(f => $"[{f.Weight:0.00}] {f.Name}").ToList());
    }
}
