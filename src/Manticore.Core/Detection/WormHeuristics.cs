using System.Buffers.Binary;
using System.Text;
using Manticore.Core.Models;

namespace Manticore.Core.Detection;

public sealed record WormVerdict(
    bool IsMalicious,
    ThreatSeverity Severity,
    int Score,
    string ThreatName,
    IReadOnlyList<string> Findings);

/// <summary>
/// Detector for worm and file-infector behaviour that the generic PE/script
/// heuristics miss: self-replicating code, propagation over removable media
/// and SMB shares, email/Outlook spreading, and executables that carry a
/// second embedded PE inside their overlay (the classic sign of an infected
/// host file or a worm dropper).
/// </summary>
public static class WormHeuristics
{
    public static WormVerdict Clean { get; } =
        new(false, ThreatSeverity.Low, 0, "", Array.Empty<string>());

    public static WormVerdict Analyze(string label, ReadOnlySpan<byte> bytes)
    {
        var findings = new List<string>();
        var score = 0;

        var ext = Path.GetExtension(label).ToLowerInvariant();
        var isPe = ext is ".exe" or ".dll" or ".scr" or ".com" or ".sys" or ""
            && bytes.Length > 2 && bytes[0] == 'M' && bytes[1] == 'Z';
        if (isPe && HasEmbeddedPe(bytes, out var embedOffset))
        {
            findings.Add($"Embedded PE image inside the host executable at offset 0x{embedOffset:X} (file-infector / worm dropper).");
            score += 60;
        }
        if (IsDoubleExtension(Path.GetFileName(label)))
        {
            findings.Add("Double file extension masquerading as a document (e.g. report.pdf.exe).");
            score += 25;
        }

        var text = TryText(bytes);
        if (text is not null)
        {
            foreach (var (marker, points, description) in WormMarkers)
            {
                if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(description);
                    score += points;
                }
            }
        }

        if (score == 0) return Clean;
        var finalScore = Math.Min(score, 100);
        // «کرم» یعنی چند نشانه‌ی مستقلِ تولیدمثل/انتشار. یک نشانه‌ی تنها
        // (مثلاً «for %%» در هر فایل دسته‌ای سالم) نباید تهدید اعلام شود.
        // «PE تودرتوی کامل» به‌تنهایی تصمیم‌گیرنده است (کرم‌ها همیشه دارند و
        // نصب‌کننده‌های سالم تقریباً هیچ‌وقت). برای بقیه‌ی نشانه‌ها دو مورد لازم است.
        var decisive = findings.Any(f => f.Contains("Embedded PE", StringComparison.Ordinal));
        if (findings.Count < 2 && !decisive) return Clean;
        var severity = finalScore >= 55 ? ThreatSeverity.High : finalScore >= 25 ? ThreatSeverity.Medium : ThreatSeverity.Low;
        var name = finalScore >= 50 && findings.Any(f => f.Contains("Embedded PE"))
            ? "Worm.Infector.EmbeddedImage"
            : "Worm.Propagation.Heuristics";
        return new WormVerdict(severity >= ThreatSeverity.High, severity, finalScore, name, findings);
    }

    private static readonly (string Marker, int Points, string Description)[] WormMarkers =
    {
        ("autorun.inf", 30, "Writes autorun.inf for removable-media propagation."),
        ("[AutoRun]", 30, "Contains an autorun section used by USB worms."),
        ("copy %0", 35, "Self-copying batch code (copy %0)."),
        ("%0", 15, "Self-referencing script invocation (%0), worm propagation pattern."),
        ("net use \\\\", 25, "Maps remote SMB shares (network worm propagation)."),
        ("psexec", 25, "Uses PsExec for lateral movement."),
        ("wmic /node:", 25, "Uses WMIC against remote nodes (lateral movement)."),
        ("outlook.application", 30, "Drives Outlook to mass-mail itself."),
        ("createobject(\"outlook", 30, "Drives Outlook to mass-mail itself."),
        ("attrib +h +s", 15, "Hides files with system+hidden attributes."),
        ("for %%", 10, "Iterates over drives/letters or files in a propagation loop."),
    };

    /// <summary>
    /// True when a PE contains another PE inside its overlay or extra section
    /// data. Legit installers rarely embed complete PE headers; worms that
    /// infect host binaries always do.
    /// </summary>
    public static bool HasEmbeddedPe(ReadOnlySpan<byte> pe, out int offset)
    {
        offset = -1;
        if (pe.Length < 0x200 || pe[0] != 'M' || pe[1] != 'Z') return false;
        var peOff = BinaryPrimitives.ReadInt32LittleEndian(pe.Slice(0x3C, 4));
        if (peOff <= 0 || peOff + 0x40 > pe.Length) return false;
        if (pe[peOff] != 'P' || pe[peOff + 1] != 'E') return false;

        var sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(pe.Slice(peOff + 6, 2));
        if (sectionCount == 0 || sectionCount > 96) return false;
        var optSize = BinaryPrimitives.ReadUInt16LittleEndian(pe.Slice(peOff + 4 + 16, 2));
        var sections = peOff + 0x18 + optSize;
        long rawEnd = 0;
        for (var i = 0; i < sectionCount; i++)
        {
            var s = sections + i * 40;
            if (s + 40 > pe.Length) break;
            var rawSize = BinaryPrimitives.ReadUInt32LittleEndian(pe.Slice(s + 16, 4));
            var rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(pe.Slice(s + 20, 4));
            rawEnd = Math.Max(rawEnd, (long)rawPtr + rawSize);
        }
        var start = (int)Math.Min(Math.Max(rawEnd, 0x200), pe.Length - 0x40);
        for (var i = start; i + 0x40 < pe.Length; i++)
        {
            if (pe[i] != 'M' || pe[i + 1] != 'Z') continue;
            var inner = BinaryPrimitives.ReadInt32LittleEndian(pe.Slice(i + 0x3C, 4));
            if (inner <= 0 || inner > 0x4000 || i + inner + 4 >= pe.Length) continue;
            if (pe[i + inner] == 'P' && pe[i + inner + 1] == 'E'
                && pe[i + inner + 2] == 0 && pe[i + inner + 3] == 0)
            {
                offset = i;
                return true;
            }
        }
        return false;
    }

    public static bool IsDoubleExtension(string fileName)
    {
        var lower = fileName.ToLowerInvariant();
        if (!lower.EndsWith(".exe", StringComparison.Ordinal)
            && !lower.EndsWith(".scr", StringComparison.Ordinal)
            && !lower.EndsWith(".com", StringComparison.Ordinal)
            && !lower.EndsWith(".bat", StringComparison.Ordinal)) return false;
        var stem = Path.GetFileNameWithoutExtension(lower);
        foreach (var decoy in new[] { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg",
                     ".png", ".txt", ".mp4", ".mp3", ".zip", ".rar", ".ppt", ".pptx", ".rtf" })
            if (stem.EndsWith(decoy, StringComparison.Ordinal)) return true;
        return false;
    }

    private static string? TryText(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0 || bytes.Length > 4 * 1024 * 1024) return null;
        // only treat as text when it does not start with a binary magic
        if (bytes.Length > 2 && bytes[0] == 'M' && bytes[1] == 'Z') return null;
        if (bytes.Length > 4 && bytes[0] == 'P' && bytes[1] == 'K') return null;
        try { return Encoding.UTF8.GetString(bytes.ToArray()); }
        catch (ArgumentException) { return null; }
    }
}
