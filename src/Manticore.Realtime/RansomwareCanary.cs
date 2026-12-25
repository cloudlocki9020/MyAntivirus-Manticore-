using System.Collections.Concurrent;
using System.Text;
using Manticore.Core;
using Manticore.Core.Models;

namespace Manticore.Realtime;

/// <summary>
/// Ransomware canaries (the honey-file defence used by Bitdefender and Kaspersky):
/// decoy documents are seeded into every watched folder. A rename or rewrite of a
/// canary is exactly what mass-encryption does, so touching one raises a critical
/// alert immediately — before the encryptor reaches any real user file.
/// </summary>
public static class RansomwareCanary
{
    public const string Prefix = "!ManticoreCanary";

    private static readonly string[] ContentBodies =
    {
        "This is a Manticore ransomware decoy. If any process rewrites this file, mass encryption is under way.",
        "Manticore canary document. Deletion or modification of this file signals ransomware behaviour.",
    };

    /// <summary>Canary file name for a root (stable per root, so alerts name the folder).</summary>
    public static string FileName(string root)
    {
        var normalized = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).ToUpperInvariant();
        uint hash = 2166136261;
        foreach (var b in Encoding.UTF8.GetBytes(normalized))
        {
            hash ^= b;
            hash *= 16777619;
        }
        return $"{Prefix}-{hash:X8}.docx";
    }

    /// <summary>Create the canary in a root if missing; returns its full path (null if it cannot be written).</summary>
    public static string? Deploy(string root)
    {
        try
        {
            var path = Path.Combine(root, FileName(root));
            if (File.Exists(path)) return path;
            File.WriteAllText(path, ContentBodies[Environment.TickCount % ContentBodies.Length]);
            MarkDeployed(path);
            return path;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    public static bool IsCanaryPath(string path)
    {
        var name = Path.GetFileName(path.AsSpan());
        return name.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The critical alert raised when a canary is touched.</summary>
    public static ThreatInfo ThreatFor(string path) => new()
    {
        FilePath = path,
        ThreatName = "Ransomware.CanaryTriggered",
        DetectionType = DetectionType.Heuristic,
        Severity = ThreatSeverity.Critical,
        Details = "A ransomware canary file was renamed or rewritten — mass file encryption is likely in progress. "
                  + "Unknown processes should not touch decoy documents.",
        Evidence = "canary modified",
        Source = "manticore-behaviour"
    };

    /// <summary>
    /// A canary we wrote ourselves fires Created/Changed on deploy; treat writes
    /// within this window of deployment as our own and suppress the alert.
    /// </summary>
    public static bool IsSelfWrite(string path, DateTimeOffset writeTime) =>
        _deployedAt.TryGetValue(Normalize(path), out var deployed)
        && Math.Abs((writeTime - deployed).TotalSeconds) < 10;

    private static string Normalize(string path) =>
        Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar);

    private static readonly ConcurrentDictionary<string, DateTimeOffset> _deployedAt = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Record the deployment time of a canary we just wrote.</summary>
    public static void MarkDeployed(string path) =>
        _deployedAt[Normalize(path)] = DateTimeOffset.UtcNow;
}
