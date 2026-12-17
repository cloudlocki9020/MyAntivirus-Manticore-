using System.Text.Json;

namespace Manticore.Core.Settings;

public sealed class ManticoreSettings
{
    public bool StartWithWindows { get; set; } = true;
    public bool MinimizeToTray { get; set; } = true;
    public bool SelfScanEnabled { get; set; } = true;
    public int SelfScanIntervalHours { get; set; } = SelfScanPolicy.DefaultIntervalHours;
    public string SelfScanType { get; set; } = "smart";
    public DateTime? LastSelfScanUtc { get; set; }
    public bool AutoUpdateSignatures { get; set; } = true;
    public bool ThreatNotifications { get; set; } = true;
    public bool UpdateNotifications { get; set; } = true;
    public List<string> Exclusions { get; set; } = new();

    public ManticoreSettings Normalize()
    {
        SelfScanIntervalHours = SelfScanPolicy.NormalizeInterval(SelfScanIntervalHours);
        SelfScanType = SelfScanPolicy.NormalizeScanType(SelfScanType);
        Exclusions ??= new List<string>();
        Exclusions = Exclusions
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .Select(e => e.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        return this;
    }
}

public static class SelfScanPolicy
{
    public const int DefaultIntervalHours = 24;

    public static readonly int[] AllowedIntervalsHours = { 6, 12, 24, 72, 168 };

    public static int NormalizeInterval(int hours)
    {
        if (hours <= 0) return DefaultIntervalHours;
        if (AllowedIntervalsHours.Contains(hours)) return hours;
        if (hours < 9) return 6;
        if (hours < 18) return 12;
        if (hours < 48) return 24;
        if (hours < 120) return 72;
        return 168;
    }

    public static string NormalizeScanType(string? type) =>
        string.Equals(type?.Trim(), "full", StringComparison.OrdinalIgnoreCase) ? "full" : "smart";

    /// <summary>
    /// When the next scheduled self-scan is due. A never-run schedule is due
    /// immediately; afterwards the next run is one full interval after the last.
    /// </summary>
    public static DateTime? NextRunUtc(bool enabled, DateTime? lastRunUtc, int intervalHours, DateTime nowUtc)
    {
        if (!enabled) return null;
        if (lastRunUtc is null) return nowUtc;
        return lastRunUtc.Value.AddHours(NormalizeInterval(intervalHours));
    }

    public static bool IsDue(bool enabled, DateTime? lastRunUtc, int intervalHours, DateTime nowUtc)
    {
        if (!enabled) return false;
        if (lastRunUtc is null) return true;
        return nowUtc >= lastRunUtc.Value.AddHours(NormalizeInterval(intervalHours));
    }
}

public static class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
    };

    public static ManticoreSettings Load(string path)
    {
        try
        {
            if (!File.Exists(path)) return new ManticoreSettings();
            var settings = JsonSerializer.Deserialize<ManticoreSettings>(File.ReadAllText(path), JsonOptions);
            return (settings ?? new ManticoreSettings()).Normalize();
        }
        catch (Exception)
        {
            return new ManticoreSettings();
        }
    }

    public static bool Save(string path, ManticoreSettings settings)
    {
        try
        {
            settings.Normalize();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var temp = path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(settings, JsonOptions));
            File.Move(temp, path, overwrite: true);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
