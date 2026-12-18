using System.Text.Json;

namespace Manticore.Core.Settings;

/// <summary>
/// Protection level, in increasing aggressiveness:
/// Normal: silent background protection, heuristic detection, notifications.
/// Silent: everything Normal does but without any UI prompts or sounds —
/// recommended actions are taken automatically and logged.
/// Full: adds sandbox emulation, memory analysis, removable-device scan on
/// arrival, EDR self-response on high alert and TCP/IP hardening enforcement.
/// </summary>
public enum ProtectionLevel { Normal = 0, Silent = 1, Full = 2 }

public static class ProtectionLevelPolicy
{
    public static ProtectionLevel Parse(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "silent" => ProtectionLevel.Silent,
        "full" => ProtectionLevel.Full,
        _ => ProtectionLevel.Normal,
    };

    public static string Name(ProtectionLevel level) => level switch
    {
        ProtectionLevel.Silent => "silent",
        ProtectionLevel.Full => "full",
        _ => "normal",
    };

    public static ProtectionLevel Normalize(ProtectionLevel level) => level;
}

public sealed class ManticoreSettings
{
    public bool StartWithWindows { get; set; } = true;
    public bool MinimizeToTray { get; set; } = true;
    public string ProtectionMode { get; set; } = "full";
    public bool UsbScanEnabled { get; set; } = true;
    public bool UsbScanAutoQuarantine { get; set; } = true;
    public bool SandboxAnalysisEnabled { get; set; } = true;
    public bool MemoryAnalysisEnabled { get; set; } = true;
    public bool EdrAutoResponseEnabled { get; set; } = true;
    public bool StaticDeepScanEnabled { get; set; } = true;
    public bool EtwMonitoringEnabled { get; set; } = true;
    public bool AmsiScanningEnabled { get; set; } = true;
    public bool KernelMinifilterEnabled { get; set; } = true;
    public bool WfpFirewallEnabled { get; set; } = true;
    public bool WinDivertCaptureEnabled { get; set; } = true;
    public bool TlsInspectionEnabled { get; set; } = true;

    public ProtectionLevel Level
    {
        get => ProtectionLevelPolicy.Parse(ProtectionMode);
        set => ProtectionMode = ProtectionLevelPolicy.Name(value);
    }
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
        ProtectionMode = ProtectionLevelPolicy.Name(ProtectionLevelPolicy.Parse(ProtectionMode));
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
