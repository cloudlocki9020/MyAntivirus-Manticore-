using System.Text.Json;
using System.Text.Json.Serialization;
using Manticore.Core.Settings;

namespace Manticore.Core.Policy;

/// <summary>
/// گزارش کوتاه وضعیت یک دستگاه برای کنسول مرکزی: فقط شناسه‌ها و شمارنده‌ها —
/// هیچ محتوای فایل، نام فایل یا مسیر کاربری در آن نیست. مدیر سازمان این JSONها
/// را جمع می‌کند و از رویشان انطباق سیاست و وضعیت نشست‌ها را می‌بیند.
/// </summary>
public sealed class CentralReport
{
    [JsonPropertyName("v")] public int Version { get; set; } = 1;
    [JsonPropertyName("generated_at")] public DateTime GeneratedAt { get; set; } = DateTime.UtcNow;
    [JsonPropertyName("product_version")] public string ProductVersion { get; set; } = "";
    [JsonPropertyName("machine_id")] public string MachineId { get; set; } = "";
    [JsonPropertyName("user")] public string User { get; set; } = "";
    /// <summary>شناسهٔ مجوز و سطح آن (بدون کلید/امضا).</summary>
    [JsonPropertyName("license_id")] public string LicenseId { get; set; } = "";
    [JsonPropertyName("license_tier")] public string LicenseTier { get; set; } = "";
    [JsonPropertyName("license_valid")] public bool LicenseValid { get; set; }
    [JsonPropertyName("license_expires_at")] public DateTime? LicenseExpiresAt { get; set; }
    /// <summary>سطح حفاظت فعال روی دستگاه.</summary>
    [JsonPropertyName("protection_level")] public string ProtectionLevel { get; set; } = "";
    /// <summary>آیا سیاست مرکزی روی این دستگاه اعمال می‌شود.</summary>
    [JsonPropertyName("policy_applied")] public bool PolicyApplied { get; set; }
    [JsonPropertyName("policy_name")] public string PolicyName { get; set; } = "";
    [JsonPropertyName("policy_organization")] public string PolicyOrganization { get; set; } = "";
    /// <summary>نام قابلیت‌های مجوز (مثل multi-seat/central-policy).</summary>
    [JsonPropertyName("features")] public List<string> Features { get; set; } = new();
    /// <summary>تعداد مسیرهای مستثنا (فقط عدد، نه مسیر).</summary>
    [JsonPropertyName("exclusions_count")] public int ExclusionsCount { get; set; }
    /// <summary>نام کلیدهای قابلیت‌های فعال (برای انطباق سیاست).</summary>
    [JsonPropertyName("settings_flags")] public Dictionary<string, bool> SettingsFlags { get; set; } = new();

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        MaxDepth = 16,
    };

    /// <summary>ساخت گزارش از تنظیمات و وضعیت مجوز/سیاست.</summary>
    public static CentralReport Build(ManticoreSettings settings, CentralPolicy? policy, string machineId,
        string user, string productVersion, string licenseId, string licenseTier, bool licenseValid,
        DateTime? licenseExpiresAt, IReadOnlyList<string>? features)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var report = new CentralReport
        {
            GeneratedAt = DateTime.UtcNow,
            ProductVersion = productVersion,
            MachineId = machineId,
            User = user,
            LicenseId = licenseId,
            LicenseTier = licenseTier,
            LicenseValid = licenseValid,
            LicenseExpiresAt = licenseExpiresAt,
            ProtectionLevel = ProtectionLevelPolicy.Name(settings.Level),
            PolicyApplied = policy is { IsLoaded: true },
            PolicyName = policy?.Name ?? string.Empty,
            PolicyOrganization = policy?.Organization ?? string.Empty,
            ExclusionsCount = settings.Exclusions.Count,
        };
        if (features is not null) report.Features = features.ToList();
        report.SettingsFlags["usb_scan"] = settings.UsbScanEnabled;
        report.SettingsFlags["sandbox_analysis"] = settings.SandboxAnalysisEnabled;
        report.SettingsFlags["memory_analysis"] = settings.MemoryAnalysisEnabled;
        report.SettingsFlags["edr_auto_response"] = settings.EdrAutoResponseEnabled;
        report.SettingsFlags["static_deep_scan"] = settings.StaticDeepScanEnabled;
        report.SettingsFlags["etw_monitoring"] = settings.EtwMonitoringEnabled;
        report.SettingsFlags["amsi_scanning"] = settings.AmsiScanningEnabled;
        report.SettingsFlags["kernel_minifilter"] = settings.KernelMinifilterEnabled;
        report.SettingsFlags["wfp_firewall"] = settings.WfpFirewallEnabled;
        report.SettingsFlags["windivert_capture"] = settings.WinDivertCaptureEnabled;
        report.SettingsFlags["tls_inspection"] = settings.TlsInspectionEnabled;
        report.SettingsFlags["self_scan"] = settings.SelfScanEnabled;
        report.SettingsFlags["auto_update_signatures"] = settings.AutoUpdateSignatures;
        report.SettingsFlags["cloud_lookup"] = settings.CloudLookupEnabled;
        return report;
    }

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);

    /// <summary>خواندن گزارش از JSON (برای کنسول مرکزی).</summary>
    public static CentralReport? FromJson(string json)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(json)) return null;
            return JsonSerializer.Deserialize<CentralReport>(json, JsonOptions);
        }
        // INTENTIONAL-CATCH: گزارش خراب یک دستگاه نباید پردازش بقیه را متوقف کند.
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException
                                       or ArgumentException or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Warn("CentralReport.FromJson", "invalid report JSON; skipped");
            return null;
        }
    }
}
