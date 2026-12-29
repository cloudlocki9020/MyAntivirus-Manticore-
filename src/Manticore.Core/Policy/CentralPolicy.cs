using System.Text.Json;
using System.Text.Json.Serialization;
using Manticore.Core.Diagnostics;
using Manticore.Core.Settings;

namespace Manticore.Core.Policy;

/// <summary>
/// سیاست مرکزی سازمان: فایلی که مدیر امنیت یک‌بار می‌نویسد و روی همهٔ دستگاه‌ها
/// اعمال می‌شود. فایل <c>central-policy.json</c> در پوشهٔ داده قرار می‌گیرد و
/// <see cref="Apply(ManticoreSettings)"/> تنظیمات محلی را روی آن «قفل» می‌کند:
/// هر مقداری که سیاست تعیین کرده باشد بر تنظیمات محلی غلبه می‌کند، و مسیرهای
/// مستثنای سیاست به فهرست محلی اضافه می‌شوند (پس از پاک‌سازی با
/// <see cref="ExclusionPolicy"/>).
/// <para>
/// این کلاس قابلیت <c>central-policy</c> سطح Enterprise را پیاده می‌کند: بدون
/// سیاست، رفتار برنامه ذره‌ای تغییر نمی‌کند.
/// </para>
/// </summary>
public sealed class CentralPolicy
{
    public const string FileName = "central-policy.json";
    public const string FeatureName = "central-policy";

    [JsonPropertyName("v")] public int Version { get; set; } = 1;
    /// <summary>نام سیاست (برای نمایش به کاربر/گزارش).</summary>
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    /// <summary>سازمان صادرکنندهٔ سیاست.</summary>
    [JsonPropertyName("organization")] public string Organization { get; set; } = "";
    [JsonPropertyName("updated_at")] public DateTime? UpdatedAt { get; set; }

    // ---- مقادیری که سیاست قفل می‌کند (null = سیاست تعیین نکرده) ----
    [JsonPropertyName("protection_mode")] public string? ProtectionMode { get; set; }
    [JsonPropertyName("usb_scan_enabled")] public bool? UsbScanEnabled { get; set; }
    [JsonPropertyName("usb_scan_auto_quarantine")] public bool? UsbScanAutoQuarantine { get; set; }
    [JsonPropertyName("sandbox_analysis_enabled")] public bool? SandboxAnalysisEnabled { get; set; }
    [JsonPropertyName("memory_analysis_enabled")] public bool? MemoryAnalysisEnabled { get; set; }
    [JsonPropertyName("edr_auto_response_enabled")] public bool? EdrAutoResponseEnabled { get; set; }
    [JsonPropertyName("static_deep_scan_enabled")] public bool? StaticDeepScanEnabled { get; set; }
    [JsonPropertyName("etw_monitoring_enabled")] public bool? EtwMonitoringEnabled { get; set; }
    [JsonPropertyName("amsi_scanning_enabled")] public bool? AmsiScanningEnabled { get; set; }
    [JsonPropertyName("kernel_minifilter_enabled")] public bool? KernelMinifilterEnabled { get; set; }
    [JsonPropertyName("wfp_firewall_enabled")] public bool? WfpFirewallEnabled { get; set; }
    [JsonPropertyName("windivert_capture_enabled")] public bool? WinDivertCaptureEnabled { get; set; }
    [JsonPropertyName("tls_inspection_enabled")] public bool? TlsInspectionEnabled { get; set; }
    [JsonPropertyName("self_scan_enabled")] public bool? SelfScanEnabled { get; set; }
    [JsonPropertyName("self_scan_interval_hours")] public int? SelfScanIntervalHours { get; set; }
    [JsonPropertyName("self_scan_type")] public string? SelfScanType { get; set; }
    [JsonPropertyName("auto_update_signatures")] public bool? AutoUpdateSignatures { get; set; }
    [JsonPropertyName("cloud_lookup_enabled")] public bool? CloudLookupEnabled { get; set; }
    [JsonPropertyName("cloud_lookup_url")] public string? CloudLookupUrl { get; set; }
    [JsonPropertyName("light_theme")] public bool? LightTheme { get; set; }
    /// <summary>مسیرهای مستثنای سازمان؛ به فهرست محلی اضافه می‌شوند (نه جایگزین).</summary>
    [JsonPropertyName("exclusions")] public List<string> Exclusions { get; set; } = new();
    /// <summary>منابع به‌روزرسانی سازمان؛ پیش از منابع پیش‌فرض امتحان می‌شوند.</summary>
    [JsonPropertyName("extra_update_sources")] public List<string> ExtraUpdateSources { get; set; } = new();

    [JsonIgnore] public bool IsLoaded { get; private set; } = true;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        MaxDepth = 32,
    };

    /// <summary>سیاست خالی: هیچ‌چیز را قفل نمی‌کند (رفتار پیش‌فرض برنامه).</summary>
    public static CentralPolicy Empty => new() { IsLoaded = false };

    /// <summary>بارگذاری از JSON؛ خرابی/ناسازگاری = <see cref="Empty"/>.</summary>
    public static CentralPolicy LoadFromJson(string json)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(json)) return Empty;
            var policy = JsonSerializer.Deserialize<CentralPolicy>(json, JsonOptions);
            if (policy is null) return Empty;
            return policy.Normalize();
        }
        // INTENTIONAL-CATCH: سیاست خراب نباید برنامه را از کار بیندازد؛
        // Empty یعنی «سیاستی اعمال نمی‌شود» و تنظیمات محلی دست‌نخورده می‌ماند.
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException
                                       or ArgumentException or NotSupportedException)
        {
            AppLog.Warn("CentralPolicy.LoadFromJson", "central policy JSON is invalid; ignoring it");
            return Empty;
        }
    }

    /// <summary>بارگذاری از فایل سیاست؛ نبودِ فایل = <see cref="Empty"/>.</summary>
    public static CentralPolicy LoadFromFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return Empty;
            return LoadFromJson(File.ReadAllText(path));
        }
        // INTENTIONAL-CATCH: فایل سیاست ناخوانا/دسترسی‌نداشته نباید اسکن را بشکند.
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                       or NotSupportedException or ArgumentException
                                       or System.Security.SecurityException)
        {
            AppLog.Warn("CentralPolicy.LoadFromFile", path + ": " + ex.Message);
            return Empty;
        }
    }

    /// <summary>مسیر فایل سیاست در پوشهٔ داده (اگر باشد).</summary>
    public static string? ResolvePolicyFile(string dataDir)
    {
        if (string.IsNullOrWhiteSpace(dataDir)) return null;
        var candidate = Path.Combine(dataDir, FileName);
        return File.Exists(candidate) ? candidate : null;
    }

    /// <summary>مسیر فایل سیاست در پوشهٔ داده؛ حتی اگر هنوز ساخته نشده باشد.</summary>
    public static string PolicyPathFor(string dataDir) => Path.Combine(dataDir, FileName);

    /// <summary>پاک‌سازی: مقادیر نامعتبر به null (یعنی «سیاست تعیین نکرده») برمی‌گردند.</summary>
    public CentralPolicy Normalize()
    {
        Name = (Name ?? string.Empty).Trim();
        Organization = (Organization ?? string.Empty).Trim();
        if (ProtectionMode is not null)
        {
            // مقدار ناشناخته را به «normal» تبدیل نمی‌کنیم؛ سیاست نمی‌تواند سطح را
            // اشتباه قفل کند، پس null می‌شود و تنظیمات محلی دست‌نخورده می‌ماند.
            ProtectionMode = IsKnownProtectionMode(ProtectionMode)
                ? ProtectionLevelPolicy.Name(ProtectionLevelPolicy.Parse(ProtectionMode))
                : null;
        }
        if (SelfScanIntervalHours is { } hours) SelfScanIntervalHours = SelfScanPolicy.NormalizeInterval(hours);
        if (SelfScanType is not null) SelfScanType = SelfScanPolicy.NormalizeScanType(SelfScanType);
        CloudLookupUrl = string.IsNullOrWhiteSpace(CloudLookupUrl) ? null : CloudLookupUrl.Trim();
        Exclusions ??= new List<string>();
        Exclusions = ExclusionPolicy.Sanitize(Exclusions, out _);
        ExtraUpdateSources ??= new List<string>();
        ExtraUpdateSources = ExtraUpdateSources
            .Where(u => !string.IsNullOrWhiteSpace(u))
            .Select(u => u.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        return this;
    }

    private static bool IsKnownProtectionMode(string? mode) =>
        !string.IsNullOrWhiteSpace(mode) &&
        (string.Equals(mode.Trim(), "normal", StringComparison.OrdinalIgnoreCase) ||
         string.Equals(mode.Trim(), "silent", StringComparison.OrdinalIgnoreCase) ||
         string.Equals(mode.Trim(), "full", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// اعمال سیاست روی تنظیمات: هر مقداری که سیاست تعیین کرده جای مقدار محلی را
    /// می‌گیرد و مسیرهای مستثنا/منابع سیاست به فهرست محلی اضافه می‌شوند. خروجی،
    /// همان شیء تغییریافته است (برای زنجیره‌سازی).
    /// </summary>
    public ManticoreSettings Apply(ManticoreSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (!IsLoaded) return settings;

        if (ProtectionMode is not null) settings.ProtectionMode = ProtectionMode;
        if (UsbScanEnabled is { } usb) settings.UsbScanEnabled = usb;
        if (UsbScanAutoQuarantine is { } usbq) settings.UsbScanAutoQuarantine = usbq;
        if (SandboxAnalysisEnabled is { } sb) settings.SandboxAnalysisEnabled = sb;
        if (MemoryAnalysisEnabled is { } mem) settings.MemoryAnalysisEnabled = mem;
        if (EdrAutoResponseEnabled is { } edr) settings.EdrAutoResponseEnabled = edr;
        if (StaticDeepScanEnabled is { } deep) settings.StaticDeepScanEnabled = deep;
        if (EtwMonitoringEnabled is { } etw) settings.EtwMonitoringEnabled = etw;
        if (AmsiScanningEnabled is { } amsi) settings.AmsiScanningEnabled = amsi;
        if (KernelMinifilterEnabled is { } kernel) settings.KernelMinifilterEnabled = kernel;
        if (WfpFirewallEnabled is { } wfp) settings.WfpFirewallEnabled = wfp;
        if (WinDivertCaptureEnabled is { } wd) settings.WinDivertCaptureEnabled = wd;
        if (TlsInspectionEnabled is { } tls) settings.TlsInspectionEnabled = tls;
        if (SelfScanEnabled is { } self) settings.SelfScanEnabled = self;
        if (SelfScanIntervalHours is { } hours) settings.SelfScanIntervalHours = hours;
        if (SelfScanType is not null) settings.SelfScanType = SelfScanType;
        if (AutoUpdateSignatures is { } auto) settings.AutoUpdateSignatures = auto;
        if (CloudLookupEnabled is { } cloud) settings.CloudLookupEnabled = cloud;
        if (CloudLookupUrl is not null) settings.CloudLookupUrl = CloudLookupUrl;
        if (LightTheme is { } theme) settings.LightTheme = theme;

        if (Exclusions.Count > 0)
        {
            // ترتیب: مسیرهای سیاست اول، بعد محلی‌ها؛ سقف با Normalize اعمال می‌شود.
            var merged = new List<string>(Exclusions.Count + settings.Exclusions.Count);
            merged.AddRange(Exclusions);
            merged.AddRange(settings.Exclusions);
            settings.Exclusions = merged;
        }
        if (ExtraUpdateSources.Count > 0)
        {
            var merged = new List<string>(ExtraUpdateSources.Count + settings.ExtraUpdateSources.Count);
            merged.AddRange(ExtraUpdateSources);
            merged.AddRange(settings.ExtraUpdateSources);
            settings.ExtraUpdateSources = merged;
        }
        settings.Normalize();
        return settings;
    }

    /// <summary>
    /// بارگذاری سیاست از پوشهٔ داده و اعمالش روی تنظیمات. اگر سیاستی نباشد،
    /// تنظیمات دست‌نخورده برمی‌گردد و خروجی false است.
    /// </summary>
    public static bool ApplyFromDataDir(string dataDir, ManticoreSettings settings, out CentralPolicy policy)
    {
        policy = Empty;
        var path = ResolvePolicyFile(dataDir);
        if (path is null) return false;
        policy = LoadFromFile(path);
        if (!policy.IsLoaded) return false;
        policy.Apply(settings);
        return true;
    }
}
