using System.Text.Json;
using System.Text.Json.Serialization;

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

    public static ProtectionLevel Normalize(ProtectionLevel level) =>
        level is ProtectionLevel.Silent or ProtectionLevel.Full ? level : ProtectionLevel.Normal;
}

public sealed class ManticoreSettings
{
    public bool StartWithWindows { get; set; } = true;
    public bool MinimizeToTray { get; set; } = true;
    /// <summary>سطح پیش‌فرض «normal» است تا اولین اجرا هیچ پروسه/فایلی را بدون درخواست کاربر حذف نکند.</summary>
    public string ProtectionMode { get; set; } = "normal";
    public bool UsbScanEnabled { get; set; } = true;
    public bool UsbScanAutoQuarantine { get; set; } = true;
    public bool SandboxAnalysisEnabled { get; set; } = true;
    public bool MemoryAnalysisEnabled { get; set; } = true;
    /// <summary>پاسخ خودکار EDR (کشتن پروسه) به‌صورت پیش‌فرض خاموش است؛ کاربر باید آگاهانه روشن کند.</summary>
    public bool EdrAutoResponseEnabled { get; set; } = false;
    public bool StaticDeepScanEnabled { get; set; } = true;
    public bool EtwMonitoringEnabled { get; set; } = true;
    public bool AmsiScanningEnabled { get; set; } = true;
    public bool KernelMinifilterEnabled { get; set; } = true;
    public bool WfpFirewallEnabled { get; set; } = true;
    public bool WinDivertCaptureEnabled { get; set; } = true;
    /// <summary>رمزگشایی TLS (MITM با CA محلی) opt-in است و پیش‌فرض خاموش می‌ماند.</summary>
    public bool TlsInspectionEnabled { get; set; } = false;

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
    /// <summary>منابع اضافی به‌روزرسانی (آینه/سرور خودِ سازمان) که پیش از منابع پیش‌فرض امتحان می‌شوند.</summary>
    public List<string> ExtraUpdateSources { get; set; } = new();
    /// <summary>
    /// موتور شهرت ابری Manticore: وقتی فعال باشد، فقط هش SHA-256 فایل (هرگز محتوا، نام
    /// یا مسیر) به سرور فرستاده می‌شود. کلید API از متغیر محیطی
    /// MANTICORE_CLOUD_API_KEY خوانده می‌شود و در فایل تنظیمات ذخیره نمی‌شود.
    /// </summary>
    public bool CloudLookupEnabled { get; set; } = false;
    /// <summary>نشانی سرور شهرت ابری؛ خالی یعنی پیش‌فرض https://cloud.manticore.security.</summary>
    public string CloudLookupUrl { get; set; } = string.Empty;
    public bool ThreatNotifications { get; set; } = true;
    public bool UpdateNotifications { get; set; } = true;
    /// <summary>تم روشن رابط کاربری (پیش‌فرض: تم تیره).</summary>
    public bool LightTheme { get; set; } = false;
    public List<string> Exclusions { get; set; } = new();
    /// <summary>
    /// تعداد ورودی‌های استثنا که آخرین <see cref="Normalize"/> به‌دلیل سیاست رد کرد
    /// (ریشهٔ درایو، پوشهٔ سیستمی، متغیر محیطی، مسیر ۸.۳). ذخیره نمی‌شود.
    /// </summary>
    [JsonIgnore] public int RejectedExclusions { get; private set; }
    /// <summary>
    /// آخرین بارگذاری نشان داد فایل تنظیمات با پاکت امضایش نمی‌خواند؛ به‌جای
    /// مقادیر مشکوک پیش‌فرض امن برگردانده شد. برای هشدار به کاربر. ذخیره نمی‌شود.
    /// </summary>
    [JsonIgnore] public bool SettingsIntegrityFailed { get; set; }

    /// <summary>
    /// آیا مسیر داده‌شده با یکی از مسیرهای مستثنی مطابقت دارد؟
    /// تطبیق از <see cref="ExclusionPolicy"/> استفاده می‌کند تا نرمال‌سازی مسیر
    /// (جداکننده‌ها، حروف بزرگ/کوچک، ریشهٔ درایو) در همهٔ فراخوان‌ها یکسان باشد.
    /// </summary>
    public bool IsExcluded(string? path) => ExclusionPolicy.Matches(path, Exclusions);

    public ManticoreSettings Normalize()
    {
        ProtectionMode = ProtectionLevelPolicy.Name(ProtectionLevelPolicy.Parse(ProtectionMode));
        SelfScanIntervalHours = SelfScanPolicy.NormalizeInterval(SelfScanIntervalHours);
        SelfScanType = SelfScanPolicy.NormalizeScanType(SelfScanType);
        CloudLookupUrl = (CloudLookupUrl ?? string.Empty).Trim();
        ExtraUpdateSources ??= new List<string>();
        ExtraUpdateSources = ExtraUpdateSources
            .Where(u => !string.IsNullOrWhiteSpace(u))
            .Select(u => u.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        Exclusions ??= new List<string>();
        // اعتبارسنجی: ورودی‌های بی‌معنی (خالی، ریشهٔ درایو، پوشه‌های سیستمی،
        // مسیرهای ۸.۳، متغیر محیطی) حذف می‌شوند تا یک فایل تنظیمات دست‌کاری‌شده
        // نتواند کل اسکن را خنثی کند. تعداد ردشده ثبت می‌شود.
        var sanitized = ExclusionPolicy.Sanitize(Exclusions, out var rejectedExclusions);
        RejectedExclusions = rejectedExclusions;
        if (rejectedExclusions > 0)
        {
            Manticore.Core.Diagnostics.AppLog.Warn("ManticoreSettings.Normalize",
                $"{rejectedExclusions} exclusion entr{(rejectedExclusions == 1 ? "y" : "ies")} rejected by policy");
        }
        Exclusions = sanitized;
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
        // فایل تنظیمات دادهٔ کاربر است؛ عمق بی‌مرز در Deserialize می‌تواند
        // با JSON دستی‌ساز استثنای عمیق بسازد.
        MaxDepth = 32,
    };

    /// <summary>
    /// بارگذاری تنظیمات. اگر کنار فایل، «پاکت» امضاشدهٔ آن (<c>settings.json.sig</c>)
    /// باشد و امضایش با کلید داخلی نخواند، فایل دست‌کاری‌شده تلقی می‌شود و
    /// پیش‌فرض‌های امن برگردانده می‌شود (نه مقادیر مشکوک). نبودِ پاکت یعنی فایل
    /// قدیمی/دستی؛ در آن حالت فایل خوانده و <see cref="Normalize"/> می‌شود.
    /// </summary>
    public static ManticoreSettings Load(string path)
    {
        try
        {
            if (!File.Exists(path)) return new ManticoreSettings();
            var text = File.ReadAllText(path);
            if (!SettingsIntegrity.VerifyText(path, text))
            {
                Manticore.Core.Diagnostics.AppLog.Warn("SettingsStore.Load",
                    "settings integrity envelope does not match; using safe defaults");
                var tampered = new ManticoreSettings();
                tampered.SettingsIntegrityFailed = true;
                return tampered;
            }
            var settings = JsonSerializer.Deserialize<ManticoreSettings>(text, JsonOptions);
            return (settings ?? new ManticoreSettings()).Normalize();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Text.Json.JsonException or ArgumentException or NotSupportedException)
        {
            // فایل تنظیمات خراب یا ناخواناست: پیش‌فرض‌ها امن‌ترند تا کرش.
            Manticore.Core.Diagnostics.AppLog.Swallow("ManticoreSettings.Load", ex);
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
            var json = JsonSerializer.Serialize(settings, JsonOptions);
            File.WriteAllText(temp, json);
            File.Move(temp, path, overwrite: true);
            // پاکت امضا برای تشخیص دست‌کاری فایل تنظیمات. کلید یک راز تصادفی در
            // settings.key کنار همین فایل است (روی ویندوز با DPAPI محافظت‌شده)،
            // پس دست‌کاری فایل بدون کلید آشکار می‌شود.
            SettingsIntegrity.WriteEnvelope(path, json);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Text.Json.JsonException or ArgumentException or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("ManticoreSettings.Save", ex);
            return false;
        }
    }
}
