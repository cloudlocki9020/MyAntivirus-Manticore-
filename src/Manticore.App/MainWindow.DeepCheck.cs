using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Manticore.Core.Engines;
using Manticore.Core.Signatures;
using Microsoft.Win32;

namespace Manticore.App;

/// <summary>
/// بررسی عمیق یک فایل: قواعد YARA بارگذاری‌شده روی محتوای فایل اجرا می‌شوند و
/// اگر کلید VirusTotal تنظیم شده باشد، فقط هش SHA-256 (نه محتوا) برای گرفتن
/// گزارش فروشنده‌ها فرستاده می‌شود. هیچ‌چیز در این مسیر به‌طور خودکار قرنطینه
/// نمی‌شود؛ نتیجه فقط نمایش داده می‌شود.
/// </summary>
public partial class MainWindow
{
    private bool _deepCheckBusy;

    private void BtnDeepScanBrowse_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = Loc.T("انتخاب فایل برای بررسی عمیق", "Choose a file for the deep check"),
            CheckFileExists = true,
            Multiselect = false,
        };
        if (dialog.ShowDialog() != true) return;
        DeepScanPathBox.Text = dialog.FileName;
        DeepScanStatus.Text = Loc.T("فایل انتخاب شد؛ «بررسی فایل» را بزنید.", "File selected; press the check button.");
    }

    private void BtnDeepScanRun_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(nameof(BtnDeepScanRun_Click), async () =>
    {
        if (_deepCheckBusy) return;
        var path = DeepScanPathBox.Text?.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(path))
        {
            DeepScanStatus.Text = Loc.T("مسیر فایل خالی است.", "The file path is empty.");
            return;
        }
        if (!File.Exists(path))
        {
            DeepScanStatus.Text = Loc.T("فایل پیدا نشد.", "The file was not found.");
            return;
        }
        _deepCheckBusy = true;
        BtnDeepScanRun.IsEnabled = false;
        DeepScanResults.Children.Clear();
        try
        {
            DeepScanStatus.Text = Loc.T("در حال بررسی فایل…", "Checking the file…");
            // Task.Run(Func<Task<T>>) واکشی می‌شود (Unwrap)؛ نوشتن مستقیم async lambda
            // همان کار را می‌کند و یک لایه Task اضافه نمی‌سازد.
            var result = await Task.Run(async () => await RunDeepCheckAsync(path)).ConfigureAwait(true);
            RenderDeepCheck(path, result);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or HttpRequestException or System.Security.SecurityException)
        {
            DeepScanStatus.Text = Loc.T($"بررسی ناموفق بود: {ex.Message}", $"The check failed: {ex.Message}");
        }
        finally
        {
            _deepCheckBusy = false;
            BtnDeepScanRun.IsEnabled = true;
        }
    });

    private sealed record DeepCheckOutcome(
        string Sha256,
        long Size,
        string? YaraRule,
        string? YaraFamily,
        string? YaraThreat,
        string? YaraSeverity,
        string? YaraDetails,
        bool VirusTotalConfigured,
        string? VirusTotalError,
        IReadOnlyList<VendorVerdict> Verdicts,
        string? ConsensusDetails,
        bool CloudConfigured = false,
        string? CloudError = null);

    /// <summary>
    /// سقف حافظهٔ «بررسی عمیق»: خواندن یک فایل ۱۲۸ مگابایتی و بعد کپی حروف‌کوچک‌شده
    /// دو بافر بزرگ هم‌زمان را در حافظهٔ برنامه نگه می‌داشت. بالای این سقف فایل
    /// جریانی هش می‌شود (بدون بارگذاری کامل در حافظه).
    /// </summary>
    private const long DeepCheckMaxInMemoryBytes = 32L * 1024 * 1024;

    private async Task<DeepCheckOutcome> RunDeepCheckAsync(string path)
    {
        var info = new FileInfo(path);
        var bytes = info.Length <= DeepCheckMaxInMemoryBytes
            ? await File.ReadAllBytesAsync(path).ConfigureAwait(false)
            : Array.Empty<byte>();
        var sha = bytes.Length > 0
            ? Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant()
            : await HashFileAsync(path).ConfigureAwait(false);

        // قواعد YARA محلی: همان تطبیق‌دهنده‌ای که موتور در اسکن کامل استفاده می‌کند.
        string? rule = null, family = null, threat = null, severity = null, details = null;
        if (bytes.Length > 0)
        {
            // نسخهٔ حروف‌کوچک‌شده فقط وقتی ساخته می‌شود که پایگاه امضا به آن نیاز داشته
            // باشد؛ و پس از تطبیق همان لحظه رها می‌شود (یک بافر اضافه، نه دو تا).
            byte[]? upper = null;
            if (_engine.Database.NeedsCaseFold)
            {
                upper = new byte[bytes.Length];
                for (var i = 0; i < bytes.Length; i++)
                {
                    var b = bytes[i];
                    upper[i] = b >= (byte)'a' && b <= (byte)'z' ? (byte)(b - 32) : b;
                }
            }
            // همان گاردی که موتور اسکن دارد: ناسازگاری گذرای ایندکس نباید
            // «بررسی عمیق» را بیندازد.
            (Manticore.Core.Signatures.YaraRule Rule, Manticore.Core.Signatures.SignatureEntry Source, string? Identifier)? match = null;
            try { match = _engine.Database.MatchRules(bytes, upper ?? Array.Empty<byte>()); }
            catch (IndexOutOfRangeException) { _engine.Database.RebuildIndex(); }
            upper = null;
            if (match is { } m)
            {
                rule = m.Rule.Name;
                family = m.Rule.Family;
                threat = m.Source.Name;
                severity = m.Source.Severity;
                details = m.Identifier is null ? null : $"pattern: {m.Identifier}";
            }
        }

        // VirusTotal: فقط وقتی کلید در محیط تنظیم شده باشد؛ هش فرستاده می‌شود نه محتوا.
        var configured = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(VirusTotalEngine.ApiKeyEnvironmentVariable));
        string? vtError = null;
        IReadOnlyList<VendorVerdict> verdicts = Array.Empty<VendorVerdict>();
        string? consensusDetails = null;
        if (configured)
        {
            try
            {
                using var vt = new VirusTotalEngine();
                var identity = new FileIdentity(sha, info.Length, info.Name, path);
                var verdict = await vt.CheckAsync(identity).ConfigureAwait(false);
                if (verdict is not null) verdicts = new[] { verdict };
                else consensusDetails = Loc.T("VirusTotal این هش را نمی‌شناسد.", "VirusTotal does not know this hash.");
            }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or IOException
                or System.Text.Json.JsonException or TaskCanceledException)
            {
                vtError = ex.Message;
            }
        }

        // شهرت ابری Manticore: مستقل از VirusTotal و فقط وقتی کلیدش در محیط باشد.
        // هش SHA-256 می‌رود، محتوا هرگز؛ خطا فقط به‌عنوان یک خط هشدار نمایش داده می‌شود.
        string? cloudError = null;
        var cloudConfigured = !string.IsNullOrWhiteSpace(
            Environment.GetEnvironmentVariable(ManticoreCloudEngine.ApiKeyEnvironmentVariable));
        if (cloudConfigured)
        {
            try
            {
                using var cloud = new ManticoreCloudEngine();
                var identity = new FileIdentity(sha, info.Length, info.Name, path);
                var cloudVerdict = await cloud.CheckAsync(identity).ConfigureAwait(false);
                if (cloudVerdict is not null) verdicts = verdicts.Append(cloudVerdict).ToArray();
            }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or IOException
                or System.Text.Json.JsonException or TaskCanceledException or ArgumentException)
            {
                cloudError = ex.Message;
            }
        }

        return new DeepCheckOutcome(sha, info.Length, rule, family, threat, severity, details,
            configured, vtError, verdicts, consensusDetails, cloudConfigured, cloudError);
    }

    private static async Task<string> HashFileAsync(string path)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            64 * 1024, useAsync: true);
        using var sha = SHA256.Create();
        var hash = await sha.ComputeHashAsync(stream).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private void RenderDeepCheck(string path, DeepCheckOutcome outcome)
    {
        DeepScanResults.Children.Clear();
        var lines = new List<(string Text, string Kind)>
        {
            (Loc.T($"فایل: {Path.GetFileName(path)} · {FormatBytes(outcome.Size)}", $"File: {Path.GetFileName(path)} · {FormatBytes(outcome.Size)}"), "info"),
            ($"SHA-256: {outcome.Sha256}", "info"),
        };
        if (outcome.YaraRule is not null)
        {
            lines.Add((Loc.T($"YARA: قاعدهٔ «{outcome.YaraRule}» تطبیق کرد" +
                             (outcome.YaraFamily is null ? "" : $" (خانواده {outcome.YaraFamily})") +
                             (outcome.YaraDetails is null ? "" : $" — {outcome.YaraDetails}"),
                $"YARA: rule \"{outcome.YaraRule}\" matched" +
                (outcome.YaraFamily is null ? "" : $" (family {outcome.YaraFamily})") +
                (outcome.YaraDetails is null ? "" : $" — {outcome.YaraDetails}")), "bad"));
        }
        else
        {
            lines.Add((Loc.T($"YARA: هیچ‌کدام از {Fa(_engine.YaraRuleCount)} قاعده تطبیق نکرد",
                $"YARA: none of the {Fa(_engine.YaraRuleCount)} rules matched"), "ok"));
        }

        if (!outcome.VirusTotalConfigured)
        {
            lines.Add((Loc.T($"VirusTotal: کلید تنظیم نشده — متغیر {VirusTotalEngine.ApiKeyEnvironmentVariable} را تنظیم کنید",
                $"VirusTotal: no API key — set {VirusTotalEngine.ApiKeyEnvironmentVariable}"), "warn"));
        }
        else if (outcome.VirusTotalError is not null)
        {
            lines.Add((Loc.T($"VirusTotal: خطا — {outcome.VirusTotalError}", $"VirusTotal: error — {outcome.VirusTotalError}"), "warn"));
        }
        else if (outcome.Verdicts.Count == 0)
        {
            lines.Add(("VirusTotal: " + (outcome.ConsensusDetails ?? Loc.T("پاسخی دریافت نشد", "no verdict")), "warn"));
        }
        else
        {
            foreach (var v in outcome.Verdicts.Where(v => v.Source != "manticore-cloud"))
                lines.Add(($"{v.Vendor}: {(v.Detected ? v.MalwareName ?? Loc.T("آلوده", "malicious") : Loc.T("پاک", "clean"))}",
                    v.Detected ? "bad" : "ok"));
        }

        // شهرت ابری Manticore (فقط هش SHA-256 فرستاده می‌شود).
        if (!outcome.CloudConfigured)
        {
            lines.Add((Loc.T($"شهرت ابری Manticore: کلید تنظیم نشده — متغیر {ManticoreCloudEngine.ApiKeyEnvironmentVariable}",
                $"Manticore cloud: no API key — set {ManticoreCloudEngine.ApiKeyEnvironmentVariable}"), "warn"));
        }
        else if (outcome.CloudError is not null)
        {
            lines.Add((Loc.T($"شهرت ابری Manticore: خطا — {outcome.CloudError}",
                $"Manticore cloud: error — {outcome.CloudError}"), "warn"));
        }
        else
        {
            var cloudVerdict = outcome.Verdicts.FirstOrDefault(v => v.Source == "manticore-cloud");
            lines.Add(cloudVerdict is null
                ? (Loc.T("شهرت ابری Manticore: پاسخی دریافت نشد", "Manticore cloud: no verdict"), "warn")
                : ($"ManticoreCloud: {(cloudVerdict.Detected ? cloudVerdict.MalwareName ?? Loc.T("آلوده", "malicious") : Loc.T("پاک", "clean"))}",
                    cloudVerdict.Detected ? "bad" : "ok"));
        }

        foreach (var (text, kind) in lines)
            DeepScanResults.Children.Add(DeepCheckRow(text, kind));

        var hasThreat = outcome.YaraRule is not null || outcome.Verdicts.Any(v => v.Detected);
        DeepScanStatus.Text = hasThreat
            ? Loc.T("نتیجه: نشانهٔ تهدید دیده شد — برای قرنطینه، اسکن کامل را اجرا کنید یا فایل را در قرنطینه بررسی کنید.",
                "Result: indicators of a threat — run a full scan or handle the file in Quarantine.")
            : Loc.T("نتیجه: هیچ نشانه‌ای دیده نشد.", "Result: no indicators found.");
        AddActivity(hasThreat ? "warn" : "ok", Loc.T(
            $"بررسی عمیق {Path.GetFileName(path)}: {(hasThreat ? "نشانهٔ تهدید" : "بدون نشانه")}",
            $"Deep check {Path.GetFileName(path)}: {(hasThreat ? "threat indicators" : "no indicators")}"));
    }

    private static readonly Lazy<Brush> DeepWarnBrush = new(() => FrozenBrush(Color.FromRgb(0xF5, 0xA6, 0x23)));
    private static readonly Lazy<Brush> DeepBadBrush = new(() => FrozenBrush(Color.FromRgb(0xF8, 0x71, 0x71)));

    private static Brush FrozenBrush(Color color)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    private Border DeepCheckRow(string text, string kind)
    {
        var brush = kind switch
        {
            "ok" => (Brush)FindResource("AccentBrush"),
            "warn" => DeepWarnBrush.Value,
            "bad" => DeepBadBrush.Value,
            _ => (Brush)FindResource("TextBrush"),
        };
        return new Border
        {
            Background = (Brush)FindResource("CardAltBrush"),
            BorderBrush = (Brush)FindResource("LineSoftBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10, 7, 10, 7),
            Margin = new Thickness(0, 0, 0, 6),
            Child = new TextBlock
            {
                Text = text,
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap,
                Foreground = brush,
            },
        };
    }
}
