using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.Settings;
using Manticore.Core.Signatures;
using Manticore.Firewall;
using Manticore.Realtime;
using Manticore.Realtime.Etw;
using Manticore.Update;
using IOPath = System.IO.Path;

namespace Manticore.App;

public partial class MainWindow
{
    // ---------------- state / formatting ----------------

    private string StateFile => IOPath.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "ui-state.json");

    private void LoadState()
    {
        try
        {
            if (!File.Exists(StateFile)) return;
            // سقف عمق ۳۲ مثل بقیهٔ مرزهای JSON: فایل وضعیت هم ورودی بیرونی است و
            // یک سند تودرتوی دست‌ساز می‌توانست پشته را در حین تجزیه خالی کند.
            var state = JsonSerializer.Deserialize<UiState>(File.ReadAllText(StateFile),
                new JsonSerializerOptions { MaxDepth = 32 });
            if (state is null) return;
            _lastFullScanUtc = state.LastFullScanUtc;
            if (!string.IsNullOrWhiteSpace(state.Language)) _language = state.Language;
            foreach (var kv in state.History) _history[kv.Key] = kv.Value;
            var cutoff = DateTime.Today.AddDays(-60).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            foreach (var key in _history.Keys.Where(k => string.CompareOrdinal(k, cutoff) < 0).ToList())
                _history.Remove(key);
            if (state.ScanHistory is not null)
            {
                _scanHistory.Clear();
                _scanHistory.AddRange(state.ScanHistory.Take(12));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.Text.Json.JsonException or NotSupportedException)
        {
            // A corrupt UI state must never stop the app from starting.
            Manticore.Core.Diagnostics.AppLog.Swallow("MainWindow.LoadState", ex);
        }
    }

    private void SaveState()
    {
        try
        {
            Directory.CreateDirectory(IOPath.GetDirectoryName(StateFile)!);
            var state = new UiState
            {
                LastFullScanUtc = _lastFullScanUtc,
                Language = _language,
                History = new Dictionary<string, int>(_history),
                ScanHistory = new List<ScanHistoryRow>(_scanHistory),
            };
            File.WriteAllText(StateFile, JsonSerializer.Serialize(state));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or NotSupportedException or System.Text.Json.JsonException)
        {
            // Persisting dashboard history is best-effort.
            Manticore.Core.Diagnostics.AppLog.Swallow("MainWindow.SaveState", ex);
        }
    }

    private void AddHistoryToday(int delta)
    {
        var key = DateTime.Today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        _history.TryGetValue(key, out var current);
        _history[key] = current + delta;
        SaveState();
    }

    private static string RelativeFa(DateTime? utc)
    {
        if (utc is null) return Loc.T("انجام نشده", "Never");
        var span = DateTime.UtcNow - utc.Value;
        if (span.TotalMinutes < 1) return Loc.T("همین حالا", "Just now");
        if (span.TotalHours < 1)
        {
            var m = (long)span.TotalMinutes;
            return Loc.T($"{Fa(m)} دقیقه پیش", $"{Fa(m)} {Loc.Plural(m, "minute", "minutes")} ago");
        }
        if (span.TotalDays < 1)
        {
            var h = (long)span.TotalHours;
            return Loc.T($"{Fa(h)} ساعت پیش", $"{Fa(h)} {Loc.Plural(h, "hour", "hours")} ago");
        }
        var d = (long)span.TotalDays;
        return Loc.T($"{Fa(d)} روز پیش", $"{Fa(d)} {Loc.Plural(d, "day", "days")} ago");
    }

    private static string SeverityFa(string severity) => severity.ToLowerInvariant() switch
    {
        "critical" => Loc.T("بحرانی", "Critical"),
        "high" => Loc.T("بالا", "High"),
        "medium" => Loc.T("متوسط", "Medium"),
        "low" => Loc.T("کم", "Low"),
        _ => severity
    };

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return Loc.T($"{Fa(bytes)} بایت", $"{Fa(bytes)} {Loc.Plural(bytes, "byte", "bytes")}");
        if (bytes < 1024 * 1024) return Loc.T($"{Fa(bytes / 1024)} کیلوبایت", $"{Fa(bytes / 1024)} KB");
        return Loc.T($"{Fa(bytes / (1024 * 1024))} مگابایت", $"{Fa(bytes / (1024 * 1024))} MB");
    }

    private static readonly string[] FaDigitChars = { "۰", "۱", "۲", "۳", "۴", "۵", "۶", "۷", "۸", "۹" };
    private static readonly string[] MonthNames =
    {
        "فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور",
        "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"
    };
    private static readonly string[] DayNames =
    {
        "یکشنبه", "دوشنبه", "سه‌شنبه", "چهارشنبه", "پنجشنبه", "جمعه", "شنبه"
    };

    private static string Fa(long n)
    {
        var s = n.ToString(CultureInfo.InvariantCulture);
        if (Loc.IsEnglish) return s;
        // همان مسیر سریع Loc.ToPersianDigits: بدون کپی/تخصیص اضافه وقتی رقمی نباشد.
        return Loc.ToPersianDigits(s);
    }

    private static string PersianDate(DateTime dt)
    {
        if (Loc.IsEnglish)
            return dt.ToString("MMM d, yyyy", CultureInfo.InvariantCulture);
        var pc = new PersianCalendar();
        return $"{DayNames[(int)dt.DayOfWeek]} {Fa(pc.GetDayOfMonth(dt))} {MonthNames[pc.GetMonth(dt) - 1]} {Fa(pc.GetYear(dt))}";
    }

    /// <summary>
    /// براش ثابت برای رنگ‌های hex ثابت UI. قبلاً هر فراخوانی یک SolidColorBrush تازه
    /// می‌ساخت و هر ردیف فهرست/نمودار در هر بازسازی چند براش تازه به درخت بصری می‌داد؛
    /// اکنون براش یخ‌زده یک بار ساخته می‌شود و بین همهٔ ردیف‌ها مشترک است.
    /// </summary>
    private static SolidColorBrush B(string hex)
    {
        lock (BrushCacheGate)
        {
            if (BrushCache.TryGetValue(hex, out var cached)) return cached;
            var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
            brush.Freeze();
            BrushCache[hex] = brush;
            return brush;
        }
    }

    private static readonly Dictionary<string, SolidColorBrush> BrushCache = new(StringComparer.Ordinal);
    private static readonly object BrushCacheGate = new();
}
