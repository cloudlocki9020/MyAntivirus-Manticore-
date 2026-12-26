using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Manticore.Core.Detection;
using Manticore.Core.Diagnostics;
using Manticore.Update;

namespace Manticore.App;

/// <summary>
/// صفحهٔ «در حال بهره‌برداری» (CISA KEV): فهرست آسیب‌پذیری‌هایی که مهاجمان
/// واقعاً از آن‌ها استفاده می‌کنند، از فید threat-intel.json، به‌علاوهٔ وضعیت
/// پوشش الگوهای اکسپلویت در موتور. این همان لایه‌ای است که هنگام اسکن، ارجاع به
/// یک CVE موجود در KEV را به تشخیص Exploit.&lt;CVE&gt; تبدیل می‌کند.
/// </summary>
public partial class MainWindow
{
    private const int KevListCap = 300;

    public sealed class KevRow
    {
        public required string Cve { get; init; }
        public required string Title { get; init; }
        public required string Meta { get; init; }
        public required string Detail { get; init; }
        public required string Badge { get; init; }
    }

    private IReadOnlyList<KevCatalog.KevEntry> _kevRows = Array.Empty<KevCatalog.KevEntry>();

    /// <summary>بارگذاری مجدد فهرست از دیسک و تازه‌سازی صفحه (دکمهٔ «بارگذاری مجدد»).</summary>
    private void RefreshKevPage()
    {
        try
        {
            // موتور ممکن است فید تازه را خوانده باشد؛ از همان منبع می‌خوانیم تا
            // صفحه با آنچه اسکن استفاده می‌کند یکی باشد.
            var kev = _engine.Kev;
            if (!kev.HasAny)
            {
                kev = KevCatalog.Load(_dataDir);
                if (kev.HasAny) _engine.ReplaceKev(kev);
            }
            var all = kev.Entries.OrderByDescending(e => e.DateAdded, StringComparer.Ordinal)
                .ThenBy(e => e.Cve, StringComparer.Ordinal).ToArray();
            _kevRows = all;

            KevTotalText.Text = Fa(all.Length);
            KevSourceText.Text = string.IsNullOrEmpty(kev.Source)
                ? Loc.T("منبع: threat-intel.json", "Source: threat-intel.json")
                : Loc.T($"منبع: {kev.Source}", $"Source: {kev.Source}");

            var ransom = kev.RansomwareCount;
            KevRansomText.Text = Fa(ransom);
            KevRansomHint.Text = all.Length > 0
                ? Loc.T($"{Fa(ransom * 100 / Math.Max(1, all.Length))}٪ از فهرست", $"{Fa(ransom * 100 / Math.Max(1, all.Length))}% of the list")
                : Loc.T("فهرست خالی است", "The list is empty");

            var catalogue = CveExploitScanner.Catalogue();
            var covered = catalogue.Count(c => kev.Contains(c.Cve));
            KevCatalogueText.Text = Fa(covered);
            KevCatalogueHint.Text = Loc.T(
                $"از {Fa(catalogue.Count)} الگوی اکسپلویت داخلی موتور",
                $"of {Fa(catalogue.Count)} built-in exploit patterns");

            KevSummaryText.Text = all.Length > 0
                ? Loc.T(
                    $"فهرست CISA KEV: {Fa(all.Length)} آسیب‌پذیری، {Fa(ransom)} مورد با کاربرد باج‌افزاری. ارجاع به هر یک از این CVEها در محتوای یک فایل، هنگام اسکن به تشخیص Exploit.<CVE> تبدیل می‌شود.",
                    $"CISA KEV: {Fa(all.Length)} vulnerabilities, {Fa(ransom)} with known ransomware use. A reference to any of these CVEs inside a scanned file becomes an Exploit.<CVE> detection.")
                : Loc.T(
                    "فهرست KEV بارگذاری نشده است. با «به‌روزرسانی فیدها» فید CISA KEV دریافت و این صفحه پر می‌شود.",
                    "The KEV list is not loaded. Use \"Update feeds\" to fetch the CISA KEV feed and populate this page.");

            KevNoteText.Text = Loc.T(
                "این فهرست از فید عمومی CISA KEV (در threat-intel.json) می‌آید و با هر به‌روزرسانی خودکار تازه می‌شود؛ نیازی به انتشار پایگاه امضای جدید نیست.",
                "This list comes from the public CISA KEV feed (in threat-intel.json) and refreshes with every automatic update; no new signed database release is needed.");

            if (NavKevCount is not null) NavKevCount.Text = Fa(all.Length);
            ApplyKevFilter();
            RefreshKevChips();
        }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException
            or System.Text.Json.JsonException or InvalidDataException or ArgumentException)
        {
            AppLog.Swallow("MainWindow.RefreshKevPage", ex);
            KevNoteText.Text = Loc.T($"خواندن فهرست KEV ناموفق بود: {ex.Message}",
                $"Reading the KEV list failed: {ex.Message}");
        }
    }

    private void KevFilter_SelectionChanged(object sender, SelectionChangedEventArgs e) => ApplyKevFilter();

    /// <summary>متن گزینه‌های فیلتر با تعداد هر دسته (فارسی/انگلیسی).</summary>
    private void RefreshKevChips()
    {
        if (KevFilterBox is null) return;
        var catalogue = CveExploitScanner.Catalogue();
        var covered = new HashSet<string>(catalogue.Select(c => c.Cve), StringComparer.OrdinalIgnoreCase);
        var coveredCount = _kevRows.Count(e => covered.Contains(e.Cve));
        var ransomCount = _kevRows.Count(e => e.Ransomware);
        var labels = new[]
        {
            Loc.T($"همه موارد ({Fa(_kevRows.Count)})", $"All ({Fa(_kevRows.Count)})"),
            Loc.T($"فقط باج‌افزاری ({Fa(ransomCount)})", $"Ransomware only ({Fa(ransomCount)})"),
            Loc.T($"دارای الگوی موتور ({Fa(coveredCount)})", $"With engine pattern ({Fa(coveredCount)})")
        };
        for (var i = 0; i < labels.Length && i < KevFilterBox.Items.Count; i++)
            if (KevFilterBox.Items[i] is ComboBoxItem item) item.Content = labels[i];
    }

    private void ApplyKevFilter()
    {
        if (KevList is null || KevEmpty is null) return;
        var mode = KevFilterBox?.SelectedIndex ?? 0;
        IEnumerable<KevCatalog.KevEntry> items = _kevRows;
        if (mode == 1) items = items.Where(e => e.Ransomware);
        else if (mode == 2)
        {
            var covered = new HashSet<string>(
                CveExploitScanner.Catalogue().Select(c => c.Cve), StringComparer.OrdinalIgnoreCase);
            items = items.Where(e => covered.Contains(e.Cve));
        }

        var matched = items.ToList();
        var shown = matched.Take(KevListCap).ToList();
        KevList.ItemsSource = shown.Select(ToRow).ToList();
        KevList.Visibility = shown.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        KevEmpty.Visibility = shown.Count > 0 ? Visibility.Collapsed : Visibility.Visible;
        KevEmpty.Text = _kevRows.Count == 0
            ? Loc.T("فهرست KEV خالی است — فیدها را به‌روزرسانی کنید.", "The KEV list is empty — update the feeds.")
            : Loc.T("هیچ موردی با این فیلتر پیدا نشد.", "No entry matches this filter.");
        KevListHint.Text = matched.Count > shown.Count
            ? Loc.T($"نمایش {Fa(shown.Count)} مورد از {Fa(matched.Count)} مورد (جدیدترین‌ها اول)",
                $"Showing {Fa(shown.Count)} of {Fa(matched.Count)} entries (newest first)")
            : Loc.T($"{Fa(shown.Count)} مورد — جدیدترین‌ها اول", $"{Fa(shown.Count)} entries — newest first");
    }

    private KevRow ToRow(KevCatalog.KevEntry e)
    {
        var vendor = string.IsNullOrWhiteSpace(e.Vendor) ? "" : e.Vendor;
        var product = string.IsNullOrWhiteSpace(e.Product) ? "" : e.Product;
        var meta = vendor.Length > 0 && product.Length > 0
            ? $"{vendor} · {product}"
            : (vendor.Length > 0 ? vendor : product);
        var added = string.IsNullOrWhiteSpace(e.DateAdded) ? "" : e.DateAdded;
        if (added.Length > 10) added = added[..10];
        var detail = string.Join(" · ", new[] { e.Cve, added, e.AttackVector ?? "", e.Cwe ?? "" }
            .Where(s => !string.IsNullOrWhiteSpace(s)));
        return new KevRow
        {
            Cve = e.Cve,
            Title = $"{e.Cve} — {e.Name}",
            Meta = meta,
            Detail = detail,
            Badge = e.Ransomware
                ? Loc.T("باج‌افزاری", "Ransomware")
                : Loc.T("در حال بهره‌برداری", "Exploited")
        };
    }

    private void BtnKevRefresh_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(
        nameof(BtnKevRefresh_Click), () =>
        {
            RefreshKevPage();
            AddActivity("ok", Loc.T("فهرست KEV از دیسک بازخوانی شد", "KEV list reloaded from disk"));
            return Task.CompletedTask;
        });

    private void BtnKevFeeds_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(
        nameof(BtnKevFeeds_Click), async () =>
        {
            // همان مسیر به‌روزرسانی امضاها: خوراک‌های عمومی تهدید (CISA KEV و…)
            // را می‌گیرد و threat-intel.json را تازه می‌کند.
            await RunUpdateAsync(UpdateSourceUrl, allowFallback: true);
            RefreshKevPage();
        });
}
