using System;
using System.ComponentModel;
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
using Manticore.Core.Diagnostics;

namespace Manticore.App;

public partial class MainWindow
{
    // ---------------- quarantine ----------------

    private string _quarantineFolderFilter = string.Empty;
    private readonly HashSet<string> _quarantineChecked = new(StringComparer.Ordinal);

    private void RefreshQuarantine()
    {
        var records = _quarantine.Records;
        var all = new List<QuarantineRecord>(records.Count);
        foreach (var r in records) all.Add(r);
        all.Sort(static (a, b) => b.QuarantinedAt.CompareTo(a.QuarantinedAt));
        // تیک‌های مربوط به مواردی که دیگر در قرنطینه نیستند پاک می‌شوند. قبلاً این
        // بررسی برای هر شناسهٔ تیک‌خورده یک پیمایش کامل all.Any(...) بود (O(n·m))؛
        // اکنون یک عبور روی all و مقایسهٔ O(1).
        if (_quarantineChecked.Count > 0)
        {
            var present = new HashSet<string>(all.Count, StringComparer.Ordinal);
            foreach (var r in all) present.Add(r.Id);
            _quarantineChecked.RemoveWhere(id => !present.Contains(id));
        }
        var folder = _quarantineFolderFilter;
        List<QuarantineRecord> visible;
        if (string.IsNullOrWhiteSpace(folder)) visible = all;
        else
        {
            visible = new List<QuarantineRecord>(all.Count);
            foreach (var r in all)
                if (QuarantineManager.IsUnderFolder(r.OriginalPath, folder)) visible.Add(r);
        }

        var rows = new List<QuarantineRow>(visible.Count);
        foreach (var r in visible)
        {
            var row = new QuarantineRow
            {
                Id = r.Id,
                ThreatName = r.ThreatName,
                PathText = r.OriginalPath,
                SeverityText = SeverityFa(r.Severity),
                MetaText = $"{FormatBytes(r.Size)} · {r.QuarantinedAt.ToLocalTime():yyyy/MM/dd HH:mm}",
                // بازیابی فقط تا وقتی معنا دارد که خود فایل رمزشده هنوز روی دیسک باشد.
                CanRestore = File.Exists(r.EncryptedFile),
                // تیک‌های کاربر با هر بازسازی فهرست (مثلاً پس از بازیابی یک مورد) حفظ می‌شوند.
                IsChecked = _quarantineChecked.Contains(r.Id)
            };
            row.PropertyChanged += QuarantineRow_PropertyChanged;
            rows.Add(row);
        }

        // سازندهٔ پنجره این متد را پیش از LoadEngine/InitializeComponent کامل صدا
        // می‌زند؛ کنترل‌ها ممکن است هنوز مقدار نداشته باشند، پس همه گارد null دارند.
        if (QuarantineList is null) return;
        QuarantineList.ItemsSource = rows;
        if (QuarantineEmpty is not null)
            QuarantineEmpty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        QuarantineList.Visibility = rows.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        if (QuarantineSummary is not null)
            QuarantineSummary.Text = all.Count == 0
                ? Loc.T("فایل آلوده‌ای قرنطینه نشده است.", "No infected files are quarantined.")
                : Loc.T($"{Fa(all.Count)} فایل در قرنطینه نگهداری می‌شود.",
                    all.Count == 1 ? "1 file is quarantined." : $"{Fa(all.Count)} files are quarantined.");
        if (NavQuarantineCount is not null) NavQuarantineCount.Text = Fa(all.Count);
        if (BtnRestore is not null) BtnRestore.IsEnabled = false;
        if (BtnDelete is not null) BtnDelete.IsEnabled = false;
        BtnRestoreAll.IsEnabled = all.Count > 0;
        BtnRestoreFolder.IsEnabled = all.Count > 0 && !string.IsNullOrWhiteSpace(QuarantineFolderBox.Text);
        UpdateQuarantineSelectionUi();
    }

    private void QuarantineRow_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(QuarantineRow.IsChecked) || sender is not QuarantineRow row) return;
        if (row.IsChecked) _quarantineChecked.Add(row.Id);
        else _quarantineChecked.Remove(row.Id);
        UpdateQuarantineSelectionUi();
    }

    private void UpdateQuarantineSelectionUi()
    {
        var rows = QuarantineList.ItemsSource as List<QuarantineRow> ?? new List<QuarantineRow>();
        int checkedCount = rows.Count(r => r.IsChecked);
        BtnRestoreSelected.IsEnabled = checkedCount > 0;
        BtnDeleteSelected.IsEnabled = checkedCount > 0;
        BtnQuarantineSelectAll.Content = rows.Count > 0 && checkedCount == rows.Count
            ? Loc.T("برداشتن همهٔ تیک‌ها", "Clear all ticks")
            : Loc.T("انتخاب همه", "Select all");
        BtnQuarantineSelectAll.IsEnabled = rows.Count > 0;
        QuarantineSelectionSummary.Text = checkedCount == 0
            ? Loc.T("هیچ موردی تیک نخورده است.", "No item is ticked.")
            : Loc.T($"{Fa(checkedCount)} مورد از {Fa(rows.Count)} تیک خورده است.",
                checkedCount == 1 ? $"1 of {rows.Count} items is ticked." : $"{Fa(checkedCount)} of {Fa(rows.Count)} items are ticked.");
    }

    private void BtnQuarantineSelectAll_Click(object sender, RoutedEventArgs e)
    {
        var rows = QuarantineList.ItemsSource as List<QuarantineRow>;
        if (rows is null || rows.Count == 0) return;
        bool allChecked = rows.All(r => r.IsChecked);
        foreach (var row in rows) row.IsChecked = !allChecked;
        UpdateQuarantineSelectionUi();
    }

    private void BtnRestoreSelected_Click(object sender, RoutedEventArgs e)
    {
        var rows = (QuarantineList.ItemsSource as List<QuarantineRow>)?.Where(r => r.IsChecked).ToList();
        if (rows is null || rows.Count == 0) return;
        var results = new List<QuarantineRestoreResult>();
        var recordById = _quarantine.Records.ToDictionary(r => r.Id, StringComparer.Ordinal);
        foreach (var row in rows)
        {
            var record = recordById.TryGetValue(row.Id, out var rec)
                ? rec
                : new QuarantineRecord
                {
                    Id = row.Id, OriginalPath = row.PathText, ThreatName = row.ThreatName,
                    Severity = "", EncryptedFile = "", Sha256 = ""
                };
            try
            {
                _quarantine.Restore(row.Id);
                results.Add(new QuarantineRestoreResult(record, true, null));
                _quarantineChecked.Remove(row.Id);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
                or ArgumentException or NotSupportedException or System.Security.SecurityException
                or InvalidOperationException or System.Text.Json.JsonException)
            {
                results.Add(new QuarantineRestoreResult(record, false, ex.Message));
                AppLog.Swallow("MainWindow.Quarantine.RestoreSelected", ex, row.Id);
            }
        }
        ReportRestoreResults(results, Loc.T("بازیابی انتخاب‌شده‌ها", "Restore selected"));
    }

    private void BtnDeleteSelected_Click(object sender, RoutedEventArgs e)
    {
        var rows = (QuarantineList.ItemsSource as List<QuarantineRow>)?.Where(r => r.IsChecked).ToList();
        if (rows is null || rows.Count == 0) return;
        var answer = MessageBox.Show(this,
            Loc.T($"{Fa(rows.Count)} مورد تیک‌خورده برای همیشه حذف شوند؟ این کار برگشت‌پذیر نیست.",
                  $"{rows.Count} ticked item(s) will be deleted permanently. This cannot be undone."),
            Loc.T("حذف انتخاب‌شده‌ها", "Delete selected"), MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;
        int deleted = 0;
        foreach (var row in rows)
        {
            try
            {
                _quarantine.Delete(row.Id);
                _quarantineChecked.Remove(row.Id);
                deleted++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
                or ArgumentException or NotSupportedException or System.Security.SecurityException
                or InvalidOperationException or System.Text.Json.JsonException)
            {
                AppLog.Swallow("MainWindow.Quarantine.DeleteSelected", ex, row.Id);
            }
        }
        AddActivity("info", Loc.T($"{Fa(deleted)} مورد برای همیشه حذف شد", $"{deleted} item(s) permanently deleted"));
        RefreshQuarantine();
    }

    private void QuarantineFolderBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        var raw = (QuarantineFolderBox.Text ?? string.Empty).Trim().Trim('"');
        // تا وقتی مسیر کامل نیست فهرست فیلتر نمی‌شود؛ با تایپ کامل، فقط موارد همان پوشه دیده می‌شوند.
        var filter = string.IsNullOrWhiteSpace(raw) || !IsCompletePath(raw) ? string.Empty : raw;
        if (!string.Equals(filter, _quarantineFolderFilter, StringComparison.Ordinal))
        {
            _quarantineFolderFilter = filter;
            RefreshQuarantine();
        }
        else
        {
            BtnRestoreFolder.IsEnabled = _quarantine.Records.Count > 0 && !string.IsNullOrWhiteSpace(raw);
        }
    }

    private static bool IsCompletePath(string path)
    {
        try { return IOPath.IsPathFullyQualified(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException) { return false; }
    }

    private bool _restoreAllBusy;

    private async void BtnRestoreAll_Click(object sender, RoutedEventArgs e)
    {
        if (_quarantine.Records.Count == 0) return;
        if (!_quarantine.Records.Any(r => File.Exists(r.EncryptedFile)))
        {
            MessageBox.Show(this, Loc.T("فایل‌های رمزشدهٔ قرنطینه روی دیسک پیدا نشد؛ چیزی برای بازیابی نیست.",
                                        "The encrypted quarantine files were not found on disk; nothing to restore."),
                Loc.T("بازیابی همه", "Restore all"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        // RestoreAll ده‌ها فایل را رمزگشایی و روی دیسک می‌نویسد؛ اجرای آن روی
        // رشتهٔ UI پنجره را قفل می‌کرد. حالا در پس‌زمینه اجرا می‌شود و دکمه
        // تا پایان کار غیرفعال است.
        if (_restoreAllBusy) return;
        _restoreAllBusy = true;
        BtnRestoreAll.IsEnabled = false;
        try
        {
            // await (نه GetAwaiter().GetResult()): بلوکه کردن رشتهٔ UI روی یک
            // Task پس‌زمینه پنجره را قفل و در بدترین حالت deadlock می‌کرد.
            var results = await Task.Run(() => _quarantine.RestoreAll()).ConfigureAwait(true);
            _quarantineFolderFilter = string.Empty;
            _quarantineChecked.Clear();
            QuarantineFolderBox.Text = string.Empty;
            ReportRestoreResults(results, Loc.T("بازیابی همه", "Restore all"));
        }
        finally
        {
            _restoreAllBusy = false;
            BtnRestoreAll.IsEnabled = _quarantine.Records.Count > 0;
        }
    }

    private void BtnRestoreFolder_Click(object sender, RoutedEventArgs e)
    {
        var folder = (QuarantineFolderBox.Text ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(folder))
        {
            MessageBox.Show(this, Loc.T("مسیر پوشه را وارد کنید.", "Enter a folder path."),
                Loc.T("بازیابی پوشه", "Restore folder"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        // پوشه لازم نیست الان روی دیسک باشد (ممکن است بعد از قرنطینه پاک شده باشد)؛
        // مهم این است که مسیر یک مسیر کامل و معتبر باشد.
        if (!IsCompletePath(folder))
        {
            MessageBox.Show(this, Loc.T($"مسیر پوشه معتبر نیست: {folder}", $"Not a valid folder path: {folder}"),
                Loc.T("بازیابی پوشه", "Restore folder"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        IReadOnlyList<QuarantineRestoreResult> results;
        try { results = _quarantine.RestoreFolder(folder); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            MessageBox.Show(this, Loc.T($"مسیر پوشه معتبر نیست: {folder}", $"Not a valid folder path: {folder}"),
                Loc.T("بازیابی پوشه", "Restore folder"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (results.Count == 0)
        {
            MessageBox.Show(this,
                Loc.T($"هیچ فایل قرنطینه‌شده‌ای مربوط به این پوشه پیدا نشد: {folder}",
                      $"No quarantined file belongs to this folder: {folder}"),
                Loc.T("بازیابی پوشه", "Restore folder"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        _quarantineFolderFilter = string.Empty;
        QuarantineFolderBox.Text = string.Empty;
        ReportRestoreResults(results, Loc.T("بازیابی پوشه", "Restore folder"));
    }

    /// <summary>
    /// نتیجهٔ بازیابی گروهی را هم در «فعالیت‌های اخیر» ثبت می‌کند و هم (در صورت خطا) به کاربر می‌گوید.
    /// </summary>
    private void ReportRestoreResults(IReadOnlyList<QuarantineRestoreResult> results, string label)
    {
        if (results.Count == 0) return;
        int ok = results.Count(r => r.Success);
        int failed = results.Count - ok;
        if (ok > 0)
            AddActivity("ok", Loc.T($"{Fa(ok)} فایل از قرنطینه بازیابی شد ({label})",
                $"{ok} file(s) restored from quarantine ({label})"));
        if (failed > 0)
            AddActivity("warn", Loc.T($"{Fa(failed)} فایل بازیابی نشد ({label})",
                $"{failed} file(s) could not be restored ({label})"));
        RefreshQuarantine();
        if (failed > 0)
        {
            var first = results.First(r => !r.Success);
            MessageBox.Show(this,
                Loc.T($"{Fa(ok)} فایل بازیابی شد و {Fa(failed)} فایل ناموفق بود.\nنمونه: {first.Record.OriginalPath}\n{first.Error}",
                      $"{ok} file(s) restored, {failed} failed.\nExample: {first.Record.OriginalPath}\n{first.Error}"),
                Loc.T("بازیابی ناقص بود", "Restore incomplete"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void QuarantineList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        bool has = QuarantineList.SelectedItem is QuarantineRow;
        BtnRestore.IsEnabled = BtnDelete.IsEnabled = has;
    }

    private void BtnRestore_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineList.SelectedItem is not QuarantineRow row) return;
        try
        {
            _quarantine.Restore(row.Id);
            _quarantineChecked.Remove(row.Id);
            AddActivity("ok", Loc.T($"فایل بازیابی شد: {row.ThreatName}", $"File restored: {row.ThreatName}"));
            // اگر فهرست با فیلتر پوشه محدود شده، همان فیلتر حفظ می‌شود و فقط ردیف بازیابی‌شده حذف می‌شود.
            RefreshQuarantine();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
            or ArgumentException or NotSupportedException or System.Security.SecurityException
            or InvalidOperationException or System.Text.Json.JsonException)
        {
            AppLog.Swallow("MainWindow.Quarantine.Restore", ex, row.Id);
            MessageBox.Show(this, ex.Message, Loc.T("بازیابی ناموفق بود", "Restore failed"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnDelete_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineList.SelectedItem is not QuarantineRow row) return;
        try
        {
            _quarantine.Delete(row.Id);
            _quarantineChecked.Remove(row.Id);
            AddActivity("info", Loc.T($"فایل برای همیشه حذف شد: {row.ThreatName}", $"File permanently deleted: {row.ThreatName}"));
            RefreshQuarantine();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
            or ArgumentException or NotSupportedException or System.Security.SecurityException
            or InvalidOperationException or System.Text.Json.JsonException)
        {
            AppLog.Swallow("MainWindow.Quarantine.Delete", ex, row.Id);
            MessageBox.Show(this, ex.Message, Loc.T("حذف ناموفق بود", "Delete failed"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
