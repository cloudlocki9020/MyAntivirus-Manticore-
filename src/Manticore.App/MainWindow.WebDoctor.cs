using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Manticore.Core.ThreatManagement;
using System.IO;
using Manticore.Core.Diagnostics;

namespace Manticore.App;

public partial class MainWindow
{
    private NetworkDoctorService? _webDoctor;
    private bool _webDoctorBusy;

    // براش‌های ثابت وضعیت (یک بار ساخته، برای همهٔ ردیف‌ها مشترک).
    private static readonly Lazy<Brush> DoctorOkBrush = new(() => DoctorBrush(0x3D, 0xDC, 0x97));
    private static readonly Lazy<Brush> DoctorBadBrush = new(() => DoctorBrush(0xF8, 0x71, 0x71));

    private static Brush DoctorBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    private NetworkDoctorService WebDoctor => _webDoctor ??= new NetworkDoctorService();

    private void BtnWebDoctorScan_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(nameof(BtnWebDoctorScan_Click), async () =>
    {
        if (_webDoctorBusy) return;
        _webDoctorBusy = true;
        try
        {
            WebDoctorStatus.Text = Loc.T("در حال بررسی وضعیت شبکه…", "Checking network status…");
            WebDoctorSummary.Visibility = Visibility.Collapsed;
            WebDoctorFindings.Children.Clear();
            WebDoctorFixes.Children.Clear();

            var diagnosis = await Task.Run(() => WebDoctor.RunFull(repair: false));
            RenderWebDoctor(diagnosis);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or IOException or UnauthorizedAccessException or TimeoutException)
        {
            AppLog.Swallow("MainWindow.WebDoctor.Diagnose", ex);
            WebDoctorStatus.Text = Loc.T($"عیب‌یابی ناموفق بود: {ex.Message}", $"Diagnosis failed: {ex.Message}");
        }
        finally
        {
            _webDoctorBusy = false;
        }
    });

    private void BtnWebDoctorFix_Click(object sender, RoutedEventArgs e) => RunHandlerAsync(nameof(BtnWebDoctorFix_Click), async () =>
    {
        if (_webDoctorBusy) return;
        _webDoctorBusy = true;
        try
        {
            WebDoctorStatus.Text = Loc.T("در حال ترمیم خودکار شبکه… (چند ثانیه طول می‌کشد)", "Repairing the network automatically… (this takes a few seconds)");
            WebDoctorFixes.Children.Clear();

            var diagnosis = await Task.Run(() => WebDoctor.RunFull(repair: true));
            RenderWebDoctor(diagnosis);
            AddActivity("info", Loc.T($"دکتر وب: {diagnosis.Summary}", $"Web Doctor: {diagnosis.Summary}"));
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or IOException or UnauthorizedAccessException or TimeoutException)
        {
            AppLog.Swallow("MainWindow.WebDoctor.Repair", ex);
            WebDoctorStatus.Text = Loc.T($"ترمیم ناموفق بود: {ex.Message}", $"Repair failed: {ex.Message}");
        }
        finally
        {
            _webDoctorBusy = false;
        }
    });

    private void RenderWebDoctor(NetworkDiagnosis diagnosis)
    {
        WebDoctorSummary.Visibility = Visibility.Visible;
        WebDoctorSummary.Text = diagnosis.Summary;
        WebDoctorSummary.Foreground = diagnosis.InternetReachable
            ? (Brush)FindResource("AccentBrush")
            : DoctorBadBrush.Value;

        WebDoctorFindings.Children.Clear();
        foreach (var finding in diagnosis.Findings)
            WebDoctorFindings.Children.Add(FindingCard(finding));

        WebDoctorFixes.Children.Clear();
        foreach (var fix in diagnosis.Fixes)
            WebDoctorFixes.Children.Add(FixRow(fix));

        WebDoctorStatus.Text = diagnosis.InternetReachable
            ? Loc.T("اتصال به اینترنت برقرار است.", "Internet connection is up.")
            : Loc.T("اتصال به اینترنت هنوز برقرار نیست.", "Internet connection is still down.");
    }

    private Border FindingCard(NetworkFinding finding)
    {
        var panel = new StackPanel();
        panel.Children.Add(new TextBlock
        {
            Text = finding.Title,
            FontWeight = FontWeights.SemiBold,
            FontSize = 12.5,
            Foreground = (Brush)FindResource("TextBrush"),
        });
        panel.Children.Add(new TextBlock
        {
            Text = finding.Detail,
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 2, 0, 0),
            Foreground = (Brush)FindResource("MutedBrush"),
        });
        return new Border
        {
            Background = (Brush)FindResource("CardAltBrush"),
            BorderBrush = (Brush)FindResource("LineSoftBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(12, 9, 12, 9),
            Margin = new Thickness(0, 0, 0, 6),
            Child = panel,
        };
    }

    private Border FixRow(NetworkFixResult fix)
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var text = new StackPanel();
        text.Children.Add(new TextBlock
        {
            Text = fix.Title,
            FontSize = 12,
            Foreground = (Brush)FindResource("TextBrush"),
        });
        if (!string.IsNullOrWhiteSpace(fix.Detail))
            text.Children.Add(new TextBlock
            {
                Text = fix.Detail,
                FontSize = 11,
                TextWrapping = TextWrapping.Wrap,
                Foreground = (Brush)FindResource("MutedBrush"),
            });
        grid.Children.Add(text);

        var state = new TextBlock
        {
            Text = fix.Success ? Loc.T("انجام شد", "Done") : Loc.T("ناموفق", "Failed"),
            FontSize = 11,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center,
            Foreground = fix.Success ? DoctorOkBrush.Value : DoctorBadBrush.Value,
        };
        Grid.SetColumn(state, 1);
        grid.Children.Add(state);

        return new Border
        {
            Background = (Brush)FindResource("CardAltBrush"),
            BorderBrush = (Brush)FindResource("LineSoftBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(12, 8, 12, 8),
            Margin = new Thickness(0, 0, 0, 6),
            Child = grid,
        };
    }
}
