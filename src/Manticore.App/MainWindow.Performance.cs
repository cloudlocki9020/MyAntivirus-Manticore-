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
using Manticore.Core.Diagnostics;

namespace Manticore.App;

public partial class MainWindow
{
    // ---------------- performance ----------------

    private void UpdatePerf()
    {
        try
        {
            using var p = System.Diagnostics.Process.GetCurrentProcess();
            var now = DateTime.UtcNow;
            var cpuTime = p.TotalProcessorTime;
            double elapsed = Math.Max(0.1, (now - _lastCpuSample).TotalSeconds);
            // CPU کل سیستم: idle کل هسته‌ها منهای مصرف فعلی (بدون نیاز به PerformanceCounter).
            double sysCpuPct = 0;
            try
            {
                var sys = SystemDiagnostics.GetSystemCpuPercent();
                if (sys >= 0) sysCpuPct = sys;
            }
            catch (Exception ex) { AppLog.Swallow("MainWindow.Performance", ex); }
            double cpuPct = Math.Clamp((cpuTime - _lastCpuTime).TotalSeconds / elapsed / Math.Max(1, Environment.ProcessorCount) * 100.0, 0, 100);
            _lastCpuSample = now;
            _lastCpuTime = cpuTime;
            double ramMb = p.WorkingSet64 / 1048576.0;

            double diskPct = 0;
            try
            {
                var root = IOPath.GetPathRoot(Environment.SystemDirectory);
                if (!string.IsNullOrEmpty(root))
                {
                    var drive = new DriveInfo(root);
                    if (drive.IsReady && drive.TotalSize > 0)
                        diskPct = 100.0 * (drive.TotalSize - drive.AvailableFreeSpace) / drive.TotalSize;
                }
            }
            catch (Exception ex) { AppLog.Swallow("MainWindow.Performance", ex); }

            PerfCpuText.Text = $"{cpuPct:0.0}%";
            if (SystemCpuText is not null)
                SystemCpuText.Text = sysCpuPct >= 0 ? $"{sysCpuPct:0}%" : "—";
            SetFill(PerfSysCpuTrack, PerfSysCpuFill, Math.Max(0, sysCpuPct));
            PerfRamText.Text = $"{ramMb:0} MB";
            PerfDiskText.Text = $"{diskPct:0}%";
            SetFill(PerfCpuTrack, PerfCpuFill, cpuPct);
            SetFill(PerfRamTrack, PerfRamFill, Math.Min(100, ramMb / 512.0 * 100));
            SetFill(PerfDiskTrack, PerfDiskFill, diskPct);
            // تازه‌سازی مرکز تهدید (پیمایش لیست‌ها + ساخت ردیف‌های UI) فقط وقتی داشبورد
            // واقعاً دیده می‌شود؛ اگر پنجره در سینی/کوچک شده یا صفحهٔ دیگری باز است،
            // هیچ ردیفی ساخته نمی‌شود.
            if (_currentView == "dashboard" && IsVisible && WindowState != WindowState.Minimized)
                RefreshThreatCenter();
        }
        catch (Exception ex) { AppLog.Swallow("MainWindow.Performance", ex); }
    }

    private static void SetFill(FrameworkElement track, FrameworkElement fill, double pct)
    {
        double width = track.ActualWidth;
        if (width <= 0) width = 160;
        fill.Width = Math.Max(2, width * Math.Clamp(pct, 0, 100) / 100.0);
    }
}
