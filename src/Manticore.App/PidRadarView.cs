using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using Manticore.Core.Detection;
using Path = System.Windows.Shapes.Path;

namespace Manticore.App;

/// <summary>
/// Live radar of every Windows process, fed by real System.Diagnostics
/// snapshots once per second: a green ripple marks a new PID spawning,
/// an amber fade marks it exiting, violet marks it burning CPU this tick.
/// </summary>
public class PidRadarView : UserControl
{
    private sealed record ProcInfo(int Pid, string Name, int Threads, long Mem, TimeSpan Cpu,
        int ParentPid = 0, string Path = "", bool Excluded = false, bool Quarantined = false);

    private const int BusyDeltaMs = 80; // ≈8% of one core between 1s ticks
    private const int MaxTickerLines = 7;

    private static readonly Color SpawnColor = Color.FromRgb(0x3D, 0xDC, 0x97);
    private static readonly Color IdleColor = Color.FromRgb(0x4D, 0x8B, 0xFF);
    private static readonly Color BusyColor = Color.FromRgb(0xA7, 0x8B, 0xFA);
    private static readonly Color ExitColor = Color.FromRgb(0xF5, 0xA6, 0x23);
    private static readonly Color DimColor = Color.FromRgb(0x8D, 0x99, 0xAB);

    private static FontFamily UiFont =>
        Application.Current?.TryFindResource("UiFont") as FontFamily
        ?? new FontFamily(new Uri("pack://application:,,,/"), "./fonts/#Vazirmatn");

    private const double DialSize = 180;
    private const double DialCenter = DialSize / 2;
    private readonly Canvas _radar = new() { Width = DialSize, Height = DialSize };
    private readonly Dictionary<int, Ellipse> _dots = new();
    private readonly Dictionary<int, ProcInfo> _prev = new();
    private readonly StackPanel _ticker = new();
    private readonly TextBlock _statActive = StatValue(SpawnColor);
    private readonly TextBlock _statSpawned = StatValue(IdleColor);
    private readonly TextBlock _statExited = StatValue(ExitColor);
    private readonly TextBlock _statBusiest = new()
    {
        FontSize = 11,
        FontFamily = UiFont,
        Margin = new Thickness(2, 0, 0, 6),
        Foreground = new SolidColorBrush(BusyColor)
    };
    private readonly List<(DateTime Time, string Name, int Pid, bool Spawned, string? Note)> _tickerItems = new();
    /// <summary>آخرین فرآیندهای مشکوک که رادار دیده (برای بخش «نقاط ضعف» UI).</summary>
    private readonly List<(string Name, int Pid, int Score, string Reason)> _recentSuspicious = new();
    private TextBlock _lblActive = new();
    private TextBlock _lblSpawned = new();
    private TextBlock _lblExited = new();
    private TextBlock _lblSuspicious = new();
    private string? _busiestName;
    private double _busiestPercent;
    private int _spawned;
    private int _exited;
    private int _suspiciousCount;
    private readonly HashSet<int> _warned = new();
    /// <summary>هر بار فرآیند مشکوک جدیدی روی رادار علامت خورد.</summary>
    public event Action<string, int, string>? SuspiciousObserved;
    private readonly TextBlock _statSuspicious = StatValue(ExitColor);
    private bool _started;

    /// <summary>مسیرهایی که کاربر مستثنا کرده (نه اسکن، نه قرنطینه) — از موتور به رادار تزریق می‌شود.</summary>
    private volatile string[] _exclusions = Array.Empty<string>();

    /// <summary>آیا مسیر داده‌شده مستثناست؟ (همان منطق موتور، تا رادار با اسکن هم‌قانون باشد.)</summary>
    public void SetExclusions(IEnumerable<string>? exclusions)
    {
        _exclusions = (exclusions ?? Enumerable.Empty<string>())
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => x.Trim())
            .ToArray();
    }

    private bool IsExcludedPath(string? path)
    {
        var list = _exclusions;
        if (list.Length == 0 || string.IsNullOrWhiteSpace(path)) return false;
        string full;
        try { full = System.IO.Path.GetFullPath(path.Trim()); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or System.IO.PathTooLongException) { return false; }
        foreach (var raw in list)
        {
            string excluded;
            try { excluded = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(raw)); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or System.IO.PathTooLongException) { continue; }
            if (string.Equals(full, excluded, StringComparison.OrdinalIgnoreCase)) return true;
            if (full.StartsWith(excluded + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return true;
            if (full.StartsWith(excluded + System.IO.Path.AltDirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>
    /// مسیرهای قرنطینه‌شده که آخرین بار خوانده شدند. خواندنشان از دیسک (ساختن یک
    /// QuarantineManager و پارس index.json) برای هر فرآیند در هر تیک رادار انجام
    /// می‌شد و روی UI ترد یخ می‌زد؛ حالا یک بار در ثانیه و بیرون از ترد UI گرفته
    /// می‌شود و Render فقط همین آرایه را می‌خواند.
    /// </summary>
    private volatile string[] _quarantinedPaths = Array.Empty<string>();

    /// <summary>فهرست مسیرهای اصلی موارد قرنطینه‌شده را از دیسک می‌خواند (برای ترد پس‌زمینه).</summary>
    private static string[] LoadQuarantinedPaths()
    {
        try
        {
            var manager = new Manticore.Core.Quarantine.QuarantineManager();
            return manager.Records.Select(r => r.OriginalPath)
                .Where(p => !string.IsNullOrWhiteSpace(p)).ToArray();
        }
        catch (Exception) { return Array.Empty<string>(); }
    }

    /// <summary>آیا مسیر این فرآیند در قرنطینه است؟ (پس از قرنطینه، فایل اصلی از سر جایش برداشته
    /// می‌شود، ولی اگر نسخه‌ای در همان مسیر دوباره ظاهر شود باید علامت بخورد.)</summary>
    private bool IsQuarantinedPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var list = _quarantinedPaths;
        if (list.Length == 0) return false;
        foreach (var record in list)
        {
            if (Manticore.Core.Quarantine.QuarantineManager.IsUnderFolder(path, record))
                return true;
        }
        return false;
    }

    /// <summary>رنگ‌های رادار را با تم فعلی (روشن/تیره) هم‌راستا می‌کند.</summary>
    public void ApplyTheme()
    {
        var light = ThemeManager.IsLight;
        _ringFill = light ? Color.FromRgb(0xF4, 0xF8, 0xFC) : Color.FromRgb(0x0D, 0x13, 0x1B);
        _ringStroke = light ? Color.FromRgb(0xC5, 0xD2, 0xE0) : Color.FromRgb(0x25, 0x32, 0x41);
        _orbitStroke = light ? Color.FromRgb(0xD4, 0xDF, 0xEA) : Color.FromRgb(0x1F, 0x2A, 0x36);
        _dimColor = light ? Color.FromRgb(0x5A, 0x6B, 0x7D) : DimColor;
        Background = new SolidColorBrush(light ? Color.FromRgb(0xF7, 0xFA, 0xFD) : Color.FromRgb(0x0E, 0x14, 0x1C));
        BorderBrush = new SolidColorBrush(light ? Color.FromRgb(0xDD, 0xE5, 0xEE) : Color.FromRgb(0x1C, 0x25, 0x30));
        if (_tickerHost is not null)
        {
            _tickerHost.Background = new SolidColorBrush(_ringFill);
            _tickerHost.BorderBrush = new SolidColorBrush(_orbitStroke);
        }
        if (_dialRings.Count > 0)
        {
            for (int i = 0; i < _dialRings.Count; i++)
            {
                var ring = _dialRings[i];
                ring.Fill = new SolidColorBrush(i == 0 ? _ringFill : Colors.Transparent);
                ring.Stroke = new SolidColorBrush(i == 0 ? _ringStroke : _orbitStroke);
            }
        }
    }

    private readonly List<Ellipse> _dialRings = new();
    private Border? _tickerHost;

    private Color _ringFill = Color.FromRgb(0x0D, 0x13, 0x1B);
    private Color _ringStroke = Color.FromRgb(0x25, 0x32, 0x41);
    private Color _orbitStroke = Color.FromRgb(0x1F, 0x2A, 0x36);
    private Color _dimColor = DimColor;

    public PidRadarView()
    {
        Content = BuildLayout();
        RefreshLanguage();
        Loaded += (_, _) => { if (!_started) { _started = true; _ = RunAsync(); } };
    }

    /// <summary>فرآیندهای مشکوکی که رادار تا حالا دیده (جدیدترین اول) — برای نمایش در داشبورد.</summary>
    public IReadOnlyList<(string Name, int Pid, int Score, string Reason)> RecentSuspicious => _recentSuspicious;

    public void RefreshLanguage()
    {
        _lblActive.Text = Loc.T("فرآیند فعال", "Active processes");
        _lblSpawned.Text = Loc.T("فرآیند جدید", "New processes");
        _lblExited.Text = Loc.T("بسته‌شده", "Exited");
        _lblSuspicious.Text = Loc.T("مشکوک", "Suspicious");
        UpdateBusiestText();
        _ticker.Children.Clear();
        foreach (var item in _tickerItems)
            _ticker.Children.Add(TickerLine(item.Time, item.Name, item.Pid, item.Spawned, item.Note));
    }

    private void UpdateBusiestText()
    {
        if (_busiestName is null)
        {
            _statBusiest.Text = Loc.T("در حال محاسبه…", "Calculating…");
            return;
        }
        var pct = Loc.Num(_busiestPercent, "0");
        _statBusiest.Text = Loc.T(
            $"پرمصرف‌ترین: {_busiestName} · {pct}٪ از یک هسته",
            $"Busiest: {_busiestName} · {pct}% of one core");
    }

    private Grid BuildLayout()
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(190) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(138) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        BuildDial();
        var dialHost = new Border
        {
            Child = _radar,
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Center
        };
        Grid.SetColumn(dialHost, 0);
        grid.Children.Add(dialHost);

        var stats = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        stats.Children.Add(StatRow(_statActive, out _lblActive));
        stats.Children.Add(StatRow(_statSpawned, out _lblSpawned));
        stats.Children.Add(StatRow(_statExited, out _lblExited));
        stats.Children.Add(StatRow(_statSuspicious, out _lblSuspicious));
        var statsHost = new Border
        {
            Child = stats,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 14, 0)
        };
        Grid.SetColumn(statsHost, 1);
        grid.Children.Add(statsHost);

        var tickerPanel = new StackPanel();
        tickerPanel.Children.Add(_statBusiest);
        tickerPanel.Children.Add(_ticker);
        var tickerHost = new Border
        {
            Background = new SolidColorBrush(_ringFill),
            BorderBrush = new SolidColorBrush(_orbitStroke),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(12, 10, 12, 10),
            Child = tickerPanel,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 4, 0)
        };
        Grid.SetColumn(tickerHost, 2);
        grid.Children.Add(tickerHost);
        _tickerHost = tickerHost;

        return grid;
    }

    private void BuildDial()
    {
        // dial face + orbit rings, all centered on (90, 90)
        _dialRings.Clear();
        var face = Orbit(176, _ringFill, _ringStroke);
        var middle = Orbit(120, Colors.Transparent, _orbitStroke);
        var inner = Orbit(68, Colors.Transparent, _orbitStroke);
        _dialRings.Add(face);
        _dialRings.Add(middle);
        _dialRings.Add(inner);
        AddCentered(face);
        AddCentered(middle);
        AddCentered(inner);

        // rotating sweep: a glowing line with a fading wedge trailing behind it
        var sweep = new Grid
        {
            Width = 180,
            Height = 180,
            RenderTransform = new RotateTransform(),
            RenderTransformOrigin = new Point(0.5, 0.5)
        };
        sweep.Children.Add(new Path
        {
            Data = new PathGeometry(new[]
            {
                new PathFigure(
                    new Point(90, 90),
                    new PathSegment[]
                    {
                        new LineSegment(new Point(180, 90), false),
                        new ArcSegment(new Point(163.7, 38.4), new Size(90, 90), 0, false, SweepDirection.Counterclockwise, true)
                    },
                    true)
            }),
            Fill = new LinearGradientBrush(
                Color.FromArgb(90, 0x3C, 0xCF, 0xA3),
                Color.FromArgb(0, 0x3C, 0xCF, 0xA3), 0)
        });
        sweep.Children.Add(new Line
        {
            X1 = 90, Y1 = 90, X2 = 180, Y2 = 90,
            Stroke = new SolidColorBrush(SpawnColor),
            StrokeThickness = 1.5,
            Opacity = 0.7
        });
        ((RotateTransform)sweep.RenderTransform).BeginAnimation(
            RotateTransform.AngleProperty,
            new DoubleAnimation(0, 360, TimeSpan.FromSeconds(4)) { RepeatBehavior = RepeatBehavior.Forever });
        _radar.Children.Add(sweep);

        // pulsing core
        var pulse = new Ellipse
        {
            Width = 12,
            Height = 12,
            Fill = new SolidColorBrush(SpawnColor),
            RenderTransform = new ScaleTransform(),
            RenderTransformOrigin = new Point(0.5, 0.5)
        };
        pulse.BeginAnimation(OpacityProperty, new DoubleAnimation(0.9, 0.25, TimeSpan.FromSeconds(1.6))
        {
            AutoReverse = true,
            RepeatBehavior = RepeatBehavior.Forever
        });
        var scale = (ScaleTransform)pulse.RenderTransform;
        scale.BeginAnimation(ScaleTransform.ScaleXProperty,
            new DoubleAnimation(1, 1.5, TimeSpan.FromSeconds(1.6)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever });
        scale.BeginAnimation(ScaleTransform.ScaleYProperty,
            new DoubleAnimation(1, 1.5, TimeSpan.FromSeconds(1.6)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever });
        AddCentered(pulse);
    }

    private static Ellipse Orbit(double diameter, Color fill, Color stroke) => new()
    {
        Width = diameter,
        Height = diameter,
        Fill = new SolidColorBrush(fill),
        Stroke = new SolidColorBrush(stroke),
        StrokeThickness = 1
    };

    private void AddCentered(Ellipse el)
    {
        Canvas.SetLeft(el, DialCenter - el.Width / 2);
        Canvas.SetTop(el, DialCenter - el.Height / 2);
        _radar.Children.Add(el);
    }

    private static TextBlock StatValue(Color color) => new()
    {
        Text = "—",
        FontSize = 21,
        FontWeight = FontWeights.Bold,
        FontFamily = UiFont,
        Foreground = new SolidColorBrush(color)
    };

    private static StackPanel StatRow(TextBlock value, out TextBlock label)
    {
        var panel = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        panel.Children.Add(value);
        label = new TextBlock
        {
            FontSize = 10.5,
            FontFamily = UiFont,
            Foreground = new SolidColorBrush(DimColor)
        };
        panel.Children.Add(label);
        return panel;
    }

    private bool _suspended;
    private bool _etwHintPending;

    /// <summary>
    /// نشانهٔ ETW: به‌جای انتظار برای تیک بعدی، همان لحظه یک نمونه‌گیری تازه انجام می‌شود.
    /// (تایمر ۱ ثانیه‌ای همچنان می‌ماند چون CPU/حافظه را باید هر تیک از پروسه‌ها خواند،
    /// ولی «فرآیند جدید/بسته‌شده» حالا تقریباً بلافاصله روی رادار دیده می‌شود.)
    /// </summary>
    public void NotifyProcessChange() => Volatile.Write(ref _etwHintPending, true);

    /// <summary>وقتی داشبورد پنهان است، رادار را متوقف/ادامه می‌دهد تا CPU هدر نرود.</summary>
    public void SetSuspended(bool suspended) => _suspended = suspended;

    private async Task RunAsync()
    {
        while (!Dispatcher.HasShutdownStarted && !Dispatcher.HasShutdownFinished)
        {
            try
            {
                if (_suspended)
                {
                    await Task.Delay(1500);
                    continue;
                }
                var snapshot = await Task.Run(() =>
                {
                    // فهرست قرنطینه یک بار در هر تیک و بیرون از ترد UI خوانده می‌شود.
                    _quarantinedPaths = LoadQuarantinedPaths();
                    return TakeSnapshot();
                });
                if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) break;
                Render(snapshot);
                // اگر ETW رویداد spawn/exit گزارش کند، تیک بعدی را طولانی‌تر از ۲۵۰ms منتظر نمی‌مانیم.
                var waited = 0;
                while (waited < 1000)
                {
                    await Task.Delay(250);
                    waited += 250;
                    if (Volatile.Read(ref _etwHintPending))
                    {
                        Volatile.Write(ref _etwHintPending, false);
                        break;
                    }
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) when (ex is TaskCanceledException or InvalidOperationException) { break; }
            catch (Exception)
            {
                try { await Task.Delay(2000); } catch (Exception) { break; }
            }
        }
    }

    private static List<ProcInfo> TakeSnapshot()
    {
        var list = new List<ProcInfo>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                list.Add(new ProcInfo(p.Id, p.ProcessName, p.Threads.Count, p.WorkingSet64, p.TotalProcessorTime,
                    ParentPid(p), SafePath(p)));
            }
            catch
            {
                // the process exited while we were reading it — skip it
            }
            finally
            {
                p.Dispose();
            }
        }
        return list;
    }

    /// <summary>
    /// مسیر ایمیج پروسه را برمی‌گرداند (اگر دسترسی باشد) تا بتوان فرآیندهای
    /// اجراشده از پوشه‌های مشکوک را روی رادار علامت‌گذاری کرد.
    /// </summary>
    private static string SafePath(Process p)
    {
        try { return p.MainModule?.FileName ?? string.Empty; }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
                                       or NotSupportedException or UnauthorizedAccessException)
        {
            return string.Empty;
        }
    }

    private static int ParentPid(Process p)
    {
        try { return NativeProcess.GetParentPid(p.Id); }
        catch (Exception) { return 0; }
    }

    private void Render(List<ProcInfo> snapshot)
    {
        bool baseline = _prev.Count == 0 && _dots.Count == 0;
        var now = new Dictionary<int, ProcInfo>();
        foreach (var s in snapshot)
        {
            // هماهنگی با قرنطینه/استثنا: مسیر مستثنا نه مشکوک حساب می‌شود و نه هشدار می‌دهد،
            // و فرآیندی که مسیرش در قرنطینه است با پرچم مشخص دیده می‌شود.
            var excluded = IsExcludedPath(s.Path);
            var quarantined = !excluded && IsQuarantinedPath(s.Path);
            now[s.Pid] = s with { Excluded = excluded, Quarantined = quarantined };
        }
        var unique = now.Values.ToList();
        var fresh = new HashSet<int>();

        foreach (var s in unique)
        {
            if (_dots.ContainsKey(s.Pid)) continue;
            _dots[s.Pid] = AddDot(s);
            fresh.Add(s.Pid);
            if (!baseline)
            {
                _spawned++;
                AddTicker(s.Name, s.Pid, spawned: true);
                Ripple(s.Pid);
            }
        }

        foreach (var (pid, prevInfo) in _prev)
        {
            if (now.ContainsKey(pid)) continue;
            _exited++;
            if (!baseline) AddTicker(prevInfo.Name, pid, spawned: false);
            FadeOut(pid);
        }

        ProcInfo? busiest = null;
        var busiestDelta = TimeSpan.Zero;
        foreach (var s in unique)
        {
            if (!_dots.TryGetValue(s.Pid, out var dot) || fresh.Contains(s.Pid)) continue;
            var delta = _prev.TryGetValue(s.Pid, out var p) ? s.Cpu - p.Cpu : TimeSpan.Zero;
            if (delta > busiestDelta) { busiestDelta = delta; busiest = s; }
            // نقطهٔ فرآیند مستثنا آبی کم‌رنگ/خاکستری می‌ماند تا در یک نگاه از بقیه جدا شود.
            dot.Fill = new SolidColorBrush(s.Excluded
                ? DimColor
                : delta.TotalMilliseconds > BusyDeltaMs ? BusyColor : IdleColor);
            dot.ToolTip = DotTooltip(s);
        }
        // freshly spawned dots keep their birth flash; still describe them
        foreach (var s in unique.Where(s => fresh.Contains(s.Pid)))
        {
            if (_dots.TryGetValue(s.Pid, out var dot))
            {
                dot.ToolTip = DotTooltip(s);
                if (s.Excluded) dot.Fill = new SolidColorBrush(DimColor);
            }
        }

        _statActive.Text = Loc.Num(unique.Count);
        _statSpawned.Text = Loc.Num(_spawned);
        _statExited.Text = Loc.Num(_exited);
        _busiestName = busiest?.Name;
        _busiestPercent = busiestDelta.TotalMilliseconds / 1000.0;
        UpdateBusiestText();

        // ---- امتیاز مشکوک‌بودن هر فرآیند روی رادار ----
        // مسیر غیرمعمول (TEMP/AppData/Downloads)، فرآیند بدون امضا با مصرف CPU،
        // یا فرآیندی که نامش شبیه فرآیندهای سیستمی است ولی از پوشه‌ی کاربر اجرا شده.
        var suspicious = new List<(ProcInfo Proc, string Reason, int Score)>();
        foreach (var s in unique)
        {
            if (!_dots.TryGetValue(s.Pid, out var dot)) continue;
            // مسیر مستثنا (allowlist) عمداً از امتیازدهی کنار گذاشته می‌شود تا با قرنطینه و اسکن هم‌قانون بماند.
            if (s.Excluded)
            {
                dot.ToolTip = DotTooltip(s) + "\n" + Loc.T("مستثنا — نه اسکن، نه قرنطینه", "Excluded — no scan, no quarantine");
                continue;
            }
            var delta = _prev.TryGetValue(s.Pid, out var prev) ? s.Cpu - prev.Cpu : TimeSpan.Zero;
            var (score, reason) = ProcessSuspicion.Score(s.Name, s.Path, delta, s.ParentPid);
            if (score <= 0) continue;
            dot.Fill = new SolidColorBrush(ThreatSeverityColor(score));
            dot.ToolTip = DotTooltip(s) + "\n" + reason
                + (s.Quarantined ? "\n" + Loc.T("این مسیر در قرنطینه است", "This path is quarantined") : string.Empty);
            suspicious.Add((s, reason, score));
        }
        _suspiciousCount = suspicious.Count;
        _statSuspicious.Text = Loc.Num(_suspiciousCount);
        _statSuspicious.ToolTip = suspicious.Count == 0
            ? Loc.T("هیچ فرآیند مشکوکی دیده نشد.", "No suspicious process seen.")
            : string.Join("\n", suspicious.Take(5).Select(x => $"{x.Proc.Name} — {x.Reason}"));
        _statSuspicious.Foreground = new SolidColorBrush(
            _suspiciousCount > 0 ? ThreatSeverityColor(60) : DimColor);
        foreach (var (proc, reason, score) in suspicious.Take(3))
        {
            if (_warned.Add(proc.Pid))
            {
                _recentSuspicious.Insert(0, (proc.Name, proc.Pid, score, reason));
                try { SuspiciousObserved?.Invoke(proc.Name, proc.Pid, reason); } catch (Exception) { }
                while (_recentSuspicious.Count > 20) _recentSuspicious.RemoveAt(_recentSuspicious.Count - 1);
                AddTicker(proc.Name, proc.Pid, spawned: true, note: reason);
            }
        }

        _prev.Clear();
        foreach (var s in unique) _prev[s.Pid] = s;
    }

    private static Color ThreatSeverityColor(int score) =>
        score >= 70 ? Color.FromRgb(0xF8, 0x71, 0x71)
        : score >= 45 ? Color.FromRgb(0xF5, 0xA6, 0x23)
        : Color.FromRgb(0xA7, 0x8B, 0xFA);

    private static string DotTooltip(ProcInfo s)
    {
        var threads = Loc.T($"{Loc.Num(s.Threads)} رشته", $"{Loc.Num(s.Threads)} {Loc.Plural(s.Threads, "thread", "threads")}");
        return $"{s.Name} · PID {Loc.Num(s.Pid)}\n{threads} · {Loc.Num(s.Mem / (1024 * 1024))} MB";
    }

    private Ellipse AddDot(ProcInfo s)
    {
        var size = Math.Clamp(3.5 + s.Threads / 12.0, 3.5, 8);
        var dot = new Ellipse
        {
            Width = size,
            Height = size,
            Opacity = 0.9,
            Fill = new SolidColorBrush(SpawnColor)
        };
        (double cx, double cy) = DotCenter(s.Pid);
        Canvas.SetLeft(dot, cx - size / 2);
        Canvas.SetTop(dot, cy - size / 2);
        ToolTipService.SetToolTip(dot, $"{s.Name} · PID {Loc.Num(s.Pid)}");
        _radar.Children.Add(dot);

        // green birth flash, then settle to the idle blue
        var settle = new ColorAnimation(SpawnColor, IdleColor, TimeSpan.FromSeconds(1.5));
        settle.Completed += (_, _) => dot.Fill = new SolidColorBrush(IdleColor);
        dot.Fill.BeginAnimation(SolidColorBrush.ColorProperty, settle);
        return dot;
    }

    private void Ripple(int pid)
    {
        double size = 10;
        var (cx, cy) = DotCenter(pid);
        var ripple = new Ellipse
        {
            Width = size,
            Height = size,
            Stroke = new SolidColorBrush(SpawnColor),
            StrokeThickness = 2,
            Opacity = 0.9
        };
        Canvas.SetLeft(ripple, cx - size / 2);
        Canvas.SetTop(ripple, cy - size / 2);
        _radar.Children.Add(ripple);

        // grow in place: width 10→34 while left/top slide back half the growth
        var grow = new DoubleAnimation(10, 34, TimeSpan.FromMilliseconds(700));
        var fade = new DoubleAnimation(0.9, 0, TimeSpan.FromMilliseconds(700));
        var slideX = new DoubleAnimation(cx - size / 2, cx - 17, TimeSpan.FromMilliseconds(700));
        var slideY = new DoubleAnimation(cy - size / 2, cy - 17, TimeSpan.FromMilliseconds(700));
        fade.Completed += (_, _) => _radar.Children.Remove(ripple);
        ripple.BeginAnimation(WidthProperty, grow);
        ripple.BeginAnimation(HeightProperty, grow);
        ripple.BeginAnimation(Canvas.LeftProperty, slideX);
        ripple.BeginAnimation(Canvas.TopProperty, slideY);
        ripple.BeginAnimation(OpacityProperty, fade);
    }

    private void FadeOut(int pid)
    {
        if (!_dots.Remove(pid, out var dot)) return;
        dot.Fill = new SolidColorBrush(ExitColor);
        var fade = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(900));
        fade.Completed += (_, _) => _radar.Children.Remove(dot);
        dot.BeginAnimation(OpacityProperty, fade);
    }

    // deterministic position per PID: golden-angle spread over the dial
    private static (double X, double Y) DotCenter(int pid)
    {
        double angle = pid * 137.508 % 360 * Math.PI / 180;
        double radius = 26 + (pid * 2654435761L % 100) / 100.0 * 62;
        return (90 + Math.Cos(angle) * radius, 90 + Math.Sin(angle) * radius);
    }

    /// <summary>تعداد فرآیندهای فعلی روی رادار (برای تست و نمایش).</summary>
    public int LiveProcessCount => _dots.Count;

    private void AddTicker(string name, int pid, bool spawned, string? note = null)
    {
        var item = (DateTime.Now, name, pid, spawned, note);
        _tickerItems.Insert(0, item);
        while (_tickerItems.Count > MaxTickerLines)
            _tickerItems.RemoveAt(_tickerItems.Count - 1);
        _ticker.Children.Insert(0, TickerLine(item.Item1, name, pid, spawned, note));
        while (_ticker.Children.Count > MaxTickerLines)
            _ticker.Children.RemoveAt(_ticker.Children.Count - 1);
    }

    private static TextBlock TickerLine(DateTime time, string name, int pid, bool spawned, string? note = null)
    {
        var clock = time.ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        var action = spawned ? Loc.T("ایجاد شد", "started") : Loc.T("بسته شد", "exited");
        var color = note is null ? (spawned ? SpawnColor : ExitColor) : Color.FromRgb(0xF8, 0x71, 0x71);
        return new TextBlock
        {
            Text = note is null
                ? $"{clock} · {name} (PID {Loc.Num(pid)}) {action}"
                : $"{clock} · {name} (PID {Loc.Num(pid)}) — {note}",
            FontFamily = UiFont,
            FontSize = 11,
            FlowDirection = FlowDirection.LeftToRight,
            Foreground = new SolidColorBrush(color),
            TextTrimming = TextTrimming.CharacterEllipsis,
            ToolTip = note
        };
    }
}
