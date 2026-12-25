using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using Path = System.Windows.Shapes.Path;

namespace Manticore.App;

public partial class PidRadarView
{
    private static SolidColorBrush ThemeBrush(Color color)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    public void ApplyTheme()
    {
        var light = ThemeManager.IsLight;
        _ringFill = light ? Color.FromRgb(0xF4, 0xF8, 0xFC) : Color.FromRgb(0x0D, 0x13, 0x1B);
        _ringStroke = light ? Color.FromRgb(0xC5, 0xD2, 0xE0) : Color.FromRgb(0x25, 0x32, 0x41);
        _orbitStroke = light ? Color.FromRgb(0xD4, 0xDF, 0xEA) : Color.FromRgb(0x1F, 0x2A, 0x36);
        _dimColor = light ? Color.FromRgb(0x5A, 0x6B, 0x7D) : DimColor;
        Background = ThemeBrush(light ? Color.FromRgb(0xF7, 0xFA, 0xFD) : Color.FromRgb(0x0E, 0x14, 0x1C));
        BorderBrush = ThemeBrush(light ? Color.FromRgb(0xDD, 0xE5, 0xEE) : Color.FromRgb(0x1C, 0x25, 0x30));
        if (_tickerHost is not null)
        {
            _tickerHost.Background = ThemeBrush(_ringFill);
            _tickerHost.BorderBrush = ThemeBrush(_orbitStroke);
        }
        if (_dialRings.Count > 0)
        {
            for (int i = 0; i < _dialRings.Count; i++)
            {
                var ring = _dialRings[i];
                ring.Fill = i == 0 ? ThemeBrush(_ringFill) : Brushes.Transparent;
                ring.Stroke = ThemeBrush(i == 0 ? _ringStroke : _orbitStroke);
            }
        }
    }

    private readonly List<Ellipse> _dialRings = new();
    private Border? _tickerHost;

    private Color _ringFill = Color.FromRgb(0x0D, 0x13, 0x1B);
    private Color _ringStroke = Color.FromRgb(0x25, 0x32, 0x41);
    private Color _orbitStroke = Color.FromRgb(0x1F, 0x2A, 0x36);
    private Color _dimColor = DimColor;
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

}
