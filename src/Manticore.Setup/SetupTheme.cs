using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Media;

namespace Manticore.Setup;

/// <summary>
/// تم روشن/تیرهٔ نصاب. براش‌های <c>App.xaml</c> در زمان اجرا جایگزین می‌شوند و
/// چون پنجره‌ها از DynamicResource استفاده می‌کنند، تغییر بلافاصله دیده می‌شود.
/// </summary>
public static class SetupTheme
{
    public static bool IsLight { get; private set; }

    private static readonly Dictionary<string, (string Dark, string Light)> Colors = new(StringComparer.Ordinal)
    {
        ["BgBrush"] = ("#0F1115", "#F2F5F8"),
        ["CardBrush"] = ("#151A21", "#FFFFFF"),
        ["TrackBrush"] = ("#222A35", "#D6DEE8"),
        ["LineBrush"] = ("#262E39", "#CBD5E1"),
        ["TextBrush"] = ("#E8ECEF", "#16202B"),
        ["HeadingBrush"] = ("#F4F7F8", "#0B131B"),
        ["MutedBrush"] = ("#98A4B3", "#5A6B7D"),
        ["DimBrush"] = ("#8491A1", "#76889B"),
        ["AccentBrush"] = ("#3CCFA3", "#12A57C"),
        ["AccentInkBrush"] = ("#042116", "#FFFFFF"),
        ["AmberBrush"] = ("#F2B33D", "#C9861A"),
        ["RedBrush"] = ("#FF6B6B", "#D64545"),
        ["HeroAccentLine"] = ("#3CCFA3", "#12A57C"),
        ["ChipBgBrush"] = ("#16202A", "#E4ECF4"),
        ["CheckBoxBgBrush"] = ("#0E141C", "#FFFFFF"),
        ["InfoBgBrush"] = ("#0E141C", "#F4F9FD"),
        ["SecondaryBgBrush"] = ("#1A222D", "#E4ECF4"),
        ["InputBgBrush"] = ("#0E141C", "#FFFFFF"),
        ["LogoBoxLineBrush"] = ("#2C5C4F", "#9FD4C2"),
    };

    private static readonly Dictionary<string, (string DarkFrom, string DarkTo, string LightFrom, string LightTo)> Gradients =
        new(StringComparer.Ordinal)
        {
            ["HeroBrush"] = ("#16302A", "#10151B", "#E6F6EF", "#F6FAFD"),
            ["HeroLineBrush"] = ("#2C5C4F", "#1F2A35", "#B4DFCE", "#D3DEE9"),
            ["IconAccentBg"] = ("#1D4A3D", "#153129", "#CFEFE3", "#BFE7DA"),
            ["BrandBrush"] = ("#3CCFA3", "#5B9DFF", "#12A57C", "#2E6FD6"),
        };

    /// <summary>
    /// پالت‌های آماده (براش‌های یخ‌زده) برای دو تم. قبلاً هر Apply همهٔ رنگ‌های hex
    /// را با ColorConverter تجزیه می‌کرد و برای هر کلید یک SolidColorBrush تازه
    /// می‌ساخت؛ سوییچ تم در پنجره چند بار صدا زده می‌شود و همهٔ این تخصیص‌ها تکرار می‌شد.
    /// </summary>
    private sealed class Palette
    {
        public readonly Dictionary<string, Brush> Brushes = new(StringComparer.Ordinal);
        public readonly Dictionary<string, Brush> GradientBrushes = new(StringComparer.Ordinal);
    }

    private static readonly Lazy<Palette> DarkPalette = new(() => BuildPalette(false));
    private static readonly Lazy<Palette> LightPalette = new(() => BuildPalette(true));

    private static Palette BuildPalette(bool light)
    {
        var palette = new Palette();
        foreach (var (key, value) in Colors)
        {
            var brush = new SolidColorBrush(Parse(light ? value.Light : value.Dark));
            brush.Freeze();
            palette.Brushes[key] = brush;
        }
        foreach (var (key, value) in Gradients)
        {
            var brush = new LinearGradientBrush(
                Parse(light ? value.LightFrom : value.DarkFrom),
                Parse(light ? value.LightTo : value.DarkTo),
                45);
            brush.Freeze();
            palette.GradientBrushes[key] = brush;
        }
        return palette;
    }

    private static Color Parse(string hex) => (Color)ColorConverter.ConvertFromString(hex);

    public static void Apply(bool light)
    {
        IsLight = light;
        var resources = Application.Current?.Resources;
        if (resources is null) return;

        var palette = light ? LightPalette.Value : DarkPalette.Value;
        foreach (var (key, brush) in palette.Brushes)
            resources[key] = brush;
        foreach (var (key, brush) in palette.GradientBrushes)
            resources[key] = brush;
    }
}
