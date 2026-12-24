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

    public static void Apply(bool light)
    {
        IsLight = light;
        var resources = Application.Current?.Resources;
        if (resources is null) return;

        foreach (var (key, value) in Colors)
        {
            var color = (Color)ColorConverter.ConvertFromString(light ? value.Light : value.Dark);
            resources[key] = new SolidColorBrush(color);
        }
        foreach (var (key, value) in Gradients)
        {
            var brush = new LinearGradientBrush(
                (Color)ColorConverter.ConvertFromString(light ? value.LightFrom : value.DarkFrom),
                (Color)ColorConverter.ConvertFromString(light ? value.LightTo : value.DarkTo),
                45);
            brush.Freeze();
            resources[key] = brush;
        }
    }
}
