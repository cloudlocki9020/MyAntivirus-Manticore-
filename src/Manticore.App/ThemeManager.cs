using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Media;

namespace Manticore.App;

/// <summary>
/// تم روشن/تیرهٔ اپ. براش‌های کلیدی <c>App.xaml</c> (BgBrush، CardBrush، TextBrush …) در
/// زمان اجرا با نسخهٔ روشن جایگزین می‌شوند تا کل پنجره بدون بازسازی دوباره رنگ بگیرد.
/// </summary>
public static class ThemeManager
{
    public static bool IsLight { get; private set; }

    /// <summary>رنگ‌های تم تیره (همان مقادیر App.xaml) و روشن، کلید به مقدار.</summary>
    private static readonly Dictionary<string, (string Dark, string Light)> Colors = new(StringComparer.Ordinal)
    {
        ["BgBrush"] = ("#0F1115", "#F2F5F8"),
        ["SideBrush"] = ("#0C0E12", "#E7EDF4"),
        ["CardBrush"] = ("#151A21", "#FFFFFF"),
        ["CardAltBrush"] = ("#1A2029", "#EEF3F8"),
        ["TrackBrush"] = ("#222A35", "#D6DEE8"),
        ["LineBrush"] = ("#262E39", "#CBD5E1"),
        ["LineSoftBrush"] = ("#1E252E", "#DDE5EE"),
        ["TextBrush"] = ("#E8ECEF", "#16202B"),
        ["HeadingBrush"] = ("#F4F7F8", "#0B131B"),
        ["MutedBrush"] = ("#98A4B3", "#5A6B7D"),
        ["DimBrush"] = ("#8491A1", "#76889B"),
        ["AccentBrush"] = ("#3CCFA3", "#12A57C"),
        ["AccentInkBrush"] = ("#042116", "#FFFFFF"),
        ["AmberBrush"] = ("#F2B33D", "#C9861A"),
        ["RedBrush"] = ("#FF6B6B", "#D64545"),
        ["BlueBrush"] = ("#5B9DFF", "#2E6FD6"),
        ["VioletBrush"] = ("#A78BFA", "#7A5BD1"),
        ["TealBrush"] = ("#3CCFA3", "#12A57C"),
    };

    /// <summary>گرادیان‌های سرصفحه/برند که در تم روشن هم باید خوانا بمانند.</summary>
    private static readonly Dictionary<string, (string DarkFrom, string DarkTo, string LightFrom, string LightTo)> Gradients =
        new(StringComparer.Ordinal)
        {
            ["HeroBrush"] = ("#15231F", "#11161C", "#E9F7F1", "#F4F8FC"),
            ["IconAccentBg"] = ("#1B4438", "#153129", "#D3EFE5", "#BFE7DA"),
        };

    /// <summary>اعمال تم: براش‌های منابع برنامه را به‌روز می‌کند.</summary>
    public static void Apply(bool light)
    {
        IsLight = light;
        var resources = Application.Current?.Resources;
        if (resources is null) return;

        // هر فراخوانی (هر تغییر تم یا بارگذاری تنظیمات) همهٔ رنگ‌ها را از نو از رشتهٔ
        // hex تجزیه می‌کرد و ده‌ها براش تازه می‌ساخت. براش‌های یخ‌زده یک بار ساخته
        // می‌شوند و فقط به منابع داده می‌شوند.
        var palette = light ? LightPalette.Value : DarkPalette.Value;
        foreach (var (key, brush) in palette.Colors) resources[key] = brush;
        foreach (var (key, brush) in palette.Gradients) resources[key] = brush;
        foreach (var (key, brush) in palette.Surfaces) resources[key] = brush;
        resources["BrandBrush"] = light ? BrandLight.Value : BrandDark.Value;
    }

    private sealed class Palette
    {
        public Dictionary<string, SolidColorBrush> Colors { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, LinearGradientBrush> Gradients { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, SolidColorBrush> Surfaces { get; } = new(StringComparer.Ordinal);
    }

    private static Color Parse(string hex) => (Color)ColorConverter.ConvertFromString(hex);

    private static SolidColorBrush FrozenBrush(string hex)
    {
        var brush = new SolidColorBrush(Parse(hex));
        brush.Freeze();
        return brush;
    }

    private static LinearGradientBrush FrozenGradient(string from, string to)
    {
        var brush = new LinearGradientBrush(Parse(from), Parse(to), 45);
        brush.Freeze();
        return brush;
    }

    private static readonly Lazy<Palette> DarkPalette = new(() => BuildPalette(light: false));
    private static readonly Lazy<Palette> LightPalette = new(() => BuildPalette(light: true));

    private static readonly Lazy<LinearGradientBrush> BrandDark = new(() => FrozenGradient("#3CCFA3", "#5B9DFF"));
    private static readonly Lazy<LinearGradientBrush> BrandLight = new(() => FrozenGradient("#12A57C", "#2E6FD6"));

    private static Palette BuildPalette(bool light)
    {
        var palette = new Palette();
        foreach (var (key, value) in Colors)
            palette.Colors[key] = FrozenBrush(light ? value.Light : value.Dark);
        foreach (var (key, value) in Gradients)
            palette.Gradients[key] = FrozenGradient(
                light ? value.LightFrom : value.DarkFrom,
                light ? value.LightTo : value.DarkTo);
        foreach (var (key, value) in Surfaces)
            palette.Surfaces[key] = FrozenBrush(light ? value.Light : value.Dark);
        return palette;
    }

    /// <summary>
    /// رنگ‌های سطحی که در XAML اپ به‌صورت هاردکد آمده‌اند (Chip، Pill، IconTile، RingTrack …).
    /// این‌ها در زمان اجرا به‌عنوان منبع جایگزین می‌شوند تا در تم روشن هم خوانا بمانند.
    /// </summary>
    private static readonly Dictionary<string, (string Dark, string Light)> Surfaces = new(StringComparer.Ordinal)
    {
        ["SurfaceBrush"] = ("#101A22", "#EAF1F7"),
        ["SurfaceLineBrush"] = ("#1E2A35", "#D3DEE9"),
        ["ChipBrush"] = ("#141C26", "#E8EFF6"),
        ["ChipLineBrush"] = ("#1E2835", "#D6E0EB"),
        ["PillBrush"] = ("#12201C", "#DDF3EA"),
        ["PillLineBrush"] = ("#24443A", "#B4DFCE"),
        ["TrackDarkBrush"] = ("#1B2531", "#D6DEE8"),
        ["RingTrackBrush"] = ("#1D2833", "#D3DEE9"),
        ["AvatarBrush"] = ("#18222D", "#E4ECF4"),
        ["AvatarLineBrush"] = ("#263342", "#CFDBE7"),
        ["BadgeBrush"] = ("#23303E", "#DCE6F1"),
        ["AccentSoftBrush"] = ("#1A2C35", "#DFF3EC"),
        ["AccentSoftLineBrush"] = ("#27414B", "#B9DFD3"),
        ["BlueSoftBrush"] = ("#16233A", "#DDE8FA"),
        ["VioletSoftBrush"] = ("#221E3A", "#E8E2FB"),
        ["AmberSoftBrush"] = ("#3A2D15", "#FBEEDA"),
        ["AmberSoftLineBrush"] = ("#2A1D14", "#EBD9BC"),
        ["PanelBrush"] = ("#121822", "#F7FAFD"),
        ["PanelLineBrush"] = ("#1E2835", "#D8E2EC"),
        ["RowBrush"] = ("#141B24", "#F7FAFD"),
        ["RowLineBrush"] = ("#1C2532", "#DDE5EE"),
        ["SecondaryBrush"] = ("#1A222D", "#E7EEF6"),
        ["InputBrush"] = ("#1A2029", "#FFFFFF"),
        ["DangerSoftBrush"] = ("#3A1B22", "#FBE3E7"),
        ["DangerInkBrush"] = ("#FFB4BC", "#A3243A"),
        ["DangerSoftLineBrush"] = ("#5C2A35", "#F0C6CF"),
        ["TileBrush"] = ("#141A24", "#FFFFFF"),
        ["TileHoverBrush"] = ("#1A2330", "#F2F7FC"),
        ["TileHoverLineBrush"] = ("#2E3D4E", "#BCCBDC"),
        ["SwitchTrackBrush"] = ("#253140", "#C3D0DE"),
        ["ListItemBrush"] = ("#10151D", "#F7FAFD"),
        ["ListItemLineBrush"] = ("#1C2532", "#DDE5EE"),
        ["ListItemHoverBrush"] = ("#141C26", "#EFF5FA"),
        ["NavHoverBrush"] = ("#131A23", "#E3ECF5"),
        ["NavActiveBrush"] = ("#16242C", "#DDF1E9"),
        ["NavActiveLineBrush"] = ("#2B4A42", "#A9D8C7"),
        ["ScrollThumbBrush"] = ("#2A3646", "#B9C7D7"),
    };

}
