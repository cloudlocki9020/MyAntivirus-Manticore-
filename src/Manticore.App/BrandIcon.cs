using System;
using System.Drawing;
using System.IO;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media.Imaging;

namespace Manticore.App;

/// <summary>
/// The Manticore mark for the window, the tray and the taskbar. The icon that is
/// compiled into the assembly is used first (it is always there, even in builds
/// whose exe carries no icon resource), then the one embedded in the exe.
/// </summary>
internal static class BrandIcon
{
    private static readonly Uri EmbeddedSource = new("pack://application:,,,/brand/Manticore.ico", UriKind.Absolute);
    private static readonly Uri LogoSource = new("pack://application:,,,/brand/manticore-logo-light.png", UriKind.Absolute);

    public static Icon? Load()
    {
        var embedded = LoadEmbedded();
        if (embedded is not null) return embedded;

        try
        {
            var path = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(path))
            {
                var icon = Icon.ExtractAssociatedIcon(path);
                if (icon is not null) return icon;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or FileNotFoundException)
        {
            // No embedded icon at all: fall back to the system shield below.
        }

        return SystemIcons.Shield;
    }

    private static Icon? LoadEmbedded()
    {
        try
        {
            var resource = Application.GetResourceStream(EmbeddedSource);
            if (resource is null) return null;
            using var stream = resource.Stream;
            using var buffer = new MemoryStream();
            stream.CopyTo(buffer);
            buffer.Position = 0;
            return new Icon(buffer);
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    public static System.Windows.Media.ImageSource? LoadBrandLogo()
    {
        try
        {
            var image = new BitmapImage();
            image.BeginInit();
            image.UriSource = LogoSource;
            image.CacheOption = BitmapCacheOption.OnLoad;
            image.EndInit();
            image.Freeze();
            return image;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    public static System.Windows.Media.ImageSource? LoadImageSource()
    {
        var icon = Load();
        if (icon is null) return null;
        try
        {
            var source = Imaging.CreateBitmapSourceFromHIcon(
                icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            source.Freeze();
            return source;
        }
        finally
        {
            if (!ReferenceEquals(icon, SystemIcons.Shield)) icon.Dispose();
        }
    }
}
