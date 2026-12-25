using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace Manticore.App;

/// <summary>رشته‌ی خالی یا null را به Collapsed و هر مقدار دیگر را به Visible تبدیل می‌کند.</summary>
public sealed class EmptyStringToCollapsedConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is string s && !string.IsNullOrWhiteSpace(s) ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
