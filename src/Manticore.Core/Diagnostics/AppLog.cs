using System.Diagnostics;

namespace Manticore.Core.Diagnostics;

/// <summary>
/// لاگ عملیاتی سبک برای کل مجموعه: بخش‌هایی که قبلاً خطا را در «catch (Exception) { }»
/// بی‌صدا می‌بلعیدند این‌جا ثبت می‌کنند. هیچ وابستگی بیرونی ندارد و اگر Sink تنظیم
/// نشده باشد فقط شمارنده‌ها را نگه می‌دارد تا در تست‌ها و CLI هم بی‌خطر باشد.
/// </summary>
public static class AppLog
{
    private static long _errors;
    private static long _warnings;
    private static readonly object Gate = new();

    /// <summary>گیرندهٔ بیرونی (لاگ فایل اپ، کنسول CLI یا تست).</summary>
    public static Action<string, string, Exception?>? Sink { get; set; }

    /// <summary>تعداد کل خطاهای ثبت‌شده از زمان شروع فرایند.</summary>
    public static long ErrorCount => Interlocked.Read(ref _errors);

    /// <summary>تعداد کل هشدارهای ثبت‌شده از زمان شروع فرایند.</summary>
    public static long WarningCount => Interlocked.Read(ref _warnings);

    public static void Error(string source, Exception? ex = null, string? message = null)
    {
        Interlocked.Increment(ref _errors);
        Write("error", source, ex, message);
    }

    public static void Warn(string source, string? message = null, Exception? ex = null)
    {
        Interlocked.Increment(ref _warnings);
        Write("warn", source, ex, message);
    }

    /// <summary>ثبت خطای غیرمنتظره در یک بلوک catch بی‌صدا — همیشه با منبع مشخص.</summary>
    public static void Swallow(string source, Exception ex, string? context = null) =>
        Error(source, ex, context);

    private static void Write(string level, string source, Exception? ex, string? message)
    {
        var sink = Sink;
        if (sink is null) return;
        try
        {
            lock (Gate)
            {
                sink(level, source, ex ?? (message is null ? null : new InvalidOperationException(message)));
            }
        }
        catch (Exception sinkError) when (sinkError is InvalidOperationException or NotSupportedException
            or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
        {
            // لاگ هرگز نباید خودش باعث خطا شود.
            // (بدون فراخوانی دوبارهٔ Sink تا حلقهٔ بازگشتی نسازد.)
            // INTENTIONAL-CATCH: هدف همین است که هیچ استثنایی از Sink بیرون نزند.
        }
    }

    /// <summary>برای تست‌ها: صفر کردن شمارنده‌ها و برداشتن Sink.</summary>
    public static void ResetForTests()
    {
        Interlocked.Exchange(ref _errors, 0);
        Interlocked.Exchange(ref _warnings, 0);
        Sink = null;
    }
}
