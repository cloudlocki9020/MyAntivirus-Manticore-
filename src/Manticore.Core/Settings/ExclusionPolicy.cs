namespace Manticore.Core.Settings;

/// <summary>
/// اعتبارسنجی و نرمال‌سازی «مسیرهای مستثنی از اسکن».
///
/// چرا لازم است: فهرست استثناها از فایل تنظیمات (و از جعبهٔ متن UI) می‌آید و
/// مستقیم به <c>ManticoreEngine.Exclusions</c> می‌رود. یک ورودی مثل
/// <c>C:\</c>، <c>%SystemRoot%</c> یا <c>C:\Program Files</c> کل موتور تشخیص را
/// خنثی می‌کند بدون این‌که کاربر بداند. این کلاس:
///  • مسیر را به شکل کامل و نرمال‌شده (بدون جداکنندهٔ پایانی، حروف یکسان) درمی‌آورد؛
///  • ریشهٔ درایو، پوشه‌های سیستمی و پوشهٔ دادهٔ خود محصول را رد می‌کند؛
///  • مسیرهای طولانی‌شدهٔ ۸.۳ (<c>PROGRA~1</c>) را هم می‌شناسد و رد می‌کند؛
///  • فهرست نهایی را یکتا و محدود می‌کند.
///
/// همان تابع در موتور (هنگام تطبیق) و در UI (هنگام افزودن) استفاده می‌شود تا
/// رفتار یکسان باشد.
/// </summary>
public static class ExclusionPolicy
{
    /// <summary>سقف تعداد ورودی‌های مستثنی؛ فهرست بی‌پایان هم کند است هم بی‌معنی.</summary>
    public const int MaxExclusions = 256;

    /// <summary>سقف طول هر ورودی.</summary>
    public const int MaxPathLength = 1024;

    /// <summary>
    /// پوشه‌های سیستمی که هرگز نباید مستثنی شوند. با متغیرهای محیطی جایگزین
    /// می‌شوند تا روی ویندوز نصب‌شده در درایو دیگر هم درست کار کند.
    /// </summary>
    private static IEnumerable<string> ProtectedRoots()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.System);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.SystemX86);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        // پوشهٔ دادهٔ خود محصول: استثنا کردن آن یعنی «پایگاه امضا و قرنطینه اسکن نشوند».
        yield return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore");
    }

    /// <summary>
    /// «ریشهٔ رانش» — مسیری که استثنا کردنش عملاً کل یک درایو یا کل پروفایل کاربر را
    /// از اسکن بیرون می‌برد: ریشهٔ درایو، پوشهٔ خانهٔ کاربر و پوشه‌های مستقیم زیر آن
    /// (Desktop/Documents/Downloads). پوشه‌های سیستمی جداگانه در
    /// <see cref="ProtectedRoots"/> آمده‌اند.
    /// </summary>
    private static IEnumerable<string> BroadRoots()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyMusic);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyPictures);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyVideos);
    }

    /// <summary>آیا این مسیر یکی از ریشه‌های محافظت‌شده است (خودش یا زیرمسیر آن)؟</summary>
    public static bool IsProtectedPath(string? path)
    {
        var full = TryNormalize(path);
        if (full is null) return false;
        if (IsDriveRoot(full)) return true;
        foreach (var root in ProtectedRoots())
        {
            var normalizedRoot = TryNormalize(root);
            if (normalizedRoot is null || normalizedRoot.Length == 0) continue;
            if (IsSameOrUnder(full, normalizedRoot)) return true;
        }
        return false;
    }

    /// <summary>
    /// اعتبارسنجی یک ورودی استثنا. در صورت پذیرش، شکل نرمال‌شده را برمی‌گرداند؛
    /// وگرنه <c>null</c> و دلیل رد در <paramref name="reason"/>.
    /// </summary>
    public static string? Validate(string? raw, out string reason) =>
        Validate(raw, out reason, resolveLinks: true);

    /// <summary>
    /// نسخهٔ قابل‌تست <see cref="Validate(string, out string)"/>: با
    /// <paramref name="resolveLinks"/> = false، حل symlink/junction انجام نمی‌شود
    /// (مسیرهای ساختگی تست روی دیسک وجود ندارند).
    /// </summary>
    internal static string? Validate(string? raw, out string reason, bool resolveLinks)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            reason = "empty path";
            return null;
        }
        var trimmed = raw.Trim();
        if (trimmed.Length > MaxPathLength)
        {
            reason = "path too long";
            return null;
        }
        // متغیرهای محیطی (%SystemRoot%) در مسیر استثنا پذیرفته نیستند: هم
        // بسط‌دادنشان وابسته به محیط است و هم می‌تواند پوشهٔ سیستمی را پنهان کند.
        if (trimmed.Contains('%', StringComparison.Ordinal))
        {
            reason = "environment variables are not allowed in exclusions";
            return null;
        }
        // مسیر نسبی («..\x») به پوشهٔ کاری جاری گره می‌خورد و بعداً معنای دیگری
        // پیدا می‌کند؛ فقط مسیر مطلق پذیرفته است.
        if (!IsAbsolutePath(trimmed))
        {
            reason = "not a valid absolute path";
            return null;
        }
        var full = TryNormalize(trimmed);
        if (full is null)
        {
            reason = "not a valid absolute path";
            return null;
        }
        if (IsDriveRoot(full))
        {
            reason = "a drive root cannot be excluded";
            return null;
        }
        // مسیرهای کوتاه ۸.۳ (PROGRA~1) و نام‌های کوتاه‌شده می‌توانند از مقایسهٔ
        // رشته‌ای با پوشهٔ سیستمی فرار کنند؛ اصلاً پذیرفته نمی‌شوند.
        if (HasShortNameSegment(full))
        {
            reason = "8.3 short paths are not allowed in exclusions";
            return null;
        }
        if (IsProtectedPath(full))
        {
            reason = "system and product folders cannot be excluded";
            return null;
        }
        // symlink/junction: مسیر ظاهراً بی‌خطر (مثلاً C:\Scratch\link) ممکن است
        // واقعاً به C:\Windows اشاره کند؛ مسیر واقعی هم باید از سیاست بگذرد.
        // (مسیر واقعی نرمال‌شده به‌عنوان مقدار ذخیره می‌شود تا تطبیق بعدی هم با
        // همان مقصد انجام شود.)
        if (resolveLinks && TryResolveLinkTarget(full) is { } real)
        {
            if (IsDriveRoot(real) || IsProtectedPath(real) || IsBroadRoot(real))
            {
                reason = "the path is a link to a protected folder";
                return null;
            }
            full = real;
        }
        // استثنا کردن پوشهٔ خانهٔ کاربر (یا Desktop/Downloads) با یک کلیک کل
        // فایل‌های شخصی را از اسکن بیرون می‌برد؛ اگر کسی واقعاً بخواهد باید
        // زیرپوشهٔ مشخصی را مستثنی کند، نه کل ریشه را.
        if (IsBroadRoot(full))
        {
            reason = "user profile roots cannot be excluded; exclude a subfolder instead";
            return null;
        }
        return full;
    }

    /// <summary>آیا این مسیر با یکی از استثناهای معتبر مطابقت دارد؟</summary>
    public static bool Matches(string? path, IReadOnlyList<string>? exclusions)
    {
        if (string.IsNullOrWhiteSpace(path) || exclusions is null || exclusions.Count == 0) return false;
        var full = TryNormalize(path);
        if (full is null) return false;
        for (var i = 0; i < exclusions.Count; i++)
        {
            var excluded = TryNormalize(exclusions[i]);
            if (excluded is null || excluded.Length == 0) continue;
            if (IsSameOrUnder(full, excluded)) return true;
            // اگر استثنا یک symlink/junction باشد، مقصد واقعی‌اش هم مستثناست
            // (وگرنه مسیری که ظاهراً مستثنا شده در عمل اسکن می‌شود).
            if (TryResolveLinkTarget(excluded) is { } real && IsSameOrUnder(full, real)) return true;
        }
        return false;
    }

    /// <summary>
    /// فهرست را پاک‌سازی می‌کند: ورودی‌های نامعتبر حذف، تکراری‌ها یکی، و سقف تعداد.
    /// </summary>
    public static List<string> Sanitize(IEnumerable<string>? exclusions, out int rejected)
    {
        rejected = 0;
        var result = new List<string>();
        if (exclusions is null) return result;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in exclusions)
        {
            var valid = Validate(raw, out _);
            if (valid is null)
            {
                rejected++;
                continue;
            }
            if (result.Count >= MaxExclusions)
            {
                rejected++;
                continue;
            }
            if (seen.Add(valid)) result.Add(valid);
        }
        return result;
    }

    // ---------------- helpers ----------------

    /// <summary>آیا مسیر مطلق است؟ (C:\x روی ویندوز، /x روی یونیکس)</summary>
    internal static bool IsAbsolutePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var p = path.Trim();
        if (OperatingSystem.IsWindows())
            return p.Length >= 3 && char.IsLetter(p[0]) && p[1] == ':' &&
                   (p[2] == '\\' || p[2] == '/');
        return p.StartsWith('/');
    }

    private static bool IsBroadRoot(string full)
    {
        foreach (var broad in BroadRoots())
        {
            var normalizedBroad = TryNormalize(broad);
            if (normalizedBroad is null || normalizedBroad.Length == 0) continue;
            if (string.Equals(full, normalizedBroad, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>
    /// اگر <paramref name="full"/> یک symlink/junction باشد، مقصد واقعی‌اش را
    /// برمی‌گرداند؛ وگرنه null. روی ویندوز/یونیکس کار می‌کند و هر خطای فایل‌سیستم
    /// (مسیر ناموجود در تست) نادیده گرفته می‌شود.
    /// </summary>
    internal static string? TryResolveLinkTarget(string full)
    {
        try
        {
            var info = Directory.Exists(full)
                ? (FileSystemInfo)new DirectoryInfo(full)
                : new FileInfo(full);
            if (!info.Exists) return null;
            var target = info.ResolveLinkTarget(returnFinalTarget: true);
            if (target is null) return null;
            return TryNormalize(target.FullName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                                       or NotSupportedException or System.Security.SecurityException)
        {
            return null;
        }
    }

    internal static string? TryNormalize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var trimmed = path.Trim();
        if (trimmed.Length == 0) return null;
        try
        {
            var full = Path.GetFullPath(trimmed);
            full = Path.TrimEndingDirectorySeparator(full);
            // ریشهٔ درایو با TrimEndingDirectorySeparator هم «C:\» می‌ماند؛ برای
            // مقایسهٔ یکسان آن را به شکل «C:» نگه نمی‌داریم چون مقایسهٔ مسیر
            // واقعی («C:\Windows») نباید با ریشه اشتباه شود.
            return full;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException
                                       or System.Security.SecurityException)
        {
            return null;
        }
    }

    internal static bool IsDriveRoot(string full)
    {
        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root)) return false;
        return string.Equals(Path.TrimEndingDirectorySeparator(full), Path.TrimEndingDirectorySeparator(root),
            StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsSameOrUnder(string full, string root)
    {
        if (string.Equals(full, root, StringComparison.OrdinalIgnoreCase)) return true;
        return full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
               || full.StartsWith(root + Path.AltDirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// آیا بخشی از مسیر نام کوتاه ۸.۳ دارد (مثل <c>PROGRA~1</c>)؟ نام‌های کوتاه
    /// روی ویندوز به یک پوشهٔ دیگر اشاره می‌کنند و مقایسهٔ رشته‌ای را دور می‌زنند.
    /// </summary>
    internal static bool HasShortNameSegment(string full)
    {
        foreach (var segment in full.Split(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar },
                     StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment.Length >= 2 && segment.Length <= 12 && segment.Contains('~', StringComparison.Ordinal)
                && char.IsDigit(segment[^1]))
                return true;
        }
        return false;
    }
}
