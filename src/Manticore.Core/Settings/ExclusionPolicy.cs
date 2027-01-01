using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Manticore.Core.Settings;

/// <summary>
/// سیاست مسیرهای مستثنا: یک جا تعیین می‌کند چه مسیری می‌تواند مستثنا شود و
/// مسیر داده‌شده چطور با فهرست مستثنی‌ها مقایسه می‌شود. موتور اسکن، رادار
/// فرآیندها و رابط کاربری همه از همین کلاس استفاده می‌کنند تا رفتارشان یکسان
/// بماند.
/// </summary>
public static class ExclusionPolicy
{
    /// <summary>سقف تعداد مسیرهای مستثنا در تنظیمات کاربر.</summary>
    public const int MaxExclusions = 64;

    private static readonly Regex ShortNamePattern = new(@"(^|[\\/])[^\\/]*~[0-9]+(\.[^\\/]*)?($|[\\/])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>
    /// آیا مسیر <paramref name="path"/> خودش یا زیرشاخه‌ای از یکی از مسیرهای
    /// <paramref name="exclusions"/> است؟ مقایسه روی مسیر کامل و نرمال‌شده
    /// (جداکننده‌های یکسان، بدون جداکنندهٔ پایانی) انجام می‌شود و مسیر مستثنا فقط
    /// خودش و زیرشاخه‌هایش را پوشش می‌دهد (C:\keep شامل C:\keeper نیست).
    /// </summary>
    public static bool Matches(string? path, IEnumerable<string>? exclusions)
    {
        if (string.IsNullOrWhiteSpace(path) || exclusions is null) return false;
        var full = NormalizePath(path);
        if (full.Length == 0) return false;
        // مسیرهای کوتاه‌شده (لینک/جانکشن) هم باید با مسیر واقعی خودشان بسنجند؛
        // وگرنه یک لینک به پوشهٔ مستثنا از فیلتر رد می‌شود.
        var resolved = ResolveLink(full);
        foreach (var raw in exclusions)
        {
            var ex = NormalizePath(raw);
            if (ex.Length == 0) continue;
            if (IsSameOrChild(full, ex)) return true;
            if (resolved.Length > 0 && IsSameOrChild(resolved, ex)) return true;
            // سمت استثنا هم ممکن است لینک باشد (پوشهٔ alias در تنظیمات): مقصد
            // واقعی لینک هم باید تطبیق داده شود.
            var resolvedEx = ResolveLink(ex);
            if (resolvedEx.Length == 0) continue;
            if (IsSameOrChild(full, resolvedEx)) return true;
            if (resolved.Length > 0 && IsSameOrChild(resolved, resolvedEx)) return true;
        }
        return false;
    }

    /// <summary>
    /// اعتبارسنجی یک مسیر مستثنای تازه. مسیر پذیرفتنی به شکل نرمال‌شده برمی‌گردد؛
    /// در غیر این صورت null و دلیل رد در <paramref name="reason"/> می‌آید.
    /// </summary>
    public static string? Validate(string? raw, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            reason = "empty path";
            return null;
        }
        var text = raw.Trim();
        if (text.Contains('%') || text.Contains('$'))
        {
            reason = "environment variables are not allowed";
            return null;
        }
        if (ShortNamePattern.IsMatch(text))
        {
            reason = "8.3 short names are not allowed";
            return null;
        }
        // ریشهٔ درایو ویندوزی/ریشهٔ شبکه پیش از «مطلق بودن» رد می‌شود تا دلیل
        // «drive root» بماند، حتی وقتی سیاست روی لینوکس اجرا می‌شود.
        if (IsDriveOrShareRoot(text))
        {
            reason = "drive root or share root cannot be excluded";
            return null;
        }
        if (!LooksLikeAbsolutePath(text) && !Path.IsPathFullyQualified(text))
        {
            reason = "path must be absolute";
            return null;
        }
        // روی لینوکس/مک مسیرهای ویندوزی را با جداکنندهٔ '/' نرمال می‌کنیم (نه
        // Path.GetFullPath)؛ وگرنه اعتبارسنجی سیاست روی CI لینوکس معنای دیگری
        // می‌گرفت و مسیرهای سیستمی ویندوزی از گارد رد می‌شدند.
        var full = NormalizePath(text);
        if (full.Length == 0)
        {
            reason = "path is not valid";
            return null;
        }
        // ریشهٔ درایو (C:\) یا ریشهٔ شبکه (\\server\share) کل دستگاه را خنثی می‌کند.
        // ریشه روی لینوکس «/» است؛ TrimEndingDirectorySeparator آن را خالی می‌کند و
        // بدون این خط، هر مسیر مطلقی «ریشه» تشخیص داده می‌شد. مقایسه باید با همان
        // جداکننده‌ای باشد که NormalizePath برگردانده (روی لینوکس '/').
        var root = Path.TrimEndingDirectorySeparator(Path.GetPathRoot(full) ?? string.Empty);
        if (root.Length == 0 && full.Length > 0 && full[0] == '/') root = "/";
        // روی لینوکس/مک مسیر «C:\Windows» به «C:/Windows» نرمال می‌شود و
        // GetPathRoot آن را ریشهٔ «/» می‌بیند، پس هر مسیر ویندوزی «ریشه»
        // تشخیص داده می‌شد و دلیل «system folders…» هرگز نمی‌رسید. وقتی مسیر با
        // الگوی درایو ویندوزی است، ریشه را از خود مسیر می‌گیریم (C:/).
        if (LooksLikeAbsolutePath(full) && full.Length >= 3 && char.IsLetter(full[0]) && full[1] == ':')
            root = full[..3].TrimEnd('/', '\\');
        if (root.Length == 0 ||
            string.Equals(Path.TrimEndingDirectorySeparator(full), root, StringComparison.OrdinalIgnoreCase))
        {
            reason = "drive or share root cannot be excluded";
            return null;
        }
        if (IsProtectedLocation(full))
        {
            reason = "system folders and the user profile cannot be excluded";
            return null;
        }
        // یک لینک/جانکشن (مسیر متنی) می‌تواند به پوشهٔ محافظت‌شده اشاره کند؛
        // استثنا کردن خودِ لینک یعنی استثنا کردن مقصدش، پس مقصدِ نهایی هم باید
        // سنجیده شود.
        var linkTarget = ResolveLink(full);
        if (linkTarget.Length > 0 && IsProtectedLocation(linkTarget))
        {
            reason = "link points at a protected folder and cannot be excluded";
            return null;
        }
        return full;
    }

    /// <summary>
    /// فهرست ذخیره‌شده را پاکسازی می‌کند: هر ورودی غیرمجاز حذف و بقیه نرمال و
    /// یکتا می‌شوند. تعداد ورودی‌های ردشده در <paramref name="rejected"/> برمی‌گردد.
    /// </summary>
    public static List<string> Sanitize(IEnumerable<string>? exclusions, out int rejected)
    {
        rejected = 0;
        var result = new List<string>();
        if (exclusions is null) return result;
        foreach (var raw in exclusions)
        {
            var valid = Validate(raw, out _);
            if (valid is null)
            {
                rejected++;
                continue;
            }
            if (result.Contains(valid, StringComparer.OrdinalIgnoreCase))
            {
                // تکراری (مثلاً «C:\Temp» و «c:\temp»): یکی می‌ماند، ولی ورودی
                // خطادار نیست؛ برای شمارش «ردشده» نیاید.
                continue;
            }
            if (result.Count >= MaxExclusions)
            {
                rejected++;
                continue;
            }
            result.Add(valid);
        }
        return result;
    }

    /// <summary>مسیر کامل و نرمال‌شده با جداکننده‌های ویندوز و بدون جداکنندهٔ پایانی.</summary>
    public static string NormalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        var text = path.Trim();
        if (!OperatingSystem.IsWindows())
        {
            // روی لینوکس/مک: مسیر ویندوزی (C:\Temp) با همان جداکنندهٔ «\\» نرمال
            // می‌شود تا خروجی با ویندوز یکی باشد؛ مسیر POSIX فقط '/' پایانی‌اش
            // برداشته می‌شود (وگرنه تنظیمات روی لینوکس «C:/Temp» می‌شد و
            // مقایسه/نمایش با ویندوز فرق می‌کرد).
            if (LooksLikeAbsolutePath(text)) return text.TrimEnd('\\', '/');
            return text.Replace('\\', '/').TrimEnd('/');
        }
        text = text.Replace('/', Path.DirectorySeparatorChar);
        try
        {
            var full = Path.GetFullPath(text);
            return full.Length > 0 ? Path.TrimEndingDirectorySeparator(full) : string.Empty;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException
            or PathTooLongException or System.Security.SecurityException)
        {
            return string.Empty;
        }
    }

    /// <summary>
    /// مسیر واقعی مقصد یک لینک/جانکشن، یا رشتهٔ خالی اگر لینک نباشد/خواندنش
    /// ممکن نباشد. برای تطبیق استثنا با فایل‌هایی که از طریق لینک دیده می‌شوند.
    /// </summary>
    private static string ResolveLink(string full)
    {
        try
        {
            // پوشه اول: اگر خود مسیر یک دایرکتوری (یا لینک به آن) باشد. FileInfo روی
            // دایرکتوری LinkTarget را null می‌دهد، پس هر دو حالت را جدا می‌سنجیم.
            if (Directory.Exists(full))
            {
                var dir = new DirectoryInfo(full);
                if (dir.LinkTarget is not null)
                {
                    var target = dir.ResolveLinkTarget(returnFinalTarget: true);
                    return target is null ? string.Empty : NormalizePath(target.FullName);
                }
                return string.Empty;
            }
            var info = new FileInfo(full);
            if (info.LinkTarget is null) return string.Empty;
            var resolved = info.ResolveLinkTarget(returnFinalTarget: true);
            return resolved is null ? string.Empty : NormalizePath(resolved.FullName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            return string.Empty;
        }
    }

    private static bool IsSameOrChild(string candidate, string parent)
    {
        // جداکننده روی هر پلتفرمی یکی نیست (ویندوز '\\'، لینوکس '/')؛ مسیرها را
        // یک‌شکل می‌کنیم تا مقایسه روی لینوکس هم برای مسیرهای ویندوزی درست باشد.
        var a = UnifySeparators(candidate);
        var b = UnifySeparators(parent);
        if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase)) return true;
        var prefix = b.EndsWith('/') ? b : b + "/";
        return a.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>جداکننده‌های مسیر را برای مقایسه یکسان می‌کند ('/' ).</summary>
    private static string UnifySeparators(string path) => path.Replace('\\', '/');

    /// <summary>آیا مسیر یک ریشهٔ درایو (C:\ یا C:/) یا ریشهٔ اشتراک شبکه است؟</summary>
    private static bool IsDriveOrShareRoot(string text)
    {
        // ریشهٔ فایل‌سیستم POSIX (روی لینوکس/مک) هم «ریشه» است: «/».
        if (text.Length == 1 && text[0] == '/') return true;
        var trimmed = text.TrimEnd('\\', '/');
        if (trimmed.Length == 0) return text.StartsWith('/');
        if (trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':') return true;
        // «\\server\share» ریشهٔ اشتراک است (بدون زیرپوشه).
        if (text.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var parts = trimmed.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length <= 2) return true;
        }
        return false;
    }

    private static bool LooksLikeAbsolutePath(string text) =>
        text.Length >= 3 && char.IsLetter(text[0]) && text[1] == ':' &&
        (text[2] == '\\' || text[2] == '/')
        || text.StartsWith(@"\\", StringComparison.Ordinal);

    /// <summary>
    /// پوشه‌های سیستمی، Program Files، ProgramData و زیرپوشه‌های شناخته‌شدهٔ پروفایل
    /// کاربر (Desktop/Documents/Downloads/…) قابل استثنا نیستند؛ وگرنه یک استثنای
    /// اشتباه یا دست‌کاری‌شده می‌تواند کل حفاظت را خنثی کند. پوشه‌های کاری خودِ
    /// کاربر (مثل C:\Users\me\Projects) و پوشه‌های موقت (C:\Temp) مجازند.
    /// </summary>
    private static bool IsProtectedLocation(string full)
    {
        var trimmed = Path.TrimEndingDirectorySeparator(full);
        // روی لینوکس مسیر ویندوزی (C:\Windows) را نباید GetPathRoot به «/» بشکند؛
        // ریشه را فقط وقتی از GetPathRoot می‌گیریم که با همان جداکنندهٔ مسیر بخواند.
        var root = Path.GetPathRoot(trimmed) ?? string.Empty;
        if (root.Length > 0 && !trimmed.StartsWith(root, StringComparison.Ordinal)) root = string.Empty;
        if (root.Length == 0 && trimmed.Length >= 3 && char.IsLetter(trimmed[0]) && trimmed[1] == ':'
            && (trimmed[2] == '\\' || trimmed[2] == '/'))
            root = trimmed[..3];
        var relative = trimmed.Length > root.Length ? trimmed[root.Length..] : string.Empty;
        // مسیرهای استثنا معمولاً زیر پوشهٔ داده‌های کاربر جاری‌اند
        // (C:\Users\X\AppData\Local\Temp\...) و «AppData» دومین جزء آن‌هاست،
        // نه اولین جزء. اگر کل بخش نسبی را می‌شکافتیم، هر مسیری زیر AppData
        // «پوشهٔ سیستمی» شناخته می‌شد و استثنا کردن آن ناممکن بود. مقایسه باید
        // فقط روی اولین جزءِ نسبت به ریشه (C:\) انجام شود، همان‌طور که برای
        // C:\Windows\System32 انتظار داریم.
        // «اولین جزء» باید نسبت به پوشهٔ کاربر باشد، نه نسبت به ریشهٔ درایو:
        // C:\Users\X\AppData\Local\Temp\... اولین جزءش «Users» است و اگر
        // بر همان اساس بسنجیم، «AppData» هرگز دیده نمی‌شود. پس اگر مسیر زیر
        // پروفایل کاربر است، مبنای مقایسه همان پروفایل است؛ وگرنه ریشهٔ درایو.
        var profileForBasis = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var normProfileForBasis = string.IsNullOrEmpty(profileForBasis) ? string.Empty : NormalizePath(profileForBasis);
        var underProfile = normProfileForBasis.Length > 0 &&
            trimmed.StartsWith(normProfileForBasis + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        // برش باید از خودِ مسیر کامل انجام شود: relative نسبت به ریشهٔ درایو است
        // (C:\...) و طول پروفایل کاربر با آن هم‌مبنا نیست.
        var basis = underProfile
            ? trimmed[(normProfileForBasis.Length + 1)..]
            : relative;
        var segments = basis.Split(new[] { Path.DirectorySeparatorChar, '\\', '/' },
            StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0) return true;
        var first = segments[0];

        string[] protectedSegments =
        {
            "Windows", "Program Files", "Program Files (x86)", "ProgramData",
            "System Volume Information", "$Recycle.Bin", "Recovery", "PerfLogs", "Boot"
        };
        foreach (var seg in protectedSegments)
            if (string.Equals(first, seg, StringComparison.OrdinalIgnoreCase))
                return true;

        // پوشهٔ پروفایل کاربر جاری و زیرپوشه‌های مستقیم آن
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(profile))
        {
            var normProfile = NormalizePath(profile);
            if (string.Equals(trimmed, normProfile, StringComparison.OrdinalIgnoreCase)) return true;
            if (trimmed.StartsWith(normProfile + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                // زیرپوشهٔ مستقیم پروفایل: برش باید از خودِ مسیر کامل باشد، نه از
                // relative که نسبت به ریشهٔ درایو (C:\) بریده شده است.
                var rest = trimmed[(normProfile.Length + 1)..];
                var sub = rest.Split(new[] { Path.DirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries)
                    .FirstOrDefault() ?? string.Empty;
                string[] known =
                {
                    "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "Favorites",
                    "AppData", "Contacts", "Links", "Saved Games", "Searches", "OneDrive"
                };
                // فقط وقتی که خودِ زیرپوشهٔ مستقیم پروفایل یکی از پوشه‌های
                // شناخته‌شده باشد (مثل C:\Users\X\Desktop)، نه هر مسیری که
                // عمیق‌تر زیر آن‌هاست (مثل ...\AppData\Local\Temp\keep یا
                // ...\Documents\Projects\app). پوشه‌های کاری عمیق‌تر کاربر
                // باید بتوانند مستثنا شوند؛ وگرنه هر پروژه‌ای که در
                // Documents/Desktop/Downloads باشد قابل استثنا نیست.
                var knownOnlyAsDirectChild = rest.IndexOf(Path.DirectorySeparatorChar) < 0;
                if (knownOnlyAsDirectChild &&
                    known.Any(k => string.Equals(k, sub, StringComparison.OrdinalIgnoreCase))) return true;
            }
        }
        return false;
    }
}
