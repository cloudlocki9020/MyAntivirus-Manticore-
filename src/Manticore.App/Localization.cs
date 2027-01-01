using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;

namespace Manticore.App;

public static class Loc
{
    public static bool IsEnglish { get; private set; }
    public static string Language => IsEnglish ? "en" : "fa";

    public static void Set(string? language) =>
        IsEnglish = string.Equals(language, "en", StringComparison.OrdinalIgnoreCase);

    public static string T(string fa, string en) => IsEnglish ? en : fa;

    private static readonly char[] FaDigits = { '۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹' };

    public static string Num(long n)
    {
        var s = n.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (IsEnglish) return s;
        return ToPersianDigits(s);
    }

    public static string Num(double n, string format = "0")
    {
        var s = n.ToString(format, System.Globalization.CultureInfo.InvariantCulture);
        if (IsEnglish) return s;
        return ToPersianDigits(s);
    }

    /// <summary>
    /// تبدیل ارقام لاتین به فارسی. اگر رشته هیچ رقم لاتینی نداشت همان رشتهٔ ورودی
    /// برگردانده می‌شود تا تخصیص حافظهٔ اضافه (و کپی کاراکتر‌ها) بی‌دلیل انجام نشود.
    /// </summary>
    internal static string ToPersianDigits(string s)
    {
        int first = -1;
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] >= '0' && s[i] <= '9') { first = i; break; }
        }
        if (first < 0) return s;
        var chars = s.ToCharArray();
        for (int i = first; i < chars.Length; i++)
            if (chars[i] >= '0' && chars[i] <= '9')
                chars[i] = FaDigits[chars[i] - '0'];
        return new string(chars);
    }

    public static string Plural(long n, string one, string many) => n == 1 ? one : many;

    public static readonly IReadOnlyDictionary<string, string> StaticEn = new Dictionary<string, string>
    {
        ["محافظت"] = "Protection",
        ["ماژول‌ها"] = "Modules",
        ["ناوبری اصلی"] = "Main navigation",
        ["داشبورد"] = "Dashboard",
        ["قرنطینه"] = "Quarantine",
        ["فایروال"] = "Firewall",
        ["دکتر وب"] = "Web Doctor",
        ["دکتر وب — ترمیم خودکار شبکه"] = "Web Doctor — automatic network repair",
        ["عیب‌یابی شبکه"] = "Diagnose network",
        ["ترمیم خودکار (یک کلیک)"] = "Automatic repair (one click)",
        ["به‌روزرسانی"] = "Updates",
        ["داشبورد امنیتی"] = "Security dashboard",
        ["آماده برای اسکن"] = "Ready to scan",
        ["اسکن سریع"] = "Quick scan",
        ["اسکن کامل"] = "Full scan",
        ["اعمال تنظیمات امن"] = "Apply secure settings",
        ["مسدود کردن یک برنامه…"] = "Block an application…",
        ["رفع مسدودی یک برنامه…"] = "Unblock an application…",
        ["امتیاز امنیت"] = "Security score",
        ["امضاها: —"] = "Signatures: —",
        ["امضاهای فعال"] = "Active signatures",
        ["انتخاب پوشه به‌روزرسانی"] = "Choose update folder",
        ["به‌روزرسانی از پوشه…"] = "Update from folder…",
        ["بررسی به‌روزرسانی"] = "Check for updates",
        ["در حال بررسی به‌روزرسانی…"] = "Checking for updates…",
        ["با روشن کردن آن، فایل‌های جدید به‌صورت خودکار بررسی می‌شوند."] = "Turn it on to check new files automatically.",
        ["بازگردانی نسخه قبلی"] = "Roll back previous version",
        ["بازیابی"] = "Restore",
        ["بازیابی همه"] = "Restore all",
        ["بازیابی پوشه"] = "Restore folder",
        ["انتخاب همه"] = "Select all",
        ["برداشتن همهٔ تیک‌ها"] = "Clear all ticks",
        ["هیچ موردی تیک نخورده است."] = "No item is ticked.",
        ["بازیابی انتخاب‌شده‌ها"] = "Restore selected",
        ["حذف انتخاب‌شده‌ها"] = "Delete selected",
        ["این مورد را برای بازیابی یا حذف گروهی تیک بزن"] = "Tick this item for group restore or delete",
        ["انتخاب مورد قرنطینه"] = "Select quarantine item",
        ["همهٔ موارد فهرست را تیک بزن یا تیک‌ها را بردار"] = "Tick every item in the list, or clear the ticks",
        ["موارد تیک‌خورده را به جای اصلی‌شان برمی‌گرداند"] = "Restores the ticked items to their original place",
        ["موارد تیک‌خورده را برای همیشه حذف می‌کند"] = "Permanently deletes the ticked items",
        ["فایل‌های رمزشدهٔ قرنطینه روی دیسک پیدا نشد؛ چیزی برای بازیابی نیست."] = "The encrypted quarantine files were not found on disk; nothing to restore.",
        ["همهٔ فایل‌های قرنطینه‌شده با یک کلیک به جای اصلی خودشان برمی‌گردند"] = "Restores every quarantined file to its original place with one click",
        ["مسیر پوشه را وارد کنید."] = "Enter a folder path.",
        ["برای بازیابی همهٔ موارد با یک کلیک، دکمهٔ «بازیابی همه» را بزنید؛ برای بازیابی فقط فایل‌های یک پوشه، مسیر آن پوشه را وارد کرده و «بازیابی پوشه» را بزنید."] = "To restore every item with one click press Restore all; to restore only the files of one folder, enter its path and press Restore folder.",
        ["مسیر پوشه برای بازیابی"] = "Folder path to restore",
        ["مسیر پوشه‌ای که فایل‌های قرنطینه‌شدهٔ آن باید بازیابی شوند"] = "Path of the folder whose quarantined files should be restored",
        ["بازیابی ناموفق بود"] = "Restore failed",
        ["بازیابی ناقص بود"] = "Restore incomplete",
        ["بر اساس وضعیت واقعی سیستم"] = "Based on actual system status",
        ["برای بررسی خودکار فایل‌های جدید، محافظت لحظه‌ای را روشن کنید."] = "Turn on real-time protection to automatically check new files.",
        ["بررسی بسته امضای جدید"] = "Check for a new signature pack",
        ["بررسی مجدد"] = "Refresh",
        ["به‌روزرسانی امضاها"] = "Update signatures",
        ["به‌روزرسانی‌ها فقط با مانیفست امضاشده و تأییدشده پذیرفته می‌شوند."] = "Updates are accepted only with a signed and verified manifest.",
        ["تاریخ انتشار"] = "Release date",
        ["تعداد امضاها"] = "Signatures",
        ["تغییر تنظیمات فایروال ویندوز ممکن است به دسترسی مدیر نیاز داشته باشد؛ اگر عملیات انجام نشد برنامه را با Run as administrator اجرا کنید."] = "Changing Windows Firewall settings may require administrator rights; if the action fails, run the app as administrator.",
        ["مرکز تهدید و تحلیل رفتار"] = "Threat center and behavioral analysis",
        ["سطح محافظت"] = "Protection level",
        ["محافظت معمولی"] = "Normal protection",
        ["محافظت بی‌صدا"] = "Silent protection",
        ["محافظت کامل"] = "Full protection",
        ["اسکن خودکار دستگاه‌های جداشدنی"] = "Automatic removable-device scan",
        ["سطح محافظت ذخیره شد."] = "Protection level saved.",
        ["EDR: پاسخ خودکار به تهدید"] = "EDR: automatic threat response",
        ["در حال آماده‌سازی مرکز تهدید…"] = "Preparing threat center…",
        ["ارزیابی امنیتی سیستم"] = "Assess system security",
        ["سخت‌سازی سیستم"] = "Harden system",
        ["تهدید بلاک‌شده"] = "Threats blocked",
        ["تهدیدهای بلاک‌شده"] = "Blocked threats",
        ["تهدیدهای بلاک‌شده در ۳۰ روز گذشته"] = "Threats blocked in the last 30 days",
        ["حافظه (برنامه)"] = "Memory (app)",
        ["حذف برای همیشه"] = "Delete permanently",
        ["خاموش کردن"] = "Turn off",
        ["دانلودها، دسکتاپ و پوشه موقت"] = "Downloads, desktop and temp folder",
        ["در این نشست"] = "This session",
        ["در حال بارگذاری"] = "Loading",
        ["در حال بررسی"] = "Checking",
        ["در حال بررسی وضعیت فایروال…"] = "Checking firewall status…",
        ["دیسک سیستم"] = "System disk",
        ["رادار زنده فرآیندها"] = "Live process radar",
        ["روشن کردن"] = "Turn on",
        ["روشن کردن محافظت لحظه‌ای"] = "Turn on real-time protection",
        ["روشن کردن همه پروفایل‌ها"] = "Turn on all profiles",
        ["شمارش روزانه تهدیدهای مسدودشده"] = "Daily count of blocked threats",
        ["عملکرد سیستم"] = "System performance",
        ["فایروال هوشمند ویندوز"] = "Smart Windows Firewall",
        ["فایروال: نامشخص"] = "Firewall: unknown",
        ["فایل آلوده‌ای قرنطینه نشده است."] = "No infected files are quarantined.",
        ["فایل‌های اسکن‌شده"] = "Files scanned",
        ["فایل‌های ایزوله‌شده"] = "Isolated files",
        ["فایل‌های قرنطینه‌شده"] = "Quarantined files",
        ["فعالیت‌های اخیر"] = "Recent activity",
        ["محافظت غیرفعال"] = "Protection off",
        ["محافظت غیرفعال است"] = "Protection is off",
        ["محافظت لحظه‌ای"] = "Real-time protection",
        ["محافظت لحظه‌ای خاموش است"] = "Real-time protection is off",
        ["محافظت لحظه‌ای: خاموش"] = "Real-time protection: off",
        ["مصرف لحظه‌ای برنامه و دیسک"] = "Live app and disk usage",
        ["نسخه فعلی"] = "Current version",
        ["همه فایل‌ها، آرشیوها و اسکریپت‌ها"] = "All files, archives and scripts",
        ["هیچ فایلی در قرنطینه نیست."] = "No files are quarantined.",
        ["وضعیت فایروال"] = "Firewall status",
        ["وضعیت لحظه‌ای سیستم"] = "Live system status",
        ["پایش زنده همه فرآیندهای ویندوز — سبز: ایجادشده، آبی: فعال، بنفش: مصرف CPU، کهربایی: بسته‌شده، قرمز: مشکوک"] = "Live monitoring of all Windows processes — green: created, blue: active, purple: CPU usage, amber: exited, red: suspicious",
        ["امتیاز مشکوک‌بودن فقط یک نشانه‌ی دیداری است: مسیر اجرا در پوشه‌های کاربر (TEMP/AppData/Downloads)، جعل نام فرآیند سیستمی، یا مصرف CPU بالا بدون مسیر قابل‌خواندن."] = "The suspicion score is a visual hint only: image path in user-writable folders (TEMP/AppData/Downloads), a spoofed system process name, or high CPU with no readable image path.",
        ["پردازنده (کل سیستم)"] = "CPU (system)",
        ["مشکوک"] = "Suspicious",
        ["هیچ فرآیند مشکوکی دیده نشد."] = "No suspicious process seen.",
        ["پایگاه امضاها"] = "Signature database",
        ["پردازنده (برنامه)"] = "CPU (app)",
        ["پوشه داده"] = "Data folder",
        ["۰"] = "0",
        ["۰ تهدید"] = "0 threats",
        ["۳۰ روز پیش ← امروز"] = "30 days ago ← today",
        ["— امضا"] = "— signatures",
        ["آخرین همگام‌سازی: —"] = "Last sync: —",
        ["سلامت پایگاه"] = "Database health",
        ["دریافتی امروز"] = "Received today",
        ["امضای دیجیتال"] = "Digital signature",
        ["منبع به‌روزرسانی"] = "Update source",
        ["آخرین تغییرات"] = "Recent changes",
        ["در حال محاسبه…"] = "Calculating…",
        ["فرآیند فعال"] = "Active processes",
        ["فرآیند جدید"] = "New processes",
        ["بسته‌شده"] = "Exited",
        ["جهش پردازشی در این لحظه نیست"] = "No CPU spike at the moment",
        ["اسکن‌ها"] = "Scans",
        ["تنظیمات"] = "Settings",
        ["مانتیکور · امنیت ویندوز"] = "Manticore · Windows Security",
        ["اسکن هوشمند"] = "Smart scan",
        ["محافظت لحظه‌ای: فعال"] = "Real-time protection: on",
        ["پایش زنده فرآیندها"] = "Live process monitor",
        ["در حال بارگذاری فرآیندها…"] = "Loading processes…",
        ["توقف پایش"] = "Pause monitoring",
        ["مسدود کردن"] = "Block",
        ["فرآیندی برای نمایش نیست."] = "No processes to show.",
        ["اسکن سیستم"] = "System scan",
        ["اسکن هوشمند فایل‌های پرخطر و اسکن کامل همه درایوهای ثابت را بررسی می‌کند."] = "Smart scan checks high-risk locations; full scan covers every fixed drive.",
        ["لغو اسکن"] = "Cancel scan",
        ["اسکن خودکار زمان‌بندی‌شده"] = "Scheduled self-scan",
        ["اسکن خودکار فعال است."] = "Automatic scanning is on.",
        ["اجرای اسکن زمان‌بندی‌شده"] = "Run scheduled scan",
        ["تنظیم زمان‌بندی در تنظیمات"] = "Schedule settings",
        ["تاریخچه اسکن‌ها"] = "Scan history",
        ["هنوز اسکنی انجام نشده است."] = "No scans yet.",
        ["محافظت و راه‌اندازی"] = "Protection & startup",
        ["محافظت لحظه‌ای و فایروال هنگام شروع برنامه به‌صورت خودکار فعال می‌شوند."] = "Real-time protection and the firewall start automatically when Manticore launches.",
        ["اجرای خودکار با شروع ویندوز"] = "Start with Windows",
        ["مانتیکور با ورود به ویندوز به‌صورت خودکار اجرا می‌شود."] = "Manticore launches automatically when you sign in to Windows.",
        ["کوچک کردن به سینی سیستم هنگام بستن"] = "Minimize to tray on close",
        ["برنامه در سینی سیستم فعال می‌ماند تا محافظت قطع نشود."] = "Manticore stays active in the system tray so protection is never interrupted.",
        ["در حال بررسی دسترسی مدیر…"] = "Checking administrator rights…",
        ["برنامه به‌صورت پیش‌فرض با دسترسی مدیر (requireAdministrator) اجرا می‌شود."] = "Manticore runs elevated by default (requireAdministrator).",
        ["اسکن دوره‌ای سیستم را به‌صورت خودکار در پس‌زمینه اجرا می‌کند و تهدیدها را قرنطینه می‌کند."] = "Runs periodic system scans automatically in the background and quarantines threats.",
        ["بازه زمانی"] = "Interval",
        ["هر ۶ ساعت"] = "Every 6 hours",
        ["هر ۱۲ ساعت"] = "Every 12 hours",
        ["هر روز"] = "Every day",
        ["هر ۳ روز"] = "Every 3 days",
        ["هر هفته"] = "Every week",
        ["نوع اسکن"] = "Scan type",
        ["اجرای اسکن زمان‌بندی‌شده همین حالا"] = "Run scheduled scan now",
        ["به‌روزرسانی و اعلان‌ها"] = "Updates & notifications",
        ["به‌روزرسانی خودکار پایگاه امضاها"] = "Automatic signature updates",
        ["اعلان تهدیدهای مسدودشده"] = "Blocked-threat alerts",
        ["اعلان به‌روزرسانی‌ها"] = "Update notifications",
        ["مسیرهای مستثنی از اسکن"] = "Scan exclusions",
        ["مسیرهای مورد اعتماد را اضافه کنید تا در اسکن‌ها نادیده گرفته شوند."] = "Add trusted paths to skip during scans.",
        ["افزودن مسیر"] = "Add path",
        ["حذف"] = "Remove",
        ["هیچ مسیر مستثنایی ثبت نشده است."] = "No exclusions added yet.",
        ["بازگردانی تنظیمات"] = "Reset settings",
        ["همه تنظیمات به مقادیر پیش‌فرض امن برمی‌گردند."] = "Restore all settings to safe defaults.",
        ["بازنشانی تنظیمات"] = "Reset to defaults",
        ["در حال بهره‌برداری"] = "Actively exploited",
        ["وارد کردن مجوز…"] = "Import license…",
        ["فایل مجوز امضاشده (license.json) را وارد کنید"] = "Select a signed license file (license.json)",
        ["Community (رایگان)"] = "Community (free)",
        ["محافظت لحظه‌ای فعال است، پایگاه امضاها به‌روز است و فایروال هوشمند همه اتصالات را زیر نظر دارد."] = "Real-time protection is on, the signature database is current and the smart firewall is watching every connection.",
        ["اگر برنامه‌ای (بدافزار، VPN، پروکسی یا فایروال شخص ثالث) DNS، پروکسی، Kill Switch یا پشتهٔ شبکهٔ ویندوز را خراب کرده و اینترنت قطع است، با یک کلیک همه‌چیز به حالت سالم برمی‌گردد."] = "If a program (malware, a VPN, proxy or third-party firewall) has broken DNS, the proxy, a kill switch or the Windows network stack and the internet is down, one click restores everything.",
        ["برای شروع «عیب‌یابی شبکه» را بزنید؛ سپس در صورت وجود مشکل «ترمیم خودکار» را."] = "Press \"Diagnose network\" to start; if a problem is found, press \"Auto-repair\".",
        ["برنامه (باینری)"] = "Program (binary)",
        ["فایل release.json امضاشده بررسی می‌شود، هش بسته تطبیق داده می‌شود و سپس فایل‌ها با پشتیبان‌گیری جایگزین می‌شوند."] = "The signed release.json is verified, the package hash is matched, and then the files are replaced with a backup.",
        ["بررسی نسخهٔ جدید"] = "Check for a new version",
        ["آسیب‌پذیری‌های در حال بهره‌برداری (CISA KEV)"] = "Actively exploited vulnerabilities (CISA KEV)",
        ["فهرست رسمی CISA از آسیب‌پذیری‌هایی که مهاجمان واقعاً از آن‌ها استفاده می‌کنند."] = "CISA's official list of vulnerabilities that attackers are really exploiting.",
        ["بارگذاری مجدد"] = "Reload",
        ["به‌روزرسانی فیدها"] = "Refresh feeds",
        ["کل موارد KEV"] = "All KEV items",
        ["کاربرد باج‌افزاری"] = "Ransomware use",
        ["پوشش الگوهای اکسپلویت"] = "Exploit pattern coverage",
        ["فهرست آسیب‌پذیری‌ها"] = "Vulnerability list",
        ["فیلتر:"] = "Filter:",
        ["نمایش همه، فقط موارد باج‌افزاری، یا پوشش‌داده‌شده با الگوی موتور"] = "Show all, ransomware-only, or covered by an engine pattern",
        ["همه موارد"] = "All items",
        ["فقط باج‌افزاری"] = "Ransomware only",
        ["دارای الگوی موتور"] = "Has an engine pattern",
        ["فهرست KEV خالی است — فیدها را به‌روزرسانی کنید."] = "The KEV list is empty — refresh the feeds.",
        ["یک فایل را انتخاب کنید تا قواعد YARA محلی و (در صورت تنظیم کلید) گزارش VirusTotal روی آن بررسی شود."] = "Pick a file to check it against the local YARA rules and (if a key is set) the VirusTotal report.",
        ["انتخاب فایل"] = "Choose file",
        ["بررسی فایل"] = "Check file",
        ["فایلی انتخاب نشده است."] = "No file selected.",
        ["حالت محافظت، رفتار همهٔ سامانه‌های دفاعی را تعیین می‌کند."] = "The protection mode decides how every defensive subsystem behaves.",
        ["حافظهٔ USB و کارت حافظه پس از اتصال به‌صورت خودکار اسکن می‌شود و موارد مشکوک قرنطینه می‌شوند."] = "USB drives and memory cards are scanned automatically when connected and suspicious items are quarantined.",
        ["شبیه‌ساز سندباکس"] = "Sandbox emulator",
        ["فایل‌های اجرایی مشکوک را در محیط شبیه‌سازی‌شده اجرا می‌کند تا رفتار مخرب آن‌ها پیش از اجرا دیده شود (فقط در سطح «محافظت کامل»)."] = "Runs suspicious executables in a simulated environment so their malicious behaviour is seen before they run (Full protection level only).",
        ["تحلیل حافظه"] = "Memory analysis",
        ["حافظهٔ پروسه‌های مشکوک را برای کد تزریقی، Heap Spray و قلاب API بررسی می‌کند (فقط در سطح «محافظت کامل»)."] = "Inspects the memory of suspicious processes for injected code, heap spray and API hooks (Full protection level only).",
        ["بازرسی TLS"] = "TLS inspection",
        ["ترافیک HTTPS را با گواهی محلی باز می‌کند تا نشانی‌های مخرب و محتوای خطرناک درون آن دیده شود. پیش‌فرض خاموش است و فقط با مجوز Pro/Enterprise و سطح «محافظت کامل» کار می‌کند."] = "Opens HTTPS traffic with a local certificate so malicious addresses and dangerous content inside it can be seen. Off by default; needs a Pro/Enterprise license and the Full protection level.",
        ["لایه‌های حفاظتی پیشرفته"] = "Advanced protection layers",
        ["وضعیت زندهٔ AMSI، ETW، مینی‌فیلتر کرنل، WFP، WinDivert و بازرسی TLS. اگر درایوری نصب نباشد، همان لایه با توضیح مشخص غیرفعال می‌ماند."] = "Live status of AMSI, ETW, the kernel minifilter, WFP, WinDivert and TLS inspection. If a driver is not installed, that layer stays disabled with a clear explanation.",
        ["بررسی دوباره"] = "Check again",
        ["تم روشن رابط کاربری"] = "Light interface theme",
    };

    /// <summary>الگوی ثابت آخرین بررسی پیام به‌روزرسانی؛ هر بار کامپایل دوباره لازم نیست.</summary>
    private static readonly Regex SchemeNotAllowedRegex = new(
        @"^update source scheme '(.+)' is not allowed$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private sealed class Originals
    {
        public string? Text;
        public string? Content;
    }

    private static readonly ConditionalWeakTable<FrameworkElement, Originals> Origins = new();

    public static void Apply(DependencyObject root)
    {
        if (root is FrameworkElement fe)
            fe.FlowDirection = IsEnglish ? FlowDirection.LeftToRight : FlowDirection.RightToLeft;
        // پیمایش کل درخت برای هر عنصر یک HashSet می‌ساخت و LogicalTreeHelper.GetChildren
        // هر بار یک شمارندهٔ تازه (و یک IEnumerator) تخصیص می‌داد. یک بافر مشترک روی
        // همان رشتهٔ UI و پیمایش ایندکسی، تخصیص را به صفر می‌رساند.
        var seen = _walkSeen ??= new HashSet<DependencyObject>();
        seen.Clear();
        try { Walk(root, seen); }
        finally { seen.Clear(); }
    }

    [ThreadStatic]
    private static HashSet<DependencyObject>? _walkSeen;

    private static void Walk(DependencyObject node, HashSet<DependencyObject> seen)
    {
        if (!seen.Add(node)) return;

        if (node is TextBlock tb)
        {
            var o = Origins.GetOrCreateValue(tb);
            var origin = o.Text ??= tb.Text;
            if (origin is not null && StaticEn.TryGetValue(origin, out var en) && (tb.Text == origin || tb.Text == en))
                tb.Text = IsEnglish ? en : origin;
        }
        else if (node is ContentControl cc && cc.Content is string s)
        {
            var o = Origins.GetOrCreateValue(cc);
            var origin = o.Content ??= s;
            if (origin is not null && StaticEn.TryGetValue(origin, out var en) && (s == origin || s == en))
                cc.Content = IsEnglish ? en : origin;
        }

        // پیمایش ایندکسی روی فرزندان منطقی: LogicalTreeHelper.GetChildren یک
        // شمارندهٔ تازه می‌ساخت و هیچ راهی برای بازاستفاده نداشت.
        var children = LogicalTreeHelper.GetChildren(node);
        for (var e = children.GetEnumerator(); e.MoveNext();)
        {
            if (e.Current is DependencyObject d) Walk(d, seen);
        }
    }

    public static string DescribeUpdateMessage(string message)
    {
        if (IsEnglish || string.IsNullOrWhiteSpace(message)) return message;

        var m = message.Trim();
        if (m.StartsWith("Updated to v", StringComparison.Ordinal))
            return "به " + m["Updated to ".Length..] + " به‌روزرسانی شد";
        if (m == "Update manifest is not signed; rejected.")
            return "مانیفست به‌روزرسانی امضا نشده است؛ به‌روزرسانی رد شد.";
        if (m == "Update manifest has a malformed database hash; rejected.")
            return "هش پایگاه‌داده در مانیفست نامعتبر است؛ به‌روزرسانی رد شد.";
        if (m.StartsWith("Unsupported manifest format", StringComparison.Ordinal))
            return "قالب مانیفست پشتیبانی نمی‌شود؛ به‌روزرسانی رد شد.";
        if (m.StartsWith("Signature hash mismatch", StringComparison.Ordinal))
            return "هش بستهٔ امضا با مانیفست مطابقت ندارد؛ به‌روزرسانی رد شد.";
        if (m.StartsWith("Unknown signing key", StringComparison.Ordinal))
            return "کلید امضای ناشناخته است؛ به‌روزرسانی رد شد.";
        if (m == "Manifest signature invalid; update rejected.")
            return "امضای مانیفست نامعتبر است؛ به‌روزرسانی رد شد.";
        if (m == "Signature pack has no entries; update rejected.")
            return "بستهٔ امضا خالی است؛ به‌روزرسانی رد شد.";
        if (m == "Signature count mismatch between manifest and database; rejected.")
            return "تعداد امضاها با مانیفست مطابقت ندارد؛ به‌روزرسانی رد شد.";
        if (m == "No backup available to roll back.")
            return "نسخهٔ پشتیبانی برای بازگردانی وجود ندارد.";
        if (m == "Backup is empty; rollback refused.")
            return "نسخهٔ پشتیبان خالی است؛ بازگردانی انجام نشد.";
        if (m.StartsWith("Rolled back to v", StringComparison.Ordinal))
            return "به " + m["Rolled back to ".Length..] + " بازگردانده شد";
        if (m.StartsWith("Rollback failed: ", StringComparison.Ordinal))
            return "بازگردانی ناموفق بود: " + DescribeUpdateMessage(m["Rollback failed: ".Length..]);
        if (m.StartsWith("Update failed: ", StringComparison.Ordinal))
        {
            var rest = m["Update failed: ".Length..];
            const string rolled = ". Rolled back to v";
            var idx = rest.IndexOf(rolled, StringComparison.Ordinal);
            if (idx >= 0)
            {
                var err = rest[..idx];
                var ver = rest[(idx + rolled.Length)..].TrimEnd('.');
                return $"به‌روزرسانی ناموفق بود: {DescribeUpdateMessage(err)}. به v{ver} بازگردانده شد.";
            }
            const string restoreFailed = ". Backup restore also failed: ";
            idx = rest.IndexOf(restoreFailed, StringComparison.Ordinal);
            if (idx >= 0)
            {
                var err = rest[..idx];
                var err2 = rest[(idx + restoreFailed.Length)..];
                return $"به‌روزرسانی ناموفق بود: {DescribeUpdateMessage(err)}. بازگردانی پشتیبان هم ناموفق بود: {DescribeUpdateMessage(err2)}";
            }
            return "به‌روزرسانی ناموفق بود: " + DescribeUpdateMessage(rest.TrimEnd('.'));
        }
        if (m.StartsWith("update source returned HTTP 404", StringComparison.Ordinal))
            return "فایل به‌روزرسانی پیدا نشد (HTTP 404)؛ اگر مخزن GitHub خصوصی است آن را عمومی کنید یا از پوشه محلی به‌روزرسانی کنید";
        if (m.StartsWith("update source returned HTTP ", StringComparison.Ordinal))
            return "سرور به‌روزرسانی پاسخ " + m["update source returned ".Length..] + " داد";
        if (m == "update payload not found")
            return "فایل به‌روزرسانی در منبع پیدا نشد";
        if (m == "Invalid update manifest")
            return "مانیفست به‌روزرسانی نامعتبر است";
        if (m.StartsWith("update payload exceeds ", StringComparison.Ordinal))
            return "حجم بستهٔ به‌روزرسانی بیشتر از حد مجاز است";
        if (m.StartsWith("update host ", StringComparison.Ordinal))
            return "میزبان منبع به‌روزرسانی مجاز نیست";
        if (m.StartsWith("update source redirected", StringComparison.Ordinal))
            return "منبع به‌روزرسانی به میزبان دیگری هدایت شد؛ رد شد";
        if (m.Contains("No such host is known", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Name or service not known", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Network is unreachable", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Connection refused", StringComparison.OrdinalIgnoreCase))
            return "اتصال به سرور به‌روزرسانی برقرار نشد؛ اتصال اینترنت را بررسی کنید";
        if (m.Contains("timed out", StringComparison.OrdinalIgnoreCase))
            return "زمان اتصال به سرور به‌روزرسانی تمام شد";
        return SchemeNotAllowedRegex.Replace(m, "پروتکل منبع به‌روزرسانی «$1» مجاز نیست");
    }
}
