using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using Manticore.Core.Diagnostics;

namespace Manticore.Setup;

/// <summary>زبان رابط کاربری نصاب/حذف‌کننده.</summary>
public enum SetupLanguage
{
    Persian,
    English,
}

/// <summary>
/// جدول رشته‌های دوزبانهٔ نصاب. هر کلید یک رشتهٔ فارسی و یک رشتهٔ انگلیسی دارد.
/// پیام‌های موتور نصب با کلیدهای <c>Engine.*</c> در همین جدول ترجمه می‌شوند تا
/// گزارش پیشرفت هم به زبان انتخاب‌شده نمایش داده شود.
/// </summary>
public static class SetupLanguages
{
    private static readonly Dictionary<string, (string Fa, string En)> Map = new(StringComparer.Ordinal)
    {
        // --- پنجرهٔ نصب --------------------------------------------------------
        ["Window.Install.Title"] = ("نصب Manticore", "Manticore Setup"),
        ["Subtitle"] = ("نصب مجموعهٔ امنیتی Manticore", "Install Manticore Security Suite"),
        ["Label.InstallFolder"] = ("پوشهٔ نصب", "Installation folder"),
        ["Btn.Browse"] = ("تغییر…", "Browse…"),
        ["Label.Features"] = ("امکانات نصب", "Install options"),
        ["Chk.Cli"] = ("ابزار خط فرمان (manticore.exe) هم نصب شود", "Also install the command-line tool (manticore.exe)"),
        ["Chk.Desktop"] = ("میان‌بر روی دسکتاپ ساخته شود", "Create a desktop shortcut"),
        ["Chk.StartWithWindows"] = ("برنامه هنگام روشن شدن ویندوز اجرا شود", "Start Manticore when Windows starts"),
        ["Chk.Launch"] = ("برنامه پس از نصب اجرا شود", "Launch Manticore after installation"),
        ["Chk.RememberLanguage"] = ("زبان انتخاب‌شده برای بارهای بعد حفظ شود",
            "Remember the selected language for next time"),
        ["Info.Elevation"] = (
            "برای نصب نیاز به دسترسی مدیر (Administrator) است. برنامه در Control Panel → Programs and Features قابل حذف است.",
            "Administrator rights are required to install. Manticore can be removed from Control Panel → Programs and Features."),
        ["Info.ElevationNeeded"] = (
            "برای نصب دسترسی مدیر لازم است؛ با کلیک روی «نصب» پنجرهٔ UAC نمایش داده می‌شود.",
            "Administrator rights are required; clicking Install opens the UAC prompt."),
        ["Status.Ready"] = ("آمادهٔ نصب", "Ready to install"),
        ["Status.Existing"] = ("نسخهٔ قبلی در «{0}» پیدا شد — نصب آن را به‌روزرسانی می‌کند.",
            "A previous version was found in \"{0}\" — installing updates it."),
        ["Btn.Install"] = ("نصب", "Install"),
        ["Btn.Cancel"] = ("انصراف", "Cancel"),
        ["Btn.Finish"] = ("پایان", "Finish"),
        ["Btn.Uninstall"] = ("حذف", "Uninstall"),
        ["Error.InvalidPath"] = ("مسیر نصب معتبر نیست.", "The installation folder path is not valid."),
        ["Error.NoElevation"] = ("دسترسی مدیر داده نشد: {0}", "Administrator rights were not granted: {0}"),
        ["Error.InstallFailed"] = ("نصب ناموفق بود: {0}", "Installation failed: {0}"),
        ["Error.UninstallFailed"] = ("حذف ناموفق بود: {0}", "Uninstall failed: {0}"),

        // --- پنجرهٔ حذف --------------------------------------------------------
        ["Window.Uninstall.Title"] = ("حذف Manticore", "Manticore Uninstall"),
        ["Uninstall.Heading"] = ("حذف Manticore", "Uninstall Manticore"),
        ["Uninstall.Body1"] = ("این برنامه از رایانه حذف می‌شود.", "Manticore will be removed from this computer."),
        ["Uninstall.Body2"] = ("میان‌برها، فایل‌های برنامه و ورودی Control Panel پاک می‌شوند.",
            "Shortcuts, program files and the Control Panel entry will be removed."),
        ["Chk.RemoveData"] = ("داده‌های کاربر هم حذف شوند (قرنطینه، تنظیمات، پایگاه امضا)",
            "Also remove user data (quarantine, settings, signature database)"),
        ["Status.UninstallReady"] = ("آمادهٔ حذف", "Ready to uninstall"),
        ["Status.UninstallElevationNeeded"] = (
            "برای حذف دسترسی مدیر لازم است؛ با کلیک روی «حذف» پنجرهٔ UAC نمایش داده می‌شود.",
            "Administrator rights are required; clicking Uninstall opens the UAC prompt."),

        // --- زبان --------------------------------------------------------------
        ["Language"] = ("زبان", "Language"),
        ["Theme"] = ("تم", "Theme"),
        ["Theme.Dark"] = ("تیره", "Dark"),
        ["Theme.Light"] = ("روشن", "Light"),
        ["Language.Fa"] = ("فارسی", "فارسی"),
        ["Language.En"] = ("English", "English"),
        ["Dialog.SelectFolder"] = ("انتخاب پوشهٔ نصب", "Select the installation folder"),
        ["Chk.UninstallRememberLanguage"] = ("زبان انتخاب‌شده حفظ شود", "Remember the selected language"),

        // --- پیام‌های موتور (کلیدهای Engine.*) ---------------------------------
        ["Engine.Preparing"] = ("در حال آماده‌سازی…", "Preparing…"),
        ["Engine.Copying"] = ("در حال کپی فایل‌ها… {0}/{1}", "Copying files… {0}/{1}"),
        ["Engine.Shortcuts"] = ("در حال ساخت میان‌برها…", "Creating shortcuts…"),
        ["Engine.Registering"] = ("در حال ثبت محصول…", "Registering the product…"),
        ["Engine.InstallComplete"] = ("نصب کامل شد.", "Installation complete."),
        ["Engine.Stopping"] = ("در حال بستن Manticore…", "Stopping Manticore…"),
        ["Engine.RemovingShortcuts"] = ("در حال حذف میان‌برها…", "Removing shortcuts…"),
        ["Engine.RemovingRegistry"] = ("در حال حذف ورودی‌های رجیستری…", "Removing registry entries…"),
        ["Engine.RemovingFiles"] = ("در حال حذف فایل‌های برنامه…", "Removing program files…"),
        ["Engine.RemovingUserData"] = ("در حال حذف داده‌های کاربر…", "Removing user data…"),
        ["Engine.UninstallComplete"] = ("حذف کامل شد.", "Uninstall complete."),
        ["Engine.Installed"] = ("{0} {1} در «{2}» نصب شد.", "{0} {1} was installed to {2}."),
        ["Engine.InstallCancelled"] = ("نصب لغو شد.", "Installation was cancelled."),
        ["Engine.Uninstalled"] = ("{0} حذف شد.", "{0} was removed."),
        ["Engine.UninstallCancelled"] = ("حذف لغو شد.", "Uninstall was cancelled."),
        ["Engine.InvalidPath"] = ("مسیر پوشهٔ نصب معتبر نیست.", "The installation folder path is not valid."),
        ["Engine.IntegrityFailed"] = ("فایل‌های بستهٔ نصب با مانیفست هش نمی‌خوانند: {0}", "Installation package files do not match the hash manifest: {0}"),
        ["Error.PayloadEmpty"] = ("فایل‌های بستهٔ نصب برای کپی پیدا نشد.", "No installation payload files were found to copy."),
    };

    private static SetupLanguage _current = SetupLanguage.Persian;

    /// <summary>زبان فعال رابط کاربری.</summary>
    public static SetupLanguage Current
    {
        get => _current;
        set
        {
            if (_current == value) return;
            _current = value;
            LanguageChanged?.Invoke(null, EventArgs.Empty);
        }
    }

    public static event EventHandler? LanguageChanged;

    /// <summary>زبان پیش‌فرض: از --lang، سپس زبان ویندوز، در نهایت فارسی.</summary>
    public static SetupLanguage Detect(string? forced)
    {
        if (!string.IsNullOrWhiteSpace(forced))
        {
            if (forced.StartsWith("en", StringComparison.OrdinalIgnoreCase)) return SetupLanguage.English;
            if (forced.StartsWith("fa", StringComparison.OrdinalIgnoreCase)) return SetupLanguage.Persian;
        }
        try
        {
            var ui = CultureInfo.CurrentUICulture;
            // فقط فارسی → فارسی؛ هر زبان دیگری (از جمله انگلیسی ویندوز) → انگلیسی
            return ui.TwoLetterISOLanguageName.Equals("fa", StringComparison.OrdinalIgnoreCase)
                ? SetupLanguage.Persian
                : SetupLanguage.English;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            AppLog.Swallow("SetupLanguages.Detect", ex);
        }
        return SetupLanguage.Persian;
    }

    public static bool IsRightToLeft => _current == SetupLanguage.Persian;

    public static FlowDirection Direction => IsRightToLeft ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;

    /// <summary>رشتهٔ ترجمه‌شده برای کلید؛ اگر کلید نبود، خود کلید برگردانده می‌شود.</summary>
    public static string T(string key)
    {
        if (Map.TryGetValue(key, out var pair))
            return _current == SetupLanguage.Persian ? pair.Fa : pair.En;
        return key;
    }

    public static string T(string key, params object[] args)
    {
        var fmt = T(key);
        if (args.Length == 0) return fmt;
        try { return string.Format(CultureInfo.InvariantCulture, fmt, args); }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            // قالب پیام نامعتبر است؛ خودِ قالب بهتر از کرش نصاب است.
            return fmt;
        }
    }

    /// <summary>نسخهٔ بدون تخصیص آرایه برای پیام‌های پرتکرار یک‌آرگومانی.</summary>
    public static string T(string key, object arg0)
    {
        var fmt = T(key);
        try { return string.Format(CultureInfo.InvariantCulture, fmt, arg0); }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            // قالب پیام نامعتبر است؛ خودِ قالب بهتر از کرش نصاب است.
            return fmt;
        }
    }

    public static string T(string key, object arg0, object arg1)
    {
        var fmt = T(key);
        try { return string.Format(CultureInfo.InvariantCulture, fmt, arg0, arg1); }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            // قالب پیام نامعتبر است؛ خودِ قالب بهتر از کرش نصاب است.
            return fmt;
        }
    }

    /// <summary>
    /// پیام‌های موتور نصب/حذف به انگلیسی ثابت‌اند؛ این تابع آن‌ها را به کلید جدول
    /// نگاشت می‌کند تا در رابط کاربری به زبان انتخاب‌شده دیده شوند.
    /// </summary>
    public static string LocalizeEngineMessage(string message)
    {
        if (string.IsNullOrEmpty(message)) return message;
        var m = message.Trim();
        if (m.StartsWith("Copying files", StringComparison.Ordinal))
        {
            // "Copying files… 120/657"
            var tail = m.Substring(m.LastIndexOf('…') + 1).Trim();
            var parts = tail.Split('/');
            if (parts.Length == 2) return T("Engine.Copying", parts[0].Trim(), parts[1].Trim());
            return T("Engine.Copying", "", "");
        }
        if (m.StartsWith("Preparing", StringComparison.Ordinal)) return T("Engine.Preparing");
        if (m.StartsWith("Creating shortcuts", StringComparison.Ordinal)) return T("Engine.Shortcuts");
        if (m.StartsWith("Registering the product", StringComparison.Ordinal)) return T("Engine.Registering");
        if (m.StartsWith("Installation complete", StringComparison.Ordinal)) return T("Engine.InstallComplete");
        if (m.StartsWith("Stopping Manticore", StringComparison.Ordinal)) return T("Engine.Stopping");
        if (m.StartsWith("Removing shortcuts", StringComparison.Ordinal)) return T("Engine.RemovingShortcuts");
        if (m.StartsWith("Removing registry entries", StringComparison.Ordinal)) return T("Engine.RemovingRegistry");
        if (m.StartsWith("Removing program files", StringComparison.Ordinal)) return T("Engine.RemovingFiles");
        if (m.StartsWith("Removing user data", StringComparison.Ordinal)) return T("Engine.RemovingUserData");
        if (m.StartsWith("Uninstall complete", StringComparison.Ordinal)) return T("Engine.UninstallComplete");
        if (m.StartsWith("Installation was cancelled", StringComparison.Ordinal)) return T("Engine.InstallCancelled");
        if (m.StartsWith("Uninstall was cancelled", StringComparison.Ordinal)) return T("Engine.UninstallCancelled");
        if (m.StartsWith("The installation folder path is not valid", StringComparison.Ordinal)) return T("Engine.InvalidPath");
        if (m.StartsWith("Installation failed", StringComparison.Ordinal))
            return T("Error.InstallFailed", m.Substring("Installation failed:".Length).Trim());
        if (m.StartsWith("Uninstall failed", StringComparison.Ordinal))
            return T("Error.UninstallFailed", m.Substring("Uninstall failed:".Length).Trim());
        if (m.StartsWith("Installed ", StringComparison.Ordinal))
        {
            // "Installed Manticore Security Suite 2.24.0 to C:\...". → از پیام خام پارامترها را بیرون بکش
            var rest = m.Substring("Installed ".Length).TrimEnd('.');
            var idx = rest.LastIndexOf(" to ", StringComparison.Ordinal);
            if (idx > 0)
            {
                var left = rest.Substring(0, idx).Trim();
                var dir = rest.Substring(idx + 4).Trim();
                var split = left.LastIndexOf(' ');
                if (split > 0)
                    return T("Engine.Installed", left.Substring(0, split), left.Substring(split + 1), dir);
            }
            return m;
        }
        if (m.EndsWith(" was removed.", StringComparison.Ordinal))
            return T("Engine.Uninstalled", m.Substring(0, m.Length - " was removed.".Length));
        return m;
    }
}
