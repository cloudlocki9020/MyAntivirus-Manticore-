using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace Manticore.Update;

/// <summary>نتیجهٔ نصب به‌روزرسانی: مسیر برنامهٔ جدید، نسخه و پیام.</summary>
public sealed record ProductUpdateInstallResult(
    bool Success,
    string Message,
    string? InstalledVersion = null,
    string? InstallDirectory = null);

/// <summary>
/// نصب بستهٔ به‌روزرسانی که قبلاً دانلود و تأیید شده است.
/// چرخه: استخراج در پوشهٔ موقت → بازبینی فایل‌ها (بدون path traversal) → پشتیبان‌گیری از
/// نصب فعلی → جایگزینی → بازگشت خودکار در صورت خطا. هیچ فایلی بیرون از مقصد نوشته نمی‌شود.
/// </summary>
public sealed class ProductUpdateInstaller
{
    /// <summary>سقف حجم بازشدهٔ بسته (چند برابر بستهٔ واقعی ~۴۰۰MB). جلوی zip bomb را می‌گیرد.</summary>
    public const long MaxExtractedBytes = 2L * 1024 * 1024 * 1024;
    /// <summary>سقف تعداد ورودی‌های بسته.</summary>
    public const int MaxEntries = 100_000;
    /// <summary>سقف نسبت فشرده‌سازی (بازشده/فشرده) برای هر ورودی؛ zip bomb معمولاً نسبت ۱۰۰۰:۱ دارد.</summary>
    public const long MaxCompressionRatio = 200;

    private readonly string _installRoot;
    private readonly Func<string, bool>? _verifyFileSignature;
    private readonly Func<string, string?>? _signerSubject;

    /// <summary>
    /// ناشر (CN گواهی Authenticode) که بستهٔ به‌روزرسانی باید با آن امضا شده
    /// باشد. اگر null باشد فقط «امضای معتبر» کافی است؛ اگر تنظیم شود، هر
    /// EXE/DLL/SYS باید با همین ناشر امضا شده باشد و بستهٔ امضاشده با گواهی
    /// شخص ثالث (هر گواهی معتبری) رد می‌شود. برای به‌روزرسانی خودکار، ناشر
    /// را از تنظیمات ManticoreSignerSubject پر می‌کنیم.
    /// </summary>
    public string? ExpectedSignerSubject { get; set; } =
        Environment.GetEnvironmentVariable("MANTICORE_SIGNER_SUBJECT") is { Length: > 0 } fromEnv
            ? fromEnv
            : DefaultSignerSubject;

    /// <summary>
    /// ناشر پیش‌فرضِ pin شده برای بسته‌های به‌روزرسانی (CN گواهی Authenticode
    /// شرکت). با این مقدار، حتی بدون تنظیم MANTICORE_SIGNER_SUBJECT هم بستهٔ
    /// امضاشده با گواهی شخص ثالث پذیرفته نمی‌شود. اگر گواهی امضای دیگری
    /// (مثلاً گواهی EV یا نام تجاری تازه) به کار می‌رود، با متغیر محیطی
    /// MANTICORE_SIGNER_SUBJECT یا ست‌کردن ExpectedSignerSubject عوض می‌شود.
    /// </summary>
    public const string DefaultSignerSubject = "Manticore";

    /// <param name="verifyFileSignature">
    /// تأییدکنندهٔ امضای Authenticode هر فایل اجرایی/DLL پیش از جایگزینی
    /// (پیش‌فرض: <see cref="SignatureVerification.HasValidAuthenticode"/> روی ویندوز).
    /// در تست‌ها می‌توان یک تابع همیشه‌درست تزریق کرد.
    /// </param>
    public ProductUpdateInstaller(string installRoot, Func<string, bool>? verifyFileSignature = null,
        Func<string, string?>? signerSubject = null)
    {
        if (string.IsNullOrWhiteSpace(installRoot))
            throw new ArgumentException("install root is required.", nameof(installRoot));
        _installRoot = Path.GetFullPath(installRoot);
        _verifyFileSignature = verifyFileSignature;
        _signerSubject = signerSubject;
    }

    /// <summary>
    /// بستهٔ zip تأییدشده را روی <paramref name="release"/> نصب می‌کند. قبل از هر تغییری
    /// هش بسته دوباره بررسی می‌شود تا فایل دست‌کاری‌شده بین دانلود و نصب پذیرفته نشود.
    /// </summary>
    public ProductUpdateInstallResult Install(ProductRelease release, string packagePath, bool dryRun = false)
    {
        if (release is null) return new ProductUpdateInstallResult(false, "release is null.");
        if (!File.Exists(packagePath))
            return new ProductUpdateInstallResult(false, "package file does not exist.");
        if (!IsHex(release.Sha256, 64))
            return new ProductUpdateInstallResult(false, "release has no valid sha256.");

        var actual = HashFile(packagePath);
        if (!string.Equals(actual, release.Sha256.Trim(), StringComparison.OrdinalIgnoreCase))
            return new ProductUpdateInstallResult(false, "package hash mismatch; install aborted.");

        var staging = Path.Combine(Path.GetTempPath(), "manticore-update", Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(staging);
            ExtractSafely(packagePath, staging);

            var entries = Directory.GetFiles(staging, "*", SearchOption.AllDirectories);
            if (entries.Length == 0)
                return new ProductUpdateInstallResult(false, "package is empty.");

            if (dryRun)
                return new ProductUpdateInstallResult(true,
                    $"dry run: {entries.Length} files verified for {release.Version}.", release.Version, _installRoot);

            Directory.CreateDirectory(_installRoot);
            // پشتیبان کنار پوشهٔ نصب ساخته می‌شود (تا rollback با همان الگو پیدا شود)
            // اما با ACL محدود: پشتیبان کل باینری‌های قبلی را دارد و نباید برای
            // Users قابل خواندن باشد.
            var backup = _installRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + ".backup-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss");
            if (OperatingSystem.IsWindows()) Manticore.Core.Settings.DataFolderAcl.Apply(backup);

            var replaced = new List<string>();
            try
            {
                if (Directory.Exists(_installRoot))
                    CopyDirectory(_installRoot, backup);

                foreach (var file in entries)
                {
                    var relative = Path.GetRelativePath(staging, file);
                    if (relative.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(relative))
                        return new ProductUpdateInstallResult(false, "package contains an unsafe path.");

                    // هر EXE/DLL بسته باید امضای Authenticode معتبر داشته باشد؛ وگرنه
                    // یک بستهٔ دست‌کاری‌شده (با همان هش اعلام‌شده در release) می‌تواند
                    // کد دلخواه را جای برنامه بگذارد. فایل‌های داده‌ای امضا ندارند و
                    // بررسی نمی‌شوند.
                    if (IsExecutablePayload(file) && !VerifySignature(file))
                        return new ProductUpdateInstallResult(false,
                            "package contains an unsigned or invalidly signed executable: " + relative);
                    if (IsExecutablePayload(file) && !MatchesExpectedSigner(file))
                        return new ProductUpdateInstallResult(false,
                            $"package executable is signed by an unexpected publisher: {relative}");

                    var target = Path.Combine(_installRoot, relative);
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    File.Copy(file, target, overwrite: true);
                    replaced.Add(target);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // بازگشت: فایل‌های پشتیبان را برگردان.
                TryRestore(backup);
                return new ProductUpdateInstallResult(false, "install failed and rolled back: " + ex.Message);
            }

            return new ProductUpdateInstallResult(true,
                $"installed {release.Version} ({replaced.Count} files; backup at {backup}).",
                release.Version, _installRoot);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return new ProductUpdateInstallResult(false, "install failed: " + ex.Message);
        }
        finally
        {
            try { if (Directory.Exists(staging)) Directory.Delete(staging, true); } catch (IOException) { }
        }
    }

    /// <summary>
    /// بازگشت دستی به آخرین پشتیبان <c>install.backup-*</c> (برای وقتی که نصب
    /// موفق بوده ولی نسخهٔ جدید مشکل دارد). پشتیبان‌ها حذف نمی‌شوند.
    /// </summary>
    public ProductUpdateInstallResult RollbackToBackup()
    {
        try
        {
            var parent = Path.GetDirectoryName(_installRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            var name = Path.GetFileName(_installRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (string.IsNullOrEmpty(parent) || string.IsNullOrEmpty(name))
                return new ProductUpdateInstallResult(false, "install root is not a directory path.");
            var backups = Directory.Exists(parent)
                ? Directory.GetDirectories(parent, name + ".backup-*")
                : Array.Empty<string>();
            if (backups.Length == 0)
                return new ProductUpdateInstallResult(false, "no backup available to roll back.");
            Array.Sort(backups, StringComparer.OrdinalIgnoreCase);
            var latest = backups[^1];
            CopyDirectory(latest, _installRoot);
            return new ProductUpdateInstallResult(true,
                $"rolled back from {latest}.", ReadInstalledVersion(), _installRoot);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new ProductUpdateInstallResult(false, "rollback failed: " + ex.Message);
        }
    }

    /// <summary>نسخهٔ نصب‌شده را از release.json کنار برنامه می‌خواند (اگر باشد).</summary>
    public string? ReadInstalledVersion()
    {
        try
        {
            var path = Path.Combine(_installRoot, ProductUpdateService.ReleaseFileName);
            if (!File.Exists(path)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            return doc.RootElement.TryGetProperty("version", out var v) ? v.GetString() : null;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void ExtractSafely(string zipPath, string destination)
    {
        using var archive = ZipFile.OpenRead(zipPath);
        if (archive.Entries.Count > MaxEntries)
            throw new InvalidDataException(
                $"package has too many entries ({archive.Entries.Count} > {MaxEntries}).");
        var root = Path.GetFullPath(destination) + Path.DirectorySeparatorChar;
        long totalExtracted = 0;
        var files = 0;
        foreach (var entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.Name)) continue; // پوشه
            var full = Path.GetFullPath(Path.Combine(destination, entry.FullName));
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("zip entry escapes destination: " + entry.FullName);
            // سقف حجم و نسبت: ورودی اعلام‌شده در هدر zip می‌تواند دروغ باشد، پس
            // واقعاً با سقف می‌خوانیم (BoundedCopy) نه فقط به Length اعتماد می‌کنیم.
            var declared = entry.Length;
            if (declared > MaxExtractedBytes - totalExtracted)
                throw new InvalidDataException(
                    $"package expands beyond {MaxExtractedBytes} bytes (possible zip bomb).");
            if (entry.CompressedLength > 0 && declared / Math.Max(1, entry.CompressedLength) > MaxCompressionRatio)
                throw new InvalidDataException(
                    $"zip entry has a suspicious compression ratio: {entry.FullName}");
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            long written;
            using (var input = entry.Open())
            using (var output = new FileStream(full, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                written = BoundedCopy(input, output, MaxExtractedBytes - totalExtracted);
            }
            totalExtracted += written;
            files++;
        }
        if (files == 0) throw new InvalidDataException("package contains no files.");
    }

    /// <summary>کپی با سقف واقعی بایت؛ اگر جریان از سقف بگذرد <see cref="InvalidDataException"/>.</summary>
    private static long BoundedCopy(Stream input, Stream output, long limit)
    {
        var buffer = new byte[64 * 1024];
        long total = 0;
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            total += read;
            if (total > limit)
                throw new InvalidDataException(
                    $"package expands beyond {MaxExtractedBytes} bytes (possible zip bomb).");
            output.Write(buffer, 0, read);
        }
        return total;
    }

    private static bool IsExecutablePayload(string path)
    {
        var ext = Path.GetExtension(path);
        return ext.Equals(".exe", StringComparison.OrdinalIgnoreCase)
               || ext.Equals(".dll", StringComparison.OrdinalIgnoreCase)
               || ext.Equals(".sys", StringComparison.OrdinalIgnoreCase);
    }

    private bool MatchesExpectedSigner(string path)
    {
        var expected = ExpectedSignerSubject;
        if (string.IsNullOrWhiteSpace(expected)) return true;
        var subject = _signerSubject is not null
            ? _signerSubject(path)
            : (OperatingSystem.IsWindows() ? SignatureVerification.GetSignerSubject(path) : null);
        // روی غیرویندوز (تست‌ها) ناشر خوانده نمی‌شود؛ فقط اگر تابع تزریق شده
        // باشد بررسی انجام می‌شود.
        if (_signerSubject is null && !OperatingSystem.IsWindows()) return true;
        if (string.IsNullOrEmpty(subject)) return false;
        return subject.Contains(expected, StringComparison.OrdinalIgnoreCase);
    }

    private bool VerifySignature(string path)
    {
        // روی غیرویندوز امضای Authenticode وجود ندارد؛ اگر تأییدکننده تزریق نشده
        // باشد فقط روی ویندوز بررسی می‌کنیم (و آنجا هم نبود امضا = رد). ناشر
        // مورد انتظار اگر تنظیم شده باشد روی هر پلتفرمی بررسی می‌شود (با
        // تابع تزریق‌شده در تست‌ها، و روی ویندوز با WinVerifyTrust).
        if (_verifyFileSignature is not null) return _verifyFileSignature(path);
        if (!OperatingSystem.IsWindows()) return true;
        return SignatureVerification.HasValidAuthenticode(path);
    }

    private static void CopyDirectory(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (var dir in Directory.GetDirectories(source, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(source, dir);
            Directory.CreateDirectory(Path.Combine(destination, rel));
        }
        foreach (var file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(source, file);
            var target = Path.Combine(destination, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target, overwrite: true);
        }
    }

    private void TryRestore(string backup)
    {
        try
        {
            if (!Directory.Exists(backup)) return;
            CopyDirectory(backup, _installRoot);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // بازگشت هم شکست خورد؛ پیام اصلی خطا در خروجی Install برگردانده می‌شود.
        }
    }

    private static string HashFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private static bool IsHex(string? value, int length)
    {
        if (value is null || value.Length != length) return false;
        foreach (var c in value)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }
}
