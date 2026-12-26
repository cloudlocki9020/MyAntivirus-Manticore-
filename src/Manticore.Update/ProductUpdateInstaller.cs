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
    private readonly string _installRoot;

    public ProductUpdateInstaller(string installRoot)
    {
        if (string.IsNullOrWhiteSpace(installRoot))
            throw new ArgumentException("install root is required.", nameof(installRoot));
        _installRoot = Path.GetFullPath(installRoot);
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
            var backup = _installRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + ".backup-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss");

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
        var root = Path.GetFullPath(destination) + Path.DirectorySeparatorChar;
        foreach (var entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.Name)) continue; // پوشه
            var full = Path.GetFullPath(Path.Combine(destination, entry.FullName));
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("zip entry escapes destination: " + entry.FullName);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            entry.ExtractToFile(full, overwrite: true);
        }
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
