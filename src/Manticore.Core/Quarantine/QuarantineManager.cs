using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Manticore.Core.Models;

namespace Manticore.Core.Quarantine;

public sealed class QuarantineRecord
{
    public required string Id { get; init; }
    public required string OriginalPath { get; init; }
    public required string ThreatName { get; init; }
    public required string Severity { get; init; }
    public DateTime QuarantinedAt { get; init; } = DateTime.UtcNow;
    public long Size { get; init; }
    public required string EncryptedFile { get; init; }
    public required string Sha256 { get; init; }
    public string? Md5 { get; init; }
    public string? Sha1 { get; init; }
}

/// <summary>نتیجهٔ بازیابی یک مورد قرنطینه (برای بازیابی گروهی/پوشه‌ای).</summary>
public sealed record QuarantineRestoreResult(QuarantineRecord Record, bool Success, string? Error);

public sealed class QuarantineManager
{
    private readonly string _root;
    private readonly string _indexPath;
    private readonly List<QuarantineRecord> _records = new();
    private readonly object _gate = new();
    private readonly byte[] _key;

    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public QuarantineManager(string? root = null)
    {
        _root = root ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Manticore", "Quarantine");
        Directory.CreateDirectory(_root);
        _indexPath = Path.Combine(_root, "index.json");
        _key = DeriveKey();
        LoadIndex();
    }

    public IReadOnlyList<QuarantineRecord> Records { get { lock (_gate) return _records.ToArray(); } }
    public string RootPath => _root;

    public QuarantineRecord Quarantine(ThreatInfo threat)
    {
        if (!File.Exists(threat.FilePath))
            throw new FileNotFoundException("File to quarantine not found", threat.FilePath);
        var info = new FileInfo(threat.FilePath);
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Refusing to quarantine a reparse point.");
        var plain = File.ReadAllBytes(threat.FilePath);
        var sha = Convert.ToHexString(SHA256.HashData(plain)).ToLowerInvariant();

        var id = Guid.NewGuid().ToString("N")[..12];
        var encryptedFile = Path.Combine(_root, id + ".aqz");
        var payload = ProtectPayload(_key, plain);
        File.WriteAllBytes(encryptedFile, payload);
        try
        {
            if ((info.Attributes & FileAttributes.ReadOnly) != 0)
                File.SetAttributes(threat.FilePath, info.Attributes & ~FileAttributes.ReadOnly);
            File.Delete(threat.FilePath);
        }
        catch
        {
            try { File.Delete(encryptedFile); }
            catch (Exception cleanupEx) when (cleanupEx is IOException or UnauthorizedAccessException) { }
            throw;
        }

        var record = new QuarantineRecord
        {
            Id = id, OriginalPath = threat.FilePath, ThreatName = threat.ThreatName,
            Severity = threat.Severity.ToString(), Size = threat.FileSize,
            EncryptedFile = encryptedFile, Sha256 = sha,
            // «حافظه‌ی ایمنی»: هش‌های دیگر نمونه (MD5/SHA-1) هم ثبت می‌شوند تا
            // بتوان امضای محلی از هر چیزی که قرنطینه شد ساخت.
            Md5 = Convert.ToHexString(MD5.HashData(plain)).ToLowerInvariant(),
            Sha1 = Convert.ToHexString(SHA1.HashData(plain)).ToLowerInvariant()
        };
        lock (_gate)
        {
            _records.Add(record);
            SaveIndex();
        }
        return record;
    }

    /// <summary>
    /// بازیابی یک مورد. اگر فایلی از قبل در مقصد باشد و محتوایش همان فایل قرنطینه‌شده باشد،
    /// بازیابی موفق حساب می‌شود؛ محتوای متفاوت دست‌نخورده می‌ماند و خطا برمی‌گردد.
    /// </summary>
    public void Restore(string id, string? destination = null)
    {
        QuarantineRecord rec;
        lock (_gate)
        {
            rec = _records.FirstOrDefault(r => r.Id == id)
                  ?? throw new KeyNotFoundException($"Quarantine record '{id}' not found");
        }
        var payload = File.ReadAllBytes(rec.EncryptedFile);
        var plain = UnprotectPayload(_key, payload);
        if (Convert.ToHexString(SHA256.HashData(plain)).ToLowerInvariant() != rec.Sha256)
            throw new CryptographicException("SHA-256 mismatch; quarantine payload integrity failed");
        var dest = Path.GetFullPath(destination ?? rec.OriginalPath);
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        if (Directory.Exists(dest)) throw new IOException("Restore destination is a directory");
        if (File.Exists(dest))
        {
            // فایلی که قبلاً بازیابی شده (یا نسخهٔ هم‌محتوا) مانع بازیابی دوباره نشود؛
            // محتوای یکسان یعنی همین فایل برگشته است. محتوای متفاوت دست‌نخورده می‌ماند.
            byte[] existing;
            try { existing = File.ReadAllBytes(dest); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new IOException("Restore destination already exists", ex);
            }
            if (!existing.AsSpan().SequenceEqual(plain))
                throw new IOException("Restore destination already exists");
        }
        File.WriteAllBytes(dest, plain);
        lock (_gate)
        {
            _records.Remove(rec);
            SaveIndex();
        }
        try { File.Delete(rec.EncryptedFile); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>
    /// بازیابی همهٔ موارد قرنطینه با یک فراخوانی. هر مورد جداگانه بازیابی می‌شود تا یک
    /// فایل خراب یا تکراری جلوی بازیابی بقیه را نگیرد؛ نتیجهٔ هر مورد برگردانده می‌شود.
    /// </summary>
    public IReadOnlyList<QuarantineRestoreResult> RestoreAll() => RestoreWhere(_ => true);

    /// <summary>
    /// بازیابی همهٔ مواردی که مسیر اصلی‌شان داخل پوشهٔ داده‌شده است (پوشه یا هر زیرپوشهٔ آن).
    /// مقایسه روی مسیر کامل و بدون حساسیت به بزرگی حروف انجام می‌شود و مرز پوشه رعایت
    /// می‌شود تا «C:\Data» با «C:\Data2» اشتباه گرفته نشود.
    /// </summary>
    public IReadOnlyList<QuarantineRestoreResult> RestoreFolder(string folder)
    {
        if (string.IsNullOrWhiteSpace(folder))
            throw new ArgumentException("Folder path is required.", nameof(folder));
        var full = NormalizePath(folder);
        return RestoreWhere(r => IsUnderFolder(r.OriginalPath, full));
    }

    /// <summary>
    /// هستهٔ بازیابی گروهی: هر موردی که شرط را داشته باشد جداگانه بازیابی می‌شود؛ خطای یک
    /// مورد ثبت می‌شود و جلوی بقیه را نمی‌گیرد. پیش از تغییر، عکس فوری از فهرست گرفته می‌شود.
    /// </summary>
    private List<QuarantineRestoreResult> RestoreWhere(Func<QuarantineRecord, bool> predicate)
    {
        var results = new List<QuarantineRestoreResult>();
        foreach (var rec in Records.Where(predicate).OrderBy(r => r.QuarantinedAt))
        {
            try
            {
                Restore(rec.Id);
                results.Add(new QuarantineRestoreResult(rec, true, null));
            }
            catch (Exception ex)
            {
                results.Add(new QuarantineRestoreResult(rec, false, ex.Message));
            }
        }
        return results;
    }

    /// <summary>آیا مسیر اصلی این مورد داخل پوشهٔ داده‌شده است؟</summary>
    public static bool IsUnderFolder(string originalPath, string folder)
    {
        if (string.IsNullOrWhiteSpace(originalPath) || string.IsNullOrWhiteSpace(folder)) return false;
        string file, dir;
        try
        {
            file = NormalizePath(originalPath);
            dir = NormalizePath(folder);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return false;
        }
        if (string.Equals(file, dir, StringComparison.OrdinalIgnoreCase)) return true;
        var prefix = dir.EndsWith(Path.DirectorySeparatorChar) ? dir : dir + Path.DirectorySeparatorChar;
        return file.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizePath(string path)
    {
        var full = Path.GetFullPath(path.Trim().Trim('"'));
        // روی ویندوز جداکننده‌ها یکدست می‌شوند و جداکنندهٔ انتهایی حذف می‌شود (به‌جز ریشه مثل «C:\»).
        full = full.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
        var root = Path.GetPathRoot(full) ?? string.Empty;
        if (full.Length > root.Length) full = full.TrimEnd(Path.DirectorySeparatorChar);
        return full;
    }

    public void Delete(string id)
    {
        lock (_gate)
        {
            var rec = _records.FirstOrDefault(r => r.Id == id);
            if (rec is null) return;
            try { File.Delete(rec.EncryptedFile); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            _records.Remove(rec);
            SaveIndex();
        }
    }

    private const int GcmNonceSize = 12;
    private const int GcmTagSize = 16;
    private static readonly byte[] PayloadMagic = "MQC2"u8.ToArray();
    private static readonly int PayloadHeaderSize = PayloadMagic.Length + GcmNonceSize + GcmTagSize;

    private static byte[] ProtectPayload(byte[] key, byte[] plain)
    {
        var nonce = RandomNumberGenerator.GetBytes(GcmNonceSize);
        var cipher = new byte[plain.Length];
        var tag = new byte[GcmTagSize];
        using var gcm = new AesGcm(key, GcmTagSize);
        gcm.Encrypt(nonce, plain, cipher, tag);
        var payload = new byte[PayloadHeaderSize + cipher.Length];
        PayloadMagic.CopyTo(payload, 0);
        nonce.CopyTo(payload, PayloadMagic.Length);
        tag.CopyTo(payload, PayloadMagic.Length + GcmNonceSize);
        cipher.CopyTo(payload, PayloadHeaderSize);
        return payload;
    }

    private static byte[] UnprotectPayload(byte[] key, byte[] payload)
    {
        if (payload.Length < PayloadHeaderSize)
            throw new InvalidDataException("Corrupt quarantine file");
        if (payload.AsSpan(0, PayloadMagic.Length).SequenceEqual(PayloadMagic))
        {
            var nonce = payload.AsSpan(PayloadMagic.Length, GcmNonceSize);
            var tag = payload.AsSpan(PayloadMagic.Length + GcmNonceSize, GcmTagSize);
            var cipher = payload.AsSpan(PayloadHeaderSize);
            var plain = new byte[cipher.Length];
            using var gcm = new AesGcm(key, GcmTagSize);
            try { gcm.Decrypt(nonce, cipher, tag, plain); }
            catch (CryptographicException ex) { throw new CryptographicException("Quarantine payload authentication failed", ex); }
            return plain;
        }
        var cipherLegacy = payload.AsSpan(0, payload.Length - 16).ToArray();
        var iv = payload.AsSpan(payload.Length - 16).ToArray();
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.DecryptCbc(cipherLegacy, iv, PaddingMode.PKCS7);
    }

    private byte[] DeriveKey()
    {
        var seedPath = Path.Combine(_root, ".machine.key");
        byte[] seed;
        if (File.Exists(seedPath))
        {
            var stored = File.ReadAllBytes(seedPath);
            if (OperatingSystem.IsWindows())
            {
                if (stored.Length == 32)
                {
                    seed = stored;
                }
                else
                {
                    try { seed = Dpapi.Unprotect(stored); }
                    catch (System.ComponentModel.Win32Exception) { throw new InvalidDataException("Corrupt quarantine key file"); }
                    if (seed.Length != 32) throw new InvalidDataException("Corrupt quarantine key file");
                }
            }
            else
            {
                if (stored.Length != 32) throw new InvalidDataException("Corrupt quarantine key file");
                seed = stored;
            }
        }
        else
        {
            seed = RandomNumberGenerator.GetBytes(32);
            var toWrite = OperatingSystem.IsWindows() ? Dpapi.Protect(seed) : seed;
            using var fs = new FileStream(seedPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            fs.Write(toWrite);
            fs.Flush();
        }
        return SHA256.HashData(Encoding.UTF8.GetBytes("Manticore.Quarantine.v1:" + Convert.ToHexString(seed)));
    }

    /// <summary>DPAPI بومی ویندوز (crypt32) بدون وابستگی خارجی.</summary>
    private static class Dpapi
    {
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct DataBlob { public int cbData; public IntPtr pbData; }

        [System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description,
            IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob dataOut);

        [System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern bool CryptProtectData(ref DataBlob dataIn, string? description,
            IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob dataOut);

        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr handle);

        public static byte[] Protect(byte[] data)
        {
            var input = new DataBlob { cbData = data.Length };
            input.pbData = System.Runtime.InteropServices.Marshal.AllocHGlobal(data.Length);
            System.Runtime.InteropServices.Marshal.Copy(data, 0, input.pbData, data.Length);
            var output = new DataBlob();
            try
            {
                const int cryptProtectUiForbidden = 0x1;
                if (!CryptProtectData(ref input, "Manticore quarantine key", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, cryptProtectUiForbidden, ref output))
                    throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                var result = new byte[output.cbData];
                System.Runtime.InteropServices.Marshal.Copy(output.pbData, result, 0, output.cbData);
                return result;
            }
            finally
            {
                System.Runtime.InteropServices.Marshal.FreeHGlobal(input.pbData);
                if (output.pbData != IntPtr.Zero) LocalFree(output.pbData);
            }
        }

        public static byte[] Unprotect(byte[] data)
        {
            var input = new DataBlob { cbData = data.Length };
            input.pbData = System.Runtime.InteropServices.Marshal.AllocHGlobal(data.Length);
            System.Runtime.InteropServices.Marshal.Copy(data, 0, input.pbData, data.Length);
            var output = new DataBlob();
            try
            {
                if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, ref output))
                    throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                var result = new byte[output.cbData];
                System.Runtime.InteropServices.Marshal.Copy(output.pbData, result, 0, output.cbData);
                return result;
            }
            finally
            {
                System.Runtime.InteropServices.Marshal.FreeHGlobal(input.pbData);
                if (output.pbData != IntPtr.Zero) LocalFree(output.pbData);
            }
        }
    }

    private void LoadIndex()
    {
        try
        {
            if (File.Exists(_indexPath))
            {
                var loaded = JsonSerializer.Deserialize<List<QuarantineRecord>>(File.ReadAllText(_indexPath), JsonOpts);
                if (loaded is not null) { _records.Clear(); _records.AddRange(loaded); }
            }
        }
        catch (JsonException) { _records.Clear(); }
    }

    private void SaveIndex()
    {
        var tmp = _indexPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_records, JsonOpts));
        File.Move(tmp, _indexPath, overwrite: true);
    }
}
