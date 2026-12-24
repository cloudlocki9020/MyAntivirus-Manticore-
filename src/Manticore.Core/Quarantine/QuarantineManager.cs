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
        // فایل‌های بزرگ‌تر از آستانه تکه‌تکه (۱ مگابایتی) رمز می‌شوند تا یک نمونهٔ
        // چند صد مگابایتی کل حافظه را نگیرد؛ فایل‌های کوچک همان مسیر درجا را دارند.
        var streaming = info.Length > StreamingThresholdBytes;
        byte[]? plain = streaming ? null : File.ReadAllBytes(threat.FilePath);
        string sha, md5, sha1;
        if (streaming)
        {
            using var hashStream = new FileStream(threat.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan);
            using var sha256 = SHA256.Create();
            using var md5Hasher = MD5.Create();
            using var sha1Hasher = SHA1.Create();
            var buffer = new byte[1 << 16];
            int read;
            while ((read = hashStream.Read(buffer, 0, buffer.Length)) > 0)
            {
                sha256.TransformBlock(buffer, 0, read, null, 0);
                md5Hasher.TransformBlock(buffer, 0, read, null, 0);
                sha1Hasher.TransformBlock(buffer, 0, read, null, 0);
            }
            sha256.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
            md5Hasher.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
            sha1Hasher.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
            sha = Convert.ToHexString(sha256.Hash!).ToLowerInvariant();
            md5 = Convert.ToHexString(md5Hasher.Hash!).ToLowerInvariant();
            sha1 = Convert.ToHexString(sha1Hasher.Hash!).ToLowerInvariant();
        }
        else
        {
            sha = Convert.ToHexString(SHA256.HashData(plain!)).ToLowerInvariant();
            md5 = Convert.ToHexString(MD5.HashData(plain!)).ToLowerInvariant();
            sha1 = Convert.ToHexString(SHA1.HashData(plain!)).ToLowerInvariant();
        }

        var id = Guid.NewGuid().ToString("N")[..12];
        var encryptedFile = Path.Combine(_root, id + ".aqz");
        var payload = streaming ? ProtectPayloadStreaming(_key, threat.FilePath, info.Length) : ProtectPayload(_key, plain!);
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
            Md5 = md5,
            Sha1 = sha1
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
        var dest = Path.GetFullPath(destination ?? rec.OriginalPath);
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        if (Directory.Exists(dest)) throw new IOException("Restore destination is a directory");
        if (payload.AsSpan(0, Math.Min(payload.Length, ChunkMagic.Length)).SequenceEqual(ChunkMagic))
        {
            // مسیر تکه‌ای (فایل‌های بزرگ): به فایل موقت باز می‌شود، هش بررسی و بعد
            // به مقصد منتقل می‌شود؛ هیچ‌گاه کل نمونه در حافظه نیست.
            var tmp = dest + ".manticore-restore-" + Guid.NewGuid().ToString("N")[..6];
            try
            {
                UnprotectPayloadStreamingToFile(_key, payload, tmp);
                var actual = HashFile(tmp);
                if (actual != rec.Sha256)
                    throw new CryptographicException("SHA-256 mismatch; quarantine payload integrity failed");
                if (File.Exists(dest))
                {
                    if (HashFile(dest) != rec.Sha256)
                        throw new IOException("Restore destination already exists");
                }
                File.Move(tmp, dest, overwrite: true);
            }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        else
        {
            var plain = UnprotectPayload(_key, payload);
            if (Convert.ToHexString(SHA256.HashData(plain)).ToLowerInvariant() != rec.Sha256)
                throw new CryptographicException("SHA-256 mismatch; quarantine payload integrity failed");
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
        }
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

    // ---------- chunked payload (files larger than the in-memory threshold) ----------

    /// <summary>
    /// فایل‌های بزرگ‌تر از این آستانه به‌جای خواندن کامل در حافظه، تکه‌تکه (۱ مگابایتی)
    /// رمز و باز می‌شوند. هدر ۲۸ بایتی MQC3 کلید را با nonce پایه می‌سازد و هر تکه
    /// nonce مستقل خودش را دارد تا هیچ‌گاه دو تکه با یک nonce رمز نشوند.
    /// </summary>
    public const int StreamingThresholdBytes = 16 * 1024 * 1024;
    private const int ChunkSize = 1024 * 1024;
    private static readonly byte[] ChunkMagic = "MQC3"u8.ToArray();

    private static byte[] ProtectPayloadStreaming(byte[] key, string sourcePath, long length)
    {
        var nonce = RandomNumberGenerator.GetBytes(GcmNonceSize);
        var header = new byte[ChunkMagic.Length + GcmNonceSize];
        ChunkMagic.CopyTo(header, 0);
        nonce.CopyTo(header, ChunkMagic.Length);
        var output = new byte[header.Length + length + (long)Math.Ceiling(length / (double)ChunkSize) * GcmTagSize];
        Buffer.BlockCopy(header, 0, output, 0, header.Length);
        using var gcm = new AesGcm(key, GcmTagSize);
        using var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan);
        var plain = new byte[ChunkSize];
        var cipher = new byte[ChunkSize];
        var tag = new byte[GcmTagSize];
        var offset = header.Length;
        long index = 0;
        int read;
        while ((read = input.Read(plain, 0, plain.Length)) > 0)
        {
            var chunkNonce = ChunkNonce(nonce, index++);
            gcm.Encrypt(chunkNonce, plain.AsSpan(0, read), cipher.AsSpan(0, read), tag);
            Buffer.BlockCopy(cipher, 0, output, offset, read);
            offset += read;
            Buffer.BlockCopy(tag, 0, output, offset, GcmTagSize);
            offset += GcmTagSize;
        }
        return offset == output.Length ? output : output[..offset];
    }

    private static void UnprotectPayloadStreamingToFile(byte[] key, byte[] payload, string destination)
    {
        if (payload.Length < ChunkMagic.Length + GcmNonceSize + GcmTagSize)
            throw new InvalidDataException("Corrupt quarantine file");
        var nonce = payload.AsSpan(ChunkMagic.Length, GcmNonceSize).ToArray();
        var body = payload.AsSpan(ChunkMagic.Length + GcmNonceSize);
        using var gcm = new AesGcm(key, GcmTagSize);
        using var output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16);
        var plain = new byte[ChunkSize];
        long index = 0;
        var pos = 0;
        while (pos < body.Length)
        {
            var take = Math.Min(ChunkSize, body.Length - pos - GcmTagSize);
            if (take <= 0) throw new InvalidDataException("Corrupt quarantine file");
            var cipher = body.Slice(pos, take);
            var tag = body.Slice(pos + take, GcmTagSize);
            var chunkNonce = ChunkNonce(nonce, index++);
            try { gcm.Decrypt(chunkNonce, cipher, tag, plain.AsSpan(0, take)); }
            catch (CryptographicException ex) { throw new CryptographicException("Quarantine payload authentication failed", ex); }
            output.Write(plain, 0, take);
            pos += take + GcmTagSize;
        }
    }

    private static byte[] ChunkNonce(byte[] baseNonce, long index)
    {
        var nonce = (byte[])baseNonce.Clone();
        // شمارندهٔ تکه در ۸ بایت آخر nonce پایه؛ nonce پایه تصادفی است پس
        // هر (کلید، nonce پایه) تنها یک بار برای یک فایل استفاده می‌شود.
        for (var i = 0; i < 8; i++)
            nonce[nonce.Length - 1 - i] ^= (byte)(index >> (8 * i));
        return nonce;
    }

    private static string HashFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan);
        using var sha = SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(stream)).ToLowerInvariant();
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
