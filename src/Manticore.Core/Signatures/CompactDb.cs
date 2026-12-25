using System.Text;

namespace Manticore.Core.Signatures;

/// <summary>
/// پایگاه امضای «فشرده» (فرمت <c>.mcd</c>): همان امضاهای <c>signatures.json</c>
/// ولی به‌شکل ستونی و با جدول رشته‌ای مشترک.
///
/// چرا؟ در JSON هر ردیف نام کلیدها («Severity», «Description», «Family», «Vendor»…)
/// را دوباره تکرار می‌کند؛ ۳۸۱ امضا ۱۴۸KB و با فیدها ده‌ها مگابایت می‌شود.
/// این فرمت هر رشتهٔ تکراری را یک بار در یک جدول می‌نویسد و بقیه را شناسه‌های
/// بسته‌بندی‌شده (varint) نگه می‌دارد. نتیجه: فایل روی دیسک چند برابر کوچک‌تر و
/// بارگذاری بدون ساخت هزاران شیء واسط JSON.
///
/// قالب:
///   magic  : "MCD3" (۴ بایت)
///   flags  : یک بایت (بیت ۰: بدنه GZip شده است)
///   body   :
///     version : varint شناسهٔ رشته
///     updated : int64 ticks (UTC)
///     strings : varint count + [varint length + utf8 bytes]
///     entries : varint count + ردیف‌ها (varint)
/// </summary>
public static class CompactDb
{
    public const string Magic = "MCD3";
    public const int MaxFileBytes = 256 * 1024 * 1024;
    internal const int GzipThresholdBytes = 64 * 1024;

    /// <summary>
    /// آستانهٔ جایگزین برای GZip (فقط آزمون‌ها): با آن می‌توان روی یک پایگاه
    /// کوچک هم مسیر فشرده را اجرا کرد. مقدار null یعنی آستانهٔ پیش‌فرض.
    /// </summary>
    internal static int? GzipThresholdOverride;

    /// <summary>آیا این فایل یک پایگاه فشرده است؟</summary>
    public static bool IsCompactFile(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            Span<byte> head = stackalloc byte[4];
            return stream.Read(head) == 4 && head.SequenceEqual(Encoding.ASCII.GetBytes(Magic));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("CompactDb.IsCompactFile", ex);
            return false;
        }
    }

    /// <summary>نوشتن پایگاه به فرمت فشرده.</summary>
    public static void Save(SignatureDatabase db, string path)
    {
        if (db is null) throw new ArgumentNullException(nameof(db));
        var bytes = ToBytes(db);

        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var temp = path + ".tmp";
        using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            stream.Write(bytes, 0, bytes.Length);
        File.Move(temp, path, overwrite: true);
    }

    /// <summary>خواندن پایگاه فشرده و ساخت ایندکس‌های جست‌وجو.</summary>
    public static SignatureDatabase Load(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("compact signature database not found", path);
        if (info.Length > MaxFileBytes) throw new InvalidDataException($"compact database exceeds {MaxFileBytes} bytes");
        var bytes = File.ReadAllBytes(path);
        var db = Deserialize(bytes);
        db.RebuildIndex();
        return db;
    }

    /// <summary>خواندن پایگاه فشرده از حافظه (برای داده‌های شبکه یا جریان‌ها).</summary>
    public static SignatureDatabase LoadFromBytes(byte[] fileBytes)
    {
        ArgumentNullException.ThrowIfNull(fileBytes);
        if (fileBytes.Length > MaxFileBytes) throw new InvalidDataException($"compact database exceeds {MaxFileBytes} bytes");
        var db = Deserialize(fileBytes);
        db.RebuildIndex();
        return db;
    }

    /// <summary>آیا این بایت‌ها با مگیک پایگاه فشرده شروع می‌شوند؟</summary>
    public static bool IsCompact(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 5 && bytes[..4].SequenceEqual(Encoding.ASCII.GetBytes(Magic));

    /// <summary>سریال‌کردن پایگاه به همان بایت‌هایی که <see cref="Save"/> می‌نویسد.</summary>
    public static byte[] ToBytes(SignatureDatabase db)
    {
        if (db is null) throw new ArgumentNullException(nameof(db));
        var body = SerializeBody(db);
        // آستانه را می‌توان برای آزمون‌ها پایین آورد؛ پیش‌فرض ۶۴KB است.
        var gzip = body.Length >= (GzipThresholdOverride ?? GzipThresholdBytes);
        var payload = gzip ? GZip(body) : body;
        var result = new byte[5 + payload.Length];
        Encoding.ASCII.GetBytes(Magic).CopyTo(result, 0);
        result[4] = (byte)(gzip ? 1 : 0);
        payload.CopyTo(result, 5);
        return result;
    }

    private static byte[] SerializeBody(SignatureDatabase db)
    {
        using var ms = new MemoryStream(64 * 1024);
        using var w = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

        var strings = new List<string>();
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        int Intern(string? value)
        {
            if (string.IsNullOrEmpty(value)) return -1;
            if (index.TryGetValue(value, out var id)) return id;
            id = strings.Count;
            strings.Add(value);
            index[value] = id;
            return id;
        }

        var versionId = Intern(db.Version);
        // تاریخ به‌صورت شناسهٔ رشتهٔ ISO ذخیره می‌شود تا بازهٔ ticks از int32 بیرون نزند.
        var updatedId = Intern(db.UpdatedAt.ToUniversalTime().ToString("O"));

        var rows = new List<int[]>(db.Entries.Count);
        foreach (var e in db.Entries)
        {
            rows.Add(new[]
            {
                Intern(e.Name), Intern(e.Sha256), Intern(e.Sha1), Intern(e.Md5),
                Intern(e.Pattern), Intern(e.Severity), Intern(e.Description),
                Intern(e.Imphash), Intern(e.FuzzyHash), Intern(e.SsdeepHash),
                Intern(e.Rule), Intern(e.Family), Intern(e.Vendor), Intern(e.Cve),
                e.Confidence, (int)Math.Round(e.FuzzyThreshold * 1000.0),
                Intern(e.Source), Intern(e.ImportedAt?.ToUniversalTime().ToString("O")),
                e.Untrusted ? 1 : 0
            });
        }

        WriteVarInt(w, versionId);
        WriteVarInt(w, updatedId);
        WriteVarInt(w, strings.Count);
        foreach (var s in strings)
        {
            var bytes = Encoding.UTF8.GetBytes(s);
            WriteVarInt(w, bytes.Length);
            w.Write(bytes);
        }
        WriteVarInt(w, rows.Count);
        foreach (var row in rows)
            foreach (var v in row) WriteVarInt(w, v);
        return ms.ToArray();
    }

    private static SignatureDatabase Deserialize(byte[] fileBytes)
    {
        if (!IsCompact(fileBytes))
            throw new InvalidDataException("not a compact signature database (bad magic)");
        var gzip = (fileBytes[4] & 1) != 0;
        var body = gzip ? GunZip(fileBytes.AsSpan(5).ToArray()) : fileBytes.AsSpan(5).ToArray();

        using var ms = new MemoryStream(body, writable: false);
        using var r = new BinaryReader(ms, Encoding.UTF8, leaveOpen: true);

        var db = new SignatureDatabase();
        var versionId = ReadVarInt(r);
        var updatedId = ReadVarInt(r);

        var stringCount = ReadVarInt(r);
        if (stringCount < 0 || stringCount > 5_000_000) throw new InvalidDataException("compact db: bad string table");
        var strings = new string[stringCount];
        for (var i = 0; i < stringCount; i++)
        {
            var len = ReadVarInt(r);
            if (len < 0 || ms.Position + len > ms.Length) throw new InvalidDataException("compact db: truncated string");
            strings[i] = Encoding.UTF8.GetString(r.ReadBytes(len));
        }

        db.Version = Str(strings, versionId) ?? "0";
        db.UpdatedAt = DateTime.TryParse(Str(strings, updatedId), null,
            System.Globalization.DateTimeStyles.RoundtripKind, out var updated)
            ? updated.ToUniversalTime()
            : DateTime.UtcNow;

        var count = ReadVarInt(r);
        if (count < 0 || count > SignatureDatabase.MaxEntries) throw new InvalidDataException("compact db: bad entry count");
        var entries = new List<SignatureEntry>(Math.Min(count, 65536));
        for (var i = 0; i < count; i++)
        {
            var name = Str(strings, ReadVarInt(r));
            var sha256 = Str(strings, ReadVarInt(r));
            var sha1 = Str(strings, ReadVarInt(r));
            var md5 = Str(strings, ReadVarInt(r));
            var pattern = Str(strings, ReadVarInt(r));
            var severity = Str(strings, ReadVarInt(r));
            var description = Str(strings, ReadVarInt(r));
            var imphash = Str(strings, ReadVarInt(r));
            var fuzzy = Str(strings, ReadVarInt(r));
            var ssdeep = Str(strings, ReadVarInt(r));
            var rule = Str(strings, ReadVarInt(r));
            var family = Str(strings, ReadVarInt(r));
            var vendor = Str(strings, ReadVarInt(r));
            var cve = Str(strings, ReadVarInt(r));
            var confidence = ReadVarInt(r);
            var fuzzyThreshold = ReadVarInt(r);
            var source = Str(strings, ReadVarInt(r));
            var imported = Str(strings, ReadVarInt(r));
            var untrusted = ReadVarInt(r);
            entries.Add(new SignatureEntry
            {
                Name = name ?? string.Empty,
                Sha256 = sha256,
                Sha1 = sha1,
                Md5 = md5,
                Pattern = pattern,
                Severity = severity ?? "High",
                Description = description ?? string.Empty,
                Imphash = imphash,
                FuzzyHash = fuzzy,
                SsdeepHash = ssdeep,
                Rule = rule,
                Family = family,
                Vendor = vendor,
                Cve = cve,
                Confidence = confidence,
                FuzzyThreshold = fuzzyThreshold <= 0 ? 0.85 : fuzzyThreshold / 1000.0,
                Source = source,
                ImportedAt = DateTime.TryParse(imported, null,
                    System.Globalization.DateTimeStyles.RoundtripKind, out var when)
                    ? when.ToUniversalTime()
                    : null,
                Untrusted = untrusted != 0,
            });
        }
        db.Entries = entries;
        return db;
    }

    private static string? Str(string[] table, int id) =>
        id < 0 || id >= table.Length ? null : table[id];

    private static byte[] GZip(byte[] data)
    {
        using var outMs = new MemoryStream();
        using (var gz = new System.IO.Compression.GZipStream(outMs, System.IO.Compression.CompressionLevel.SmallestSize, leaveOpen: true))
            gz.Write(data, 0, data.Length);
        return outMs.ToArray();
    }

    private static byte[] GunZip(byte[] data)
    {
        using var inMs = new MemoryStream(data, writable: false);
        using var gz = new System.IO.Compression.GZipStream(inMs, System.IO.Compression.CompressionMode.Decompress);
        using var outMs = new MemoryStream();
        gz.CopyTo(outMs);
        return outMs.ToArray();
    }

    private static void WriteVarInt(BinaryWriter w, int value)
    {
        var v = (uint)value;
        while (v >= 0x80)
        {
            w.Write((byte)(v | 0x80));
            v >>= 7;
        }
        w.Write((byte)v);
    }

    private static int ReadVarInt(BinaryReader r)
    {
        var result = 0;
        var shift = 0;
        while (true)
        {
            var b = r.ReadByte();
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) return result;
            shift += 7;
            if (shift > 35) throw new InvalidDataException("compact db: varint too long");
        }
    }
}
