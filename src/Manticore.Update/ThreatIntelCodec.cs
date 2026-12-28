using System.Text;
using System.Text.Json;

namespace Manticore.Update;

/// <summary>
/// قالب فشردهٔ «اینتل تهدید» (<c>threat-intel.mci</c>): همان محتوای
/// <c>threat-intel.json</c> ولی ستونی و با جدول رشتهٔ مشترک.
///
/// چرا؟ <c>threat-intel.json</c> در نصب‌های واقعی ده‌ها مگابایت است (۵۰۰ هزار
/// نشانهٔ شبکه + ۶ هزار آسیب‌پذیری) چون هر ردیف نام کلیدها («Value»، «Kind»،
/// «Threat»، «Family»، «Source») را دوباره تکرار می‌کند. این قالب هر رشتهٔ
/// تکراری را یک بار می‌نویسد و بقیه را شناسهٔ varint می‌گذارد؛ نتیجه چند برابر
/// کوچک‌تر و بارگذاری بدون ساخت هزاران شیء واسط JSON.
///
/// قالب:
///   magic  : "MCI1" (۴ بایت)
///   flags  : یک بایت (بیت ۰: بدنه GZip شده)
///   body   :
///     updated : varint شناسهٔ رشتهٔ ISO
///     strings : varint count + [varint length + utf8]
///     network : varint count + ردیف‌ها (varint)
///     kev     : varint count + ردیف‌ها (varint)
/// </summary>
public static class ThreatIntelCodec
{
    public const string Magic = "MCI1";
    public const int MaxFileBytes = 256 * 1024 * 1024;
    /// <summary>
    /// سقف حجم بدنهٔ بازشدهٔ GZip. پیش‌تر GunZip بدون سقف بود و یک فایل چند
    /// کیلوبایتی می‌توانست گیگابایت‌ها حافظه بگیرد (compression bomb)؛ سقف
    /// روی فایل فشرده (MaxFileBytes) جلوی این را نمی‌گرفت.
    /// </summary>
    public const int MaxDecompressedBytes = 512 * 1024 * 1024;
    private const int GzipThresholdBytes = 64 * 1024;

    /// <summary>آیا این فایل با مگیک قالب فشردهٔ اینتل شروع می‌شود؟</summary>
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
            Manticore.Core.Diagnostics.AppLog.Swallow("ThreatIntelCodec.IsCompactFile", ex);
            return false;
        }
    }

    /// <summary>آیا این بایت‌ها قالب فشردهٔ اینتل هستند؟</summary>
    public static bool IsCompact(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 5 && bytes[..4].SequenceEqual(Encoding.ASCII.GetBytes(Magic));

    /// <summary>سریال‌کردن به بایت‌های قالب فشرده.</summary>
    public static byte[] ToBytes(ThreatIntelStore store)
    {
        if (store is null) throw new ArgumentNullException(nameof(store));
        var body = SerializeBody(store);
        var gzip = body.Length >= GzipThresholdBytes;
        var payload = gzip ? GZip(body) : body;
        var result = new byte[5 + payload.Length];
        Encoding.ASCII.GetBytes(Magic).CopyTo(result, 0);
        result[4] = (byte)(gzip ? 1 : 0);
        payload.CopyTo(result, 5);
        return result;
    }

    /// <summary>خواندن از حافظه.</summary>
    public static ThreatIntelStore LoadFromBytes(byte[] fileBytes)
    {
        ArgumentNullException.ThrowIfNull(fileBytes);
        if (fileBytes.Length > MaxFileBytes)
            throw new InvalidDataException($"threat intel exceeds {MaxFileBytes} bytes");
        if (!IsCompact(fileBytes))
            throw new InvalidDataException("not a compact threat intel file (bad magic)");
        var gzip = (fileBytes[4] & 1) != 0;
        var body = gzip ? GunZip(fileBytes.AsSpan(5).ToArray()) : fileBytes.AsSpan(5).ToArray();
        return DeserializeBody(body);
    }

    /// <summary>خواندن از دیسک.</summary>
    public static ThreatIntelStore LoadFile(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("compact threat intel not found", path);
        if (info.Length > MaxFileBytes)
            throw new InvalidDataException($"threat intel exceeds {MaxFileBytes} bytes");
        return LoadFromBytes(File.ReadAllBytes(path));
    }

    /// <summary>نوشتن اتمیک روی دیسک.</summary>
    public static void SaveFile(string path, ThreatIntelStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        var bytes = ToBytes(store);
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var temp = path + ".tmp";
        using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            stream.Write(bytes, 0, bytes.Length);
        File.Move(temp, path, overwrite: true);
    }

    private static byte[] SerializeBody(ThreatIntelStore store)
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

        var updatedId = Intern(store.UpdatedAt.ToUniversalTime().ToString("O"));

        var networkRows = new List<int[]>(store.Network.Count);
        foreach (var n in store.Network)
        {
            networkRows.Add(new[]
            {
                Intern(n.Value), Intern(n.Kind), Intern(n.Threat), Intern(n.Family), Intern(n.Source)
            });
        }

        var kevRows = new List<int[]>(store.Vulnerabilities.Count);
        foreach (var v in store.Vulnerabilities)
        {
            kevRows.Add(new[]
            {
                Intern(v.Cve), Intern(v.Vendor), Intern(v.Product), Intern(v.Name),
                Intern(v.DateAdded.ToUniversalTime().ToString("O")),
                v.RansomwareUse ? 1 : 0,
                Intern(v.Source), Intern(v.Severity), Intern(v.Cwe), Intern(v.AttackVector),
                (int)Math.Round(v.CvssScore * 100.0)
            });
        }

        WriteVarInt(w, updatedId);
        WriteVarInt(w, strings.Count);
        foreach (var s in strings)
        {
            var bytes = Encoding.UTF8.GetBytes(s);
            WriteVarInt(w, bytes.Length);
            w.Write(bytes);
        }
        WriteVarInt(w, networkRows.Count);
        foreach (var row in networkRows)
            foreach (var value in row) WriteVarInt(w, value);
        WriteVarInt(w, kevRows.Count);
        foreach (var row in kevRows)
            foreach (var value in row) WriteVarInt(w, value);
        return ms.ToArray();
    }

    private static ThreatIntelStore DeserializeBody(byte[] body)
    {
        using var ms = new MemoryStream(body, writable: false);
        using var r = new BinaryReader(ms, Encoding.UTF8, leaveOpen: true);

        var store = new ThreatIntelStore();
        var updatedId = ReadVarInt(r);
        var stringCount = ReadVarInt(r);
        if (stringCount < 0 || stringCount > 5_000_000)
            throw new InvalidDataException("compact intel: bad string table");
        var strings = new string[stringCount];
        for (var i = 0; i < stringCount; i++)
        {
            var len = ReadVarInt(r);
            if (len < 0 || ms.Position + len > ms.Length)
                throw new InvalidDataException("compact intel: truncated string");
            strings[i] = Encoding.UTF8.GetString(r.ReadBytes(len));
        }

        store.UpdatedAt = DateTime.TryParse(Str(strings, updatedId), null,
            System.Globalization.DateTimeStyles.RoundtripKind, out var updated)
            ? updated.ToUniversalTime()
            : DateTime.UtcNow;

        var networkCount = ReadVarInt(r);
        if (networkCount < 0 || networkCount > 5_000_000)
            throw new InvalidDataException("compact intel: bad network count");
        var network = new List<NetworkIndicator>(Math.Min(networkCount, 65536));
        for (var i = 0; i < networkCount; i++)
        {
            var value = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var kind = Str(strings, ReadVarInt(r)) ?? "domain";
            var threat = Str(strings, ReadVarInt(r)) ?? "malware";
            var family = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var source = Str(strings, ReadVarInt(r)) ?? string.Empty;
            network.Add(new NetworkIndicator(value, kind, threat, family, source));
        }

        var kevCount = ReadVarInt(r);
        if (kevCount < 0 || kevCount > 1_000_000)
            throw new InvalidDataException("compact intel: bad kev count");
        var kev = new List<KnownExploitedVulnerability>(Math.Min(kevCount, 16384));
        for (var i = 0; i < kevCount; i++)
        {
            var cve = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var vendor = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var product = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var name = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var dateAdded = Str(strings, ReadVarInt(r));
            var ransomware = ReadVarInt(r) != 0;
            var source = Str(strings, ReadVarInt(r)) ?? "CISA KEV";
            var severity = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var cwe = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var attackVector = Str(strings, ReadVarInt(r)) ?? string.Empty;
            var cvss = ReadVarInt(r) / 100.0;
            kev.Add(new KnownExploitedVulnerability(
                cve, vendor, product, name,
                DateTime.TryParse(dateAdded, null,
                    System.Globalization.DateTimeStyles.RoundtripKind, out var when)
                    ? when.ToUniversalTime()
                    : DateTime.UnixEpoch,
                ransomware, source, severity, cwe, attackVector, cvss));
        }

        store.Network = network;
        store.Vulnerabilities = kev;
        return store;
    }

    private static string? Str(string[] table, int id) =>
        id < 0 || id >= table.Length ? null : table[id];

    private static byte[] GZip(byte[] data)
    {
        using var outMs = new MemoryStream();
        using (var gz = new System.IO.Compression.GZipStream(outMs,
                   System.IO.Compression.CompressionLevel.SmallestSize, leaveOpen: true))
            gz.Write(data, 0, data.Length);
        return outMs.ToArray();
    }

    private static byte[] GunZip(byte[] data) =>
        Manticore.Core.Signatures.BoundedGunZip.Decompress(data, MaxDecompressedBytes);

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
            if (shift > 35) throw new InvalidDataException("compact intel: varint too long");
        }
    }
}
