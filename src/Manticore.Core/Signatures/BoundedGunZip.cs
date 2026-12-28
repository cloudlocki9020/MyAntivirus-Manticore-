using System.IO.Compression;

namespace Manticore.Core.Signatures;

/// <summary>
/// گشایش GZip با سقف صریح روی حجم خروجی (دفاع در برابر decompression bomb).
///
/// چرا؟ <c>GZipStream.CopyTo</c> بدون سقف، یک فایل فشردهٔ چند کیلوبایتی می‌تواند
/// گیگابایت‌ها حافظه بگیرد (یا OOM شود) — سقف‌هایی مثل <c>MaxFileBytes</c> فقط
/// روی حجم فایل فشرده بود، نه روی حجم بازشده. اینجا خواندن تکه‌تکه با سقف
/// <paramref name="maxBytes"/> انجام می‌شود و در صورت تجاوز،
/// <see cref="InvalidDataException"/> پرتاب می‌شود.
/// </summary>
public static class BoundedGunZip
{
    /// <summary>اندازهٔ تکهٔ خواندن؛ کوچک تا حافظهٔ اضافی ناچیز بماند.</summary>
    private const int ChunkBytes = 64 * 1024;

    /// <summary>
    /// GZip را با سقف <paramref name="maxBytes"/> باز می‌کند. اگر خروجی از سقف
    /// بیشتر شود، استثنای <see cref="InvalidDataException"/> می‌دهد.
    /// </summary>
    public static byte[] Decompress(byte[] compressed, int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(compressed);
        if (maxBytes <= 0) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        using var input = new MemoryStream(compressed, writable: false);
        return Decompress(input, maxBytes);
    }

    /// <summary>
    /// GZip را از یک جریان (مثلاً فایل یا زیربرش بافر) با سقف <paramref name="maxBytes"/>
    /// باز می‌کند.
    /// </summary>
    public static byte[] Decompress(Stream compressed, int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(compressed);
        if (maxBytes <= 0) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        using var gz = new GZipStream(compressed, CompressionMode.Decompress, leaveOpen: true);
        return ReadBounded(gz, maxBytes);
    }

    /// <summary>
    /// GZip را از <paramref name="bytes"/> از <paramref name="offset"/> تا انتها با
    /// سقف <paramref name="maxBytes"/> باز می‌کند (برای قالب‌هایی که هدر ۵ بایتی
    /// دارند و بدنهٔ فشرده بعد از آن است).
    /// </summary>
    public static byte[] Decompress(byte[] bytes, int offset, int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (offset < 0 || offset > bytes.Length) throw new ArgumentOutOfRangeException(nameof(offset));
        using var input = new MemoryStream(bytes, offset, bytes.Length - offset, writable: false);
        return Decompress(input, maxBytes);
    }

    /// <summary>
    /// خواندن یک جریان (معمولاً GZipStream) با سقف حجم خروجی. عمومی است تا هر
    /// جریان دیگری هم بتواند از همان سقف استفاده کند.
    /// </summary>
    public static byte[] ReadBounded(Stream source, int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (maxBytes <= 0) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        using var output = new MemoryStream(Math.Min(maxBytes, 64 * 1024));
        var buffer = new byte[ChunkBytes];
        long total = 0;
        int read;
        while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
        {
            total += read;
            if (total > maxBytes)
                throw new InvalidDataException($"decompressed data exceeds the {maxBytes} byte limit (possible compression bomb).");
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }
}
