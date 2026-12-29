using System.IO.Compression;

namespace Manticore.Core.Signatures;

/// <summary>
/// GZip decompression with a hard cap on the number of bytes produced, so a
/// small compressed file can never expand into gigabytes of memory
/// (compression bomb). The cap is enforced while decompressing, not after.
/// </summary>
public static class BoundedGunZip
{
    public const int DefaultMaxBytes = 256 * 1024 * 1024;

    /// <summary>
    /// Decompresses the gzip stream that starts at <paramref name="offset"/> in
    /// <paramref name="data"/>. Throws <see cref="InvalidDataException"/> when the
    /// stream is not gzip or the decompressed size exceeds <paramref name="maxBytes"/>.
    /// </summary>
    public static byte[] Decompress(byte[] data, int maxBytes = DefaultMaxBytes) =>
        Decompress(data, 0, maxBytes);

    public static byte[] Decompress(byte[] data, int offset, int maxBytes = DefaultMaxBytes)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (maxBytes <= 0) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        if (offset < 0 || offset >= data.Length)
            throw new InvalidDataException("gzip stream offset is outside the buffer");

        // مگیک gzip (1f 8b) باید سر جای خودش باشد؛ پیام خطا روشن‌تر از
        // استثنای داخلی GZipStream است.
        if (data.Length - offset < 2 || data[offset] != 0x1f || data[offset + 1] != 0x8b)
            throw new InvalidDataException("not a gzip stream");

        try
        {
            using var input = new MemoryStream(data, offset, data.Length - offset, writable: false);
            using var gzip = new GZipStream(input, CompressionMode.Decompress, leaveOpen: false);
            using var output = new MemoryStream();
            var buffer = new byte[81920];
            long total = 0;
            int read;
            while ((read = gzip.Read(buffer, 0, buffer.Length)) > 0)
            {
                total += read;
                if (total > maxBytes)
                    throw new InvalidDataException(
                        $"decompressed payload exceeds the {maxBytes}-byte limit");
                output.Write(buffer, 0, read);
            }
            return output.ToArray();
        }
        catch (InvalidDataException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or NotSupportedException or ArgumentException)
        {
            throw new InvalidDataException("gzip stream is corrupt: " + ex.Message, ex);
        }
    }
}
