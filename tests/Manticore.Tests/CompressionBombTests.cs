using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using Manticore.Core.Detection;
using Manticore.Core.Signatures;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// تست‌های بازگشتی مورد ۴ گزارش: GunZip بدون سقف (compression bomb).
/// سقف‌ها روی «حجم بازشده» اعمال می‌شوند نه روی فایل فشرده؛ یک بدنهٔ
/// چند کیلوبایتی که به صدها مگابایت باز می‌شود باید رد شود، نه OOM.
/// </summary>
public class CompressionBombTests
{
    /// <summary>یک GZip که به <paramref name="expandedBytes"/> صفر باز می‌شود.</summary>
    private static byte[] GzipOfZeros(int expandedBytes)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            var chunk = new byte[64 * 1024];
            var left = expandedBytes;
            while (left > 0)
            {
                var n = Math.Min(chunk.Length, left);
                gz.Write(chunk, 0, n);
                left -= n;
            }
        }
        return ms.ToArray();
    }

    [Fact]
    public void BoundedGunZip_ReturnsDataUnderTheLimit()
    {
        var compressed = GzipOfZeros(1024 * 1024);
        var result = BoundedGunZip.Decompress(compressed, 2 * 1024 * 1024);
        Assert.Equal(1024 * 1024, result.Length);
        Assert.All(result, b => Assert.Equal(0, b));
    }

    [Fact]
    public void BoundedGunZip_RejectsBombAboveTheLimit()
    {
        // ۸ مگابایت صفر → حدود چند کیلوبایت فشرده. سقف ۱ مگابایت باید رد کند.
        var compressed = GzipOfZeros(8 * 1024 * 1024);
        Assert.True(compressed.Length < 1024 * 1024, $"bomb should be small, was {compressed.Length}");
        var ex = Assert.Throws<InvalidDataException>(() => BoundedGunZip.Decompress(compressed, 1024 * 1024));
        Assert.Contains("limit", ex.Message);
    }

    [Fact]
    public void BoundedGunZip_OffsetOverload_HonoursTheLimit()
    {
        var compressed = GzipOfZeros(4 * 1024 * 1024);
        var withHeader = new byte[5 + compressed.Length];
        "MCI1"u8.CopyTo(withHeader);
        withHeader[4] = 1;
        compressed.CopyTo(withHeader, 5);
        Assert.Throws<InvalidDataException>(() => BoundedGunZip.Decompress(withHeader, 5, 1024 * 1024));
        var ok = BoundedGunZip.Decompress(withHeader, 5, 8 * 1024 * 1024);
        Assert.Equal(4 * 1024 * 1024, ok.Length);
    }

    [Fact]
    public void ThreatIntelCodec_RejectsGzipBomb()
    {
        // فایل MCI1 با بدنهٔ gzip شدهٔ چند مگابایتی که به ۵۱۲MB+ باز می‌شود؛
        // فایل فشرده خودش کوچک است، پس سقف MaxFileBytes جلویش را نمی‌گرفت.
        var compressed = GzipOfZeros(ThreatIntelCodec.MaxDecompressedBytes + 1024 * 1024);
        var file = new byte[5 + compressed.Length];
        "MCI1"u8.CopyTo(file);
        file[4] = 1;
        compressed.CopyTo(file, 5);
        Assert.True(file.Length < ThreatIntelCodec.MaxFileBytes);
        Assert.Throws<InvalidDataException>(() => ThreatIntelCodec.LoadFromBytes(file));
    }

    [Fact]
    public void ThreatIntelCodec_RoundTripsAValidStore()
    {
        var store = new ThreatIntelStore();
        store.Network.Add(new NetworkIndicator("evil.example", "domain", "malware", "TestFamily", "test"));
        var bytes = ThreatIntelCodec.ToBytes(store);
        var loaded = ThreatIntelCodec.LoadFromBytes(bytes);
        Assert.Contains(loaded.Network, n => n.Value == "evil.example");
    }

    [Fact]
    public void YaraTarGz_RejectsGzipBomb()
    {
        var compressed = GzipOfZeros(OpenThreatImporter.MaxYaraArchiveBytes + 1024 * 1024);
        var ex = Assert.Throws<FormatException>(() =>
            OpenThreatImporter.YaraTarGz(compressed, "test", 10, new List<string>()));
        Assert.Contains("rejected", ex.Message);
    }

    [Fact]
    public void YaraTarGz_StillAcceptsAValidArchiveAfterTheLimitWasAdded()
    {
        using var tarMs = new MemoryStream();
        using (var writer = new TarWriter(tarMs, TarEntryFormat.Pax, leaveOpen: true))
        {
            var rule = Encoding.UTF8.GetBytes("rule A { strings: $a = \"x\" condition: $a }");
            for (var i = 0; i < 5; i++)
            {
                var entry = new PaxTarEntry(TarEntryType.RegularFile, $"r{i}.yar")
                {
                    DataStream = new MemoryStream(rule)
                };
                writer.WriteEntry(entry);
            }
        }
        tarMs.Position = 0;
        using var gzMs = new MemoryStream();
        using (var gz = new GZipStream(gzMs, CompressionLevel.SmallestSize, leaveOpen: true))
            tarMs.CopyTo(gz);

        var entries = OpenThreatImporter.YaraTarGz(gzMs.ToArray(), "test", 10, new List<string>());
        Assert.True(entries.Count > 0);
    }
}
