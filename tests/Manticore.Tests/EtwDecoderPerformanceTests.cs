using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using Manticore.Realtime.Etw;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های ETW: قالب‌بندی IPv4 بدون IPAddress، SimpleFileName بدون آرایه،
/// بررسی کاراکترهای UTF-16 بدون LINQ، و بافر بازاستفادهٔ بدنهٔ رویداد.
/// </summary>
public class EtwDecoderPerformanceTests
{
    private readonly ITestOutputHelper _output;
    public EtwDecoderPerformanceTests(ITestOutputHelper output) => _output = output;

    private static byte[] TcpPayload(uint dest, uint src, ushort dport, ushort sport, int pid = 777)
    {
        var payload = new byte[20];
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(0), (uint)pid);
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(8), dest);
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(12), src);
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(16), BinaryPrimitives.ReverseEndianness(dport));
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(18), BinaryPrimitives.ReverseEndianness(sport));
        return payload;
    }

    [Fact]
    public void Decode_NetworkAddresses_FormatAllOctetRanges()
    {
        // 0x08080808 = 8.8.8.8 ، 0x0100007F = 127.0.0.1 (بایت‌ها از کم‌ارزش به پر‌ارزش)
        var cases = new (uint Dest, string Text)[]
        {
            (0x08080808, "8.8.8.8"),
            (0x0100007F, "127.0.0.1"),
            (0xFFFFFFFF, "255.255.255.255"),
            (0x00000000 ^ 0x01020304, "4.3.2.1"),
            (0x64000000, "0.0.0.100"),
            (0x090A0B0C, "12.11.10.9"),
        };
        foreach (var c in cases)
        {
            var payload = TcpPayload(c.Dest, 0x0100007F, 443, 51515);
            var decoded = EtwEventDecoder.Decode(EtwProviders.KernelNetwork, EtwEventIds.TcpConnect, payload);
            Assert.NotNull(decoded);
            Assert.Equal(c.Text, decoded!.Fields["DestinationAddress"]);
        }
    }

    [Fact]
    public void Decode_ProcessImage_SimpleFileNameWithoutDirectory()
    {
        foreach (var (path, name) in new[]
                 {
                     (@"C:\Windows\System32\cmd.exe", "cmd.exe"),
                     ("/usr/bin/bash", "bash"),
                     (@"C:\Tools\miner.exe", "miner.exe"),
                     ("no-path.exe", "no-path.exe"),
                 })
        {
            var image = Encoding.Unicode.GetBytes(path + "\0");
            var payload = new byte[12 + image.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(0), 4321);
            BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(4), 1000);
            BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(8), 1);
            image.CopyTo(payload, 12);
            var decoded = EtwEventDecoder.Decode(EtwProviders.KernelProcess, EtwEventIds.ProcessStart, payload);
            Assert.NotNull(decoded);
            Assert.Equal(name, decoded!.ProcessName);
            Assert.Equal(path, decoded.Details);
        }
    }

    [Fact]
    public void Decode_DnsUtf16_TrimsAndRejectsEmpty()
    {
        var dns = EtwEventDecoder.Decode(EtwProviders.DnsClient, EtwEventIds.DnsQuery,
            Encoding.Unicode.GetBytes("  malware.example  \0\0"));
        Assert.NotNull(dns);
        Assert.Equal("malware.example", dns!.Details);

        Assert.Null(EtwEventDecoder.Decode(EtwProviders.DnsClient, EtwEventIds.DnsQuery, new byte[] { 0, 0 }));
        Assert.Null(EtwEventDecoder.Decode(EtwProviders.DnsClient, EtwEventIds.DnsQuery, Array.Empty<byte>()));
    }

    [Fact]
    public void Decode_KernelFileAndUnknown_AreDropped()
    {
        var payload = new byte[32];
        Assert.Null(EtwEventDecoder.Decode(EtwProviders.KernelFile, 12, payload));
        Assert.Null(EtwEventDecoder.Decode(EtwProviders.KernelNetwork, EtwEventIds.TcpSend, TcpPayload(1, 2, 80, 1234)));
        Assert.Null(EtwEventDecoder.Decode(EtwProviders.KernelNetwork, EtwEventIds.TcpConnect, new byte[4]));
        Assert.Null(EtwEventDecoder.Decode(Guid.NewGuid(), 1, payload));
    }

    [Fact]
    public void Decode_ManyNetworkEvents_IsFast()
    {
        var payload = TcpPayload(0x08080808, 0x0100007F, 443, 51515);
        var sw = Stopwatch.StartNew();
        var decodedCount = 0;
        for (var i = 0; i < 50000; i++)
            if (EtwEventDecoder.Decode(EtwProviders.KernelNetwork, EtwEventIds.TcpConnect, payload) is not null) decodedCount++;
        sw.Stop();
        _output.WriteLine($"50000 network decodes: {sw.ElapsedMilliseconds} ms (decoded={decodedCount})");
        Assert.Equal(50_000, decodedCount);
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void Session_ProviderList_DeduplicatesAndDefaultsToFour()
    {
        using var session = new EtwSession("Manticore-Test-Dedupe");
        // بدون Start (روی ویندوز ممکن است شکست بخورد اگر دسترسی نباشد) فقط ساخت اشیاء.
        Assert.False(session.IsRunning);
        var field = typeof(EtwSession).GetField("_providers",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        var providers = field?.GetValue(session) as IReadOnlyList<Guid>;
        Assert.NotNull(providers);
        Assert.Equal(4, providers!.Count);
        Assert.Equal(4, providers.Distinct().Count());

        using var custom = new EtwSession("Manticore-Test-Custom",
            new[] { EtwProviders.KernelProcess, EtwProviders.KernelProcess, EtwProviders.DnsClient });
        var customProviders = field?.GetValue(custom) as IReadOnlyList<Guid>;
        Assert.Equal(2, customProviders!.Count);
    }
}
