using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using Manticore.Realtime.Kernel;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های مسیر Kernel: رمزگذاری مستقیم در بافر خروجی، استخراج پسوند بدون
/// تخصیص، بافرهای بازاستفاده در کلاینت، و یکسان‌ماندن قالب سیم.
/// </summary>
public class MinifilterProtocolTests
{
    private readonly ITestOutputHelper _output;
    public MinifilterProtocolTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void Serialize_WritesExactWireLayout()
    {
        var message = new MinifilterMessage(MinifilterMessageType.FilePreWrite, 0xAABBCCDD, 0x0002, @"C:\Temp\a.txt");
        var bytes = MinifilterProtocol.Serialize(message);
        Assert.Equal(16 + message.Path.Length * 2, bytes.Length);
        Assert.Equal(MinifilterProtocol.Magic, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(0, 4)));
        Assert.Equal(MinifilterProtocol.Version, BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(4, 2)));
        Assert.Equal((ushort)MinifilterMessageType.FilePreWrite, BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(6, 2)));
        Assert.Equal(0x0002, BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(8, 2)));
        Assert.Equal(message.Path.Length * 2, BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(10, 2)));
        Assert.Equal(0xAABBCCDDu, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(12, 4)));
        Assert.Equal(message.Path, Encoding.Unicode.GetString(bytes.AsSpan(16)));
    }

    [Fact]
    public void Serialize_TruncatesOverlongPath_AndHandlesEmpty()
    {
        var longPath = new string('x', MinifilterProtocol.MaxPathBytes / 2 + 50);
        var bytes = MinifilterProtocol.Serialize(new MinifilterMessage(MinifilterMessageType.FilePreCreate, 1, 0, longPath));
        Assert.Equal(MinifilterProtocol.HeaderSize + MinifilterProtocol.MaxPathBytes, bytes.Length);
        Assert.Equal(MinifilterProtocol.MaxPathBytes, BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(10, 2)));

        var empty = MinifilterProtocol.Serialize(new MinifilterMessage(MinifilterMessageType.Ping, 0, 0, string.Empty));
        Assert.Equal(MinifilterProtocol.HeaderSize, empty.Length);
        Assert.True(MinifilterProtocol.TryParse(empty, out var parsed, out var error), error);
        Assert.Equal(string.Empty, parsed!.Path);
    }

    [Fact]
    public void TryParse_RejectsBadInputs()
    {
        var good = MinifilterProtocol.Serialize(new MinifilterMessage(MinifilterMessageType.FilePreWrite, 1, 0, "a.txt"));

        Assert.False(MinifilterProtocol.TryParse(good.AsSpan(0, 10), out _, out var shortError));
        Assert.Contains("shorter", shortError);

        var badMagic = (byte[])good.Clone();
        badMagic[0] = 0;
        Assert.False(MinifilterProtocol.TryParse(badMagic, out _, out var magicError));
        Assert.Contains("magic", magicError);

        var badVersion = (byte[])good.Clone();
        BinaryPrimitives.WriteUInt16LittleEndian(badVersion.AsSpan(4, 2), 99);
        Assert.False(MinifilterProtocol.TryParse(badVersion, out _, out var versionError));
        Assert.Contains("version", versionError);

        var oddLength = (byte[])good.Clone();
        BinaryPrimitives.WriteUInt16LittleEndian(oddLength.AsSpan(10, 2), 3);
        Assert.False(MinifilterProtocol.TryParse(oddLength, out _, out var oddError));
        Assert.Contains("path length", oddError);

        var tooLong = (byte[])good.Clone();
        BinaryPrimitives.WriteUInt16LittleEndian(tooLong.AsSpan(10, 2), MinifilterProtocol.MaxPathBytes + 2);
        Assert.False(MinifilterProtocol.TryParse(tooLong, out _, out _));

        Assert.False(MinifilterProtocol.TryParse(good.AsSpan(0, good.Length - 2), out _, out var truncated));
        Assert.Contains("truncated", truncated);
    }

    [Fact]
    public void Evaluate_ExtensionPolicy_MatchesPathGetExtensionBehaviour()
    {
        var blocked = new[] { ".exe", "locked", "", "  ", ".DLL" };

        // پسوندهای مسدود در جای‌های مختلف مسیر
        foreach (var path in new[]
                 {
                     @"C:\Users\a\file.exe", "file.EXE", "/tmp/x.exe", @"C:\a.b\c.locked",
                     @"C:\Program Files\Manticore\evil.Dll", "UPPER.ExE",
                 })
        {
            var decision = MinifilterProtocol.Evaluate(
                new MinifilterMessage(MinifilterMessageType.FilePreWrite, 1, 0, path), blocked);
            Assert.False(decision.Allow, path);
        }

        // مسیرهایی که نقطه در نام پوشه دارند نباید پسوند حساب شوند
        foreach (var path in new[]
                 {
                     @"C:\a.exe\notes.txt", @"C:\a.exe\noextension", @"C:\docs\report.pdf",
                     @"C:\Program Files\Manticore\config.json",
                 })
        {
            var decision = MinifilterProtocol.Evaluate(
                new MinifilterMessage(MinifilterMessageType.FilePreWrite, 1, 0, path), blocked);
            Assert.True(decision.Allow, path);
        }

        // مسیر بدون پسوند
        Assert.True(MinifilterProtocol.Evaluate(
            new MinifilterMessage(MinifilterMessageType.FilePreWrite, 1, 0, @"C:\a.exe\run"), blocked).Allow);
    }

    [Fact]
    public void Evaluate_SelfDefense_AndPingAndEmptyPath()
    {
        Assert.True(MinifilterProtocol.Evaluate(
            new MinifilterMessage(MinifilterMessageType.Ping, 0, 0, @"C:\Manticore\x")).Allow);
        Assert.True(MinifilterProtocol.Evaluate(
            new MinifilterMessage(MinifilterMessageType.FilePreWrite, 1, 0, "  ")).Allow);
        var guarded = MinifilterProtocol.Evaluate(
            new MinifilterMessage(MinifilterMessageType.FilePreWrite, 1, 0x0002, @"C:\Program Files\Manticore\config.json"));
        Assert.False(guarded.Allow);
        Assert.Contains("Protected", guarded.Reason);
        // همان مسیر بدون پرچم محافظت نباید مسدود شود
        Assert.True(MinifilterProtocol.Evaluate(
            new MinifilterMessage(MinifilterMessageType.FilePreWrite, 1, 0, @"C:\Program Files\Manticore\config.json")).Allow);
    }

    [Fact]
    public void BuildReplyBuffer_EncodesStatusAndIdLittleEndian()
    {
        var allow = MinifilterClient.BuildReplyBuffer(0x0102030405060708UL, MinifilterDecision.AllowAll);
        Assert.Equal(MinifilterClient.StatusSuccess, BinaryPrimitives.ReadInt64LittleEndian(allow.AsSpan(0, 8)));
        Assert.Equal(0x0102030405060708UL, BinaryPrimitives.ReadUInt64LittleEndian(allow.AsSpan(8, 8)));
        var parsed = MinifilterProtocol.TryParse(allow.AsSpan(16), out var response, out var error);
        Assert.True(parsed, error);
        Assert.Equal(MinifilterMessageType.Response, response!.Type);
        Assert.Equal(0, response.Flags);

        var block = MinifilterClient.BuildReplyBuffer(7, new MinifilterDecision(false, "blocked ext"));
        Assert.Equal(MinifilterClient.StatusAccessDenied, BinaryPrimitives.ReadInt64LittleEndian(block.AsSpan(0, 8)));
        Assert.True(MinifilterProtocol.TryParse(block.AsSpan(16), out var blockMessage, out _));
        Assert.Equal(MinifilterProtocol.FlagBlock, blockMessage!.Flags);
        // قالب سیم دلیل تصمیم را حمل نمی‌کند: SerializeDecisionResponse با reason پیش‌فرض
        // ("" ) ساخته می‌شود، پس مسیر پیام پاسخ خالی است.
        Assert.Equal(string.Empty, blockMessage.Path);
        var withReason = MinifilterProtocol.SerializeDecisionResponse(new MinifilterDecision(false, "x"), "blocked ext");
        Assert.True(MinifilterProtocol.TryParse(withReason, out var reasonMessage, out _));
        Assert.Equal("blocked ext", reasonMessage!.Path);
    }

    [Fact]
    public void Serialize_ManyMessages_IsFast()
    {
        var message = new MinifilterMessage(MinifilterMessageType.FilePreWrite, 4242, 0,
            @"C:\Users\nilo\AppData\Local\Temp\manticore\payload.bin");
        var sw = Stopwatch.StartNew();
        var totalBytes = 0;
        for (var i = 0; i < 50000; i++)
        {
            var bytes = MinifilterProtocol.Serialize(message);
            totalBytes += bytes.Length;
            if (!MinifilterProtocol.TryParse(bytes, out _, out _)) throw new Xunit.Sdk.XunitException("parse failed");
        }
        sw.Stop();
        _output.WriteLine($"50000 serialize+parse: {sw.ElapsedMilliseconds} ms ({totalBytes} bytes)");
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void AuthenticatedDecisionResponse_SetsAuthenticatedFlag()
    {
        // درایور فقط پاسخی را برای «مسدودکردن» قبول می‌کند که بیت AUTHENTICATED را
        // داشته باشد؛ کلاینت جعلی با پاسخ دست‌ساز نمی‌تواند فایل‌ها را قفل کند.
        var allow = MinifilterProtocol.SerializeAuthenticatedDecisionResponse(MinifilterDecision.AllowAll);
        Assert.True(MinifilterProtocol.TryParse(allow, out var allowMsg, out var allowError), allowError);
        Assert.Equal(0, allowMsg!.Flags & MinifilterProtocol.FlagBlock);
        Assert.NotEqual(0, allowMsg.Flags & MinifilterProtocol.FlagAuthenticated);

        var block = MinifilterProtocol.SerializeAuthenticatedDecisionResponse(new MinifilterDecision(false, "blocked"));
        Assert.True(MinifilterProtocol.TryParse(block, out var blockMsg, out _));
        Assert.NotEqual(0, blockMsg!.Flags & MinifilterProtocol.FlagBlock);
        Assert.NotEqual(0, blockMsg.Flags & MinifilterProtocol.FlagAuthenticated);

        // پاسخ قدیمی (بدون بیت احراز هویت) دیگر برای مسدودکردن قبول نیست.
        var legacy = MinifilterProtocol.SerializeDecisionResponse(new MinifilterDecision(false, "blocked"));
        Assert.True(MinifilterProtocol.TryParse(legacy, out var legacyMsg, out _));
        Assert.NotEqual(0, legacyMsg!.Flags & MinifilterProtocol.FlagBlock);
        Assert.Equal(0, legacyMsg.Flags & MinifilterProtocol.FlagAuthenticated);
    }

    [Fact]
    public void BuildReplyBuffer_Authenticated_MarksTheResponse()
    {
        var buffer = MinifilterClient.BuildReplyBuffer(42, new MinifilterDecision(false, "blocked"), authenticated: true);
        Assert.Equal(MinifilterClient.StatusAccessDenied, BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(0, 8)));
        Assert.True(MinifilterProtocol.TryParse(buffer.AsSpan(16), out var message, out var error), error);
        Assert.NotEqual(0, message!.Flags & MinifilterProtocol.FlagBlock);
        Assert.NotEqual(0, message.Flags & MinifilterProtocol.FlagAuthenticated);

        var plain = MinifilterClient.BuildReplyBuffer(42, new MinifilterDecision(false, "blocked"));
        Assert.True(MinifilterProtocol.TryParse(plain.AsSpan(16), out var plainMessage, out _));
        Assert.Equal(0, plainMessage!.Flags & MinifilterProtocol.FlagAuthenticated);
    }

    [Fact]
    public void LoadConnectCookie_CreatesAStable32ByteCookie()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-cookie-" + Guid.NewGuid().ToString("N"));
        try
        {
            var first = MinifilterClient.LoadConnectCookie(dir);
            Assert.NotNull(first);
            Assert.Equal(MinifilterProtocol.ConnectCookieBytes, first!.Length);
            var path = Path.Combine(dir, MinifilterProtocol.ConnectCookieFileName);
            Assert.True(File.Exists(path));
            // بار دوم همان کوکی خوانده می‌شود (نه کوکی تازه).
            var second = MinifilterClient.LoadConnectCookie(dir);
            Assert.Equal(first, second);
            Assert.Equal(first, File.ReadAllBytes(path));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public void Client_OffWindows_FailsSoftAndDisposeIsIdempotent()
    {
        using var client = new MinifilterClient();
        Assert.False(client.IsConnected);
        if (!OperatingSystem.IsWindows())
        {
            Assert.False(client.TryConnect(out var error));
            Assert.Contains("Windows", error);
        }
        Assert.False(client.TryPing(out var pingError));
        Assert.Contains("Not connected", pingError);
        Assert.False(client.TryReadMessage(out var message, out _, out var readError));
        Assert.Null(message);
        Assert.Contains("Not connected", readError);
        Assert.False(client.TryReply(1, MinifilterDecision.AllowAll, out var replyError));
        Assert.Contains("Not connected", replyError);
        client.Dispose();
        client.Dispose();
        Assert.False(client.TryConnect(out var disposedError));
        Assert.Contains("disposed", disposedError);
    }
}
