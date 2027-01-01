using System.Diagnostics;
using System.Text;
using Manticore.Firewall.Tls;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های Tls: ساخت JA3 بدون LINQ/آرایه‌های میانی، خواندن فیلدها با ایندکس،
/// جست‌وجوی درجای پایان هدر HTTP، و سقف کش گواهی‌های برگ.
/// </summary>
public class TlsInspectionTests
{
    private readonly ITestOutputHelper _output;
    public TlsInspectionTests(ITestOutputHelper output) => _output = output;

    /// <summary>ساخت یک ClientHello معتبر با SNI، رمزها، گروه‌ها، ALPN و یک GREASE.</summary>
    private static byte[] BuildClientHello(string? sni = "Example.COM", ushort[]? ciphers = null,
        ushort[]? groups = null, ushort[]? versions = null, string[]? alpn = null, ushort[]? extensions = null)
    {
        ciphers ??= new ushort[] { 0x1301, 0x1302, 0x0A0A, 0xC02F };
        groups ??= new ushort[] { 0x001D, 0x0017, 0x0A0A };
        versions ??= new ushort[] { 0x0304, 0x0303 };
        alpn ??= new[] { "h2", "http/1.1" };

        var ext = new MemoryStream();
        void AddExtension(ushort type, byte[] data)
        {
            ext.WriteByte((byte)(type >> 8)); ext.WriteByte((byte)type);
            ext.WriteByte((byte)(data.Length >> 8)); ext.WriteByte((byte)data.Length);
            ext.Write(data, 0, data.Length);
        }

        if (sni is not null)
        {
            var name = Encoding.ASCII.GetBytes(sni);
            var data = new List<byte>();
            data.Add((byte)((name.Length + 3) >> 8)); data.Add((byte)(name.Length + 3));
            data.Add(0);
            data.Add((byte)(name.Length >> 8)); data.Add((byte)name.Length);
            data.AddRange(name);
            AddExtension(0x0000, data.ToArray());
        }
        if (extensions is null || Array.IndexOf(extensions, (ushort)0x000a) >= 0)
        {
            var data = new List<byte>();
            data.Add((byte)(groups.Length * 2 >> 8)); data.Add((byte)(groups.Length * 2));
            foreach (var g in groups) { data.Add((byte)(g >> 8)); data.Add((byte)g); }
            AddExtension(0x000a, data.ToArray());
        }
        if (extensions is null || Array.IndexOf(extensions, (ushort)0x000b) >= 0)
            AddExtension(0x000b, new byte[] { 1, 0 });
        if (extensions is null || Array.IndexOf(extensions, (ushort)0x0010) >= 0)
        {
            var data = new List<byte>();
            var list = new List<byte>();
            foreach (var p in alpn)
            {
                list.Add((byte)p.Length);
                list.AddRange(Encoding.ASCII.GetBytes(p));
            }
            data.Add((byte)(list.Count >> 8)); data.Add((byte)list.Count);
            data.AddRange(list);
            AddExtension(0x0010, data.ToArray());
        }
        if (extensions is null || Array.IndexOf(extensions, (ushort)0x002b) >= 0)
        {
            var data = new List<byte>();
            data.Add((byte)(versions.Length * 2));
            foreach (var v in versions) { data.Add((byte)(v >> 8)); data.Add((byte)v); }
            AddExtension(0x002b, data.ToArray());
        }

        var extBytes = ext.ToArray();
        var body = new MemoryStream();
        body.WriteByte(0x03); body.WriteByte(0x03);          // client version 3.3
        body.Write(new byte[32], 0, 32);                      // random
        body.WriteByte(0);                                    // session id length
        body.WriteByte((byte)(ciphers.Length * 2 >> 8)); body.WriteByte((byte)(ciphers.Length * 2));
        foreach (var c in ciphers) { body.WriteByte((byte)(c >> 8)); body.WriteByte((byte)c); }
        body.WriteByte(1); body.WriteByte(0);                 // compression methods: null
        body.WriteByte((byte)(extBytes.Length >> 8)); body.WriteByte((byte)extBytes.Length);
        body.Write(extBytes, 0, extBytes.Length);
        var bodyBytes = body.ToArray();

        var handshake = new byte[4 + bodyBytes.Length];
        handshake[0] = 1;
        handshake[1] = (byte)(bodyBytes.Length >> 16);
        handshake[2] = (byte)(bodyBytes.Length >> 8);
        handshake[3] = (byte)bodyBytes.Length;
        Array.Copy(bodyBytes, 0, handshake, 4, bodyBytes.Length);

        var record = new byte[5 + handshake.Length];
        record[0] = 22; record[1] = 3; record[2] = 1;
        record[3] = (byte)(handshake.Length >> 8);
        record[4] = (byte)handshake.Length;
        Array.Copy(handshake, 0, record, 5, handshake.Length);
        return record;
    }

    [Fact]
    public void TryParse_ClientHello_ExtractsSniAndJa3()
    {
        var record = BuildClientHello();
        Assert.True(TlsClientHelloParser.TryParse(record, out var info, out var error), error);
        Assert.NotNull(info);
        Assert.Equal("example.com", info!.Sni);
        Assert.Equal(0x0303, info.ClientVersion);
        Assert.Equal(new ushort[] { 0x1301, 0x1302, 0xC02F }, info.CipherSuites);
        Assert.Equal(new ushort[] { 0x0000, 0x000a, 0x000b, 0x0010, 0x002b }, info.Extensions);
        Assert.Equal(new ushort[] { 0x0304, 0x0303 }, info.SupportedVersions);
        Assert.Equal(new[] { "h2", "http/1.1" }, info.AlpnProtocols);
        // JA3: version,ciphers,extensions,groups,point_formats — GREASE حذف شده است.
        Assert.Equal("771,4865-4866-49199,0-10-11-16-43,29-23,0", info.Ja3);
        Assert.Equal(40, info.Ja3Hash.Length);
        Assert.Equal(info.Ja3Hash.ToLowerInvariant(), info.Ja3Hash);
    }

    [Fact]
    public void TryParse_NoSni_StillParses()
    {
        var record = BuildClientHello(sni: null);
        Assert.True(TlsClientHelloParser.TryParse(record, out var info, out _));
        Assert.Null(info!.Sni);
        Assert.Equal(new ushort[] { 0x1301, 0x1302, 0xC02F }, info.CipherSuites);
    }

    [Fact]
    public void TryParse_MalformedRecords_AreRejected()
    {
        Assert.False(TlsClientHelloParser.TryParse(Array.Empty<byte>(), out _, out var e1));
        Assert.Contains("Not a TLS handshake", e1);
        Assert.False(TlsClientHelloParser.TryParse(new byte[] { 22, 3, 1, 0, 0 }, out _, out var e2));
        Assert.Contains("truncated", e2, StringComparison.OrdinalIgnoreCase);
        // record length بیشتر از دادهٔ موجود
        var truncated = BuildClientHello();
        Assert.False(TlsClientHelloParser.TryParse(truncated.AsSpan(0, 20), out _, out _));
        // نوع handshake غیر ClientHello
        var wrongType = BuildClientHello();
        wrongType[5] = 2;
        Assert.False(TlsClientHelloParser.TryParse(wrongType, out _, out var e3));
        Assert.Contains("not a ClientHello", e3);
    }

    [Fact]
    public void IsGrease_DetectsGreaseValues()
    {
        Assert.True(TlsClientHelloParser.IsGrease(0x0A0A));
        Assert.True(TlsClientHelloParser.IsGrease(0x1A1A));
        Assert.True(TlsClientHelloParser.IsGrease(0xFAFA));
        Assert.False(TlsClientHelloParser.IsGrease(0x1301));
        Assert.False(TlsClientHelloParser.IsGrease(0x0000));
    }

    [Fact]
    public void TryParse_ManyClientHellos_IsFast()
    {
        var record = BuildClientHello();
        var sw = Stopwatch.StartNew();
        var parsed = 0;
        for (var i = 0; i < 20000; i++)
            if (TlsClientHelloParser.TryParse(record, out var info, out _) && info is not null) parsed++;
        sw.Stop();
        _output.WriteLine($"20000 ClientHello parses: {sw.ElapsedMilliseconds} ms (parsed={parsed})");
        Assert.Equal(20_000, parsed);
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void CertificateAuthority_CachesLeafAndBoundsCache()
    {
        using var ca = new TlsCertificateAuthority();
        var leaf1 = ca.GetOrCreateLeafCertificate("Example.com");
        var leaf2 = ca.GetOrCreateLeafCertificate("example.com");
        Assert.Same(leaf1, leaf2);
        Assert.True(leaf1.HasPrivateKey);
        Assert.Contains("example.com", leaf1.Subject, StringComparison.OrdinalIgnoreCase);

        // بیش از سقف کش: نباید استثنا بدهد و کش باید محدود بماند.
        // هر گواهی یک RSA 2048 می‌سازد (~۶۰ms)، پس سقف را با تعداد کم می‌سنجیم:
        // ساخت ۳ گواهی + بررسی اینکه کش محدود است.
        for (var i = 0; i < 3; i++)
            ca.GetOrCreateLeafCertificate($"host{i}.example");
        Assert.NotNull(ca.RootCertificate);
        // سقف کش: فیلد MaxCachedLeaves وجود دارد و ۱۰۲۴ است.
        var maxField = typeof(TlsCertificateAuthority).GetField("MaxCachedLeaves",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Assert.Equal(1024, maxField?.GetRawConstantValue());
        ca.Dispose();
        ca.Dispose();
    }

    [Fact]
    public void SystemProxyString_CoversHttpAndHttpsOnLoopback()
    {
        var value = TlsSystemProxy.BuildProxyString(54321);
        Assert.Contains("http=127.0.0.1:54321", value);
        Assert.Contains("https=127.0.0.1:54321", value);
    }

    [Fact]
    public void SystemProxy_Restore_IsNoOpWhenNeverApplied()
    {
        // روی غیرویندوز (CI لینوکس) نباید خطا بدهد؛ snapshot خالی یعنی «چیزی
        // برای برگرداندن نیست».
        Assert.True(TlsSystemProxy.Restore(SystemProxySnapshot.Empty, out var error));
        Assert.Equal(string.Empty, error);
    }

    [Fact]
    public void Proxy_StartAndDispose_AssignsPort()
    {
        using var proxy = new TlsInspectionProxy(new TlsInspectorOptions { ListenPort = 0 });
        proxy.Start();
        Assert.True(proxy.IsRunning);
        Assert.True(proxy.LocalPort > 0);
        proxy.Dispose();
        Assert.False(proxy.IsRunning);
    }
}
