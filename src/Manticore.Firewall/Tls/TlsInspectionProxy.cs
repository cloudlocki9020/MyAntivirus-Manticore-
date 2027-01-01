using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Manticore.Firewall.Packets;
using Manticore.Core.Diagnostics;

namespace Manticore.Firewall.Tls;

public sealed class TlsInspectorOptions
{
    public IReadOnlyCollection<string>? BlockedDomains { get; init; }
    public int ListenPort { get; init; }
    public string? UpstreamHost { get; init; }
    public int? UpstreamPort { get; init; }
    public bool AllowUntrustedUpstreamCertificates { get; init; }
    public bool InspectHttpPayload { get; init; } = true;
    public int UpstreamTimeoutMs { get; init; } = 5000;
    public int HeaderReadTimeoutMs { get; init; } = 1500;
    public int MaxHeaderBytes { get; init; } = 16 * 1024;
}

public sealed record TlsInspectionRecord(
    string? Sni,
    string Ja3,
    string Ja3Hash,
    string? HttpHost,
    string? HttpPath,
    IReadOnlyList<InspectionFinding> Findings);

public sealed record TlsBlockedRecord(string? Sni, string Reason);

/// <summary>
/// Local TLS interception proxy: terminates client TLS with a per-host
/// certificate signed by Manticore's inspection root CA, forwards to the real
/// upstream over TLS, inspects the decrypted HTTP request through
/// <see cref="DeepPacketInspector"/>, and blocks hosts/payloads matching the
/// policy. JA3 fingerprints are captured from every ClientHello.
/// </summary>
public sealed class TlsInspectionProxy : IDisposable
{
    private static readonly byte[] ForbiddenResponse =
        Encoding.ASCII.GetBytes("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    private static readonly byte[] AlertBytes = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
    private static readonly IReadOnlyList<InspectionFinding> NoFindings = Array.Empty<InspectionFinding>();

    /// <summary>تعداد گواهی‌های بالادستی که نامعتبر تشخیص داده شدند (برای هشدار به کاربر).</summary>
    private long _untrustedUpstreamCount;

    private readonly TlsInspectorOptions _options;
    private readonly TlsCertificateAuthority _authority = new();
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;
    private bool _disposed;
    private int _disposedFlag;

    public TlsInspectionProxy(TlsInspectorOptions? options = null)
    {
        _options = options ?? new TlsInspectorOptions();
    }

    public event Action<TlsInspectionRecord>? Inspected;
    public event Action<TlsBlockedRecord>? Blocked;

    public int LocalPort { get; private set; }
    public bool IsRunning => _listener is not null;
    public X509Certificate2 RootCertificate => _authority.RootCertificate;

    /// <summary>
    /// گواهی ریشهٔ محلی را در <c>Cert:\CurrentUser\Root</c> نصب می‌کند تا
    /// مرورگرها/برنامه‌ها اتصال TLS بازرسی‌شده را بدون هشدار بپذیرند. بدون
    /// آن، هر اتصال از پراکسی با خطای گواهی نامعتبر رد می‌شود.
    /// </summary>
    public bool TryTrustRootCertificate(out string error) =>
        TlsRootTrust.TryInstall(RootCertificate, out error);

    public void Start()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(TlsInspectionProxy));
        if (_listener is not null) return;
        _listener = new TcpListener(IPAddress.Loopback, _options.ListenPort);
        _listener.Start();
        LocalPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        _acceptLoop = Task.Run(() => AcceptLoopAsync(token));
    }

    private async Task AcceptLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener!.AcceptTcpClientAsync(token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                break;
            }
            _ = Task.Run(() => HandleClientAsync(client, token), token);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken token)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                var clientStream = client.GetStream();
                var hello = await ReadClientHelloAsync(clientStream, token).ConfigureAwait(false);
                if (hello is null || hello.Length == 0) return;
                if (!TlsClientHelloParser.TryParse(hello, out var helloInfo, out _) || helloInfo is null)
                {
                    return;
                }
                var sni = helloInfo.Sni;
                var blockedByPolicy = DeepPacketInspector.IsDomainBlocked(sni, _options.BlockedDomains);
                if (blockedByPolicy)
                {
                    RaiseBlocked(new TlsBlockedRecord(sni, "Blocked domain (SNI)"));
                    await TrySendAlertAsync(clientStream, token).ConfigureAwait(false);
                    return;
                }
                if (string.IsNullOrWhiteSpace(sni))
                {
                    RaiseBlocked(new TlsBlockedRecord(null, "ClientHello without SNI"));
                    await TrySendAlertAsync(clientStream, token).ConfigureAwait(false);
                    return;
                }

                var upstreamHost = _options.UpstreamHost ?? sni;
                var upstreamPort = _options.UpstreamPort ?? 443;
                using var upstream = new TcpClient();
                using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    connectCts.CancelAfter(_options.UpstreamTimeoutMs);
                    await upstream.ConnectAsync(upstreamHost, upstreamPort, connectCts.Token).ConfigureAwait(false);
                }

                var leaf = _authority.GetOrCreateLeafCertificate(sni);
                using var clientPrefix = new PrefixStream(hello, clientStream);
                using var serverSsl = new SslStream(clientPrefix, leaveInnerStreamOpen: true);
                await serverSsl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = leaf,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }, token).ConfigureAwait(false);

                using var upstreamSsl = new SslStream(upstream.GetStream(), leaveInnerStreamOpen: false, ValidateUpstreamCertificate);
                await upstreamSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = sni,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }, token).ConfigureAwait(false);

                var requestBytes = await ReadInitialRequestAsync(serverSsl, token).ConfigureAwait(false);
                if (requestBytes.Length > 0 && _options.InspectHttpPayload)
                {
                    var inspection = DeepPacketInspector.Inspect(BuildHttpPacket(requestBytes, client), _options.BlockedDomains);
                    var blockedPayload = inspection.HasBlockingFinding
                        || (inspection.HttpHost is not null && DeepPacketInspector.IsDomainBlocked(inspection.HttpHost, _options.BlockedDomains));
                    try
                    {
                        Inspected?.Invoke(new TlsInspectionRecord(sni, helloInfo.Ja3, helloInfo.Ja3Hash,
                            inspection.HttpHost, inspection.HttpPath, inspection.Findings));
                    }
                    catch (Exception ex) { AppLog.Swallow("TlsInspectionProxy", ex); }

                    if (blockedPayload)
                    {
                        RaiseBlocked(new TlsBlockedRecord(sni, "Blocked HTTP payload or host policy"));
                        var response = ForbiddenResponse;
                        await serverSsl.WriteAsync(response, token).ConfigureAwait(false);
                        await serverSsl.FlushAsync(token).ConfigureAwait(false);
                        return;
                    }
                }
                else
                {
                    try
                    {
                        Inspected?.Invoke(new TlsInspectionRecord(sni, helloInfo.Ja3, helloInfo.Ja3Hash, null, null, NoFindings));
                    }
                    catch (Exception ex) { AppLog.Swallow("TlsInspectionProxy", ex); }
                }

                if (requestBytes.Length > 0)
                {
                    await upstreamSsl.WriteAsync(requestBytes, token).ConfigureAwait(false);
                    await upstreamSsl.FlushAsync(token).ConfigureAwait(false);
                }

                var clientToUpstream = RelayAsync(serverSsl, upstreamSsl, token);
                var upstreamToClient = RelayAsync(upstreamSsl, serverSsl, token);
                await Task.WhenAny(clientToUpstream, upstreamToClient).ConfigureAwait(false);
                // بستن جریان‌ها تا حلقهٔ دیگر هم سریع پایان یابد؛ Dispose دوبارهٔ using
                // بی‌اثر است و SslStream آن را تحمل می‌کند.
                try { upstreamSsl.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("TlsInspectionProxy", innerEx); }
                try { serverSsl.Dispose(); } catch (Exception innerEx) { AppLog.Swallow("TlsInspectionProxy", innerEx); }
                try { await Task.WhenAll(clientToUpstream, upstreamToClient).ConfigureAwait(false); }
                catch (Exception innerEx) { AppLog.Swallow("TlsInspectionProxy", innerEx); }
            }
            catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException or OperationCanceledException or ObjectDisposedException or CryptographicException)
            {
                // Connection was aborted or upstream rejected; nothing else to relay.
            }
        }
    }

    private bool ValidateUpstreamCertificate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None) return true;
        if (!_options.AllowUntrustedUpstreamCertificates) return false;
        // پذیرش گواهی نامعتبر بالادست فقط opt-in است، اما هر مورد باید ثبت شود:
        // در حالت MITM، ترافیک رمزگشایی‌شده به سروری می‌رود که هویت‌اش تأیید نشده
        // (حملهٔ MITM روی خودِ ما). شمارنده برای نمایش هشدار به کاربر است.
        var count = Interlocked.Increment(ref _untrustedUpstreamCount);
        if (count == 1 || (count & 0x3F) == 1)
        {
            AppLog.Warn("TlsInspectionProxy.Upstream",
                $"upstream certificate rejected by the OS but accepted (AllowUntrustedUpstreamCertificates): {errors}" +
                (certificate is null ? string.Empty : $" subject={certificate.Subject}"));
        }
        return true;
    }

    private DecodedPacket BuildHttpPacket(byte[] payload, TcpClient client)
    {
        var local = client.Client.LocalEndPoint as IPEndPoint;
        var remote = client.Client.RemoteEndPoint as IPEndPoint;
        // Decrypted TLS HTTP requests are rebuilt as a logical port-80 flow so
        // DeepPacketInspector applies its HTTP Host/path rules.
        return new DecodedPacket
        {
            IpVersion = 4,
            SourceAddress = local?.Address.ToString() ?? "127.0.0.1",
            DestinationAddress = remote?.Address.ToString() ?? "127.0.0.1",
            Protocol = PacketProtocol.Tcp,
            IpProtocolNumber = 6,
            SourcePort = local?.Port == 80 ? 0 : (local?.Port ?? 0),
            DestinationPort = 80,
            Payload = payload
        };
    }

    private async Task<byte[]?> ReadClientHelloAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[5];
        if (!await ReadExactAsync(stream, header, token).ConfigureAwait(false)) return null;
        if (header[0] != 22) return null;
        var recordLength = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3, 2));
        if (recordLength == 0 || recordLength > 18432) return null;
        using var buffer = new MemoryStream();
        buffer.Write(header);
        var data = new byte[recordLength];
        if (!await ReadExactAsync(stream, data, token).ConfigureAwait(false)) return null;
        buffer.Write(data);

        // A ClientHello can span multiple handshake records; read until the
        // handshake message length is satisfied.
        while (true)
        {
            var bytes = buffer.GetBuffer();
            var length = (int)buffer.Length;
            if (length < 9) break;
            var handshakeLength = (bytes[6] << 16) | (bytes[7] << 8) | bytes[8];
            if (length >= 9 + handshakeLength) break;
            if (!await ReadExactAsync(stream, header, token).ConfigureAwait(false)) return null;
            if (header[0] != 22 || header[1] != 3) return null;
            var nextLength = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3, 2));
            if (nextLength == 0 || nextLength > 18432 || buffer.Length + nextLength > 64 * 1024) return null;
            var next = new byte[nextLength];
            if (!await ReadExactAsync(stream, next, token).ConfigureAwait(false)) return null;
            buffer.Write(next);
        }
        return buffer.ToArray();
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken token)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), token).ConfigureAwait(false);
            if (read == 0) return false;
            offset += read;
        }
        return true;
    }

    private async Task<byte[]> ReadInitialRequestAsync(Stream stream, CancellationToken token)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeoutCts.CancelAfter(_options.HeaderReadTimeoutMs);
        try
        {
            // قبلاً در هر تکهٔ ۴ کیلوبایتی کل بافر به رشتهٔ ASCII تبدیل می‌شد و جست‌وجو
            // می‌شد (O(n²) تا ۱۶ کیلوبایت). حالا فقط از سه بایت قبلِ آخرین موقعیت
            // جست‌وجو می‌کنیم.
            var searched = 0;
            while (buffer.Length < _options.MaxHeaderBytes)
            {
                var read = await stream.ReadAsync(chunk, timeoutCts.Token).ConfigureAwait(false);
                if (read <= 0) break;
                buffer.Write(chunk, 0, read);
                var length = (int)buffer.Length;
                // جست‌وجوی درجا در آرایهٔ داخلی بافر، از سه بایت قبل‌تر (مرز «\r\n\r\n»)
                // تا آخر؛ بدون ساخت پنجرهٔ موقت در هر تکه.
                var from = Math.Max(0, searched - 3);
                if (buffer.GetBuffer().AsSpan(from, length - from).IndexOf("\r\n\r\n"u8) >= 0) break;
                searched = length;
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            // Header read timeout: forward what we have.
        }
        return buffer.ToArray();
    }

    private static async Task RelayAsync(Stream source, Stream destination, CancellationToken token)
    {
        var buffer = new byte[16 * 1024];
        try
        {
            while (!token.IsCancellationRequested)
            {
                var read = await source.ReadAsync(buffer, token).ConfigureAwait(false);
                if (read <= 0) break;
                await destination.WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false);
                await destination.FlushAsync(token).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or AuthenticationException)
        {
        }
    }

    private static async Task TrySendAlertAsync(Stream stream, CancellationToken token)
    {
        try
        {
            await stream.WriteAsync(AlertBytes, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException) { }
    }

    private void RaiseBlocked(TlsBlockedRecord record)
    {
        try { Blocked?.Invoke(record); } catch (Exception innerEx) { AppLog.Swallow("TlsInspectionProxy", innerEx); }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        _disposed = true;
        try { _cts?.Cancel(); } catch (ObjectDisposedException) { }
        try { _listener?.Stop(); } catch (Exception innerEx) { AppLog.Swallow("TlsInspectionProxy", innerEx); }
        _listener = null;
        _cts?.Dispose();
        _cts = null;
        try { _acceptLoop?.Wait(TimeSpan.FromSeconds(2)); } catch (Exception innerEx) { AppLog.Swallow("TlsInspectionProxy", innerEx); }
        _acceptLoop = null;
        _authority.Dispose();
        GC.SuppressFinalize(this);
    }

    private sealed class PrefixStream : Stream
    {
        private readonly byte[] _prefix;
        private readonly Stream _inner;
        private int _offset;

        public PrefixStream(byte[] prefix, Stream inner)
        {
            _prefix = prefix;
            _inner = inner;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_offset < _prefix.Length)
            {
                var take = Math.Min(count, _prefix.Length - _offset);
                Array.Copy(_prefix, _offset, buffer, offset, take);
                _offset += take;
                return take;
            }
            return _inner.Read(buffer, offset, count);
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_offset < _prefix.Length)
            {
                var take = Math.Min(buffer.Length, _prefix.Length - _offset);
                _prefix.AsSpan(_offset, take).CopyTo(buffer.Span);
                _offset += take;
                return take;
            }
            return await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            => _inner.WriteAsync(buffer, cancellationToken);
        public override void Flush() => _inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}

/// <summary>
/// In-memory root CA used to mint short-lived leaf certificates for HTTPS
/// inspection. Persist/export the root certificate to install it as trusted
/// on client machines; it never leaves memory unless the caller exports it.
/// </summary>
public sealed class TlsCertificateAuthority : IDisposable
{
    private readonly RSA _rootKey;
    private readonly object _gate = new();
    private readonly Dictionary<string, X509Certificate2> _leafCache = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;
    private int _disposedFlag;

    /// <summary>سقف گواهی‌های برگ در حافظه تا فهرست با دامنه‌های زیاد بی‌کران نشود.</summary>
    private const int MaxCachedLeaves = 1024;

    public TlsCertificateAuthority()
    {
        _rootKey = RSA.Create(2048);
        var request = new CertificateRequest("CN=Manticore TLS Inspection Root CA", _rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        RootCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
    }

    public X509Certificate2 RootCertificate { get; }

    public X509Certificate2 GetOrCreateLeafCertificate(string host)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(TlsCertificateAuthority));
        var normalized = host.Trim().ToLowerInvariant();
        lock (_gate)
        {
            if (_leafCache.TryGetValue(normalized, out var cached)) return cached;
            if (_leafCache.Count >= MaxCachedLeaves)
            {
                // قدیمی‌ترین‌ها را یک‌جا رها می‌کنیم (نیمهٔ کش) تا هرگز بی‌کران رشد نکند.
                var drop = _leafCache.Count / 2;
                var victims = new List<string>(drop);
                foreach (var key in _leafCache.Keys)
                {
                    if (victims.Count >= drop) break;
                    victims.Add(key);
                }
                foreach (var key in victims)
                {
                    _leafCache[key].Dispose();
                    _leafCache.Remove(key);
                }
            }

            using var leafKey = RSA.Create(2048);
            var request = new CertificateRequest($"CN={normalized}", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            var san = new SubjectAlternativeNameBuilder();
            if (IPAddress.TryParse(normalized, out var ip)) san.AddIpAddress(ip);
            else san.AddDnsName(normalized);
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            var serial = new byte[12];
            RandomNumberGenerator.Fill(serial);
            serial[0] &= 0x7F;

            var created = request.Create(RootCertificate, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(30), serial);
            if (!created.HasPrivateKey) created = created.CopyWithPrivateKey(leafKey);
            var pfx = created.Export(X509ContentType.Pkcs12);
            created.Dispose();
            var leaf = new X509Certificate2(pfx, (string?)null, X509KeyStorageFlags.Exportable);
            _leafCache[normalized] = leaf;
            return leaf;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        _disposed = true;
        lock (_gate)
        {
            foreach (var cert in _leafCache.Values) cert.Dispose();
            _leafCache.Clear();
        }
        RootCertificate.Dispose();
        _rootKey.Dispose();
    }
}
