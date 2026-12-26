using System.Security.Cryptography;
using System.Text;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>مجوز آفلاین: امضای ECDSA، انقضا، سطح‌ها و رد جعل.</summary>
public class LicenseTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-license", Guid.NewGuid().ToString("N"));
    public LicenseTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private static (string Pem, string Pub) NewKey() => LicenseService.GenerateKeyPair();

    private static LicensePayload Sample(string tier = "pro", int? days = null) => new()
    {
        LicenseId = "MAN-TEST-1",
        Holder = "Test Holder",
        Email = "holder@example.com",
        Tier = tier,
        Seats = 2,
        IssuedAt = DateTime.UtcNow,
        ExpiresAt = days is null ? null : DateTime.UtcNow.AddDays(days.Value),
        Features = new List<string> { "cloud", "firewall" },
    };

    [Fact]
    public void IssuedLicense_VerifiesWithItsPublicKey()
    {
        var (pem, pub) = NewKey();
        var file = LicenseService.Issue(Sample(), pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub);
        Assert.True(status.Valid, status.Message);
        Assert.Equal(LicenseTier.Pro, status.Tier);
        Assert.Equal("Test Holder", status.Payload!.Holder);
        Assert.True(status.HasFeature("cloud"));
        Assert.False(status.HasFeature("telemetry"));
    }

    [Fact]
    public void TamperedPayload_IsRejected()
    {
        var (pem, pub) = NewKey();
        var file = LicenseService.Issue(Sample(), pem);
        var json = Encoding.UTF8.GetString(Convert.FromBase64String(file.Payload)).Replace("pro", "enterprise");
        file.Payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub);
        Assert.False(status.Valid);
        Assert.Contains("signature", status.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ExpiredLicense_IsRejected()
    {
        var (pem, pub) = NewKey();
        var file = LicenseService.Issue(Sample(days: -1), pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub);
        Assert.False(status.Valid);
        Assert.Contains("expired", status.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void UnknownKeyId_IsRejected()
    {
        var (pem, pub) = NewKey();
        var file = LicenseService.Issue(Sample(), pem, "some-other-vendor");
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub);
        Assert.False(status.Valid);
        Assert.Contains("unknown license key", status.Message);
    }

    [Fact]
    public void WrongVendorKey_IsRejected()
    {
        var (pem, _) = NewKey();
        var (_, otherPub) = NewKey();
        var file = LicenseService.Issue(Sample(), pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, otherPub);
        Assert.False(status.Valid);
    }

    [Fact]
    public void MissingFile_IsCommunityNotError()
    {
        var status = LicenseService.Load(Path.Combine(_dir, "nope.json"));
        Assert.False(status.Valid);
        Assert.Equal(LicenseTier.Community, status.Tier);
    }

    [Fact]
    public void RoundTripThroughDisk_Verifies()
    {
        var (pem, pub) = NewKey();
        var file = LicenseService.Issue(Sample(), pem);
        var path = Path.Combine(_dir, "license.json");
        File.WriteAllText(path, LicenseService.Serialize(file));
        // بدون کلید pin‌شده، بارگذاری با کلید فروشنده انجام می‌شود؛ اینجا فقط
        // سریال‌سازی/خواندن را می‌سنجیم.
        var read = System.Text.Json.JsonSerializer.Deserialize<LicenseFile>(File.ReadAllText(path),
            new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        Assert.True(LicenseService.Verify(read, DateTime.UtcNow, pub).Valid);
    }

    [Fact]
    public void VendorKey_IsPinnedAndMatchesKeyId()
    {
        Assert.False(string.IsNullOrWhiteSpace(LicenseService.VendorPublicKeyBase64));
        Assert.False(string.IsNullOrWhiteSpace(LicenseService.VendorKeyId));
        // کلید pin‌شده باید یک SPKI معتبر P-256 باشد.
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(LicenseService.VendorPublicKeyBase64), out _);
        Assert.Equal(256, ecdsa.KeySize);
    }
}
