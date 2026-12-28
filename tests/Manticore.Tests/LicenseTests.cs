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

    // --- سیاست سطح: seats و فاصلهٔ به‌روزرسانی (مورد B6/B7) ----------------

    [Fact]
    public void SeatCount_OutsideTierRange_IsRejected()
    {
        var (pem, pub) = NewKey();
        var payload = Sample(tier: "community");
        payload.Seats = 5; // سقف Community یک است
        var file = LicenseService.Issue(payload, pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub);
        Assert.False(status.Valid);
        Assert.Contains("seats", status.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SeatCount_ZeroOrNegative_IsRejected()
    {
        var (pem, pub) = NewKey();
        var payload = Sample(tier: "enterprise");
        payload.Seats = 0;
        var file = LicenseService.Issue(payload, pem);
        Assert.False(LicenseService.Verify(file, DateTime.UtcNow, pub).Valid);
    }

    [Fact]
    public void EffectiveSeats_ClampsToTierMaximum()
    {
        var (pem, pub) = NewKey();
        var payload = Sample(tier: "pro");
        payload.Seats = 2;
        var file = LicenseService.Issue(payload, pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub);
        Assert.True(status.Valid, status.Message);
        Assert.Equal(2, LicenseService.EffectiveSeats(status));
        Assert.True(LicenseService.IsSeatCountValid(status));
    }

    [Fact]
    public void UpdateInterval_HonoursPriorityUpdatesFeature()
    {
        var (pem, pub) = NewKey();
        // Community: فاصلهٔ استاندارد ۶ ساعت.
        Assert.Equal(LicenseService.StandardUpdateIntervalHours,
            LicenseService.UpdateIntervalHours(LicenseService.Verify(LicenseService.Issue(Sample("community"), pem), DateTime.UtcNow, pub)));
        // Pro با قابلیت priority-updates: ۱ ساعت.
        var payload = Sample("pro");
        payload.Features = new List<string> { "priority-updates" };
        var pro = LicenseService.Verify(LicenseService.Issue(payload, pem), DateTime.UtcNow, pub);
        Assert.True(pro.Valid, pro.Message);
        Assert.Equal(LicenseService.PriorityUpdateIntervalHours, LicenseService.UpdateIntervalHours(pro));
        // بدون مجوز: هرگز سریع‌تر از پیش‌فرض نیست.
        Assert.Equal(LicenseService.StandardUpdateIntervalHours, LicenseService.UpdateIntervalHours(null));
    }

    [Fact]
    public void HasFeature_RequiresValidLicense()
    {
        Assert.False(LicenseService.HasFeature(null, LicenseService.FeatureNames.TlsInspection));
        var invalid = LicenseStatus.Invalid("none");
        Assert.False(LicenseService.HasFeature(invalid, LicenseService.FeatureNames.TlsInspection));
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

/// <summary>گره‌زدن مجوز به دستگاه/کاربر (مورد ۱۵).</summary>
public class LicenseDeviceBindingTests
{
    // --- Deserialize (مسیر «وارد کردن مجوز» در UI) -------------------------

    [Fact]
    public void Deserialize_RoundTripsAnIssuedLicense()
    {
        var (pem, _) = NewKey();
        var file = LicenseService.Issue(Sample(), pem);
        var text = LicenseService.Serialize(file);
        var back = LicenseService.Deserialize(text);
        Assert.NotNull(back);
        Assert.Equal(file.Payload, back!.Payload);
        Assert.Equal(file.Signature, back.Signature);
        Assert.Equal(file.KeyId, back.KeyId);
    }

    [Fact]
    public void Deserialize_RejectsGarbageAndIncompleteFiles()
    {
        Assert.Null(LicenseService.Deserialize("not json at all"));
        Assert.Null(LicenseService.Deserialize("{}"));
        Assert.Null(LicenseService.Deserialize("{\"payload\":\"abc\"}"));
        Assert.Null(LicenseService.Deserialize("{\"signature\":\"abc\"}"));
    }

    private static (string Pem, string Pub) NewKey() => LicenseService.GenerateKeyPair();

    private static LicensePayload Sample(string? device = null) => new()
    {
        LicenseId = "MAN-BIND-1",
        Holder = "Bound Holder",
        Email = "bound@example.com",
        Tier = "pro",
        Seats = 1,
        IssuedAt = DateTime.UtcNow,
        Features = new List<string> { "cloud" },
        DeviceFingerprint = device,
    };

    [Fact]
    public void DeviceFingerprint_IsStableAndHashed()
    {
        var a = DeviceIdentity.ForTests("mcd1-abc", "alice");
        var b = DeviceIdentity.ForTests("mcd1-abc", "alice");
        var c = DeviceIdentity.ForTests("mcd1-abc", "bob");
        Assert.Equal(a.Fingerprint, b.Fingerprint);
        Assert.NotEqual(a.Fingerprint, c.Fingerprint);
        // اثر انگشت خام نام کاربر/شناسه را لو نمی‌دهد.
        Assert.DoesNotContain("alice", a.Fingerprint, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("mcd1-abc", a.Fingerprint, StringComparison.OrdinalIgnoreCase);
        Assert.True(a.Matches(b.Fingerprint));
        Assert.False(a.Matches(c.Fingerprint));
        Assert.False(a.Matches(null));
        Assert.False(a.Matches(""));
    }

    [Fact]
    public void CurrentMachineId_HasVersionedPrefix()
    {
        var id = DeviceIdentity.Current();
        Assert.StartsWith(DeviceIdentity.IdPrefix, id.MachineId);
        Assert.False(string.IsNullOrWhiteSpace(id.Fingerprint));
        Assert.Equal(id.MachineId, DeviceIdentity.Current().MachineId);
    }

    [Fact]
    public void BoundLicense_ValidOnTheBoundDeviceOnly()
    {
        var (pem, pub) = NewKey();
        var bound = DeviceIdentity.ForTests("mcd1-laptop", "alice");
        var file = LicenseService.Issue(Sample(bound.Fingerprint), pem);

        var ok = LicenseService.Verify(file, DateTime.UtcNow, pub, bound);
        Assert.True(ok.Valid, ok.Message);
        Assert.False(ok.DeviceMismatch);
        Assert.True(ok.IsDeviceBound);

        var otherDevice = LicenseService.Verify(file, DateTime.UtcNow, pub,
            DeviceIdentity.ForTests("mcd1-other", "alice"));
        Assert.False(otherDevice.Valid);
        Assert.True(otherDevice.DeviceMismatch);
        Assert.Contains("bound to another device", otherDevice.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(LicenseTier.Community, otherDevice.Tier);

        var otherUser = LicenseService.Verify(file, DateTime.UtcNow, pub,
            DeviceIdentity.ForTests("mcd1-laptop", "bob"));
        Assert.False(otherUser.Valid);
        Assert.True(otherUser.DeviceMismatch);
    }

    [Fact]
    public void PortableLicense_HasNoBinding_AndWorksAnywhere()
    {
        var (pem, pub) = NewKey();
        var file = LicenseService.Issue(Sample(), pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub,
            DeviceIdentity.ForTests("mcd1-whatever", "anyone"));
        Assert.True(status.Valid, status.Message);
        Assert.False(status.IsDeviceBound);
    }

    [Fact]
    public void TamperedFingerprint_IsRejectedByTheSignature()
    {
        var (pem, pub) = NewKey();
        var bound = DeviceIdentity.ForTests("mcd1-laptop", "alice");
        var file = LicenseService.Issue(Sample(bound.Fingerprint), pem);
        var json = Encoding.UTF8.GetString(Convert.FromBase64String(file.Payload))
            .Replace(bound.Fingerprint, "ffffffffffffffffffffffffffffffff");
        file.Payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub, bound);
        Assert.False(status.Valid);
        Assert.Contains("signature", status.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ExpiryIsReportedBeforeTheDeviceMismatch()
    {
        var (pem, pub) = NewKey();
        var payload = Sample("ffffffffffffffffffffffffffffffff");
        payload.ExpiresAt = DateTime.UtcNow.AddDays(-1);
        var file = LicenseService.Issue(payload, pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub,
            DeviceIdentity.ForTests("mcd1-laptop", "alice"));
        Assert.False(status.Valid);
        Assert.Contains("expired", status.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(status.DeviceMismatch);
    }
}
