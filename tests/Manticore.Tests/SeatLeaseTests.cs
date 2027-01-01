using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// نشست‌های هم‌زمان مجوز (multi-seat): رزرو امضاشده، سقف، heartbeat کهنه و
/// رد رکورد جعلی. هیچ شبکه‌ای لازم نیست.
/// </summary>
public class SeatLeaseTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-seats", Guid.NewGuid().ToString("N"));
    public SeatLeaseTests() => Directory.CreateDirectory(_dir);
    public void Dispose()
    {
        SeatLeaseService.VendorKeyForTests = null;
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static (LicenseStatus Status, string Pem) MultiSeatLicense(int seats = 3)
    {
        var (pem, pub) = LicenseService.GenerateKeyPair();
        var payload = new LicensePayload
        {
            LicenseId = "MAN-SEAT-1",
            Holder = "Seat Holder",
            Tier = "pro",
            Seats = seats,
            IssuedAt = DateTime.UtcNow,
            Features = new List<string> { "multi-seat" },
        };
        var file = LicenseService.Issue(payload, pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub);
        Assert.True(status.Valid, status.Message);
        // نشست‌ها در تست با همان کلید عمومی بررسی می‌شوند (در محصول کلید pin‌شده).
        SeatLeaseService.VendorKeyForTests = pub;
        return (status, pem);
    }

    [Fact]
    public void FirstDevice_TakesOneSeat_AndGetsItsLeaseFile()
    {
        var (status, pem) = MultiSeatLicense(seats: 3);
        var device = DeviceIdentity.ForTests("mcd1-aaa", "alice");
        var r = SeatLeaseService.Reserve(status, _dir, device, DateTime.UtcNow, pem);
        Assert.True(r.Allowed, r.Message);
        Assert.Equal(1, r.Used);
        Assert.Equal(3, r.Seats);
        Assert.False(r.AlreadyHeld);
        Assert.True(File.Exists(SeatLeaseService.LeasePathFor(_dir, device.MachineId, device.Fingerprint)));
    }

    [Fact]
    public void SameDevice_Reopening_DoesNotTakeASecondSeat()
    {
        var (status, pem) = MultiSeatLicense(seats: 3);
        var device = DeviceIdentity.ForTests("mcd1-aaa", "alice");
        var first = SeatLeaseService.Reserve(status, _dir, device, DateTime.UtcNow, pem);
        var second = SeatLeaseService.Reserve(status, _dir, device, DateTime.UtcNow, pem);
        Assert.True(second.Allowed, second.Message);
        Assert.True(second.AlreadyHeld);
        Assert.Equal(1, second.Used);
    }

    [Fact]
    public void SeatsAreCapped_AndTheNextDeviceIsDenied()
    {
        var (status, pem) = MultiSeatLicense(seats: 2);
        var a = DeviceIdentity.ForTests("mcd1-aaa", "alice");
        var b = DeviceIdentity.ForTests("mcd1-bbb", "bob");
        var c = DeviceIdentity.ForTests("mcd1-ccc", "carol");
        Assert.True(SeatLeaseService.Reserve(status, _dir, a, DateTime.UtcNow, pem).Allowed);
        Assert.True(SeatLeaseService.Reserve(status, _dir, b, DateTime.UtcNow, pem).Allowed);
        var denied = SeatLeaseService.Reserve(status, _dir, c, DateTime.UtcNow, pem);
        Assert.False(denied.Allowed);
        Assert.Contains("seat limit", denied.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, denied.Seats);
    }

    [Fact]
    public void LicenseWithoutMultiSeat_IsLimitedToOneSeat()
    {
        var (pem, pub) = LicenseService.GenerateKeyPair();
        var payload = new LicensePayload
        {
            LicenseId = "MAN-ONE-1",
            Holder = "One Seat",
            Tier = "pro",
            Seats = 5,
            IssuedAt = DateTime.UtcNow,
            Features = new List<string> { "core-protection", "signature-updates" },
        };
        var file = LicenseService.Issue(payload, pem);
        var status = LicenseService.Verify(file, DateTime.UtcNow, pub);
        Assert.True(status.Valid, status.Message);
        SeatLeaseService.VendorKeyForTests = pub;

        var a = DeviceIdentity.ForTests("mcd1-aaa", "alice");
        var b = DeviceIdentity.ForTests("mcd1-bbb", "bob");
        var first = SeatLeaseService.Reserve(status, _dir, a, DateTime.UtcNow, pem);
        Assert.True(first.Allowed, first.Message);
        var denied = SeatLeaseService.Reserve(status, _dir, b, DateTime.UtcNow, pem);
        Assert.False(denied.Allowed, denied.Message);
        Assert.Equal(1, denied.Seats);
    }

    [Fact]
    public void StaleLease_WithoutHeartbeat_FreesTheSeat()
    {
        var (status, pem) = MultiSeatLicense(seats: 1);
        var a = DeviceIdentity.ForTests("mcd1-aaa", "alice");
        var b = DeviceIdentity.ForTests("mcd1-bbb", "bob");
        var t0 = DateTime.UtcNow;
        Assert.True(SeatLeaseService.Reserve(status, _dir, a, t0, pem).Allowed);
        // هنوز تازه است → نشست دوم رد می‌شود
        Assert.False(SeatLeaseService.Reserve(status, _dir, b, t0.AddHours(1), pem).Allowed);
        // پس از ۶ ساعت بی‌خبری، نشست کهنه آزاد می‌شود
        var later = t0 + SeatLeaseService.LeaseLifetime + TimeSpan.FromMinutes(1);
        Assert.True(SeatLeaseService.Reserve(status, _dir, b, later, pem).Allowed);
    }

    [Fact]
    public void LeaseFile_IsSigned_AndTamperingIsIgnored()
    {
        var (status, pem) = MultiSeatLicense(seats: 1);
        var a = DeviceIdentity.ForTests("mcd1-aaa", "alice");
        SeatLeaseService.Reserve(status, _dir, a, DateTime.UtcNow, pem);
        var path = SeatLeaseService.LeasePathFor(_dir, a.MachineId, a.Fingerprint);
        var raw = File.ReadAllText(path);
        // دست‌کاری معنادار: طول payload را تغییر می‌دهیم (جایگزینی نام داخل Base64
        // بی‌اثر است چون نام داخل payload کدگذاری‌شده است).
        var doc = System.Text.Json.JsonDocument.Parse(raw);
        var payload = doc.RootElement.GetProperty("payload").GetString()!;
        var tampered = raw.Replace(payload, payload[..^4] + "AAAA");
        Assert.NotEqual(raw, tampered);
        File.WriteAllText(path, tampered);

        var live = SeatLeaseService.LiveLeases(_dir, "MAN-SEAT-1", DateTime.UtcNow, out var bad);
        Assert.Empty(live);
        Assert.Equal(1, bad);
        // فایل دست‌کاری‌شده در «list» هم شمرده نمی‌شود
        Assert.Empty(SeatLeaseService.LiveLeases(_dir, "MAN-SEAT-1", DateTime.UtcNow.AddMinutes(1), out _));
    }

    [Fact]
    public void Release_FreesTheSeatForAnotherDevice()
    {
        var (status, pem) = MultiSeatLicense(seats: 1);
        var a = DeviceIdentity.ForTests("mcd1-aaa", "alice");
        var b = DeviceIdentity.ForTests("mcd1-bbb", "bob");
        Assert.True(SeatLeaseService.Reserve(status, _dir, a, DateTime.UtcNow, pem).Allowed);
        Assert.True(SeatLeaseService.Release(status, _dir, a));
        Assert.True(SeatLeaseService.Reserve(status, _dir, b, DateTime.UtcNow, pem).Allowed);
    }

    [Fact]
    public void NoLicense_MeansNoSeat()
    {
        var r = SeatLeaseService.Reserve(LicenseStatus.Invalid("none"), _dir, DeviceIdentity.ForTests("mcd1-aaa", "alice"));
        Assert.False(r.Allowed);
        Assert.Equal(0, r.Seats);
    }

    [Fact]
    public void ReadVerified_RetiredKeyId_GetsReissueMessage_NotSilentNull()
    {
        // نشستی که با کلید بازنشسته امضا شده نباید بی‌صدا null بدهد؛ باید مثل
        // LicenseService.Verify پیام «کلید بازنشسته، با کلید تازه دوباره امضا کنید»
        // بدهد تا مشتری بفهمد فایل خراب نیست، کلید عوض شده است.
        var retired = LicenseService.RetiredVendorKeyIds[0];
        var file = new SeatLeaseFile
        {
            Payload = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("{\"license\":\"MAN-1\"}")),
            Signature = Convert.ToBase64String(new byte[64]),
            KeyId = retired,
        };
        var lease = SeatLeaseService.ReadVerified(file, vendorKeyBase64: null);
        Assert.Null(lease);
        Assert.NotNull(SeatLeaseService.LastReadError);
        Assert.Contains("retired", SeatLeaseService.LastReadError!, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(LicenseService.VendorKeyId, SeatLeaseService.LastReadError!);
    }

    [Fact]
    public void ReadVerified_UnknownKeyId_GetsUnknownMessage()
    {
        var file = new SeatLeaseFile
        {
            Payload = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("{}")),
            Signature = Convert.ToBase64String(new byte[64]),
            KeyId = "manticore-license-does-not-exist",
        };
        Assert.Null(SeatLeaseService.ReadVerified(file, vendorKeyBase64: null));
        Assert.Contains("unknown", SeatLeaseService.LastReadError!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("retired", SeatLeaseService.LastReadError!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ReadVerified_EmptyKeyId_GetsMissingKeyMessage()
    {
        var file = new SeatLeaseFile
        {
            Payload = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("{}")),
            Signature = Convert.ToBase64String(new byte[64]),
            KeyId = "",
        };
        Assert.Null(SeatLeaseService.ReadVerified(file, vendorKeyBase64: null));
        Assert.Contains("key_id", SeatLeaseService.LastReadError!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ReadVerified_BadSignature_ReportsInvalidSignature_AndClearsOnSuccess()
    {
        // مسیر موفق باید LastReadError را پاک کند، وگرنه خطای قبلی به نتیجهٔ بعدی می‌چسبد.
        var (status, pem) = MultiSeatLicense(seats: 3);
        var device = DeviceIdentity.ForTests("mcd1-aaa", "alice");
        var lease = new SeatLease
        {
            LicenseId = "MAN-SEAT-1",
            MachineId = device.MachineId,
            Fingerprint = device.Fingerprint,
            Holder = "Seat Holder",
            ClaimedAt = DateTime.UtcNow,
            LastSeen = DateTime.UtcNow,
        };
        var signed = SeatLeaseService.Sign(lease, pem);
        var ok = SeatLeaseService.ReadVerified(signed, SeatLeaseService.VendorKeyForTests);
        Assert.NotNull(ok);
        Assert.Null(SeatLeaseService.LastReadError);

        // امضای دست‌کاری‌شده
        var tampered = new SeatLeaseFile
        {
            Payload = signed.Payload,
            Signature = Convert.ToBase64String(new byte[64]),
            KeyId = signed.KeyId,
        };
        Assert.Null(SeatLeaseService.ReadVerified(tampered, SeatLeaseService.VendorKeyForTests));
        Assert.Contains("signature", SeatLeaseService.LastReadError!, StringComparison.OrdinalIgnoreCase);
    }
}
