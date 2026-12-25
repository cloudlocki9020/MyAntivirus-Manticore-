using System.Text;
using Manticore.Core;
using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

public class UpxUnpackerTests
{
    private static byte[] Fixture(string name) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    [Theory]
    [InlineData("upx32.exe", "MANTICORETESTPAYLOAD")]
    [InlineData("upx64.exe", "MANTICORETESTPAYLOAD64")]
    public void TryUnpack_RestoresHiddenPayloadFromRealUpxBinary(string file, string marker)
    {
        var packed = Fixture(file);
        Assert.True(UpxUnpacker.LooksPacked(packed));
        var result = UpxUnpacker.TryUnpack(packed);
        Assert.NotNull(result);
        Assert.Equal("NRV2B-LE32", result!.Method);
        Assert.Contains(marker, Encoding.ASCII.GetString(result.Payload));
    }

    [Fact]
    public void TryUnpack_NonPackedPe_ReturnsNull()
    {
        var unpacked = UpxUnpacker.TryUnpack(Fixture("upx32.exe"))!.Payload;
        Assert.False(UpxUnpacker.LooksPacked(unpacked));
        Assert.Null(UpxUnpacker.TryUnpack(unpacked));
    }

    [Theory]
    [InlineData("upx32.exe", "a8c4739b262bb116884dc61cd0514962b7d0dbca8a5935ed4cb63ee78e79af69")]
    [InlineData("upx64.exe", "dd00a7ea175374b220e52a9f3127139bacb04a99b640c86dff8f37e66f647883")]
    public void Engine_DetectsHashOfUnpackedUpxPayload(string file, string unpackedSha256)
    {
        // هش محتوای بازشده فقط وقتی پیدا می‌شود که موتور واقعاً UPX را باز کند
        var dir = Path.Combine(Path.GetTempPath(), "manticore-upx-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, file);
            var packed = Fixture(file);
            File.WriteAllBytes(path, packed);
            Assert.NotEqual(unpackedSha256, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(packed)).ToLowerInvariant());
            var db = new SignatureDatabase { Version = "test" };
            db.Entries.Add(new SignatureEntry
            {
                Name = "Test.UPX.UnpackedHash",
                Sha256 = unpackedSha256,
                Severity = "High",
                Description = "Payload hidden behind UPX compression"
            });
            var engine = new ManticoreEngine(db);
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal("Test.UPX.UnpackedHash", result.Threat!.ThreatName);
            Assert.Contains("UPX", result.Threat.Details);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
