using System.Security.Cryptography;
using System.Text;
using Manticore.Core.Detection;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// فیدهای تهدید هش‌های md5/sha1 را هم وارد می‌کنند؛ برخورد باید مستقیم با
/// هش فایل انجام شود، نه فقط از طریق جست‌وجوی متنی محتوای فایل.
/// </summary>
public class ThreatIntelHashTests
{
    private static string Hex(string alg, byte[] data)
    {
        var hash = alg switch
        {
            "md5" => MD5.HashData(data),
            "sha1" => SHA1.HashData(data),
            _ => SHA256.HashData(data)
        };
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static ThreatIntelIndex IndexWith(string value, string kind)
    {
        var json = "{\"Network\":[{\"Value\":\"" + value + "\",\"Kind\":\"" + kind +
                   "\",\"Threat\":\"malware\",\"Family\":\"Test\",\"Source\":\"feed\"}]}";
        return ThreatIntelIndex.FromJson(json);
    }

    [Fact]
    public void Md5HashFromFeed_MatchesFileBytes()
    {
        var bytes = Encoding.ASCII.GetBytes("manticore-md5-test-payload");
        var index = IndexWith(Hex("md5", bytes), "md5");
        var hit = index.Match(bytes, Hex("sha256", bytes));
        Assert.NotNull(hit);
        Assert.Equal("feed", hit!.Source);
    }

    [Fact]
    public void Sha1HashFromFeed_MatchesFileBytes()
    {
        var bytes = Encoding.ASCII.GetBytes("manticore-sha1-test-payload");
        var index = IndexWith(Hex("sha1", bytes), "sha1");
        var hit = index.Match(bytes, Hex("sha256", bytes));
        Assert.NotNull(hit);
    }

    [Fact]
    public void Sha256HashFromFeed_StillMatches()
    {
        var bytes = Encoding.ASCII.GetBytes("manticore-sha256-test-payload");
        var index = IndexWith(Hex("sha256", bytes), "sha256");
        Assert.NotNull(index.Match(bytes, Hex("sha256", bytes)));
    }

    [Fact]
    public void UnrelatedFile_DoesNotMatchHashFeed()
    {
        var bytes = Encoding.ASCII.GetBytes("manticore-md5-test-payload");
        var index = IndexWith(Hex("md5", bytes), "md5");
        var other = Encoding.ASCII.GetBytes("something else entirely");
        Assert.Null(index.Match(other, Hex("sha256", other)));
    }
}
