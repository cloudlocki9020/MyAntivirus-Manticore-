using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// به‌روزرسانی خودکار باید از چند منبع کار کند: منبع اصلی، آینه‌های پیش‌فرض،
/// آینه‌های کاربر و متغیر محیطی — با حذف تکراری‌ها و حفظ ترتیب.
/// </summary>
public class UpdateSourcesTests
{
    [Fact]
    public void PrimarySource_GetsDefaultFallbacksAfterIt()
    {
        var sources = SignatureUpdateSources.WithFallbacks(SignatureUpdateSources.Primary);
        Assert.Equal(SignatureUpdateSources.Primary.TrimEnd('/'), sources[0]);
        Assert.Contains("https://cdn.jsdelivr.net/gh/cloudlocki9020/MyAntivirus-Manticore-@main/data", sources);
        Assert.True(sources.Count >= 2);
    }

    [Fact]
    public void CustomSource_DoesNotGetDefaultFallbacks()
    {
        var sources = SignatureUpdateSources.WithFallbacks("https://updates.example.org/data");
        Assert.Single(sources);
        Assert.Equal("https://updates.example.org/data", sources[0]);
    }

    [Fact]
    public void ExtraSources_AreTriedAfterTheGivenSourceAndBeforeDefaults()
    {
        var sources = SignatureUpdateSources.WithFallbacks(SignatureUpdateSources.Primary,
            new[] { "https://mirror1.example.org/data", "https://mirror2.example.org/data/" });
        Assert.Equal(SignatureUpdateSources.Primary.TrimEnd('/'), sources[0]);
        Assert.Equal("https://mirror1.example.org/data", sources[1]);
        Assert.Equal("https://mirror2.example.org/data", sources[2]);
    }

    [Fact]
    public void DuplicateAndBlankSources_AreCollapsed()
    {
        var sources = SignatureUpdateSources.WithFallbacks("https://a.example.org/data",
            new[] { "https://a.example.org/data", "", "   ", "https://b.example.org/data" });
        Assert.Equal(2, sources.Count);
        Assert.Equal("https://a.example.org/data", sources[0]);
        Assert.Equal("https://b.example.org/data", sources[1]);
    }

    [Fact]
    public void EnvironmentMirrors_AreIncluded()
    {
        var previous = Environment.GetEnvironmentVariable("MANTICORE_UPDATE_MIRRORS");
        try
        {
            Environment.SetEnvironmentVariable("MANTICORE_UPDATE_MIRRORS", "https://m1.example.org/data, https://m2.example.org/data");
            var sources = SignatureUpdateSources.WithFallbacks("https://a.example.org/data");
            Assert.Contains("https://m1.example.org/data", sources);
            Assert.Contains("https://m2.example.org/data", sources);
        }
        finally { Environment.SetEnvironmentVariable("MANTICORE_UPDATE_MIRRORS", previous); }
    }

    [Fact]
    public void UpdatePolicy_RejectsUnknownHostsAndPlainHttp()
    {
        var policy = new UpdatePolicy();
        Assert.Throws<InvalidDataException>(() => policy.Validate(new Uri("https://evil.example.org/data")));
        Assert.Throws<InvalidDataException>(() => policy.Validate(new Uri("http://github.com/data")));
        Assert.Throws<InvalidDataException>(() => policy.Validate(new Uri("https://127.0.0.1/data")));
        policy.Validate(new Uri("https://raw.githubusercontent.com/cloudlocki9020/MyAntivirus-Manticore-/main/data"));
    }
}
