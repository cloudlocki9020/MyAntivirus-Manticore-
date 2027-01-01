using System.IO;
using System.Text.Json;
using Manticore.Core.Policy;
using Manticore.Core.Settings;
using Xunit;

namespace Manticore.App.Tests;

/// <summary>
/// گیت سیاست مرکزی (PR-10): برنامهٔ دسکتاپ باید <c>central-policy.json</c> را از
/// پوشهٔ داده بخواند و روی تنظیمات اعمال کند. پیش‌تر فقط CLI آن را می‌دید و
/// مشتری Enterprise سیاستش در UI اعمال نمی‌شد.
/// </summary>
public class CentralPolicyGateTests
{
    private static string NewDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "manticore-policy-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public void NoPolicyFile_LeavesSettingsUntouched_AndReturnsFalse()
    {
        var dir = NewDir();
        try
        {
            var settings = new ManticoreSettings { ProtectionMode = "balanced" };
            var applied = CentralPolicy.ApplyFromDataDir(dir, settings, out var policy);
            Assert.False(applied);
            Assert.False(policy.IsLoaded);
            Assert.Equal("balanced", settings.ProtectionMode);
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void PolicyFile_IsApplied_ToSettings()
    {
        var dir = NewDir();
        try
        {
            var json = JsonSerializer.Serialize(new
            {
                v = 1,
                name = "Acme Baseline",
                organization = "Acme Corp",
                protection_mode = "maximum",
                tls_inspection_enabled = false,
                exclusions = new[] { @"C:\CorpApps" },
            });
            File.WriteAllText(CentralPolicy.PolicyPathFor(dir), json);

            var settings = new ManticoreSettings { ProtectionMode = "balanced", TlsInspectionEnabled = true };
            var applied = CentralPolicy.ApplyFromDataDir(dir, settings, out var policy);

            Assert.True(applied);
            Assert.True(policy.IsLoaded);
            Assert.Equal("Acme Baseline", policy.Name);
            Assert.Equal("Acme Corp", policy.Organization);
            Assert.Equal("maximum", settings.ProtectionMode);
            Assert.False(settings.TlsInspectionEnabled);
            Assert.Contains(@"C:\CorpApps", settings.Exclusions);
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void InvalidPolicyJson_IsIgnored_NotThrown()
    {
        var dir = NewDir();
        try
        {
            File.WriteAllText(CentralPolicy.PolicyPathFor(dir), "{ not json");
            var settings = new ManticoreSettings { ProtectionMode = "balanced" };
            var applied = CentralPolicy.ApplyFromDataDir(dir, settings, out var policy);
            Assert.False(applied);
            Assert.False(policy.IsLoaded);
            Assert.Equal("balanced", settings.ProtectionMode);
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void PolicyFilePath_IsInsideTheDataDirectory()
    {
        var dir = NewDir();
        try
        {
            Assert.Equal(Path.Combine(dir, CentralPolicy.FileName), CentralPolicy.PolicyPathFor(dir));
            Assert.Equal("central-policy.json", CentralPolicy.FileName);
            Assert.Null(CentralPolicy.ResolvePolicyFile(dir));
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }
}
