using System.Runtime.CompilerServices;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Signatures;
using Xunit;

namespace Manticore.Tests;

public class RootkitSignatureTests
{
    private static string DatabasePath([CallerFilePath] string origin = "") =>
        DataFile("signatures.json");

    /// <summary>
    /// پوشهٔ data مخزن. در ویندوز مسیر فایل منبع به‌صورت مطلق در CallerFilePath
    /// جاسازی می‌شود؛ در CI لینوکسی مسیر runner متفاوت است، پس اول از ریشهٔ
    /// خروجی تست‌ها (که data کنارش کپی می‌شود) و بعد از CallerFilePath استفاده می‌کنیم.
    /// </summary>
    private static string DataFile(string name, [CallerFilePath] string origin = "")
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "data", name),
            Path.GetFullPath(Path.Combine(Path.GetDirectoryName(origin)!, "..", "..", "data", name)),
            Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "data", name)),
        };
        foreach (var candidate in candidates)
            if (File.Exists(candidate)) return candidate;
        return candidates[1];
    }

    [Fact]
    public void Database_LoadsRootkitHashesAndRules_WithoutWarnings()
    {
        var db = SignatureDatabase.LoadFromFile(DatabasePath());
        Assert.True(db.Entries.Count >= 380, $"expected >= 380 entries, got {db.Entries.Count}");
        Assert.Contains(db.Entries, e => e.Name.StartsWith("Rootkit.BlackLotus.Sample."));
        Assert.Contains(db.Entries, e => e.Name.StartsWith("Rootkit.LoJax.Sednit.Sample."));
        Assert.DoesNotContain(db.LoadWarnings, w => w.Contains("invalid", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Engine_DetectsRootkitHashSignature()
    {
        var db = SignatureDatabase.LoadFromFile(DatabasePath());
        var temp = new SignatureEntry
        {
            Name = "Test.Rootkit.Hash",
            Sha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x01, 0x02, 0x03, 0x04 })).ToLowerInvariant(),
            Severity = "Critical",
            Confidence = 95,
            Family = "Rootkit-Test",
            Description = "temporary rootkit hash for engine routing test"
        };
        db.Entries.Add(temp);
        db.RebuildIndex();
        var engine = new ManticoreEngine(db);
        var path = Path.Combine(Path.GetTempPath(), "manticore-rootkit-" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            File.WriteAllBytes(path, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x01, 0x02, 0x03, 0x04 });
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal("Test.Rootkit.Hash", result.Threat!.ThreatName);
        }
        finally { if (File.Exists(path)) File.Delete(path); }
    }

    [Fact]
    public void RootkitYaraRules_LoadAndMatchHostileDriverText()
    {
        var db = SignatureDatabase.LoadFromFile(DatabasePath());
        var engine = new ManticoreEngine(db);
        var path = Path.Combine(Path.GetTempPath(), "manticore-rootkit-" + Guid.NewGuid().ToString("N") + ".sys.txt");
        try
        {
            File.WriteAllText(path,
                "ImagePath=System32\\drivers\\mal.sys\r\n" +
                "SYSTEM\\CurrentControlSet\\Services\\mal Start=0\r\n");
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat, "rootkit driver persistence rule should match");
            Assert.StartsWith("Rootkit.", result.Threat!.ThreatName);
        }
        finally { if (File.Exists(path)) File.Delete(path); }
    }

    [Fact]
    public void SspiRootkitRule_DoesNotFlagBenignMsv1DllReference()
    {
        var db = SignatureDatabase.LoadFromFile(DatabasePath());
        var engine = new ManticoreEngine(db);
        var path = Path.Combine(Path.GetTempPath(), "manticore-sspi-" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(path, "This log mentions msv1_0.dll during a normal Windows logon.");
            var result = engine.ScanFile(path);
            Assert.False(result.IsThreat, result.Threat?.ThreatName);
        }
        finally { if (File.Exists(path)) File.Delete(path); }
    }

    [Fact]
    public void SspiRootkitRule_MatchesCombinedCredentialHookStrings()
    {
        var db = SignatureDatabase.LoadFromFile(DatabasePath());
        var engine = new ManticoreEngine(db);
        var path = Path.Combine(Path.GetTempPath(), "manticore-sspi-" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(path, "LsaApLogonUserEx2 SpAcceptCredentials msv1_0.dll");
            var result = engine.ScanFile(path);
            Assert.True(result.IsThreat);
            Assert.Equal("Rootkit.SSPI.CredentialHook", result.Threat!.ThreatName);
        }
        finally { if (File.Exists(path)) File.Delete(path); }
    }

    [Fact]
    public void ShippedManifest_MatchesDatabaseAndVerifiesSignature()
    {
        var dataDir = Path.GetDirectoryName(DatabasePath())!;
        var manifest = System.Text.Json.JsonSerializer.Deserialize<Manticore.Update.SignatureManifest>(
            File.ReadAllText(DataFile("manifest.json")))!;
        var dbBytes = File.ReadAllBytes(DatabasePath());
        var db = SignatureDatabase.LoadFromFile(DatabasePath());
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(dbBytes)).ToLowerInvariant();

        Assert.Equal(db.Version, manifest.Version);
        Assert.Equal(db.Entries.Count, manifest.EntryCount);
        Assert.Equal(hash, manifest.DatabaseSha256);

        var publicKey = Convert.FromBase64String(
            File.ReadAllText(Path.Combine(dataDir, "keys", manifest.SigningKeyId + ".pub")).Trim());
        using var ecdsa = System.Security.Cryptography.ECDsa.Create();
        ecdsa.ImportSubjectPublicKeyInfo(publicKey, out _);
        var payload = Manticore.Update.SignatureUpdateService.CanonicalPayload(manifest);
        var signature = Convert.FromBase64String(manifest.SignatureBase64);
        var valid = ecdsa.VerifyData(payload, signature, System.Security.Cryptography.HashAlgorithmName.SHA256)
            || ecdsa.VerifyData(payload, signature, System.Security.Cryptography.HashAlgorithmName.SHA256,
                System.Security.Cryptography.DSASignatureFormat.Rfc3279DerSequence);
        Assert.True(valid, "shipped manifest signature must verify against its published key");
    }
}
