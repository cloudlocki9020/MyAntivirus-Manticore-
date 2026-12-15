using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Manticore.Core.Signatures;

namespace Manticore.Update;

public sealed record UpdateResult(bool Success, string Message, string? NewVersion = null, int NewCount = 0);

public sealed class SignatureManifest
{
    [JsonPropertyName("version")] public string Version { get; set; } = "";
    [JsonPropertyName("published_at")] public DateTime PublishedAt { get; set; }
    [JsonPropertyName("database_sha256")] public string DatabaseSha256 { get; set; } = "";
    [JsonPropertyName("signature")] public string SignatureBase64 { get; set; } = "";
    [JsonPropertyName("signing_key_id")] public string SigningKeyId { get; set; } = "";
}

public sealed class SignatureUpdateService
{
    private readonly HttpClient _http;
    private readonly string _dbPath;
    private readonly string _backupPath;
    private readonly Func<string, string?, byte[]?> _verify;

    public SignatureUpdateService(string dataDir = "data", HttpClient? http = null,
        Func<string, string?, byte[]?>? verifier = null)
    {
        Directory.CreateDirectory(dataDir);
        _dbPath = Path.Combine(dataDir, "signatures.json");
        _backupPath = Path.Combine(dataDir, "signatures.json.bak");
        _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        _verify = verifier ?? DefaultVerifier;
    }

    public string CurrentVersion { get; private set; } = "";
    public DateTime? LastUpdate { get; private set; }

    public async Task<UpdateResult> UpdateAsync(string source, Manticore.Core.ManticoreEngine engine, CancellationToken ct = default)
    {
        try
        {
            var dbBytes = await FetchAsync(Path.Combine(source, "signatures.json"), ct);
            var manifestBytes = await FetchAsync(Path.Combine(source, "manifest.json"), ct);

            var manifest = JsonSerializer.Deserialize<SignatureManifest>(manifestBytes)
                           ?? throw new InvalidDataException("Invalid update manifest");
            if (string.IsNullOrEmpty(manifest.SigningKeyId) || string.IsNullOrEmpty(manifest.SignatureBase64))
                return new UpdateResult(false, "Update manifest is not signed; rejected.");

            var actualHash = Convert.ToHexString(SHA256.HashData(dbBytes)).ToLowerInvariant();
            if (actualHash != manifest.DatabaseSha256.ToLowerInvariant())
                return new UpdateResult(false, $"Signature hash mismatch (manifest {manifest.DatabaseSha256[..12]}…, actual {actualHash[..12]}…).");

            var signedPayload = Encoding.UTF8.GetBytes(manifest.DatabaseSha256);
            if (_verify(manifest.SigningKeyId, null) is not { Length: > 0 } key)
                return new UpdateResult(false, $"Unknown signing key '{manifest.SigningKeyId}'; rejected.");
            if (!VerifySignature(key, signedPayload, manifest.SignatureBase64))
                return new UpdateResult(false, "Manifest signature invalid; update rejected.");

            var db = JsonSerializer.Deserialize<SignatureDatabase>(dbBytes);
            if (db is null || db.Entries.Count == 0)
                return new UpdateResult(false, "Signature pack has no entries; update rejected.");

            if (File.Exists(_dbPath)) File.Copy(_dbPath, _backupPath, overwrite: true);
            var tmp = _dbPath + ".tmp";
            await File.WriteAllBytesAsync(tmp, dbBytes, ct);
            File.Move(tmp, _dbPath, overwrite: true);

            engine.ReplaceDatabase(db);
            LastUpdate = DateTime.UtcNow;
            CurrentVersion = manifest.Version;
            return new UpdateResult(true, $"Updated to v{manifest.Version}", manifest.Version, db.Count);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or InvalidDataException or FormatException)
        {
            if (File.Exists(_backupPath))
            {
                File.Copy(_backupPath, _dbPath, overwrite: true);
                return new UpdateResult(false, $"Update failed: {ex.Message}. Rolled back to previous signatures.");
            }
            return new UpdateResult(false, $"Update failed: {ex.Message}.");
        }
    }

    public UpdateResult Rollback()
    {
        if (!File.Exists(_backupPath)) return new UpdateResult(false, "No backup available to roll back.");
        File.Copy(_backupPath, _dbPath, overwrite: true);
        var db = SignatureDatabase.LoadFromFile(_dbPath);
        return new UpdateResult(true, $"Rolled back to v{db.Version}", db.Version, db.Count);
    }

    private static byte[]? DefaultVerifier(string keyId, string? _) =>
        keyId switch
        {
            "manticore-master-2026q4" => Convert.FromBase64String(
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEL1emrxslrbpjh6w6HDFwtLY3Ed/lGnusNJSApnP70AYcwp8rFy5wpK/vjaj0KgSdZUuyf8yo6tj9kVhi13jHEg=="),
            _ => null
        };

    private static bool VerifySignature(byte[] subjectPublicKeyInfo, byte[] payload, string signatureBase64)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
            var sig = Convert.FromBase64String(signatureBase64);
            return ecdsa.VerifyData(payload, sig, HashAlgorithmName.SHA256)
                || ecdsa.VerifyData(payload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return false;
        }
    }

    private async Task<byte[]> FetchAsync(string source, CancellationToken ct)
    {
        if (source.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            return await _http.GetByteArrayAsync(new Uri(source), ct);
        return await File.ReadAllBytesAsync(source, ct);
    }
}
