using System.Text.Json;
using System.Text.Json.Serialization;

namespace Manticore.Core.Signatures;

/// <summary>یک امضای شناخته‌شده در پایگاه امضا.</summary>
public sealed class SignatureEntry
{
    public required string Name { get; set; }
    public string? Sha256 { get; set; }
    public string? Md5 { get; set; }
    [JsonPropertyName("pattern")] public string? Pattern { get; set; }
    public required string Severity { get; set; } = "High";
    public string Description { get; set; } = string.Empty;
}

/// <summary>پایگاه امضای موتور Manticore.</summary>
public sealed class SignatureDatabase
{
    public string Version { get; set; } = "0";
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
    public List<SignatureEntry> Entries { get; set; } = new();

    [JsonIgnore] public Dictionary<string, SignatureEntry> Sha256Map { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public Dictionary<string, SignatureEntry> Md5Map { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public List<(string Pattern, SignatureEntry Source)> Patterns { get; private set; } = new();

    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true, WriteIndented = true };

    public int Count => Entries.Count;

    /// <summary>ساخت ایندکس‌های جست‌وجوی سریع.</summary>
    public void RebuildIndex()
    {
        Sha256Map = new(StringComparer.OrdinalIgnoreCase);
        Md5Map = new(StringComparer.OrdinalIgnoreCase);
        Patterns = new();
        foreach (var e in Entries)
        {
            if (!string.IsNullOrWhiteSpace(e.Sha256)) Sha256Map[e.Sha256.Trim()] = e;
            if (!string.IsNullOrWhiteSpace(e.Md5)) Md5Map[e.Md5.Trim()] = e;
            if (!string.IsNullOrWhiteSpace(e.Pattern)) Patterns.Add((e.Pattern, e));
        }
    }

    public static SignatureDatabase LoadFromFile(string path)
    {
        var db = JsonSerializer.Deserialize<SignatureDatabase>(File.ReadAllText(path), JsonOpts)
                 ?? throw new InvalidDataException($"Invalid signature database: {path}");
        db.RebuildIndex();
        return db;
    }

    public void SaveToFile(string path)
    {
        UpdatedAt = DateTime.UtcNow;
        File.WriteAllText(path, JsonSerializer.Serialize(this, JsonOpts));
    }
}
