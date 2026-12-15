using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Manticore.Core.Models;
using Manticore.Core.Signatures;

namespace Manticore.Core;

public sealed class ManticoreEngine
{
    public const int MaxFileBytes = 64 * 1024 * 1024;
    private SignatureDatabase _db;
    public event Action<long, long>? Progress;
    public SignatureDatabase Database => Volatile.Read(ref _db);
    public int SignatureCount => Database.Count;

    public ManticoreEngine(SignatureDatabase db)
    {
        db.RebuildIndex();
        _db = db;
    }

    public void ReplaceDatabase(SignatureDatabase db)
    {
        db.RebuildIndex();
        Interlocked.Exchange(ref _db, db);
    }

    public static ManticoreEngine LoadDefault(string dataDir = "data") =>
        new(SignatureDatabase.LoadFromFile(Path.Combine(dataDir, "signatures.json")));

    public FileScanResult ScanFile(string path, CancellationToken ct = default)
    {
        var clock = Stopwatch.StartNew();
        try
        {
            path = Path.GetFullPath(path);
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Symbolic links and reparse points are not scanned.");
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > MaxFileBytes)
                throw new InvalidDataException("File exceeds the 64 MiB scan limit; not verified clean.");
            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            ct.ThrowIfCancellationRequested();
            var budget = MaxFileBytes;
            var entries = 512;
            var threat = Detect(bytes, path, path, Database, 0, ref budget, ref entries, ct);
            return new FileScanResult
            {
                FilePath = path, Threat = threat, IsThreat = threat is not null,
                FileSize = bytes.Length, ScanDurationMs = clock.ElapsedMilliseconds
            };
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new FileScanResult
            {
                FilePath = path, Status = FileScanStatus.Skipped,
                Error = ex.Message, ScanDurationMs = clock.ElapsedMilliseconds
            };
        }
    }

    private static ThreatInfo? Detect(byte[] bytes, string outer, string label,
        SignatureDatabase db, int depth, ref int budget, ref int entries, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        var md5 = Convert.ToHexString(MD5.HashData(bytes)).ToLowerInvariant();
        SignatureEntry? match = null;
        var kind = DetectionType.SignatureHash;
        if (!db.Sha256Map.TryGetValue(sha, out match)) db.Md5Map.TryGetValue(md5, out match);
        if (match is null)
        {
            var text = Encoding.Latin1.GetString(bytes);
            foreach (var (pattern, source) in db.Patterns)
            {
                ct.ThrowIfCancellationRequested();
                if (!text.Contains(pattern, StringComparison.Ordinal)) continue;
                match = source;
                kind = DetectionType.SignaturePattern;
                break;
            }
        }
        if (match is not null)
            return new ThreatInfo
            {
                FilePath = label, ThreatName = match.Name,
                DetectionType = match.Name == "EICAR-Test-File" ? DetectionType.TestFile : kind,
                Severity = Enum.TryParse<ThreatSeverity>(match.Severity, true, out var severity)
                    ? severity : ThreatSeverity.High,
                Sha256 = outer == label ? sha : string.Empty, FileSize = bytes.Length,
                Details = label == outer ? match.Description : $"Inside archive: {label}; {match.Description}"
            };
        if (!label.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) return null;
        if (depth >= 2) throw new InvalidDataException("Nested archive depth limit reached.");
        using var input = new MemoryStream(bytes, false);
        using var archive = new ZipArchive(input, ZipArchiveMode.Read);
        foreach (var entry in archive.Entries)
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrEmpty(entry.Name)) continue;
            if (--entries < 0 || entry.Length > 16 * 1024 * 1024 || entry.Length > budget)
                throw new InvalidDataException("Archive entry or expanded-size budget exceeded.");
            using var content = entry.Open();
            using var output = new MemoryStream();
            var buffer = new byte[8192];
            int read;
            while ((read = content.Read(buffer)) != 0)
            {
                ct.ThrowIfCancellationRequested();
                if (output.Length + read > 16 * 1024 * 1024 || read > budget)
                    throw new InvalidDataException("Archive expansion budget exceeded.");
                budget -= read;
                output.Write(buffer, 0, read);
            }
            var detection = Detect(output.ToArray(), outer, label + "::" + entry.FullName,
                db, depth + 1, ref budget, ref entries, ct);
            if (detection is not null) return detection;
        }
        return null;
    }

    public async Task<ScanReport> ScanAsync(string path, ScanMode mode = ScanMode.Custom,
        ThreatAction action = ThreatAction.LogOnly, Quarantine.QuarantineManager? quarantine = null,
        CancellationToken ct = default)
    {
        if (action == ThreatAction.Quarantine && quarantine is null)
            throw new ArgumentException("Quarantine action requires a quarantine manager.");
        path = Path.GetFullPath(path);
        if (!File.Exists(path) && !Directory.Exists(path)) throw new FileNotFoundException("Scan path not found.", path);
        var report = new ScanReport { Mode = mode };
        var files = await Task.Run(() => CollectFiles(path, mode, ct), ct);
        long done = 0;
        await Parallel.ForEachAsync(files, new ParallelOptions
        {
            CancellationToken = ct, MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 1, 4)
        }, (file, token) =>
        {
            var result = ScanFile(file, token);
            lock (report)
            {
                if (result.Status == FileScanStatus.Completed)
                {
                    report.FilesScanned++;
                    report.BytesScanned += result.FileSize;
                }
                else
                {
                    report.FilesSkipped++;
                    report.Errors.Add($"{file}: {result.Error}");
                }
                if (result.Threat is { } threat)
                {
                    report.Threats.Add(threat);
                    report.ThreatsFound++;
                }
            }
            if (result.Threat is { } detected && action == ThreatAction.Quarantine
                && detected.DetectionType != DetectionType.Heuristic)
            {
                try { quarantine!.Quarantine(detected); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                {
                    lock (report) report.Errors.Add($"Quarantine failed for {file}: {ex.Message}");
                }
            }
            Progress?.Invoke(Interlocked.Increment(ref done), files.Count);
            return ValueTask.CompletedTask;
        });
        report.FinishedAt = DateTime.UtcNow;
        return report;
    }

    private static List<string> CollectFiles(string path, ScanMode mode, CancellationToken ct)
    {
        if (File.Exists(path)) return [path];
        var options = new EnumerationOptions
        {
            IgnoreInaccessible = false, RecurseSubdirectories = mode != ScanMode.Quick,
            AttributesToSkip = FileAttributes.ReparsePoint, ReturnSpecialDirectories = false
        };
        var files = new List<string>();
        foreach (var file in Directory.EnumerateFiles(path, "*", options))
        {
            ct.ThrowIfCancellationRequested();
            if (files.Count >= 1_000_000) throw new IOException("File enumeration limit reached.");
            files.Add(file);
        }
        return files;
    }
}
