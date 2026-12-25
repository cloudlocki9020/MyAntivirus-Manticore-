using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;

namespace Manticore.Realtime;

public sealed class RemovableDeviceScanResult
{
    public string Drive { get; set; } = "";
    public long FilesScanned { get; set; }
    public List<ThreatInfo> Threats { get; } = new();
    public List<string> Quarantined { get; } = new();
    public List<string> Errors { get; } = new();
    public string Summary { get; set; } = "";
}

public sealed class RemovableDeviceScanner
{
    private readonly ManticoreEngine _engine;
    private readonly QuarantineManager? _quarantine;
    private readonly Action<ThreatInfo>? _onThreat;

    public RemovableDeviceScanner(ManticoreEngine engine, QuarantineManager? quarantine = null,
        Action<ThreatInfo>? onThreat = null)
    {
        _engine = engine;
        _quarantine = quarantine;
        _onThreat = onThreat;
    }

    public static IReadOnlyList<string> GetRemovableDrives(bool includeFixedUsb = false)
    {
        // بدون LINQ: این متد برای فهرست درایوها (چند بار در دقیقه) صدا زده می‌شود.
        var drives = new List<string>(2);
        foreach (var drive in DriveInfo.GetDrives())
            if (drive.DriveType == DriveType.Removable) drives.Add(drive.Name);
        return drives;
    }

    public RemovableDeviceScanResult ScanDrive(string driveRoot, bool autoQuarantine,
        CancellationToken ct = default)
    {
        var result = new RemovableDeviceScanResult { Drive = driveRoot };
        if (string.IsNullOrWhiteSpace(driveRoot) || !Directory.Exists(driveRoot))
        {
            result.Errors.Add("drive not present");
            result.Summary = "scan incomplete: drive not present";
            return result;
        }

        var pending = new Stack<string>();
        pending.Push(driveRoot);
        while (pending.TryPop(out var directory))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                foreach (var path in Directory.GetFileSystemEntries(directory))
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var attributes = File.GetAttributes(path);
                        if ((attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            result.Errors.Add($"Skipped reparse point: {path}");
                            continue;
                        }
                        if ((attributes & FileAttributes.Directory) != 0)
                        {
                            pending.Push(path);
                            continue;
                        }
                        result.FilesScanned++;
                        var scan = _engine.ScanFile(path, ct);
                        if (scan.Status != FileScanStatus.Completed)
                            result.Errors.Add($"{path}: {scan.Error ?? scan.Status.ToString()}");
                        if (scan.Threat is not { } threat) continue;
                        result.Threats.Add(threat);
                        _onThreat?.Invoke(threat);
                        if (autoQuarantine && _quarantine is not null && !_engine.IsExcluded(path))
                        {
                            _quarantine.Quarantine(threat);
                            result.Quarantined.Add(path);
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                        or System.Security.SecurityException or InvalidOperationException)
                    {
                        result.Errors.Add($"{path}: {ex.Message}");
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                or System.Security.SecurityException)
            {
                result.Errors.Add($"{directory}: {ex.Message}");
            }
        }
        result.Summary = result.Errors.Count > 0
            ? $"scan incomplete: {result.Errors.Count} error(s), {result.Threats.Count} threat(s), {result.FilesScanned} files"
            : result.Threats.Count > 0
                ? $"{result.Threats.Count} threat(s) on {result.FilesScanned} files"
                : $"no threats detected ({result.FilesScanned} files)";
        return result;
    }
}
