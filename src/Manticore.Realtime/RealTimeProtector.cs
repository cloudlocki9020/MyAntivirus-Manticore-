using System.Collections.Concurrent;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;

namespace Manticore.Realtime;

public enum RealtimeState { Stopped, Running }

public sealed class RealTimeProtector : IDisposable
{
    private readonly ManticoreEngine _engine;
    private readonly QuarantineManager _quarantine;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly BlockingCollection<string> _queue = new(new ConcurrentQueue<string>(), 10_000);
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _worker;
    private readonly HashSet<string> _roots = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    private long _filesChecked;
    private long _threatsBlocked;

    public RealtimeState State { get; private set; } = RealtimeState.Stopped;
    public long FilesChecked => Interlocked.Read(ref _filesChecked);
    public long ThreatsBlocked => Interlocked.Read(ref _threatsBlocked);

    public event Action<ThreatInfo>? ThreatDetected;
    public event Action<string>? FileChecked;
    public event Action<string>? Error;

    public RealTimeProtector(ManticoreEngine engine, QuarantineManager? quarantine = null)
    {
        _engine = engine;
        _quarantine = quarantine ?? new QuarantineManager();
        _worker = Task.Factory.StartNew(ProcessLoop, _cts.Token,
            TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();
    }

    public void Watch(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            if (!Directory.Exists(path)) return;
            var full = Path.GetFullPath(path);
            lock (_gate)
            {
                if (_roots.Contains(full)) return;
                _roots.Add(full);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException
            or IOException or UnauthorizedAccessException)
        {
            RaiseError($"Watch failed for {path}: {ex.Message}");
        }
    }

    public void CommitWatchers()
    {
        var failures = new List<string>();
        lock (_gate)
        {
            foreach (var root in _roots)
            {
                FileSystemWatcher? watcher = null;
                try
                {
                    if (_watchers.Any(w => string.Equals(w.Path, root, StringComparison.OrdinalIgnoreCase))) continue;
                    watcher = new FileSystemWatcher(root)
                    {
                        IncludeSubdirectories = true,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                        InternalBufferSize = 64 * 1024
                    };
                    RansomwareCanary.Deploy(root);
                    watcher.Created += (_, e) => Enqueue(e.FullPath);
                    watcher.Changed += (_, e) => Enqueue(e.FullPath);
                    watcher.Deleted += (_, e) =>
                    {
                        if (RansomwareCanary.IsCanaryPath(e.FullPath)) Enqueue(e.FullPath);
                    };
                    watcher.Renamed += (_, e) =>
                    {
                        if (RansomwareCanary.IsCanaryPath(e.OldFullPath)) Enqueue(e.OldFullPath);
                        Enqueue(e.FullPath);
                    };
                    watcher.Error += (_, e) => RaiseError(e.GetException().Message);
                    watcher.EnableRaisingEvents = true;
                    _watchers.Add(watcher);
                    watcher = null;
                }
                catch (Exception ex)
                {
                    failures.Add($"{root}: {ex.Message}");
                    try { watcher?.Dispose(); } catch (Exception) { }
                }
            }
            State = RealtimeState.Running;
        }

        foreach (var failure in failures) RaiseError($"Could not watch {failure}");
    }

    public void StartDefaultScope()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            Watch(Path.Combine(home, "Downloads"));
            Watch(Path.Combine(home, "Desktop"));
            Watch(Path.Combine(home, "Documents"));
        }
        Watch(Path.GetTempPath());
        CommitWatchers();
    }

    public void Stop()
    {
        lock (_gate)
        {
            State = RealtimeState.Stopped;
            foreach (var w in _watchers)
            {
                try { w.EnableRaisingEvents = false; } catch (Exception) { }
                try { w.Dispose(); } catch (Exception) { }
            }
            _watchers.Clear();
        }
    }

    private void Enqueue(string path)
    {
        try
        {
            if (_queue.IsAddingCompleted) return;
            if (RansomwareCanary.IsCanaryPath(path)) { _queue.TryAdd(path); return; }
            var ext = Path.GetExtension(path);
            if (ext is ".tmp" or ".log" or ".manticore" or ".aqz") return;
            _queue.TryAdd(path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException or ArgumentException)
        {
        }
    }

    private async Task ProcessLoop()
    {
        try
        {
            foreach (var path in _queue.GetConsumingEnumerable(_cts.Token))
            {
                try
                {
                    await Task.Delay(250, _cts.Token);

                    // canary hit: raise the critical alert before anything else runs
                    if (RansomwareCanary.IsCanaryPath(path))
                    {
                        // our own deploy writes fire Created/Changed — never alert on those
                        if (!RansomwareCanary.IsSelfWrite(path, DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(250)))
                        {
                            var ransom = RansomwareCanary.ThreatFor(path);
                            if (File.Exists(path))
                            {
                                try { _quarantine.Quarantine(ransom); }
                                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                                { RaiseError($"Canary quarantine failed for {path}: {ex.Message}"); }
                            }
                            Interlocked.Increment(ref _threatsBlocked);
                            RaiseThreat(ransom);
                        }
                        continue;
                    }

                    if (!File.Exists(path)) continue;
                    Interlocked.Increment(ref _filesChecked);
                    var result = _engine.ScanFile(path, _cts.Token);
                    RaiseFileChecked(path);
                    if (result.IsThreat && result.Threat is { } threat
                        && threat.DetectionType != DetectionType.Heuristic)
                    {
                        try { _quarantine.Quarantine(threat); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                        {
                            RaiseError($"Quarantine failed for {path}: {ex.Message}");
                            continue;
                        }
                        Interlocked.Increment(ref _threatsBlocked);
                        RaiseThreat(threat);
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (Exception ex) { RaiseError(ex.Message); }
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
    }

    private void RaiseThreat(ThreatInfo threat)
    {
        try { ThreatDetected?.Invoke(threat); } catch (Exception) { }
    }

    private void RaiseFileChecked(string path)
    {
        try { FileChecked?.Invoke(path); } catch (Exception) { }
    }

    private void RaiseError(string message)
    {
        try { Error?.Invoke(message); } catch (Exception) { }
    }

    public void Dispose()
    {
        Stop();
        try { _queue.CompleteAdding(); } catch (ObjectDisposedException) { }
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        try { _worker.Wait(TimeSpan.FromSeconds(2)); } catch (Exception ex) when (ex is AggregateException or ObjectDisposedException) { }
        _cts.Dispose();
    }
}
