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
        if (!Directory.Exists(path)) return;
        lock (_gate)
        {
            var full = Path.GetFullPath(path);
            if (_roots.Contains(full)) return;
            _roots.Add(full);
        }
    }

    public void CommitWatchers()
    {
        lock (_gate)
        {
            foreach (var root in _roots)
            {
                if (_watchers.Any(w => string.Equals(w.Path, root, StringComparison.OrdinalIgnoreCase))) continue;
                var watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024
                };
                RansomwareCanary.Deploy(root);
                watcher.Created += (_, e) => Enqueue(e.FullPath);
                watcher.Changed += (_, e) => Enqueue(e.FullPath);
                watcher.Renamed += (_, e) => Enqueue(e.FullPath);
                watcher.Error += (_, e) => Error?.Invoke(e.GetException().Message);
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            State = RealtimeState.Running;
        }
    }

    public void StartDefaultScope()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Watch(Path.Combine(home, "Downloads"));
        Watch(Path.Combine(home, "Desktop"));
        Watch(Path.Combine(home, "Documents"));
        Watch(Path.GetTempPath());
        CommitWatchers();
    }

    public void Stop()
    {
        State = RealtimeState.Stopped;
        foreach (var w in _watchers) { w.EnableRaisingEvents = false; w.Dispose(); }
        _watchers.Clear();
    }

    private void Enqueue(string path)
    {
        if (_queue.IsAddingCompleted) return;
        if (RansomwareCanary.IsCanaryPath(path)) { try { _queue.TryAdd(path); } catch (InvalidOperationException) { } return; }
        var ext = Path.GetExtension(path);
        if (ext is ".tmp" or ".log" or ".manticore" or ".aqz") return;
        try { _queue.TryAdd(path); } catch (InvalidOperationException) { }
    }

    private async Task ProcessLoop()
    {
        foreach (var path in _queue.GetConsumingEnumerable(_cts.Token))
        {
            try
            {
                await Task.Delay(250, _cts.Token);

                // canary hit: raise the critical alert before anything else runs
                if (RansomwareCanary.IsCanaryPath(path) && File.Exists(path))
                {
                    // our own deploy writes fire Created/Changed — never alert on those
                    if (!RansomwareCanary.IsSelfWrite(path, DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(250)))
                    {
                        var ransom = RansomwareCanary.ThreatFor(path);
                        try { _quarantine.Quarantine(ransom); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                        { Error?.Invoke($"Canary quarantine failed for {path}: {ex.Message}"); }
                        Interlocked.Increment(ref _threatsBlocked);
                        ThreatDetected?.Invoke(ransom);
                    }
                    continue;
                }

                if (!File.Exists(path)) continue;
                Interlocked.Increment(ref _filesChecked);
                var result = _engine.ScanFile(path, _cts.Token);
                FileChecked?.Invoke(path);
                if (result.IsThreat && result.Threat is { } threat
                    && threat.DetectionType != DetectionType.Heuristic)
                {
                    try { _quarantine.Quarantine(threat); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                    {
                        Error?.Invoke($"Quarantine failed for {path}: {ex.Message}");
                        continue;
                    }
                    Interlocked.Increment(ref _threatsBlocked);
                    ThreatDetected?.Invoke(threat);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { Error?.Invoke(ex.Message); }
        }
    }

    public void Dispose()
    {
        Stop();
        _queue.CompleteAdding();
        _cts.Cancel();
        try { _worker.Wait(TimeSpan.FromSeconds(2)); } catch (AggregateException) { }
        _cts.Dispose();
    }
}
