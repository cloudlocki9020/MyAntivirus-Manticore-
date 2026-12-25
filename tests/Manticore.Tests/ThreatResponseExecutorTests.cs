using System.Diagnostics;
using System.Text;
using Manticore.Core;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Manticore.Core.ThreatManagement;
using Manticore.Realtime;
using Xunit;
using Xunit.Abstractions;

namespace Manticore.Tests;

/// <summary>
/// بهینه‌سازی‌های ThreatResponseExecutor: کلید درخواست بدون تخصیص رشته،
/// نرمال‌سازی مشترک نام پروسه، و رفتار fail-closed که نباید تغییر کند.
/// </summary>
public class ThreatResponseExecutorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-response-" + Guid.NewGuid().ToString("N"));
    private readonly ITestOutputHelper _output;
    public ThreatResponseExecutorTests(ITestOutputHelper output)
    {
        _output = output;
        Directory.CreateDirectory(_dir);
    }
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private ThreatResponseExecutor Executor(bool allowTermination = false) =>
        new(new ManticoreEngine(SignatureDatabaseForTests.Build()),
            new QuarantineManager(Path.Combine(_dir, "q")), allowProcessTermination: allowTermination);

    [Fact]
    public void Handle_DuplicateRequest_IsExecutedOnlyOnce()
    {
        var executor = Executor();
        var request = new ThreatResponseRequest(ThreatResponseAction.IsolateHost, "host", ThreatSeverity.Critical, "inc-1", "reason");
        var first = executor.Handle(request);
        var second = executor.Handle(request);
        Assert.Single(first);
        Assert.Empty(second);
        Assert.Single(executor.History);
    }

    [Fact]
    public void Handle_LowSeverity_IsRejectedAndRecorded()
    {
        var executor = Executor();
        var request = new ThreatResponseRequest(ThreatResponseAction.BlockProcess, "evil.exe", ThreatSeverity.Medium, "inc-2", "reason", 1234);
        var result = Assert.Single(executor.Handle(request));
        Assert.False(result.Executed);
        Assert.Contains("High or Critical", result.Detail);
    }

    [Fact]
    public void Handle_NoOpActions_ReturnNothing()
    {
        var executor = Executor();
        foreach (var action in new[] { ThreatResponseAction.None, ThreatResponseAction.Alert, ThreatResponseAction.RemediatePosture })
            Assert.Empty(executor.Handle(new ThreatResponseRequest(action, "x", ThreatSeverity.Critical, "inc", "r")));
    }

    [Fact]
    public void IsProtectedProcess_NormalizesPathsAndExtension()
    {
        Assert.True(ThreatResponseExecutor.IsProtectedProcess("lsass"));
        Assert.True(ThreatResponseExecutor.IsProtectedProcess("LSASS.EXE"));
        Assert.True(ThreatResponseExecutor.IsProtectedProcess(@"C:\Windows\System32\svchost.exe"));
        Assert.False(ThreatResponseExecutor.IsProtectedProcess("evil.exe"));
        Assert.True(ThreatResponseExecutor.IsProtectedProcess(null));
    }

    [Fact]
    public void CleanProcessName_HandlesWindowsPathsOnAnyPlatform()
    {
        // روی لینوکس Path.GetFileName بک‌اسلش را جداکننده نمی‌داند؛ برش دستی باید هر دو را بشناسد.
        Assert.True(ThreatResponseExecutor.IsProtectedProcess(@"C:\Windows\System32\svchost.exe"));
        Assert.True(ThreatResponseExecutor.IsProtectedProcess("C:/Windows/System32/svchost.exe"));
        Assert.True(ThreatResponseExecutor.IsProtectedProcess(@"C:\Windows\lsass"));
        Assert.False(ThreatResponseExecutor.IsProtectedProcess(@"C:\Windows\evil.exe"));
        Assert.True(ThreatResponseExecutor.MatchesTargetProcess(@"C:\x\evil.exe", "evil.exe"));
        Assert.True(ThreatResponseExecutor.MatchesTargetProcess(@"C:\x\evil.exe", @"D:\y\EVIL"));
        Assert.False(ThreatResponseExecutor.MatchesTargetProcess(@"C:\x\evil.exe", "good.exe"));
    }

    [Fact]
    public void MatchesTargetProcess_ComparesNamesCaseInsensitively()
    {
        Assert.True(ThreatResponseExecutor.MatchesTargetProcess("evil.exe", "EVIL"));
        Assert.True(ThreatResponseExecutor.MatchesTargetProcess(@"C:\x\evil.exe", "evil.exe"));
        Assert.False(ThreatResponseExecutor.MatchesTargetProcess("evil.exe", "good.exe"));
        Assert.False(ThreatResponseExecutor.MatchesTargetProcess(null, "evil.exe"));
    }

    [Fact]
    public void TerminateVerified_RefusesProtectedOrMismatchedProcess()
    {
        var executor = Executor(allowTermination: true);
        var protectedPid = new ThreatResponseRequest(ThreatResponseAction.BlockProcess, "lsass", ThreatSeverity.Critical, "inc", "r", 4);
        var result = Assert.Single(executor.Handle(protectedPid));
        Assert.False(result.Executed);
        // PID ناموجود → fail-closed
        var missing = Assert.Single(executor.Handle(new ThreatResponseRequest(
            ThreatResponseAction.BlockProcess, "definitely-not-running.exe", ThreatSeverity.Critical, "inc", "r", 999_999)));
        Assert.False(missing.Executed);
    }

    [Fact]
    public void BlockAddress_RejectsInvalidTarget()
    {
        var executor = Executor();
        var result = Assert.Single(executor.Handle(new ThreatResponseRequest(
            ThreatResponseAction.BlockNetworkAddress, "not-an-ip", ThreatSeverity.Critical, "inc", "r")));
        Assert.False(result.Executed);
        Assert.Contains("not a single valid IP", result.Detail);
    }

    [Fact]
    public void QuarantineVerified_RescansAndQuarantinesEicar()
    {
        var file = Path.Combine(_dir, "eicar.com");
        File.WriteAllText(file, @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        var executor = Executor();
        var result = Assert.Single(executor.Handle(new ThreatResponseRequest(
            ThreatResponseAction.QuarantineFile, file, ThreatSeverity.Critical, "inc", "r")));
        _output.WriteLine($"detail={result.Detail}");
        Assert.True(result.Executed, result.Detail);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void Handle_ManyRequests_IsFast()
    {
        var executor = Executor();
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 2000; i++)
            executor.Handle(new ThreatResponseRequest(ThreatResponseAction.IsolateHost, $"host-{i}", ThreatSeverity.Critical, "inc", "r"));
        sw.Stop();
        _output.WriteLine($"2000 Handle: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds} ms");
    }
}
