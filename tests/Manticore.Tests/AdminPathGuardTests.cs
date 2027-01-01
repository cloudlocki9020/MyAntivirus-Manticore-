using System.Linq;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Manticore.Core.Settings;
using Manticore.Firewall;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// دستهٔ دوازدهم: تست مسیرهای نیازمند دسترسی مدیر و گاردهای مسیر.
/// هیچ‌کدام از این تست‌ها واقعاً ACL یا رجیستری یا Task Scheduler را عوض
/// نمی‌کنند: یا تابع خالص را می‌سنجند، یا روی یک پوشهٔ موقتِ خودمان ACL
/// اعمال می‌کنیم و بعد پاکش می‌کنیم.
/// </summary>
[SupportedOSPlatform("windows")]
public class AdminPathGuardTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-admin-tests", Guid.NewGuid().ToString("N"));
    public AdminPathGuardTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { } }

    // ---------- SmartFirewall.TryRestrictDirectory ----------

    [Fact]
    public void RestrictDirectory_LocksFolderDownToCurrentUserAndSystem()
    {
        if (!OperatingSystem.IsWindows()) return;
        var temp = Path.Combine(_dir, "fw-temp");
        Directory.CreateDirectory(temp);

        SmartFirewall.TryRestrictDirectory(temp);

        var security = new DirectoryInfo(temp).GetAccessControl(
            AccessControlSections.Access);
        Assert.True(security.AreAccessRulesProtected,
            "inheritance must be broken so other users' ACEs cannot leak in");

        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().ToList();
        Assert.NotEmpty(rules);

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var currentSid = WindowsIdentity.GetCurrent().User!;
        Assert.Contains(rules, r => r.IdentityReference.Equals(systemSid)
            && r.AccessControlType == AccessControlType.Allow
            && r.FileSystemRights.HasFlag(FileSystemRights.FullControl));
        Assert.Contains(rules, r => r.IdentityReference.Equals(currentSid)
            && r.AccessControlType == AccessControlType.Allow);

        // هیچ ACE برای «Everyone» یا «Users» نباید باقی بماند.
        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        Assert.DoesNotContain(rules, r => r.IdentityReference.Equals(everyone));
        Assert.DoesNotContain(rules, r => r.IdentityReference.Equals(users));
    }

    [Fact]
    public void RestrictDirectory_OnMissingFolder_DoesNotThrow()
    {
        if (!OperatingSystem.IsWindows()) return;
        var missing = Path.Combine(_dir, "does-not-exist");
        // متد نباید استثنا بدهد؛ خطا فقط لاگ می‌شود (مسیر ارتقا نباید بشکند).
        var ex = Record.Exception(() => SmartFirewall.TryRestrictDirectory(missing));
        Assert.Null(ex);
    }

    // ---------- DataFolderAcl ----------

    [Fact]
    public void DataFolderAcl_ProtectsFolderAndAllowsSystemAdminsAndCurrentUser()
    {
        if (!OperatingSystem.IsWindows()) return;
        var folder = Path.Combine(_dir, "data");
        Assert.True(DataFolderAcl.Apply(folder));

        var security = new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Access);
        Assert.True(security.AreAccessRulesProtected);

        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().ToList();
        Assert.Contains(rules, r => r.IdentityReference.Equals(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
        Assert.Contains(rules, r => r.IdentityReference.Equals(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)));
        Assert.Contains(rules, r => r.IdentityReference.Equals(WindowsIdentity.GetCurrent().User!));
        Assert.DoesNotContain(rules, r => r.IdentityReference.Equals(
            new SecurityIdentifier(WellKnownSidType.WorldSid, null)));
    }

    [Fact]
    public void DataFolderAcl_RefusesToApplyToAJunction()
    {
        if (!OperatingSystem.IsWindows()) return;
        var target = Path.Combine(_dir, "real-target");
        Directory.CreateDirectory(target);
        var link = Path.Combine(_dir, "junction");
        // junction با mklink /J ساخته می‌شود (نیازی به دسترسی مدیر ندارد).
        var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe",
            $"/c mklink /J \"{link}\" \"{target}\"")
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        using (var p = System.Diagnostics.Process.Start(psi)!)
        {
            p.WaitForExit(10_000);
        }
        if (!Directory.Exists(link) || (File.GetAttributes(link) & FileAttributes.ReparsePoint) == 0)
            return; // محیط اجازهٔ ساخت junction نداد؛ تست بی‌معناست

        // گارد: روی reparse point نباید ACL اعمال شود (نه روی هدفِ لینک).
        Assert.False(DataFolderAcl.Apply(link));
        var targetSecurity = new DirectoryInfo(target).GetAccessControl(AccessControlSections.Access);
        Assert.False(targetSecurity.AreAccessRulesProtected,
            "ACL must not be written through a junction to its target");
    }

    // ---------- StartupRegistration / ScheduledScanTask ----------

    [Fact]
    public void StartupCommand_RejectsArgumentInjectionAndRelativePaths()
    {
        Assert.Equal(string.Empty, StartupRegistration.BuildRunCommand(@"C:\Apps\a.exe" + "\" -c calc"));
        Assert.Equal(string.Empty, StartupRegistration.BuildRunCommand("..\\Manticore.exe"));
        Assert.Equal(string.Empty, StartupRegistration.BuildRunCommand(""));
        Assert.Equal("\"C:\\Program Files\\Manticore\\Manticore.exe\"",
            StartupRegistration.BuildRunCommand(@"C:\Program Files\Manticore\Manticore.exe"));
    }

    [Fact]
    public void ScheduledTaskCommand_RejectsQuotesAndRelativeExe()
    {
        Assert.Equal(string.Empty,
            ScheduledScanTask.BuildCreateCommand("manticore.exe", "C:\\", 24, "quick"));
        Assert.Equal(string.Empty,
            ScheduledScanTask.BuildCreateCommand("C:\\a.exe\" /RU SYSTEM \"", "C:\\", 24, "quick"));
        // مسیر اسکن با کوتیشن هم نباید از گارد رد شود.
        Assert.Equal(string.Empty,
            ScheduledScanTask.BuildCreateCommand(@"C:\a.exe", "C:\\x\" /F", 24, "quick"));
        // مقادیر خارج از محدودهٔ بازه با NormalizeInterval مهار می‌شوند (نه تزریق).
        var cmd = ScheduledScanTask.BuildCreateCommand(@"C:\a.exe", "C:\\", -5, "full");
        Assert.Contains("/MO 1", cmd);
        Assert.Contains("--full", cmd);
    }

    [Fact]
    public void ScheduledTask_DeleteCommand_IsQuoted()
    {
        var del = ScheduledScanTask.BuildDeleteCommand();
        Assert.Contains("/Delete", del);
        Assert.Contains("Manticore\\ManticoreScheduledScan", del);
        Assert.Contains("\"", del);
    }

    [Fact]
    public void ScheduledTask_CommandSplitsIntoArgumentListTokens()
    {
        // schtasks دیگر با رشتهٔ خط فرمان اجرا نمی‌شود؛ آرگومان‌ها از همان دستور
        // ساخته‌شده جدا می‌شوند تا ArgumentList استفاده شود. این تست قفل می‌کند
        // که مسیر دارای فاصله یک توکن بماند و /TN کوتیشن‌هایش را از دست ندهد.
        var cmd = ScheduledScanTask.BuildCreateCommand(
            @"C:\Program Files\Manticore\cli\manticore.exe",
            @"C:\Program Files (x86)\data", 24, "smart");
        Assert.NotEqual(string.Empty, cmd);
        var args = ScheduledScanTask.SplitCommandLine(cmd.Substring("schtasks ".Length));
        Assert.Equal("/Create", args[0]);
        Assert.Contains("/TN", args);
        Assert.Contains("Manticore\\ManticoreScheduledScan", args);
        Assert.Contains(args, a => a.Contains("Program Files\\Manticore\\cli\\manticore.exe", StringComparison.Ordinal));
        Assert.Contains("/TR", args);
        Assert.Contains("/F", args);

        var del = ScheduledScanTask.SplitCommandLine(
            ScheduledScanTask.BuildDeleteCommand().Substring("schtasks ".Length));
        Assert.Equal("/Delete", del[0]);
        Assert.Contains("Manticore\\ManticoreScheduledScan", del);
    }
}
