using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Manticore.Firewall;

/// <summary>
/// دسترسی مستقیم به Windows Firewall از طریق COM (<c>HNetCfg.FwPolicy2</c>، یعنی
/// رابط <c>INetFwPolicy2</c>) بدون اجرای PowerShell.
///
/// چرا: مسیر PowerShell برای هر عمل یک فرایند فرزند و UAC باز می‌کرد، کند بود و
/// خروجی متنی locale-محور داشت. <c>INetFwPolicy2</c> همان API رسمی مایکروسافت
/// برای خواندن/نوشتن پروفایل‌ها و قواعد است و از داخل سرویس SYSTEM هم کار می‌کند.
///
/// این کلاس فقط COM را صدا می‌زند و هیچ تصمیم سیاستی نمی‌گیرد؛ اعتبارسنجی و
/// انتخاب پروفایل/قاعده در <see cref="SmartFirewall"/> انجام می‌شود تا بدون
/// ویندوز هم تست‌پذیر باشد. اگر COM در دسترس نباشد (یا خطا بدهد) متدها
/// <c>null</c>/false برمی‌گردانند و <see cref="SmartFirewall"/> به مسیر PowerShell
/// برمی‌گردد.
/// </summary>
internal static class WindowsFirewallCom
{
    // NET_FW_PROFILE2_*
    internal const int ProfileDomain = 1;
    internal const int ProfilePrivate = 2;
    internal const int ProfilePublic = 4;
    internal const int ProfileAll = ProfileDomain | ProfilePrivate | ProfilePublic;

    // NET_FW_RULE_DIRECTION
    internal const int DirectionIn = 1;
    internal const int DirectionOut = 2;

    // NET_FW_ACTION
    internal const int ActionBlock = 0;
    internal const int ActionAllow = 1;

    // NET_FW_IP_PROTOCOL
    internal const int ProtocolTcp = 6;
    internal const int ProtocolUdp = 17;
    internal const int ProtocolAny = 256;

    private const string PolicyProgId = "HNetCfg.FwPolicy2";
    private const string RuleProgId = "HNetCfg.FWRule";

    /// <summary>
    /// «ویندوز بودن» را از <see cref="SmartFirewall"/> می‌خواند تا تست‌ها یک قلاب
    /// واحد داشته باشند و روی CI لینوکس هیچ‌وقت COM صدا زده نشود.
    /// </summary>
    private static bool IsWindows => SmartFirewall.ForceWindowsForTests ?? OperatingSystem.IsWindows();

    /// <summary>
    /// پروفایل‌های فایروال را می‌خواند: نام، فعال بودن و سیاست پیش‌فرض ورودی/خروجی.
    /// اگر COM در دسترس نباشد <c>null</c> برمی‌گردد.
    /// </summary>
    internal static List<FirewallProfileStatus>? ReadProfiles()
    {
        if (!IsWindows) return null;
        object? policy = null;
        try
        {
            policy = CreateInstance(PolicyProgId);
            if (policy is null) return null;
            var list = new List<FirewallProfileStatus>(3);
            foreach (var (type, name) in new[]
                     {
                         (ProfileDomain, "Domain"),
                         (ProfilePrivate, "Private"),
                         (ProfilePublic, "Public")
                     })
            {
                var enabled = GetBool(policy, "FirewallEnabled", type);
                var inbound = GetPolicyName(policy, "DefaultInboundAction", type);
                var outbound = GetPolicyName(policy, "DefaultOutboundAction", type);
                list.Add(new FirewallProfileStatus(name, enabled, inbound, outbound));
            }
            return list;
        }
        catch (Exception ex) when (IsComFailure(ex))
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("WindowsFirewallCom.ReadProfiles", ex);
            return null;
        }
        finally
        {
            Release(policy);
        }
    }

    /// <summary>فعال/غیرفعال کردن همهٔ پروفایل‌ها (Domain، Private، Public).</summary>
    internal static bool? SetEnabled(bool enabled)
    {
        if (!IsWindows) return null;
        object? policy = null;
        try
        {
            policy = CreateInstance(PolicyProgId);
            if (policy is null) return null;
            SetBool(policy, "FirewallEnabled", ProfileAll, enabled);
            return true;
        }
        catch (Exception ex) when (IsComFailure(ex))
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("WindowsFirewallCom.SetEnabled", ex);
            return null;
        }
        finally
        {
            Release(policy);
        }
    }

    /// <summary>نام همهٔ قواعد فایروال (DisplayName) را برمی‌گرداند.</summary>
    internal static List<string>? ListRules()
    {
        if (!IsWindows) return null;
        object? policy = null;
        try
        {
            policy = CreateInstance(PolicyProgId);
            if (policy is null) return null;
            var rulesObject = GetProperty(policy, "Rules");
            if (rulesObject is null) return null;
            var list = new List<string>();
            // INetFwRules : IDispatch — پیمایش با Count و Item(i).
            if (TryGetCount(rulesObject, out var count) && count >= 0 && count <= 100_000)
            {
                for (var i = 1; i <= count; i++)
                {
                    var rule = InvokeMethod(rulesObject, "Item", i);
                    var name = rule is null ? null : GetString(rule, "Name");
                    if (!string.IsNullOrWhiteSpace(name)) list.Add(name!);
                    Release(rule);
                }
                return list;
            }
            // جایگزین: پیمایش با enumerator (IEnumVARIANT).
            if (rulesObject is System.Collections.IEnumerable enumerable)
            {
                foreach (var item in enumerable)
                {
                    var name = item is null ? null : GetString(item, "Name");
                    if (!string.IsNullOrWhiteSpace(name)) list.Add(name!);
                    Release(item);
                }
                return list;
            }
            return list;
        }
        catch (Exception ex) when (IsComFailure(ex))
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("WindowsFirewallCom.ListRules", ex);
            return null;
        }
        finally
        {
            Release(policy);
        }
    }

    /// <summary>همهٔ قواعدی که نام آن‌ها با نام دقیق داده‌شده برابر است را حذف می‌کند.</summary>
    internal static bool? RemoveRulesByName(string displayName)
    {
        if (!IsWindows) return null;
        object? policy = null;
        try
        {
            policy = CreateInstance(PolicyProgId);
            if (policy is null) return null;
            var rulesObject = GetProperty(policy, "Rules");
            if (rulesObject is null) return null;
            if (!TryGetCount(rulesObject, out var count) || count < 0 || count > 100_000) return false;
            var matches = new List<string>();
            for (var i = 1; i <= count; i++)
            {
                var rule = InvokeMethod(rulesObject, "Item", i);
                var name = rule is null ? null : GetString(rule, "Name");
                Release(rule);
                if (string.Equals(name, displayName, StringComparison.OrdinalIgnoreCase))
                    matches.Add(name!);
            }
            foreach (var match in matches) InvokeMethod(rulesObject, "Remove", match);
            return true;
        }
        catch (Exception ex) when (IsComFailure(ex))
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("WindowsFirewallCom.RemoveRulesByName", ex);
            return null;
        }
        finally
        {
            Release(policy);
        }
    }

    /// <summary>
    /// یک قاعدهٔ جدید می‌سازد. مقادیر باید از قبل اعتبارسنجی شده باشند
    /// (<see cref="SmartFirewall.ValidateAddressList"/> و <see cref="SmartFirewall.ValidatePortList"/>).
    /// </summary>
    internal static bool? AddRule(
        string displayName,
        int direction,
        int action,
        string? program,
        string? localPorts,
        string? remotePorts,
        int protocol,
        string? remoteAddresses)
    {
        if (!IsWindows) return null;
        object? policy = null;
        object? rule = null;
        try
        {
            policy = CreateInstance(PolicyProgId);
            if (policy is null) return null;
            rule = CreateInstance(RuleProgId);
            if (rule is null) return null;

            SetString(rule, "Name", displayName);
            SetString(rule, "Description", "Rule created by Manticore Security Suite");
            SetInt(rule, "Direction", direction);
            SetInt(rule, "Action", action);
            SetInt(rule, "Profile", ProfileAll);
            SetInt(rule, "Protocol", protocol);
            SetBoolProperty(rule, "Enabled", true);
            if (program is not null) SetString(rule, "ApplicationName", program);
            if (!string.IsNullOrWhiteSpace(remoteAddresses)) SetString(rule, "RemoteAddresses", remoteAddresses!.Trim());
            if (!string.IsNullOrWhiteSpace(localPorts)) SetString(rule, "LocalPorts", localPorts!.Trim());
            if (!string.IsNullOrWhiteSpace(remotePorts)) SetString(rule, "RemotePorts", remotePorts!.Trim());

            var rulesObject = GetProperty(policy, "Rules");
            if (rulesObject is null) return null;
            InvokeMethod(rulesObject, "Add", rule);
            return true;
        }
        catch (Exception ex) when (IsComFailure(ex))
        {
            Manticore.Core.Diagnostics.AppLog.Swallow("WindowsFirewallCom.AddRule", ex);
            return null;
        }
        finally
        {
            Release(rule);
            Release(policy);
        }
    }

    // -------------------- کمکی‌های COM --------------------

    private static bool IsComFailure(Exception ex) =>
        ex is COMException or InvalidCastException or MissingMethodException
            or TargetInvocationException or PlatformNotSupportedException
            or UnauthorizedAccessException or ArgumentException or NotSupportedException
            or System.Security.SecurityException;

    private static object? CreateInstance(string progId)
    {
        var type = Type.GetTypeFromProgID(progId, throwOnError: false);
        if (type is null) return null;
        return Activator.CreateInstance(type);
    }

    private static object? GetProperty(object target, string name) =>
        target.GetType().InvokeMember(name, BindingFlags.GetProperty, null, target, null);

    private static string? GetString(object target, string name) =>
        GetProperty(target, name) as string;

    private static bool GetBool(object target, string name, int profile)
    {
        var value = target.GetType().InvokeMember(name,
            BindingFlags.GetProperty, null, target, new object[] { profile });
        return value is bool b && b;
    }

    private static string GetPolicyName(object target, string name, int profile)
    {
        var value = target.GetType().InvokeMember(name,
            BindingFlags.GetProperty, null, target, new object[] { profile });
        // NET_FW_ACTION: 0 = Block، 1 = Allow
        return value switch
        {
            0 => "Block",
            1 => "Allow",
            _ => string.Empty
        };
    }

    private static void SetBool(object target, string name, int profile, bool value) =>
        target.GetType().InvokeMember(name, BindingFlags.SetProperty, null, target,
            new object[] { profile, value });

    private static void SetBoolProperty(object target, string name, bool value) =>
        target.GetType().InvokeMember(name, BindingFlags.SetProperty, null, target,
            new object[] { value });

    private static void SetInt(object target, string name, int value) =>
        target.GetType().InvokeMember(name, BindingFlags.SetProperty, null, target,
            new object[] { value });

    private static void SetString(object target, string name, string value) =>
        target.GetType().InvokeMember(name, BindingFlags.SetProperty, null, target,
            new object[] { value });

    private static object? InvokeMethod(object target, string name, params object[] args) =>
        target.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, target, args);

    private static bool TryGetCount(object rulesObject, out int count)
    {
        count = 0;
        try
        {
            var value = GetProperty(rulesObject, "Count");
            if (value is int i) { count = i; return true; }
            return false;
        }
        catch (Exception ex) when (IsComFailure(ex))
        {
            return false;
        }
    }

    private static void Release(object? comObject)
    {
        if (comObject is null) return;
        try
        {
            if (Marshal.IsComObject(comObject)) Marshal.FinalReleaseComObject(comObject);
        }
        catch (Exception ex) when (IsComFailure(ex)) { }
    }
}
