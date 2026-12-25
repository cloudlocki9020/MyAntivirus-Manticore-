using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Manticore.Core.Diagnostics;

namespace Manticore.Firewall.Wfp;

/// <summary>
/// Windows Filtering Platform (WFP) rule installation using fwpuclnt.dll.
/// Rules are added inside a persistent sublayer so they survive service
/// restarts and can be removed as one unit. Windows only.
/// </summary>
public sealed class WfpFirewall : IDisposable
{
    // FwpmEngineOpen0 سومین پارامترش (authnService) LPCWSTR است، نه عدد:
    //   ""              = مذاکره (پیش‌فرض مستندات)
    //   "Negotiate"     = Kerberos/NTLM
    //   "NT AUTHORITY\SYSTEM"
    private const string AuthnNegotiate = "Negotiate";
    private const string AuthnSystem = "NT AUTHORITY\\SYSTEM";
    private const uint FwpEmpty = 0;
    private const uint FwpUint8 = 1;
    private const uint FwpUint16 = 2;
    private const uint FwpUint32 = 3;
    private const uint FwpTypeByteBlob = 9;
    private const uint FwpMatchEqual = 0;
    private const uint FwpActionBlock = 0x00001001;
    private const uint FwpActionPermit = 0x00001000;
    private const uint FwpmSessionFlagDynamic = 0x00000002;

    // رشته‌های نمایشی سابلیر یک بار به حافظهٔ غیرمدیریت‌شده منتقل می‌شوند؛ قبلاً در هر
    // TryInstallRules دو StringToHGlobalUni و دو FreeHGlobal انجام می‌شد.
    private static readonly IntPtr SublayerNamePtr = Marshal.StringToHGlobalUni("Manticore WFP Sublayer");
    private static readonly IntPtr SublayerDescriptionPtr = Marshal.StringToHGlobalUni("Block rules installed by Manticore");

    private IntPtr _engine;
    private readonly object _gate = new();
    private bool _disposed;
    private int _disposedFlag;

    public bool IsOpen => _engine != IntPtr.Zero;

    public static bool IsSupported => OperatingSystem.IsWindows();

    public bool TryOpen(out string error)
    {
        error = string.Empty;
        lock (_gate)
        {
            if (_engine != IntPtr.Zero) return true;
            if (_disposed)
            {
                error = "WFP engine is disposed.";
                return false;
            }
            if (!OperatingSystem.IsWindows())
            {
                error = "Windows Filtering Platform is only available on Windows.";
                return false;
            }
            try
            {
                var session = new FwpmSession0
                {
                    DisplayData = new FwpmDisplayData0 { Name = IntPtr.Zero, Description = IntPtr.Zero },
                    Flags = FwpmSessionFlagDynamic,
                    TxnWaitTimeoutInMSec = 5000
                };
                // FwpmEngineOpen0 نام سرویس تأیید هویت را به صورت رشته می‌گیرد
                // (LPCWSTR)، نه یک عدد. مقدار قبلی (0x40) نه نام معتبر بود نه ثابت
                // مستند، و همیشه «Win32 error 50» برمی‌گرداند. "" (رشتهٔ خالی) یعنی
                // «مذاکره کن» و همان چیزی است که مستندات SDK برای سرور محلی می‌گوید.
                var status = FwpmEngineOpen0(null, string.Empty, IntPtr.Zero, ref session, out _engine);
                if (status != 0)
                {
                    status = FwpmEngineOpen0(null, AuthnNegotiate, IntPtr.Zero, ref session, out _engine);
                }
                if (status != 0)
                {
                    status = FwpmEngineOpen0(null, AuthnSystem, IntPtr.Zero, ref session, out _engine);
                }
                if (status != 0)
                {
                    error = $"FwpmEngineOpen0 failed: Win32 error {status}";
                    _engine = IntPtr.Zero;
                    return false;
                }
                return true;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                error = "fwpuclnt.dll is unavailable: " + ex.Message;
                _engine = IntPtr.Zero;
                return false;
            }
        }
    }

    public bool TryInstallRules(IReadOnlyList<WfpRule> rules, out string error)
    {
        error = string.Empty;
        if (rules is null || rules.Count == 0)
        {
            error = "No WFP rules to install.";
            return false;
        }
        if (!TryOpen(out error)) return false;
        lock (_gate)
        {
            var transactionStarted = FwpmTransactionBegin0(_engine, 0) == 0;
            if (!EnsureSublayer(out error))
            {
                if (transactionStarted) FwpmTransactionAbort0(_engine);
                return false;
            }

            foreach (var rule in rules)
            {
                if (!AddFilter(rule, out error))
                {
                    if (transactionStarted) FwpmTransactionAbort0(_engine);
                    return false;
                }
            }
            if (transactionStarted)
            {
                var commit = FwpmTransactionCommit0(_engine);
                if (commit != 0)
                {
                    // commit ناموفق: تراکنش باید صریحاً لغو شود تا فیلترهای نیمه‌نصب باقی نمانند.
                    FwpmTransactionAbort0(_engine);
                    error = $"FwpmTransactionCommit0 failed: Win32 error {commit}";
                    return false;
                }
            }
            return true;
        }
    }

    private bool EnsureSublayer(out string error)
    {
        error = string.Empty;
        var sublayer = new FwpmSublayer0
        {
            DisplayData = new FwpmDisplayData0 { Name = SublayerNamePtr, Description = SublayerDescriptionPtr },
            SubLayerKey = WfpRuleBuilder.SublayerKey,
            Flags = 0,
            Weight = 0x8000,
            ProviderKey = IntPtr.Zero,
            ProviderData = IntPtr.Zero
        };
        var status = FwpmSubLayerAdd0(_engine, ref sublayer, IntPtr.Zero);
        if (status == 0 || status == 0x80320009) return true; // already exists
        error = $"FwpmSubLayerAdd0 failed: Win32 error {status}";
        return false;
    }

    private bool AddFilter(WfpRule rule, out string error)
    {
        error = string.Empty;
        IntPtr namePtr = Marshal.StringToHGlobalUni(rule.Name);
        IntPtr conditionBuffer = IntPtr.Zero;
        IntPtr blobStruct = IntPtr.Zero;
        IntPtr blobBytes = IntPtr.Zero;
        var appIdBlob = IntPtr.Zero;
        try
        {
            var condition = new FwpmFilterCondition0
            {
                FieldKey = rule.Kind switch
                {
                    WfpRuleKind.RemoteAddress => WfpRuleBuilder.ConditionIpRemoteAddress,
                    WfpRuleKind.RemotePort => WfpRuleBuilder.ConditionIpRemotePort,
                    WfpRuleKind.Application => WfpRuleBuilder.ConditionAleAppId,
                    _ => Guid.Empty
                },
                MatchType = FwpMatchEqual
            };

            Guid layerKey;
            switch (rule.Kind)
            {
                case WfpRuleKind.RemoteAddress:
                {
                    var address = WfpRuleBuilder.ParseBaseAddress(rule.Value);
                    if (address is null)
                    {
                        error = $"Invalid WFP address rule value: {rule.Value}";
                        return false;
                    }
                    var isV6 = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
                    var bytes = address.GetAddressBytes();
                    if (isV6)
                    {
                        // WFP IPv6 conditions use FWP_BYTE_BLOB of 16 bytes.
                        blobBytes = Marshal.AllocHGlobal(bytes.Length);
                        Marshal.Copy(bytes, 0, blobBytes, bytes.Length);
                        blobStruct = Marshal.AllocHGlobal(Marshal.SizeOf<FwpByteBlob>());
                        Marshal.StructureToPtr(new FwpByteBlob { Size = (uint)bytes.Length, Data = blobBytes }, blobStruct, false);
                        condition.ConditionValue = new FwpValue { Type = FwpTypeByteBlob, Pointer = blobStruct };
                    }
                    else
                    {
                        var networkOrder = BinaryPrimitives.ReadUInt32BigEndian(bytes);
                        condition.ConditionValue = new FwpValue { Type = FwpUint32, UInt32 = networkOrder };
                    }
                    layerKey = WfpRuleBuilder.LayerForKey(rule.Outbound, address);
                    break;
                }
                case WfpRuleKind.RemotePort:
                {
                    if (!ushort.TryParse(rule.Value, System.Globalization.NumberStyles.None,
                            System.Globalization.CultureInfo.InvariantCulture, out var port) || port == 0)
                    {
                        error = $"Invalid WFP port rule value: {rule.Value}";
                        return false;
                    }
                    condition.ConditionValue = new FwpValue
                    {
                        Type = FwpUint16,
                        UInt16 = port
                    };
                    layerKey = rule.Outbound ? WfpRuleBuilder.LayerAleAuthConnectV4 : WfpRuleBuilder.LayerAleAuthRecvAcceptV4;
                    break;
                }
                case WfpRuleKind.Application:
                {
                    var status = FwpmGetAppIdFromFileName0(rule.Value, out appIdBlob);
                    if (status != 0 || appIdBlob == IntPtr.Zero)
                    {
                        error = $"FwpmGetAppIdFromFileName0 failed for {rule.Value}: Win32 error {status}";
                        return false;
                    }
                    condition.ConditionValue = new FwpValue
                    {
                        Type = FwpTypeByteBlob,
                        Pointer = appIdBlob
                    };
                    // Application rules apply at ALE layers; use v4 connect/recv.
                    layerKey = rule.Outbound ? WfpRuleBuilder.LayerAleAuthConnectV4 : WfpRuleBuilder.LayerAleAuthRecvAcceptV4;
                    break;
                }
                default:
                    error = "Unsupported WFP rule kind.";
                    return false;
            }

            conditionBuffer = Marshal.AllocHGlobal(Marshal.SizeOf<FwpmFilterCondition0>());
            Marshal.StructureToPtr(condition, conditionBuffer, false);

            var filter = new FwpmFilter0
            {
                FilterKey = Guid.NewGuid(),
                DisplayData = new FwpmDisplayData0 { Name = namePtr, Description = IntPtr.Zero },
                Flags = 0,
                ProviderKey = IntPtr.Zero,
                ProviderData = IntPtr.Zero,
                LayerKey = layerKey,
                SubLayerKey = WfpRuleBuilder.SublayerKey,
                Weight = new FwpValue { Type = FwpUint8, UInt8 = (byte)Math.Clamp(rule.Weight, 0, 15) },
                NumFilterConditions = 1,
                FilterCondition = conditionBuffer,
                Action = new FwpmAction0 { Type = rule.Block ? FwpActionBlock : FwpActionPermit },
                ProviderContextKey = Guid.Empty,
                Reserved = IntPtr.Zero,
                FilterId = 0,
                EffectiveWeight = new FwpValue { Type = FwpEmpty }
            };
            var addStatus = FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out _);
            if (addStatus != 0)
            {
                error = $"FwpmFilterAdd0 failed for '{rule.Name}': Win32 error {addStatus}";
                return false;
            }
            return true;
        }
        finally
        {
            if (conditionBuffer != IntPtr.Zero) Marshal.FreeHGlobal(conditionBuffer);
            if (blobStruct != IntPtr.Zero) Marshal.FreeHGlobal(blobStruct);
            if (blobBytes != IntPtr.Zero) Marshal.FreeHGlobal(blobBytes);
            if (appIdBlob != IntPtr.Zero) FwpmFreeMemory0(ref appIdBlob);
            Marshal.FreeHGlobal(namePtr);
        }
    }

    public bool TryRemoveSublayer(out string error)
    {
        error = string.Empty;
        if (!IsOpen)
        {
            error = "WFP engine is not open.";
            return false;
        }
        lock (_gate)
        {
            try
            {
                var key = WfpRuleBuilder.SublayerKey;
                var status = FwpmSubLayerDeleteByKey0(_engine, ref key);
                if (status == 0 || status == 0x80320003) return true; // FWP_E_SUBLAYER_NOT_FOUND
                error = $"FwpmSubLayerDeleteByKey0 failed: Win32 error {status}";
                return false;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                error = ex.Message;
                return false;
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        _disposed = true;
        lock (_gate)
        {
            if (_engine != IntPtr.Zero)
            {
                try { FwpmEngineClose0(_engine); } catch (Exception innerEx) { AppLog.Swallow("WfpFirewall", innerEx); }
                _engine = IntPtr.Zero;
            }
        }
        GC.SuppressFinalize(this);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmDisplayData0
    {
        public IntPtr Name;
        public IntPtr Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSession0
    {
        public FwpmDisplayData0 DisplayData;
        public Guid SessionKey;
        public uint Flags;
        public uint TxnWaitTimeoutInMSec;
        public uint ProcessId;
        public IntPtr Sid;
        public uint KernelMode;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpByteBlob
    {
        public uint Size;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpValue
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public byte UInt8;
        [FieldOffset(8)] public ushort UInt16;
        [FieldOffset(8)] public uint UInt32;
        [FieldOffset(8)] public ulong UInt64;
        [FieldOffset(8)] public IntPtr Pointer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSublayer0
    {
        public FwpmDisplayData0 DisplayData;
        public Guid SubLayerKey;
        public uint Flags;
        public ushort Weight;
        public ushort Padding;
        public IntPtr ProviderKey;
        public IntPtr ProviderData;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilterCondition0
    {
        public Guid FieldKey;
        public uint MatchType;
        public uint Padding;
        public FwpValue ConditionValue;
    }

    [StructLayout(LayoutKind.Explicit, Size = 24)]
    private struct FwpmAction0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public Guid FilterType;
        [FieldOffset(8)] public ulong CalloutId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilter0
    {
        public Guid FilterKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public uint Padding;
        public IntPtr ProviderKey;
        public IntPtr ProviderData;
        public Guid LayerKey;
        public Guid SubLayerKey;
        public FwpValue Weight;
        public uint NumFilterConditions;
        public uint Padding2;
        public IntPtr FilterCondition;
        public FwpmAction0 Action;
        public Guid ProviderContextKey;
        public IntPtr Reserved;
        public ulong FilterId;
        public FwpValue EffectiveWeight;
    }

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineOpen0(string? serverName, string? authnService, IntPtr authIdentity, ref FwpmSession0 session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSublayer0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);
}
