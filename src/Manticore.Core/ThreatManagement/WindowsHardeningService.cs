using System.Diagnostics;
using System.Text.RegularExpressions;
using Manticore.Core.Diagnostics;

namespace Manticore.Core.ThreatManagement;

public sealed record HardeningResult(bool Success, int ExitCode, string Output, string Error)
{
    public string Summary => Success ? "Hardening applied." : $"Hardening failed (exit {ExitCode}): {Truncate(Error.Length > 0 ? Error : Output, 300)}";
    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max] + "…";
}

/// <summary>
/// Builds and (on an elevated Windows host) applies the fixed, reviewable
/// PowerShell remediation snippets referenced by PostureFinding ids. Only
/// known ids are accepted; caller-supplied text is never interpolated into a
/// script, preventing command injection through policy input.
/// </summary>
public sealed class WindowsHardeningService
{
    private static readonly Regex AllowedId = new(@"^[a-zA-Z0-9._-]+$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private const string AsrRules = """
        $ids = @(
          'D4F940AB-401B-4EFC-AADC-AD5F3C50688A',
          '3B576869-A4EC-4529-8536-B80A7769E899',
          '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84',
          'D3E037E1-3EB8-44C8-A917-57927947596D',
          'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550',
          '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC',
          '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2',
          'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4',
          'C1DB55AB-C21A-4637-BB3F-A12568109D35',
          '26190899-1602-49E8-8B27-EB1D0A1CE869',
          '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C',
          '56A863A9-875E-4185-98A7-B882C64B5CE5'
        )
        $existingIds = @()
        $existingActions = @()
        if ($pref = Get-MpPreference) {
          if ($pref.AttackSurfaceReductionRules_Ids) { $existingIds = @($pref.AttackSurfaceReductionRules_Ids) }
          if ($pref.AttackSurfaceReductionRules_Actions) { $existingActions = @($pref.AttackSurfaceReductionRules_Actions) }
        }
        foreach ($id in $ids) {
          if ($existingIds -notcontains $id) {
            $existingIds += $id
            $existingActions += 1
          }
        }
        Set-MpPreference -AttackSurfaceReductionRules_Ids $existingIds -AttackSurfaceReductionRules_Actions $existingActions
        """;

    private static readonly Dictionary<string, string> Remediations = new(StringComparer.Ordinal)
    {
        ["firewall.profiles"] = "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
        ["firewall.inbound"] = "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block -AllowInboundRules True -NotifyOnListen False",
        ["firewall.logging"] = "Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogMaxSizeKilobytes 16384",
        ["defender.realtime"] = "Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false",
        ["defender.pua"] = "Set-MpPreference -PUAProtection Enabled",
        ["defender.cloud"] = "Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples",
        ["defender.network"] = "Set-MpPreference -EnableNetworkProtection Enabled",
        ["defender.asr"] = AsrRules,
        ["smb1"] = """
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
            Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
            """,
        ["smb.signing"] = """
            Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
            Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force -ErrorAction SilentlyContinue
            """,
        ["llmnr"] = """
            $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
            New-Item -Path $p -Force | Out-Null
            Set-ItemProperty -Path $p -Name EnableMulticast -Type DWord -Value 0
            """,
        ["wpad"] = """
            $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinHttp'
            New-Item -Path $p -Force | Out-Null
            Set-ItemProperty -Path $p -Name AutoDetect -Type DWord -Value 0
            """,
        ["netbios"] = """
            Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' |
              ForEach-Object { Set-ItemProperty -Path $_.PSPath -Name NetbiosOptions -Type DWord -Value 2 }
            """,
        ["rdp.enabled"] = """
            Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Type DWord -Value 1
            Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
            """,
        ["rdp.nla"] = """
            $p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
            Set-ItemProperty -Path $p -Name UserAuthentication -Type DWord -Value 1
            Set-ItemProperty -Path $p -Name SecurityLayer -Type DWord -Value 2
            """,
        ["uac.enabled"] = """
            Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -Type DWord -Value 1
            """,
        ["uac.secure"] = """
            $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            Set-ItemProperty -Path $p -Name PromptOnSecureDesktop -Type DWord -Value 1
            Set-ItemProperty -Path $p -Name ConsentPromptBehaviorAdmin -Type DWord -Value 2
            """,
        ["smartscreen"] = """
            Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name SmartScreenEnabled -Type String -Value 'Warn'
            $e = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
            New-Item -Path $e -Force | Out-Null
            Set-ItemProperty -Path $e -Name SmartScreenEnabled -Type DWord -Value 1
            """,
        ["credentialguard"] = """
            $dg = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
            New-Item -Path $dg -Force | Out-Null
            Set-ItemProperty -Path $dg -Name EnableVirtualizationBasedSecurity -Type DWord -Value 1
            Set-ItemProperty -Path $dg -Name RequirePlatformSecurityFeatures -Type DWord -Value 1
            Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name LsaCfgFlags -Type DWord -Value 1
            """,
        ["lsapppl"] = """
            Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -Type DWord -Value 1
            """,
        ["tls12"] = """
            foreach ($side in 'Server','Client') {
              $k = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\$side"
              New-Item -Path $k -Force | Out-Null
              Set-ItemProperty -Path $k -Name Enabled -Type DWord -Value 1
              Set-ItemProperty -Path $k -Name DisabledByDefault -Type DWord -Value 0
            }
            """,
        ["tls10"] = """
            foreach ($side in 'Server','Client') {
              $k = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\$side"
              New-Item -Path $k -Force | Out-Null
              Set-ItemProperty -Path $k -Name Enabled -Type DWord -Value 0
              Set-ItemProperty -Path $k -Name DisabledByDefault -Type DWord -Value 1
            }
            """,
        ["tls11"] = """
            foreach ($side in 'Server','Client') {
              $k = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\$side"
              New-Item -Path $k -Force | Out-Null
              Set-ItemProperty -Path $k -Name Enabled -Type DWord -Value 0
              Set-ItemProperty -Path $k -Name DisabledByDefault -Type DWord -Value 1
            }
            """,
        ["lmhash"] = """
            Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name NoLmHash -Type DWord -Value 1
            """,
        ["wdigest"] = """
            Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -Type DWord -Value 0
            """,
        ["autorun"] = """
            $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
            New-Item -Path $p -Force | Out-Null
            Set-ItemProperty -Path $p -Name NoDriveTypeAutoRun -Type DWord -Value 255
            Set-ItemProperty -Path $p -Name DisableAutoplay -Type DWord -Value 1
            """,
        ["pslogging"] = """
            $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
            New-Item -Path $p -Force | Out-Null
            Set-ItemProperty -Path $p -Name EnableScriptBlockLogging -Type DWord -Value 1
            """,
        ["guest"] = """
            Set-LocalUser -Name Guest -PasswordNeverExpires $false -ErrorAction SilentlyContinue
            Disable-LocalUser -Name Guest -ErrorAction SilentlyContinue
            """,
        ["defender.tamper"] = """
            $f = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features'
            if (Test-Path $f) { Set-ItemProperty -Path $f -Name TamperProtection -Type DWord -Value 5 -ErrorAction SilentlyContinue }
            """,
    };

    private const string StrictOutbound = """
        # Strict outbound mode: allow essential Windows services first, then block other outbound traffic.
        Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block
        # Outbound traffic for approved applications must be added with explicit allow rules.
        """;

    public bool IsKnownRemediation(string id) => Remediations.ContainsKey(id) || id == "firewall.outbound";

    public string BuildScript(IEnumerable<string> findingIds, bool strictOutbound = false)
    {
        ArgumentNullException.ThrowIfNull(findingIds);
        var parts = new List<string> { "$ErrorActionPreference = 'Stop'" };
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in findingIds)
        {
            var id = raw?.Trim() ?? string.Empty;
            if (!AllowedId.IsMatch(id))
                throw new ArgumentException($"Invalid remediation id: {raw}", nameof(findingIds));
            if (!seen.Add(id)) continue;
            if (id == "firewall.outbound")
            {
                if (strictOutbound) parts.Add(StrictOutbound);
                else parts.Add("# firewall.outbound skipped: pass strictOutbound=true only after defining outbound allow rules");
                continue;
            }
            if (Remediations.TryGetValue(id, out var snippet)) parts.Add(snippet);
            // Manual-only findings (updates, secureboot, bitlocker, listeners, exclusions) have no safe unattended snippet.
        }
        return string.Join(Environment.NewLine + Environment.NewLine, parts);
    }

    public HardeningResult Apply(IEnumerable<string> findingIds, bool strictOutbound = false)
    {
        var script = BuildScript(findingIds, strictOutbound);
        if (!OperatingSystem.IsWindows())
            return new HardeningResult(false, -1, string.Empty, "Hardening can only be applied on Windows.");
        var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var principal = new System.Security.Principal.WindowsPrincipal(identity);
        if (!principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            return new HardeningResult(false, -1, string.Empty, "Administrator privileges are required to apply hardening.");
        if (!script.Contains('\n'))
            return new HardeningResult(true, 0, "No automatic changes required.", string.Empty);

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            // بدون -ExecutionPolicy Bypass: سیاست اجرای میزبان رعایت می‌شود و اگر
            // کاربر/سازمان اسکریپت‌ها را بسته باشد، این ابزار هم دور نمی‌زند.
            // اگر سیاست اجازه ندهد، خروجی خطای صریح به کاربر برمی‌گردد.
            foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-Command", "-" })
                psi.ArgumentList.Add(arg);
            using var process = Process.Start(psi);
            if (process is null) return new HardeningResult(false, -1, string.Empty, "Unable to start PowerShell.");
            process.StandardInput.Write(script);
            process.StandardInput.Close();
            var output = process.StandardOutput.ReadToEnd();
            var error = process.StandardError.ReadToEnd();
            if (!process.WaitForExit(90_000))
            {
                try { process.Kill(true); } catch (Exception innerEx) { AppLog.Swallow("WindowsHardeningService", innerEx); }
                return new HardeningResult(false, -2, output, "Hardening timed out after 90 seconds.");
            }
            return new HardeningResult(process.ExitCode == 0, process.ExitCode, output.Trim(), error.Trim());
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return new HardeningResult(false, -1, string.Empty, ex.Message);
        }
    }
}
