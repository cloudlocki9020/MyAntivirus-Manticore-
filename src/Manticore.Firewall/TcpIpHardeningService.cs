namespace Manticore.Firewall;

/// <summary>
/// Generates and applies host TCP/IP hardening: firewall profiles enabled with
/// deny-by-default inbound and blocked-packet logging, IPv4/IPv6 source routing
/// disabled, ICMP redirects and dead-gateway detection disabled. Optional strict
/// outbound mode adds a deny-by-default outbound policy plus minimal DHCP/DNS
/// allow rules and expects the operator to add application allow rules.
/// </summary>
public static class TcpIpHardeningService
{
    public static string BuildScript(bool strictOutbound = false)
    {
        var script = """
            $ErrorActionPreference = 'Stop'
            Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled $true -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked $true -LogAllowed $false -LogMaxSizeKilobytes 16384 -NotifyOnListen $false -AllowUnicastResponseToMulticast $false
            $v4 = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
            Set-ItemProperty -Path $v4 -Name DisableIPSourceRouting -Type DWord -Value 2
            Set-ItemProperty -Path $v4 -Name EnableICMPRedirect -Type DWord -Value 0
            Set-ItemProperty -Path $v4 -Name EnableDeadGWDetect -Type DWord -Value 0
            $v6 = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
            New-Item -Path $v6 -Force | Out-Null
            Set-ItemProperty -Path $v6 -Name DisableIPSourceRouting -Type DWord -Value 2
            """;
        if (!strictOutbound) return script;
        return script + Environment.NewLine + """

            Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block
            $dhcpName = [System.Management.Automation.WildcardPattern]::Escape('Manticore - Allow DHCP')
            Get-NetFirewallRule -DisplayName $dhcpName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            New-NetFirewallRule -DisplayName 'Manticore - Allow DHCP' -Direction Outbound -Action Allow -Profile Any -Enabled True -Protocol UDP -LocalPort 68 -RemotePort 67 | Out-Null
            $dnsName = [System.Management.Automation.WildcardPattern]::Escape('Manticore - Allow DNS')
            Get-NetFirewallRule -DisplayName $dnsName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            New-NetFirewallRule -DisplayName 'Manticore - Allow DNS' -Direction Outbound -Action Allow -Profile Any -Enabled True -Protocol UDP -RemotePort 53 | Out-Null
            New-NetFirewallRule -DisplayName 'Manticore - Allow DNS (TCP)' -Direction Outbound -Action Allow -Profile Any -Enabled True -Protocol TCP -RemotePort 53 | Out-Null
            """;
    }

    public static bool Apply(bool strictOutbound = false)
    {
        if (!OperatingSystem.IsWindows()) return false;
        return SmartFirewall.RunScriptElevated(BuildScript(strictOutbound));
    }
}
