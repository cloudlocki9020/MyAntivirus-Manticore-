using Manticore.Core.Models;

namespace Manticore.Core.ThreatManagement;

public sealed record CveExposure(
    string Cve,
    string Name,
    ThreatSeverity Severity,
    string AppliesBecause,
    string Remediation,
    string? HardeningId);

/// <summary>
/// Maps actively exploited Windows CVEs (CISA KEV-style) to the machine's
/// measured configuration from <see cref="SecurityPostureSnapshot"/>: an
/// exposure is reported only when the configuration that makes the CVE
/// reachable is actually present, and each finding carries the concrete
/// hardening remediation. This complements patch-level scanning, which needs
/// a live inventory of installed hotfixes.
/// </summary>
public static class CveExposureMapper
{
    public static IReadOnlyList<CveExposure> Map(SecurityPostureSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var result = new List<CveExposure>();

        if (snapshot.Smb1Enabled == true)
        {
            result.Add(new CveExposure("CVE-2017-0144", "EternalBlue (MS17-010)", ThreatSeverity.Critical,
                "SMBv1 is enabled; the WannaCry/NotPetya worm entry point is reachable.",
                "Disable SMBv1 client and server features.", "smb1"));
            result.Add(new CveExposure("CVE-2017-0146", "EternalChampion/EternalSynergy (MS17-010)", ThreatSeverity.Critical,
                "SMBv1 is enabled; MS17-010 exploit family is reachable.",
                "Disable SMBv1 client and server features.", "smb1"));
        }

        if (snapshot.RdpEnabled == true && snapshot.RdpNlaRequired == false)
        {
            result.Add(new CveExposure("CVE-2019-0708", "BlueKeep", ThreatSeverity.Critical,
                "RDP is listening without Network Level Authentication; pre-auth RCE is reachable.",
                "Enable Network Level Authentication, or disable RDP if unused.", "rdp.nla"));
        }

        if (snapshot.RdpEnabled == true && snapshot.RdpTlsRequired == false)
        {
            result.Add(new CveExposure("CVE-2019-1181", "DejaBlue (RDP)", ThreatSeverity.Critical,
                "RDP is listening without requiring a secure TLS channel; pre-auth RCE path is reachable.",
                "Require NLA/TLS for RDP connections and restrict access.", "rdp.nla"));
        }

        if (snapshot.WindowsUpdateDaysBehind is > 90)
        {
            result.Add(new CveExposure("CVE-2020-0796", "SMBGhost", ThreatSeverity.Critical,
                $"Windows is {snapshot.WindowsUpdateDaysBehind} day(s) behind on updates; the March 2020 SMBv3 fix may be missing.",
                "Install cumulative updates (KB4551766 or later).", null));
            result.Add(new CveExposure("CVE-2020-1472", "Zerologon", ThreatSeverity.Critical,
                $"Windows is {snapshot.WindowsUpdateDaysBehind} day(s) behind on updates; the August 2020 Netlogon fix may be missing.",
                "Install cumulative updates (August 2020 or later) and enforce Netlogon secure channel.", null));
            result.Add(new CveExposure("CVE-2021-1675", "PrintNightmare", ThreatSeverity.Critical,
                $"Windows is {snapshot.WindowsUpdateDaysBehind} day(s) behind on updates; the July 2021 Print Spooler fixes may be missing.",
                "Install cumulative updates (July 2021 or later); disable the Print Spooler where unused.", null));
        }

        if (snapshot.Tls10Enabled == true || snapshot.Tls11Enabled == true)
        {
            result.Add(new CveExposure("CVE-2011-3389", "BEAST (legacy TLS)", ThreatSeverity.Medium,
                "TLS 1.0/1.1 are still enabled; downgrade and legacy-cipher attacks stay possible.",
                "Disable TLS 1.0/1.1 for both Schannel client and server.", "tls10"));
        }

        return result;
    }
}
