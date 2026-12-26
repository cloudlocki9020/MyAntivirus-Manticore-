using Manticore.Core.Models;
using Manticore.Core.Detection;

namespace Manticore.Core.ThreatManagement;

public sealed record CveExposure(
    string Cve,
    string Name,
    ThreatSeverity Severity,
    string AppliesBecause,
    string Remediation,
    string? HardeningId)
{
    /// <summary>وضعیت KEV از فید زنده (نبودِ فید = null، نه «خیر»).</summary>
    public bool? InKev { get; init; }
    public bool? KevRansomware { get; init; }
    public string? KevDateAdded { get; init; }
}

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
    /// <summary>
    /// نگاشت بدون فید KEV (سازگاری با فراخوانی‌های قبلی).
    /// </summary>
    public static IReadOnlyList<CveExposure> Map(SecurityPostureSnapshot snapshot) =>
        Map(snapshot, null);

    /// <summary>
    /// نگاشت با فید KEV: هر اکسپوژر با تطبیق CVE در کاتالوگ CISA KEV، تاریخ
    /// افزوده‌شدن و کاربرد باج‌افزاری را از فید زنده برچسب می‌خورد.
    /// </summary>
    public static IReadOnlyList<CveExposure> Map(SecurityPostureSnapshot snapshot, KevCatalog? kev)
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

        if (kev is null || !kev.HasAny) return result;

        var tagged = new List<CveExposure>(result.Count);
        foreach (var exposure in result)
        {
            var entry = kev.Find(exposure.Cve);
            tagged.Add(entry is null
                ? exposure with { InKev = false }
                : exposure with
                {
                    InKev = true,
                    KevRansomware = entry.Ransomware,
                    KevDateAdded = entry.DateAdded
                });
        }
        return tagged;
    }
}
