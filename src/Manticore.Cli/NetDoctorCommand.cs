using Manticore.Core.ThreatManagement;

namespace Manticore.Cli;

/// <summary>
/// <c>manticore netdoctor</c> — «دکتر وب» در خط فرمان: تشخیص و ترمیم خرابی‌های
/// شبکه (DNS، پروکسی، Kill Switch، Winsock، مسیر پیش‌فرض).
/// </summary>
internal static class NetDoctorCommand
{
    public static int Run(string[] args)
    {
        var sub = args.Length > 0 ? args[0].ToLowerInvariant() : "check";
        var doctor = new NetworkDoctorService();

        switch (sub)
        {
            case "check":
            case "diagnose":
            {
                var findings = doctor.Diagnose();
                if (findings.Count == 0)
                {
                    Console.WriteLine("[ok] network looks healthy — no problems found.");
                    return 0;
                }
                Console.WriteLine($"[!] {findings.Count} problem(s) found:");
                foreach (var f in findings)
                {
                    Console.WriteLine($"  - {f.Id,-22} {f.Title}");
                    if (!string.IsNullOrWhiteSpace(f.Detail)) Console.WriteLine($"      {f.Detail}");
                    Console.WriteLine($"      fixable: {(f.Fixable ? "yes" : "no")}");
                }
                return 2;
            }
            case "fix":
            case "repair":
            {
                var results = doctor.RepairAll();
                var failed = 0;
                foreach (var r in results)
                {
                    if (r.Success) Console.WriteLine($"[ok] {r.Id,-18} {r.Title}");
                    else { failed++; Console.WriteLine($"[fail] {r.Id,-18} {r.Title}: {r.Detail}"); }
                }
                var after = doctor.Diagnose();
                var down = false;
                for (int i = 0; i < after.Count; i++)
                    if (after[i].Id == "internet.down") { down = true; break; }
                Console.WriteLine(down
                    ? "[warn] repairs ran, but internet is still down — check modem/SIM or the DNS server."
                    : "[ok] internet connection is up.");
                return failed == 0 ? 0 : 2;
            }
            case "run":
            case "full":
            {
                var diagnosis = doctor.RunFull(repair: true);
                foreach (var f in diagnosis.Findings)
                    Console.WriteLine($"  [finding] {f.Id,-22} {f.Title}");
                foreach (var r in diagnosis.Fixes)
                    Console.WriteLine($"  [{(r.Success ? "ok" : "fail")}] {r.Id,-18} {r.Title}");
                Console.WriteLine($"[i] {diagnosis.Summary}");
                return diagnosis.InternetReachable ? 0 : 2;
            }
            default:
                Console.Error.WriteLine("usage: manticore netdoctor check | fix | run");
                return 1;
        }
    }
}
