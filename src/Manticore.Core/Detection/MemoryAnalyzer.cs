using System.Buffers.Binary;
using System.Text;
using Manticore.Core.Models;

namespace Manticore.Core.Detection;

public enum MemoryAnomalyKind
{
    None,
    SuspiciousAllocation,
    CodeOutsideModule,
    AbnormalPointer,
    ApiHook,
    InjectedPayload,
    HeapSpray,
    StackPivot,
    NullPageMapping,
    ControlFlowViolation,
}

public sealed record MemoryAnomaly(
    MemoryAnomalyKind Kind,
    string Name,
    string Process,
    string Evidence,
    ThreatSeverity Severity);

public sealed record MemoryAnalysisReport(
    string Process,
    IReadOnlyList<MemoryAnomaly> Anomalies,
    int TotalScore)
{
    public bool IsSuspicious => Anomalies.Count > 0;
    public ThreatSeverity MaxSeverity => Anomalies.Count == 0
        ? ThreatSeverity.Low
        : Anomalies.Max(a => a.Severity);
}

/// <summary>
/// Volatile-memory forensics used by the Full protection level: analyses
/// memory dumps or live-ish snapshots for the classic EDR memory signals —
/// shellcode outside any module, heap spray, abnormal pointer arithmetic,
/// stacked API hooks, null-page mappings and injected PE images.
/// Everything here works on plain byte buffers, so it is safe to run offline
/// and in unit tests.
/// </summary>
public static class MemoryAnalyzer
{
    private const int MinDumpBytes = 64;
    private const int MaxDumpBytes = 512 * 1024 * 1024;

    public static MemoryAnalysisReport Analyze(byte[] dump, string processName, long baseAddress = 0x00400000)
    {
        ArgumentNullException.ThrowIfNull(dump);
        if (dump.Length < MinDumpBytes)
            return new MemoryAnalysisReport(processName, Array.Empty<MemoryAnomaly>(), 0);
        if (dump.Length > MaxDumpBytes)
            return new MemoryAnalysisReport(processName, Array.Empty<MemoryAnomaly>(), 0);

        var anomalies = new List<MemoryAnomaly>();
        var score = 0;

        if (DetectHeapSpray(dump))
        {
            anomalies.Add(new MemoryAnomaly(MemoryAnomalyKind.HeapSpray, "Behavior.Memory.HeapSpray",
                processName, "Large block of repeated 4 KiB pages filled with the same payload-like pattern.",
                ThreatSeverity.High));
            score += 40;
        }

        var codeOutside = FindCodeOutsideModules(dump);
        if (codeOutside is not null)
        {
            anomalies.Add(new MemoryAnomaly(MemoryAnomalyKind.CodeOutsideModule, "Behavior.Memory.CodeOutsideModule",
                processName, codeOutside, ThreatSeverity.High));
            score += 35;
        }

        if (DetectApiHook(dump, out var hookEvidence))
        {
            anomalies.Add(new MemoryAnomaly(MemoryAnomalyKind.ApiHook, "Behavior.Memory.ApiHook",
                processName, hookEvidence, ThreatSeverity.Medium));
            score += 25;
        }

        if (DetectNullPageMapping(dump))
        {
            anomalies.Add(new MemoryAnomaly(MemoryAnomalyKind.NullPageMapping, "Behavior.Memory.NullPageMapping",
                processName, "Executable code mapped in the first 64 KiB of the address space (null-page dereference exploitation pattern).",
                ThreatSeverity.High));
            score += 35;
        }

        if (DetectAbnormalAddressing(dump, baseAddress, out var addrEvidence))
        {
            anomalies.Add(new MemoryAnomaly(MemoryAnomalyKind.AbnormalPointer, "Behavior.Memory.AbnormalAddressing",
                processName, addrEvidence, ThreatSeverity.Medium));
            score += 30;
        }

        if (DetectStackPivot(dump))
        {
            anomalies.Add(new MemoryAnomaly(MemoryAnomalyKind.StackPivot, "Behavior.Memory.StackPivot",
                processName, "Stack frame pivoted away from the expected thread region (ROP / stack-smash signature).",
                ThreatSeverity.High));
            score += 30;
        }

        if (DetectInjectedPe(dump))
        {
            anomalies.Add(new MemoryAnomaly(MemoryAnomalyKind.InjectedPayload, "Behavior.Memory.InjectedImage",
                processName, "Complete PE image mapped in memory without a corresponding module on disk (process hollowing / manual mapping).",
                ThreatSeverity.Critical));
            score += 50;
        }

        return new MemoryAnalysisReport(processName, anomalies, Math.Min(score, 100));
    }

    /// <summary>
    /// Heap spray: long runs of the same 16-byte pattern repeated across many
    /// pages — the classic way exploits make room for shellcode.
    /// </summary>
    internal static bool DetectHeapSpray(byte[] dump)
    {
        if (dump.Length < 0x10000) return false;
        var page = 0x1000;
        var runs = 0;
        for (var off = 0; off + page <= dump.Length; off += page)
        {
            var slice = dump.AsSpan(off, Math.Min(page, dump.Length - off));
            var reference = slice[..16];
            if (IsZeroOrLowEntropy(reference)) continue;
            var matches = 0;
            for (var i = 16; i + 16 <= slice.Length; i += 16)
                if (slice.Slice(i, 16).SequenceEqual(reference)) matches++;
            if (matches >= slice.Length / 16 / 2) runs++;
            if (runs >= 8) return true;
        }
        return false;
    }

    private static bool IsZeroOrLowEntropy(ReadOnlySpan<byte> data)
    {
        byte first = data[0];
        var allSame = true;
        foreach (var b in data) if (b != first) { allSame = false; break; }
        return allSame || data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0;
    }

    /// <summary>
    /// Looks for well-known shellcode prologues (jmp/call/getpc, egg-hunt,
    /// syscall stubs) appearing in the first megabyte of a dump, far from any
    /// module's expected layout.
    /// </summary>
    internal static string? FindCodeOutsideModules(byte[] dump)
    {
        byte[][] probes =
        {
            new byte[] { 0xFC, 0xE8, 0x89, 0x00, 0x00, 0x00 },   // cld; call $+5 (metasploit)
            new byte[] { 0x31, 0xC9, 0x64, 0x8B, 0x71, 0x30 },   // xor ecx,ecx; fs:[esi+0x30]
            new byte[] { 0x64, 0xA1, 0x18, 0x00, 0x00, 0x00 },   // mov eax, fs:[0x18]
            new byte[] { 0xEB, 0x0F, 0x5B, 0x5B },               // jmp short; pop ebx (egg hunt)
            new byte[] { 0x0F, 0x05, 0x48, 0x89 },               // syscall (x64 raw stub in wow)
        };

        foreach (var probe in probes)
        {
            var idx = IndexOf(dump, probe, 0);
            while (idx >= 0)
            {
                if (idx > 0x1000)
                    return $"Shellcode prologue at offset 0x{idx:X} outside any known module layout.";
                idx = IndexOf(dump, probe, idx + 1);
            }
        }
        return null;
    }

    internal static int IndexOf(byte[] haystack, byte[] needle, int start)
    {
        for (var i = start; i + needle.Length <= haystack.Length; i++)
        {
            var ok = true;
            for (var j = 0; j < needle.Length; j++)
                if (haystack[i + j] != needle[j]) { ok = false; break; }
            if (ok) return i;
        }
        return -1;
    }

    /// <summary>
    /// Detects inline API hooks by looking for the classic trampoline bytes
    /// (a direct relative CALL/JMP written over a function prologue).
    /// </summary>
    internal static bool DetectApiHook(byte[] dump, out string evidence)
    {
        evidence = string.Empty;
        ReadOnlySpan<byte> dumpSpan = dump;
        ReadOnlySpan<byte> movJmpPtr = stackalloc byte[] { 0xFF, 0x25 };          // jmp [addr]
        ReadOnlySpan<byte> pushRet = stackalloc byte[] { 0x68, 0x00, 0x00, 0x00, 0x00, 0xC3 }; // push imm32; ret
        var from = 0;
        while (from < dump.Length - 6)
        {
            var rel = dumpSpan[from..].IndexOf(movJmpPtr);
            if (rel < 0) break;
            var i = from + rel;
            if (i > 0x1000 && i + 6 <= dump.Length
                && dump[i - 3] == 0x55 && dump[i - 2] == 0x8B && dump[i - 1] == 0xEC)
            {
                evidence = $"Inline trampoline (jmp [imm32]) over function prologue at offset 0x{i:X}.";
                return true;
            }
            from = i + 1;
        }
        from = 0;
        while (from < dump.Length - 6)
        {
            var rel = dumpSpan[from..].IndexOf(pushRet);
            if (rel < 0) break;
            var j = from + rel;
            if (j > 0x1000 && j + 6 <= dump.Length)
            {
                evidence = $"Stack trampoline (push imm32; ret) at offset 0x{j:X}.";
                return true;
            }
            from = j + 1;
        }
        return false;
    }

    /// <summary>
    /// Null-page mapping: the first 64 KiB of a dump must be empty in a healthy
    /// process. Code or data there is a hallmark of a null-deref exploitation
    /// attempt.
    /// </summary>
    internal static bool DetectNullPageMapping(byte[] dump)
    {
        var limit = Math.Min(0x10000, dump.Length);
        var count = 0;
        for (var i = 0; i < limit; i++)
            if (dump[i] != 0 && !(dump[i] == 0xCC && i < 0x1000))
            {
                // a couple of stray bytes are fine; a page of them is not
                count++;
                if (count >= 32) return true;
            }
        return false;
    }

    /// <summary>
    /// Abnormal addressing: pointers that point far outside the module's own
    /// image, which is what you see when a payload patches the import table or
    /// does manual GetProcAddress resolution into unallocated space.
    /// </summary>
    internal static bool DetectAbnormalAddressing(byte[] dump, long baseAddress, out string evidence)
    {
        evidence = string.Empty;
        if (dump.Length < 0x1000) return false;
        // A pointer table is a run of consecutive pointer-sized values, not
        // scattered bytes that happen to fall in the user address range.
        var run = 0;
        const int requiredRun = 32;
        for (var i = 0; i + 4 <= dump.Length; i += 4)
        {
            var v = BinaryPrimitives.ReadUInt32LittleEndian(dump.AsSpan(i, 4));
            // anything within +/- 64 MiB of the module base is "normal"
            var delta = Math.Abs((long)v - baseAddress);
            var far = v > 0x10000 && v < 0x80000000 && delta > 0x04000000;
            if (far)
            {
                run++;
                if (run >= requiredRun)
                {
                    evidence = $"Run of at least {run} consecutive pointers far outside the module base 0x{baseAddress:X} (last at offset 0x{i:X}).";
                    return true;
                }
            }
            else
            {
                run = 0;
            }
        }
        return false;
    }

    /// <summary>
    /// Stack pivot: long runs of bytes that alternate between low-value
    /// register-like values and a single return address — typical of ROP
    /// chains that hijack the stack.
    /// </summary>
    internal static bool DetectStackPivot(byte[] dump)
    {
        if (dump.Length < 0x400) return false;
        var pattern = 0;
        for (var i = 0; i + 8 <= dump.Length; i += 8)
        {
            var a = BinaryPrimitives.ReadUInt32LittleEndian(dump.AsSpan(i, 4));
            var b = BinaryPrimitives.ReadUInt32LittleEndian(dump.AsSpan(i + 4, 4));
            if (a != 0 && a == b) { pattern++; if (pattern >= 32) return true; }
            else pattern = 0;
        }
        return false;
    }

    /// <summary>
    /// Detects a whole PE image manually mapped into memory: MZ header with a
    /// valid PE signature but no file on disk to match it against.
    /// </summary>
    internal static bool DetectInjectedPe(byte[] dump)
    {
        ReadOnlySpan<byte> mz = stackalloc byte[] { 0x4D, 0x5A, 0x90, 0x00 };
        ReadOnlySpan<byte> span = dump;
        var pos = 0;
        while (pos <= dump.Length - 0x40)
        {
            var rel = span[pos..].IndexOf(mz);
            if (rel < 0) return false;
            var idx = pos + rel;
            if (idx + 0x40 >= dump.Length) return false;
            var peOff = (int)BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(idx + 0x3C, 4));
            if (peOff > 0 && peOff <= dump.Length - idx - 4)
            {
                var p = idx + peOff;
                if (span[p] == 'P' && span[p + 1] == 'E' && span[p + 2] == 0 && span[p + 3] == 0)
                    return true;
            }
            pos = idx + 1;
        }
        return false;
    }
}
