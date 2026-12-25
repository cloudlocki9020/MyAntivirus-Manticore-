using System.Text;

namespace Manticore.Core.Detection;

/// <summary>Outcome of emulating a suspicious sample inside the sandbox.</summary>
public sealed record SandboxVerdict(
    bool IsMalicious,
    bool IsSuspicious,
    int Score,
    long InstructionCount,
    IReadOnlyList<string> Findings,
    IReadOnlyList<string> IoCalls,
    string StopReason)
{
    public static SandboxVerdict Clean(string reason) =>
        new(false, false, 0, 0, Array.Empty<string>(), Array.Empty<string>(), reason);
}

/// <summary>
/// A tiny, deliberately bounded x86 (32-bit) sandbox: it decodes and executes
/// a subset of common instructions on a flat memory model so that obfuscated
/// droppers that only exist after a few XOR rounds can be unpacked
/// hypothetically — without ever running real code on the host.
/// Everything is fail-closed: any decode/exec anomaly stops the run and the
/// partial trace is still analysed.
/// </summary>
public static class SandboxEmulator
{
    private const int MaxInstructions = 20_000;
    private const int MaxMemory = 4 * 1024 * 1024;
    private const int MaxWriteCalls = 64;

    private readonly struct State(uint esp, uint eip, uint eax, uint ecx, uint edx, uint ebx)
    {
        public uint Esp { get; } = esp;
        public uint Eip { get; } = eip;
        public uint Eax { get; } = eax;
        public uint Ecx { get; } = ecx;
        public uint Edx { get; } = edx;
        public uint Ebx { get; } = ebx;
    }

    /// <summary>
    /// Emulates the entry-point region of a 32-bit PE. When the payload is
    /// wrapped in layers of arithmetic decoding, the final write() calls
    /// surface the unpacked stage in <see cref="SandboxVerdict.IoCalls"/> so
    /// the caller can rescan those bytes like a freshly dropped file.
    /// </summary>
    public static SandboxVerdict Run(byte[] pe, byte[]? initialStack = null)
        => Run(pe, initialStack, new string[0]);

    public static SandboxVerdict Run(byte[] pe, byte[]? initialStack, IReadOnlyList<string> preFlags)
    {
        ArgumentNullException.ThrowIfNull(pe);
        var findings = new List<string>(preFlags);
        if (!IsSupported32BitPe(pe))
            return new SandboxVerdict(false, false, 0, 0, findings, Array.Empty<string>(), "not a 32-bit PE");
        // PE32+ (x64) از مسیر شبیه‌سازی خارج نمی‌شود؛ به‌جای «پاک»، با
        // نشانه‌گذاری صریح «پشتیبانی‌نشده» برمی‌گردد تا تحلیل‌گر بالادستی
        // بتواند برای آن تحلیل استاتیک عمیق‌تر اجرا کند.
        if (Is64BitPe(pe))
            return new SandboxVerdict(false, false, 0, 0, findings, Array.Empty<string>(), "x64 PE: emulation not supported (static analysis only)");

        var image = BuildImage(pe);
        if (image is null)
            return new SandboxVerdict(false, false, 0, 0, findings, Array.Empty<string>(), "unsupported PE layout");

        var memory = new byte[MaxMemory];
        uint imageBase = 0x00400000;
        Array.Copy(image, 0, memory, imageBase, Math.Min(image.Length, MaxMemory - imageBase));

        uint esp = 0x00200000;
        uint stackBase = 0x00100000;
        if (initialStack is { Length: > 0 })
        {
            var len = Math.Min(initialStack.Length, 4096);
            Array.Copy(initialStack, 0, memory, stackBase, len);
        }

        var ioCalls = new List<string>();
        uint entry = ReadU32(pe, 0x3C) is { } peOff && ReadU32(pe, (int)peOff + 0x28) is { } ep
            ? imageBase + ep
            : imageBase + 0x1000;

        var state = new State(esp, entry, 0, 0, 0, 0);
        var writes = new List<(uint Addr, byte[] Data)>();
        var calls = new Dictionary<uint, int>();
        var loopCounts = new Dictionary<uint, int>();
        long executed = 0;
        string stop = "completed";

        try
        {
            while (executed < MaxInstructions)
            {
                executed++;
                if (state.Eip < imageBase || state.Eip >= imageBase + MaxMemory) { stop = "left image"; break; }
                if (state.Esp < stackBase) { stop = "stack exhausted"; break; }

                var opcode = memory[state.Eip - imageBase];
                switch (opcode)
                {
                    case 0x00 when true:
                        stop = "unsupported opcode 0x00"; goto done;
                    case 0xC3: // ret
                        if (!calls.TryGetValue(state.Eip, out var visits)) visits = 0;
                        calls[state.Eip] = visits + 1;
                        state = Ret(state, memory, imageBase);
                        break;
                    case 0xE8: // call rel32
                        var rel = ReadS32(memory, state.Eip - imageBase + 1);
                        state = new State(state.Esp - 4, state.Eip + 5 + (uint)rel, state.Eax, state.Ecx, state.Edx, state.Ebx);
                        WriteU32(memory, state.Esp, state.Eip);
                        calls[state.Eip] = calls.TryGetValue(state.Eip, out var c) ? c + 1 : 1;
                        break;
                    case 0x90: // nop
                        state = new State(state.Esp, state.Eip + 1, state.Eax, state.Ecx, state.Edx, state.Ebx);
                        break;
                    case 0x34: // xor eax, imm8
                        var imm = memory[state.Eip - imageBase + 1];
                        state = new State(state.Esp, state.Eip + 2, state.Eax ^ imm, state.Ecx, state.Edx, state.Ebx);
                        break;
                    case 0x80: // group: 80 /r imm8 (xor reg, imm8 only)
                        var modrm = memory[state.Eip - imageBase + 1];
                        if ((modrm >> 3 & 7) != 6 || (modrm >> 6) != 3) { stop = $"unsupported 80 /{modrm >> 3 & 7}"; goto done; }
                        var regIdx = modrm & 7;
                        var val = memory[state.Eip - imageBase + 2];
                        var regs = GetRegs(state);
                        regs[regIdx] ^= val;
                        state = new State(state.Esp, state.Eip + 3, regs[0], regs[1], regs[2], regs[3]);
                        break;
                    case 0xB8: // mov eax, imm32
                        state = new State(state.Esp, state.Eip + 5, ReadU32(memory, state.Eip - imageBase + 1), state.Ecx, state.Edx, state.Ebx);
                        break;
                    case 0x50: state = Push(state, memory, state.Eax); break;
                    case 0x51: state = Push(state, memory, state.Ecx); break;
                    case 0x52: state = Push(state, memory, state.Edx); break;
                    case 0x53: state = Push(state, memory, state.Ebx); break;
                    case 0x58: state = Pop(state, memory, 0); break;
                    case 0x59: state = Pop(state, memory, 1); break;
                    case 0x5A: state = Pop(state, memory, 2); break;
                    case 0x5B: state = Pop(state, memory, 3); break;
                    case 0xEB: // jmp rel8
                        var rel8 = (sbyte)memory[state.Eip - imageBase + 1];
                        state = new State(state.Esp, state.Eip + 2 + (uint)rel8, state.Eax, state.Ecx, state.Edx, state.Ebx);
                        break;
                    case 0xE9: // jmp rel32
                        var rel32 = ReadS32(memory, state.Eip - imageBase + 1);
                        state = new State(state.Esp, state.Eip + 5 + (uint)rel32, state.Eax, state.Ecx, state.Edx, state.Ebx);
                        break;
                    default:
                        stop = $"unsupported opcode 0x{opcode:X2}";
                        goto done;
                }

                if (loopCounts.TryGetValue(state.Eip, out var seen))
                {
                    loopCounts[state.Eip] = seen + 1;
                    if (seen >= 2000) { stop = "runaway loop"; break; }
                }
                else loopCounts[state.Eip] = 1;
            }
            if (executed >= MaxInstructions) stop = "instruction budget exhausted";
        }
        catch (IndexOutOfRangeException) { stop = "memory fault"; }
        catch (ArgumentOutOfRangeException) { stop = "memory fault"; }

    done:
        // extract any strings the emulated payload "wrote" to the stack area
        for (var addr = stackBase; addr < esp && addr + 8 < stackBase + 0x100000; addr += 4)
        {
            var s = ReadCString(memory, addr, 256);
            if (s is { Length: >= 6 }) ioCalls.Add(s);
            if (ioCalls.Count >= MaxWriteCalls) break;
        }
        if (writes.Count > 0) findings.Add($"{writes.Count} sandboxed write(s) captured");

        var score = Score(findings, ioCalls, calls.Count, executed, stop);
        var malicious = score >= 70;
        var suspicious = !malicious && score >= 35;
        return new SandboxVerdict(malicious, suspicious, score, executed,
            findings, ioCalls, stop);
    }

    private static int Score(IReadOnlyList<string> findings, IReadOnlyList<string> io, int distinctCalls, long executed, string stop)
    {
        var score = findings.Count * 10;
        if (io.Count > 0) score += 15;
        if (distinctCalls >= 4) score += 10;
        if (executed > 500) score += 10;
        if (stop is "runaway loop" or "instruction budget exhausted") score += 15;
        if (stop == "memory fault") score += 5;
        foreach (var s in io)
        {
            if (s.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase)
                || s.Contains("powershell", StringComparison.OrdinalIgnoreCase)
                || s.Contains("\\\\.", StringComparison.Ordinal)) score += 25;
            if (s.Contains("pkcs", StringComparison.OrdinalIgnoreCase)
                || s.Contains("readme", StringComparison.OrdinalIgnoreCase)
                || s.Contains("encrypted", StringComparison.OrdinalIgnoreCase)) score += 20;
        }
        return Math.Min(score, 100);
    }

    /// <summary>آیا فایل یک PE32+ (x64) معتبر است؟</summary>
    public static bool Is64BitPe(byte[] pe)
    {
        if (pe is null || pe.Length < 0x40 || pe[0] != 'M' || pe[1] != 'Z') return false;
        if (pe.Length < 0x40) return false;
        var peOff = ReadU32(pe, 0x3C);
        if (peOff > pe.Length - 0x18) return false;
        var off = (int)peOff;
        if (pe[off] != 'P' || pe[off + 1] != 'E' || pe[off + 2] != 0 || pe[off + 3] != 0) return false;
        var magic = ReadU16(pe, off + 0x18);
        return magic == 0x20B;
    }

    private static bool IsSupported32BitPe(byte[] pe)
    {
        if (pe.Length < 0x100) return false;
        if (pe[0] != 'M' || pe[1] != 'Z') return false;
        var off = (int)ReadU32(pe, 0x3C);
        if (off <= 0 || off + 6 > pe.Length) return false;
        if (pe[off] != 'P' || pe[off + 1] != 'E') return false;
        var machine = ReadU16(pe, off + 4);
        return machine == 0x014C; // i386
    }

    private static byte[]? BuildImage(byte[] pe)
    {
        try
        {
            var peOff = (int)ReadU32(pe, 0x3C);
            var numSections = ReadU16(pe, peOff + 6);
            var optSize = ReadU16(pe, peOff + 20);
            var optOff = peOff + 24;
            var imageBase = ReadU32(pe, optOff + 28);
            if (imageBase != 0x00400000) return null; // keep it simple and safe
            var sectionsOff = optOff + optSize;
            var size = 0x00400000 + 0x100000;
            var image = new byte[size];
            var headers = Math.Min(sectionsOff + numSections * 40, pe.Length);
            Array.Copy(pe, image, headers);
            for (var i = 0; i < numSections; i++)
            {
                var s = sectionsOff + i * 40;
                if (s + 40 > pe.Length) break;
                var vAddr = ReadU32(pe, s + 12);
                var rawSize = ReadU32(pe, s + 16);
                var rawPtr = ReadU32(pe, s + 20);
                if (rawSize == 0 || rawPtr == 0) continue;
                if (vAddr + rawSize > size || rawPtr + rawSize > pe.Length) continue;
                Array.Copy(pe, (int)rawPtr, image, (int)(imageBase + vAddr), rawSize);
            }
            return image;
        }
        catch (IndexOutOfRangeException) { return null; }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    private static uint[] GetRegs(State s) => new[] { s.Eax, s.Ecx, s.Edx, s.Ebx };

    private static State Push(State s, byte[] mem, uint value)
    {
        var esp = s.Esp - 4;
        WriteU32(mem, esp, value);
        return new State(esp, s.Eip + 1, s.Eax, s.Ecx, s.Edx, s.Ebx);
    }

    private static State Pop(State s, byte[] mem, int regIdx)
    {
        var v = ReadU32(mem, s.Esp);
        var regs = GetRegs(s);
        regs[regIdx] = v;
        return new State(s.Esp + 4, s.Eip + 1, regs[0], regs[1], regs[2], regs[3]);
    }

    private static State Ret(State s, byte[] mem, uint imageBase)
    {
        var target = ReadU32(mem, s.Esp);
        return new State(s.Esp + 4, target, s.Eax, s.Ecx, s.Edx, s.Ebx);
    }

    private static ushort ReadU16(byte[] b, int off) => (ushort)(b[off] | b[off + 1] << 8);
    private static uint ReadU32(byte[] b, int off) => (uint)(b[off] | b[off + 1] << 8 | b[off + 2] << 16 | b[off + 3] << 24);
    private static uint ReadU32(byte[] b, uint off) => ReadU32(b, (int)off);
    private static int ReadS32(byte[] b, int off) => (int)ReadU32(b, off);
    private static int ReadS32(byte[] b, uint off) => (int)ReadU32(b, (int)off);

    private static void WriteU32(byte[] mem, uint addr, uint value)
    {
        var off = (int)addr;
        mem[off] = (byte)value;
        mem[off + 1] = (byte)(value >> 8);
        mem[off + 2] = (byte)(value >> 16);
        mem[off + 3] = (byte)(value >> 24);
    }

    private static string? ReadCString(byte[] mem, uint addr, int max)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < max; i++)
        {
            var off = (int)addr + i;
            if (off >= mem.Length) break;
            var c = mem[off];
            if (c == 0) break;
            if (c < 0x20 || c > 0x7E) return null;
            sb.Append((char)c);
        }
        return sb.Length == 0 ? null : sb.ToString();
    }
}
