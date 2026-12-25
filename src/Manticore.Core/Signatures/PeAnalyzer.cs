using System.Security.Cryptography;
using System.Text;

namespace Manticore.Core.Signatures;

/// <summary>نتیجه‌ی تحلیل ایستا و امن یک فایل PE (بدون اجرای کد).</summary>
public sealed record PeAnalysis(
    bool IsPe,
    string? Imphash,
    bool HasAuthenticode,
    double MaxSectionEntropy,
    bool EntryPointOutsideSections,
    bool HasWritableExecutableSection,
    IReadOnlyList<string> SuspiciousImports,
    int SectionCount)
{
    public static readonly PeAnalysis NotPe =
        new(false, null, false, 0, false, false, Array.Empty<string>(), 0);

    public IReadOnlyList<string> Imports { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> PackerSectionNames { get; init; } = Array.Empty<string>();
    public bool HasTlsCallbacks { get; init; }
    public int OverlaySize { get; init; }
}

/// <summary>
/// تحلیل‌گر PE با مرزهای اکید: هیچ آفستی بدون بررسی محدوده خوانده نمی‌شود
/// و حجم کار (تعداد بخش، import، طول نام‌ها) سقف دارد.
/// </summary>
public static class PeAnalyzer
{
    private const int MaxSections = 96;
    private const int MaxImports = 4096;
    private const int MaxNameLength = 256;
    private const int MaxImportDescriptors = 256;
    private const int MaxEntropyBytes = 1024 * 1024;

    private static readonly HashSet<string> InjectedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx",
        "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "RtlCreateUserThread"
    };

    private static readonly HashSet<string> KeyloggerNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState", "MapVirtualKeyA"
    };

    private static readonly HashSet<string> RansomwareNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CryptEncrypt", "CryptGenKey", "CryptAcquireContextW", "BCryptEncrypt",
        "FindFirstFileW", "MoveFileExW", "DeleteVolumeMountPointW"
    };

    private static readonly HashSet<string> PackerSectionNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "UPX0", "UPX1", "UPX2", ".aspack", ".adata", "ASPack", ".themida", ".winlice",
        ".vmp0", ".vmp1", ".enigma1", ".enigma2", ".pec", ".packed", ".RLPack",
        ".petite", ".MPRESS1", ".MPRESS2", ".nsp0", ".nsp1", ".boom", ".CCG",
        ".perplex", ".shrink", ".yP"
    };

    public static PeAnalysis Analyze(ReadOnlySpan<byte> data)
    {
        if (data.Length < 0x40 || data[0] != (byte)'M' || data[1] != (byte)'Z') return PeAnalysis.NotPe;
        var peOffset = ReadInt32(data, 0x3C);
        if (peOffset <= 0 || peOffset > data.Length - 24) return PeAnalysis.NotPe;
        if (data[peOffset] != (byte)'P' || data[peOffset + 1] != (byte)'E'
            || data[peOffset + 2] != 0 || data[peOffset + 3] != 0) return PeAnalysis.NotPe;

        var coff = peOffset + 4;
        var sectionCount = ReadUInt16(data, coff + 2);
        var optionalSize = ReadUInt16(data, coff + 16);
        var optional = coff + 20;
        if (sectionCount <= 0 || sectionCount > MaxSections || optionalSize < 64) return PeAnalysis.NotPe;
        var magic = ReadUInt16(data, optional);
        if (magic is not (0x10B or 0x20B)) return PeAnalysis.NotPe;
        var imageBaseSize = magic == 0x20B ? 0x70 : 0x60;
        if (optionalSize < imageBaseSize) return PeAnalysis.NotPe;

        var directoryCount = ReadUInt32(data, optional + (magic == 0x20B ? 108 : 92));
        var directories = optional + imageBaseSize;
        var hasAuthenticode = false;
        if (directoryCount > 4 && directories + 5 * 8 <= data.Length)
            hasAuthenticode = ReadUInt32(data, directories + 4 * 8) != 0 && ReadUInt32(data, directories + 4 * 8 + 4) != 0;

        var importRva = directoryCount > 1 && directories + 2 * 8 <= data.Length
            ? ReadUInt32(data, directories + 1 * 8) : 0;

        var entryPoint = ReadUInt32(data, optional + 16);
        var sections = new List<(uint VirtualAddress, uint VirtualSize, uint RawPointer, uint RawSize, uint Characteristics)>();
        var packerSections = new List<string>();
        var sectionsStart = optional + optionalSize;
        for (var i = 0; i < sectionCount; i++)
        {
            var at = sectionsStart + i * 40;
            if (at + 40 > data.Length) break;
            var rawName = data.Slice(at, 8);
            var nul = rawName.IndexOf((byte)0);
            if (nul >= 0) rawName = rawName[..nul];
            var sectionName = Encoding.ASCII.GetString(rawName).Trim();
            if (sectionName.Length > 0 && PackerSectionNames.Contains(sectionName)) packerSections.Add(sectionName);
            sections.Add((
                ReadUInt32(data, at + 12), ReadUInt32(data, at + 8),
                ReadUInt32(data, at + 20), ReadUInt32(data, at + 16),
                ReadUInt32(data, at + 36)));
        }

        var entryInside = sections.Count == 0 || sections.Any(s =>
            entryPoint >= s.VirtualAddress
            && entryPoint < (ulong)s.VirtualAddress + Math.Max((ulong)s.VirtualSize, s.RawSize));

        var writableExecutable = sections.Any(s =>
            (s.Characteristics & 0x20000000) != 0 && (s.Characteristics & 0x80000000) != 0);

        var maxEntropy = 0d;
        foreach (var s in sections)
        {
            if (s.RawSize == 0 || s.RawPointer >= data.Length) continue;
            var size = (int)Math.Min(Math.Min(s.RawSize, (uint)data.Length - s.RawPointer), MaxEntropyBytes);
            if (size <= 0) continue;
            maxEntropy = Math.Max(maxEntropy, ShannonEntropy(data.Slice((int)s.RawPointer, size)));
        }

        var maxRawEnd = sections.Count == 0 ? 0UL : sections.Max(s => (ulong)s.RawPointer + s.RawSize);
        var overlaySize = maxRawEnd > 0 && (ulong)data.Length > maxRawEnd
            ? (int)Math.Min((ulong)data.Length - maxRawEnd, int.MaxValue) : 0;

        var hasTlsCallbacks = false;
        if (directoryCount > 9 && directories + 10 * 8 <= data.Length)
        {
            var tlsRva = ReadUInt32(data, directories + 9 * 8);
            var tlsSize = ReadUInt32(data, directories + 9 * 8 + 4);
            var minimumTlsSize = magic == 0x20B ? 40u : 24u;
            if (tlsRva != 0 && tlsSize >= minimumTlsSize)
            {
                var tlsOffset = RvaToOffset(sections, tlsRva);
                if (tlsOffset >= 0 && tlsOffset + (int)minimumTlsSize <= data.Length)
                {
                    var callbackVa = ReadUInt64(data, tlsOffset + (magic == 0x20B ? 24 : 12));
                    var imageBase = magic == 0x20B
                        ? ReadUInt64(data, optional + 24)
                        : ReadUInt32(data, optional + 28);
                    if (callbackVa > imageBase && callbackVa - imageBase <= uint.MaxValue)
                    {
                        var callbackOffset = RvaToOffset(sections, (uint)(callbackVa - imageBase));
                        var pointerSize = magic == 0x20B ? 8 : 4;
                        if (callbackOffset >= 0 && callbackOffset + pointerSize <= data.Length)
                            hasTlsCallbacks = (magic == 0x20B
                                ? ReadUInt64(data, callbackOffset)
                                : ReadUInt32(data, callbackOffset)) != 0;
                    }
                }
            }
        }

        var imports = importRva == 0 ? new List<string>()
            : ReadImports(data, sections, importRva, magic == 0x20B);
        var imphash = imports.Count == 0 ? null : Imphash(imports);
        var suspicious = ClassifyImports(imports);

        return new PeAnalysis(true, imphash, hasAuthenticode, Math.Round(maxEntropy, 3),
            !entryInside, writableExecutable, suspicious, sections.Count)
        {
            Imports = imports,
            PackerSectionNames = packerSections,
            HasTlsCallbacks = hasTlsCallbacks,
            OverlaySize = overlaySize
        };
    }

    public static IReadOnlyList<string> ClassifyImports(IEnumerable<string> importList)
    {
        var imports = importList.ToList();
        var reasons = new List<string>();
        var names = new HashSet<string>(imports.Select(i => i[(i.IndexOf('.') + 1)..]), StringComparer.OrdinalIgnoreCase);
        if (names.Overlaps(InjectedNames) && names.Contains("VirtualAllocEx") && names.Contains("WriteProcessMemory"))
            reasons.Add("process injection API set (VirtualAllocEx + WriteProcessMemory + remote thread)");
        // SetWindowsHookEx/GetAsyncKeyState در هر برنامه‌ای که کلید میان‌بر دارد
        // (Discord، Steam، OBS، هر بازی) هست؛ به‌تنهایی «کی‌لاگر» نیست. فقط با
        // مجموعه‌ی کامل (نصب hook + خواندن وضعیت کلید) و یک نشانه‌ی ارسال داده.
        if (names.Contains("SetWindowsHookExA") && names.Contains("GetAsyncKeyState")
            && (names.Contains("InternetOpenA") || names.Contains("HttpSendRequestA")))
            reasons.Add("keystroke capture API set");
        // CryptEncrypt + FindFirstFileW در هر نصب‌کننده، آرشیوساز و ابزار پشتیبان‌گیری
        // هست. مجموعه‌ی کامل رمزگذاری انبوه (کلید + رمز + تغییر نام/حذف فایل) لازم است.
        if (names.Contains("CryptEncrypt") && names.Contains("CryptGenKey")
            && (names.Contains("MoveFileExW") || names.Contains("DeleteVolumeMountPointW")))
            reasons.Add("mass file encryption API set");
        // LoadLibraryA + GetProcAddress + IsDebuggerPresent تقریباً در هر برنامه‌ی
        // واقعی هست (بارگذاری کتابخانه‌های پلاگین، delay-load، JIT). قبلاً همین
        // یک نشانه‌ی «مجموعه API مشکوک» می‌ساخت و فایل‌های سالم را تهدید می‌کرد.
        // فقط وقتی می‌شماریم که یک نشانه‌ی واقعیِ تزریق هم همراهش باشد.
        if (names.Contains("IsDebuggerPresent") && names.Contains("LoadLibraryA") && names.Contains("GetProcAddress")
            && reasons.Count > 0)
            reasons.Add("runtime API resolution with anti-debug checks");
        return reasons;
    }

    /// <summary>imphash استاندارد: MD5 از فهرست مرتب «کتابخانه.تابع» با حروف کوچک.</summary>
    public static string Imphash(IEnumerable<string> imports)
    {
        var canonical = string.Join(',', imports.Select(NormalizeImport));
        return Convert.ToHexString(MD5.HashData(Encoding.ASCII.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string NormalizeImport(string import)
    {
        var dot = import.IndexOf('.');
        if (dot <= 0) return import.ToLowerInvariant();
        var library = import[..dot].ToLowerInvariant();
        foreach (var suffix in new[] { ".dll", ".sys", ".ocx" })
            if (library.EndsWith(suffix, StringComparison.Ordinal)) library = library[..^suffix.Length];
        return library + import[dot..].ToLowerInvariant();
    }

    private static List<string> ReadImports(ReadOnlySpan<byte> data,
        List<(uint VirtualAddress, uint VirtualSize, uint RawPointer, uint RawSize, uint Characteristics)> sections,
        uint importRva, bool pe32Plus)
    {
        var result = new List<string>();
        var offset = RvaToOffset(sections, importRva);
        if (offset < 0) return result;
        var entrySize = pe32Plus ? 8 : 4;
        for (var descriptor = 0; descriptor < MaxImportDescriptors; descriptor++)
        {
            var at = offset + descriptor * 20;
            if (at + 20 > data.Length) break;
            var nameRva = ReadUInt32(data, at + 12);
            var thunkRva = ReadUInt32(data, at);
            if (nameRva == 0 && thunkRva == 0) break;
            var nameOffset = RvaToOffset(sections, nameRva);
            if (nameOffset < 0) continue;
            var library = ReadAsciiZ(data, nameOffset);
            if (string.IsNullOrEmpty(library)) continue;
            var libraryBase = library;
            foreach (var suffix in new[] { ".dll", ".sys", ".ocx" })
                if (libraryBase.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    libraryBase = libraryBase[..^suffix.Length];
                    break;
                }
            if (thunkRva == 0) continue;
            var thunkOffset = RvaToOffset(sections, thunkRva);
            if (thunkOffset < 0) continue;
            for (var i = 0; i < MaxImports && result.Count < MaxImports; i++)
            {
                var entry = thunkOffset + i * entrySize;
                if (entry < 0 || entry + entrySize > data.Length) break;
                var value = pe32Plus ? ReadUInt64(data, entry) : ReadUInt32(data, entry);
                if (value == 0) break;
                var ordinalFlag = pe32Plus ? 0x8000000000000000UL : 0x80000000UL;
                if ((value & ordinalFlag) != 0) { result.Add($"{libraryBase}.#{value & 0xFFFF}"); continue; }
                if (value > int.MaxValue) break;
                var functionOffset = RvaToOffset(sections, (uint)value);
                if (functionOffset < 0) break;
                var function = ReadAsciiZ(data, functionOffset + 2);
                if (!string.IsNullOrEmpty(function)) result.Add($"{libraryBase}.{function}");
                if (result.Count >= MaxImports) break;
            }
        }
        return result;
    }

    private static int RvaToOffset(
        List<(uint VirtualAddress, uint VirtualSize, uint RawPointer, uint RawSize, uint Characteristics)> sections,
        uint rva)
    {
        foreach (var s in sections)
        {
            var size = Math.Max((ulong)s.VirtualSize, s.RawSize);
            if (rva < s.VirtualAddress || rva >= (ulong)s.VirtualAddress + size) continue;
            var delta = rva - s.VirtualAddress;
            if (delta >= s.RawSize) return -1;
            var raw = (ulong)s.RawPointer + delta;
            return raw <= int.MaxValue ? (int)raw : -1;
        }
        return -1;
    }

    private static string ReadAsciiZ(ReadOnlySpan<byte> data, int offset)
    {
        if (offset < 0 || offset >= data.Length) return string.Empty;
        var max = Math.Min(MaxNameLength, data.Length - offset);
        var slice = data.Slice(offset, max);
        var end = slice.IndexOf((byte)0);
        if (end <= 0) return string.Empty;
        slice = slice[..end];
        foreach (var b in slice)
            if (b < 0x20 || b > 0x7E) return string.Empty;
        return Encoding.ASCII.GetString(slice);
    }

    private static double ShannonEntropy(ReadOnlySpan<byte> data)
    {
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double entropy = 0;
        var total = (double)data.Length;
        for (var i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            var p = counts[i] / total;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static ushort ReadUInt16(ReadOnlySpan<byte> data, int offset) =>
        offset >= 0 && offset + 2 <= data.Length ? (ushort)(data[offset] | data[offset + 1] << 8) : (ushort)0;

    private static uint ReadUInt32(ReadOnlySpan<byte> data, int offset) =>
        offset >= 0 && offset + 4 <= data.Length
            ? (uint)(data[offset] | data[offset + 1] << 8 | data[offset + 2] << 16 | data[offset + 3] << 24)
            : 0;

    private static ulong ReadUInt64(ReadOnlySpan<byte> data, int offset) =>
        offset >= 0 && offset + 8 <= data.Length
            ? (ulong)ReadUInt32(data, offset) | (ulong)ReadUInt32(data, offset + 4) << 32
            : 0;

    private static int ReadInt32(ReadOnlySpan<byte> data, int offset) => unchecked((int)ReadUInt32(data, offset));
}
