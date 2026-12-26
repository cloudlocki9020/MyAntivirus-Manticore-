using System.Buffers.Binary;
using System.Text;

namespace Manticore.Core.Signatures;

public sealed record UpxUnpackResult(byte[] Payload, string Method, int CompressedLength, string Format);

/// <summary>
/// بازکن ایستای فایل‌های PE بسته‌بندی‌شده با UPX. بدون اجرای کد، PackHeader را در هدر
/// پیدا و اعتبارسنجی می‌کند و بلوک فشرده را با NRV2B/NRV2D/NRV2E (LE32) به داده اصلی
/// برمی‌گرداند تا موتور امضاها محتوای فشرده‌شده را هم ببیند. متدهای دیگر (LZMA/ZSTD)
/// باز نمی‌شوند و null برمی‌گردانند.
/// </summary>
public static class UpxUnpacker
{
    private const int MaxUncompressedBytes = 128 * 1024 * 1024;
    private const int PackHeaderSize = 32;
    private const byte FormatW32PeI386 = 9;
    private const byte FormatW64PeAmd64 = 36;
    private const byte MethodNrv2bLe32 = 2;
    private const byte MethodNrv2dLe32 = 5;
    private const byte MethodNrv2eLe32 = 8;

    private readonly record struct PeSection(string Name, uint RawPointer, uint RawSize);

    /// <summary>آیا فایل نشانه‌های UPX قابل‌بازکردن (NRV) را دارد؟</summary>
    public static bool LooksPacked(byte[] data) => LooksPacked(data.AsSpan());

    /// <summary>نسخهٔ span: بدون کپی بافر برای مسیر اسکن.</summary>
    public static bool LooksPacked(ReadOnlySpan<byte> data) => FindPackHeader(data, out _, out _, out _);

    public static UpxUnpackResult? TryUnpack(byte[] data) => TryUnpack(data.AsSpan());

    /// <summary>نسخهٔ span: داده‌های UPX مستقیماً از بافر اسکن خوانده می‌شود.</summary>
    public static UpxUnpackResult? TryUnpack(ReadOnlySpan<byte> data)
    {
        if (!FindPackHeader(data, out var header, out var dataStart, out var method)) return null;
        var uLen = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(header + 16, 4));
        var cLen = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(header + 20, 4));
        if (uLen == 0 || uLen > MaxUncompressedBytes || cLen == 0) return null;
        if (!TryReadUInt(dataStart, cLen, data.Length, out var compressedStart)) return null;
        var payload = new byte[uLen];
        var ok = method switch
        {
            MethodNrv2bLe32 => Nrv2bLe32(data, compressedStart, (int)cLen, payload),
            MethodNrv2dLe32 => Nrv2dLe32(data, compressedStart, (int)cLen, payload),
            MethodNrv2eLe32 => Nrv2eLe32(data, compressedStart, (int)cLen, payload),
            _ => false
        };
        if (!ok) return null;
        var format = data[header + 5] == FormatW64PeAmd64 ? "win64/pe" : "win32/pe";
        var methodName = method switch
        {
            MethodNrv2bLe32 => "NRV2B-LE32",
            MethodNrv2dLe32 => "NRV2D-LE32",
            MethodNrv2eLe32 => "NRV2E-LE32",
            _ => "unknown"
        };
        return new UpxUnpackResult(payload, methodName, (int)cLen, format);
    }

    private static bool TryReadUInt(int start, uint length, int total, out int l)
    {
        l = 0;
        if (length == 0 || start < 0 || start >= total) return false;
        if (start + (long)length > total) return false;
        l = start;
        return true;
    }

    private static bool FindPackHeader(ReadOnlySpan<byte> data, out int headerOffset, out int dataStart, out byte method)
    {
        headerOffset = -1;
        dataStart = -1;
        method = 0;
        if (!TryGetPeSections(data, out var sections, out var headerLimit)) return false;
        var upx1Raw = -1;
        var hasUpxSection = false;
        foreach (var s in sections)
        {
            if (s.Name.Equals("UPX1", StringComparison.Ordinal) && s.RawSize > 0) upx1Raw = s.RawPointer <= int.MaxValue ? (int)s.RawPointer : -1;
            if (s.Name.StartsWith("UPX", StringComparison.Ordinal)) hasUpxSection = true;
        }
        if (!hasUpxSection) return false;

        var limit = Math.Min(headerLimit > 0 ? headerLimit : Math.Min(data.Length, 0x1000), data.Length - PackHeaderSize);
        for (var off = 0; off <= limit; off++)
        {
            if (data[off] != (byte)'U' || data[off + 1] != (byte)'P'
                || data[off + 2] != (byte)'X' || data[off + 3] != (byte)'!') continue;
            var version = data[off + 4];
            var format = data[off + 5];
            var candidateMethod = data[off + 6];
            if (version < 10 || version > 64) continue;
            if (format is not (FormatW32PeI386 or FormatW64PeAmd64)) continue;
            if (candidateMethod is not (MethodNrv2bLe32 or MethodNrv2dLe32 or MethodNrv2eLe32)) continue;
            if (data[off + PackHeaderSize - 1] != PackHeaderChecksum(data, off)) continue;

            var uLen = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 16, 4));
            var cLen = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 20, 4));
            if (uLen == 0 || uLen > MaxUncompressedBytes || cLen == 0) continue;

            var start = upx1Raw > 0 ? upx1Raw : off + PackHeaderSize;
            if (start <= 0 || start + (long)cLen > data.Length) continue;
            headerOffset = off;
            dataStart = start;
            method = candidateMethod;
            return true;
        }
        return false;
    }

    private static byte PackHeaderChecksum(ReadOnlySpan<byte> data, int headerOffset)
    {
        uint sum = 0;
        for (var i = 4; i < PackHeaderSize - 1; i++) sum += data[headerOffset + i];
        return (byte)(sum % 251);
    }

    private static bool TryGetPeSections(ReadOnlySpan<byte> data, out List<PeSection> sections, out int headerLimit)
    {
        sections = new List<PeSection>();
        headerLimit = 0;
        if (data.Length < 0x40 || data[0] != (byte)'M' || data[1] != (byte)'Z') return false;
        var peOffset = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(0x3C, 4));
        if (peOffset <= 0 || peOffset > data.Length - 24) return false;
        if (data[peOffset] != (byte)'P' || data[peOffset + 1] != (byte)'E'
            || data[peOffset + 2] != 0 || data[peOffset + 3] != 0) return false;
        var coff = peOffset + 4;
        var sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coff + 2, 2));
        var optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coff + 16, 2));
        var optional = coff + 20;
        if (sectionCount is <= 0 or > 96 || optionalSize < 64) return false;
        if (optional + optionalSize + sectionCount * 40 > data.Length) return false;
        var magic = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(optional, 2));
        if (magic is not (0x10B or 0x20B)) return false;

        var minRaw = uint.MaxValue;
        var sectionsStart = optional + optionalSize;
        for (var i = 0; i < sectionCount; i++)
        {
            var at = sectionsStart + i * 40;
            var nameLen = 0;
            while (nameLen < 8 && data[at + nameLen] != 0) nameLen++;
            var name = Encoding.ASCII.GetString(data.Slice(at, nameLen));
            var rawSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(at + 16, 4));
            var rawPointer = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(at + 20, 4));
            sections.Add(new PeSection(name, rawPointer, rawSize));
            if (rawSize > 0 && rawPointer > 0 && rawPointer < minRaw) minRaw = rawPointer;
        }
        headerLimit = minRaw == uint.MaxValue ? 0 : minRaw <= int.MaxValue ? (int)minRaw : 0;
        return true;
    }

    private ref struct BitReader
    {
        private readonly ReadOnlySpan<byte> _src;
        private readonly int _end;
        private int _pos;
        private int _bitsLeft;
        private uint _buffer;

        public BitReader(ReadOnlySpan<byte> src, int start, int length)
        {
            _src = src;
            _pos = start;
            _end = start + length;
        }

        public uint GetBit()
        {
            if (_bitsLeft > 0)
            {
                _bitsLeft--;
                return (_buffer >> _bitsLeft) & 1u;
            }
            if (_pos + 4 > _end) throw new InvalidDataException("UPX stream overrun.");
            _buffer = BinaryPrimitives.ReadUInt32LittleEndian(_src.Slice(_pos, 4));
            _pos += 4;
            _bitsLeft = 31;
            return (_buffer >> 31) & 1u;
        }

        public byte ReadByte()
        {
            if (_pos >= _end) throw new InvalidDataException("UPX stream overrun.");
            return _src[_pos++];
        }
    }

    private static bool Nrv2bLe32(ReadOnlySpan<byte> src, int start, int length, byte[] dst)
    {
        var r = new BitReader(src, start, length);
        var olen = 0;
        uint lastOff = 1;
        try
        {
            while (true)
            {
                while (r.GetBit() != 0)
                {
                    if (olen >= dst.Length) return false;
                    dst[olen++] = r.ReadByte();
                }
                uint mOff = 1;
                do
                {
                    mOff = mOff * 2 + r.GetBit();
                    if (mOff > 0xffffffu + 3) return false;
                } while (r.GetBit() == 0);
                if (mOff == 2)
                {
                    mOff = lastOff;
                }
                else
                {
                    mOff = (mOff - 3) * 256 + r.ReadByte();
                    if (mOff == uint.MaxValue) break;
                    lastOff = ++mOff;
                }
                uint mLen = r.GetBit();
                mLen = mLen * 2 + r.GetBit();
                if (mLen == 0)
                {
                    mLen++;
                    do
                    {
                        mLen = mLen * 2 + r.GetBit();
                        if (mLen >= (uint)dst.Length) return false;
                    } while (r.GetBit() == 0);
                    mLen += 2;
                }
                mLen += mOff > 0xd00 ? 1u : 0u;
                if (mOff > (uint)olen || olen + (long)mLen >= dst.Length) return false;
                var mPos = olen - (int)mOff;
                dst[olen++] = dst[mPos++];
                do { dst[olen++] = dst[mPos++]; } while (--mLen > 0);
            }
            return olen == dst.Length;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private static bool Nrv2dLe32(ReadOnlySpan<byte> src, int start, int length, byte[] dst)
    {
        var r = new BitReader(src, start, length);
        var olen = 0;
        uint lastOff = 1;
        try
        {
            while (true)
            {
                while (r.GetBit() != 0)
                {
                    if (olen >= dst.Length) return false;
                    dst[olen++] = r.ReadByte();
                }
                uint mOff = 1;
                while (true)
                {
                    mOff = mOff * 2 + r.GetBit();
                    if (mOff > 0xffffffu + 3) return false;
                    if (r.GetBit() != 0) break;
                    mOff = (mOff - 1) * 2 + r.GetBit();
                }
                uint mLen;
                if (mOff == 2)
                {
                    mOff = lastOff;
                    mLen = r.GetBit();
                }
                else
                {
                    mOff = (mOff - 3) * 256 + r.ReadByte();
                    if (mOff == uint.MaxValue) break;
                    mLen = (mOff ^ uint.MaxValue) & 1u;
                    mOff >>= 1;
                    lastOff = ++mOff;
                }
                mLen = mLen * 2 + r.GetBit();
                if (mLen == 0)
                {
                    mLen++;
                    do
                    {
                        mLen = mLen * 2 + r.GetBit();
                        if (mLen >= (uint)dst.Length) return false;
                    } while (r.GetBit() == 0);
                    mLen += 2;
                }
                mLen += mOff > 0x500 ? 1u : 0u;
                if (mOff > (uint)olen || olen + (long)mLen >= dst.Length) return false;
                var mPos = olen - (int)mOff;
                dst[olen++] = dst[mPos++];
                do { dst[olen++] = dst[mPos++]; } while (--mLen > 0);
            }
            return olen == dst.Length;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private static bool Nrv2eLe32(ReadOnlySpan<byte> src, int start, int length, byte[] dst)
    {
        var r = new BitReader(src, start, length);
        var olen = 0;
        uint lastOff = 1;
        try
        {
            while (true)
            {
                while (r.GetBit() != 0)
                {
                    if (olen >= dst.Length) return false;
                    dst[olen++] = r.ReadByte();
                }
                uint mOff = 1;
                while (true)
                {
                    mOff = mOff * 2 + r.GetBit();
                    if (mOff > 0xffffffu + 3) return false;
                    if (r.GetBit() != 0) break;
                    mOff = (mOff - 1) * 2 + r.GetBit();
                }
                uint mLen;
                if (mOff == 2)
                {
                    mOff = lastOff;
                    mLen = r.GetBit();
                }
                else
                {
                    mOff = (mOff - 3) * 256 + r.ReadByte();
                    if (mOff == uint.MaxValue) break;
                    mLen = (mOff ^ uint.MaxValue) & 1u;
                    mOff >>= 1;
                    lastOff = ++mOff;
                }
                if (mLen != 0)
                {
                    mLen = 1 + r.GetBit();
                }
                else if (r.GetBit() != 0)
                {
                    mLen = 3 + r.GetBit();
                }
                else
                {
                    mLen++;
                    do
                    {
                        mLen = mLen * 2 + r.GetBit();
                        if (mLen >= (uint)dst.Length) return false;
                    } while (r.GetBit() == 0);
                    mLen += 3;
                }
                mLen += mOff > 0x500 ? 1u : 0u;
                if (mOff > (uint)olen || olen + (long)mLen >= dst.Length) return false;
                var mPos = olen - (int)mOff;
                dst[olen++] = dst[mPos++];
                do { dst[olen++] = dst[mPos++]; } while (--mLen > 0);
            }
            return olen == dst.Length;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }
}
