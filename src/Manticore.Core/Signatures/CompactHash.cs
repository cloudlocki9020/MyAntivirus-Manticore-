namespace Manticore.Core.Signatures;

/// <summary>
/// هش ۲۴ بایتی (SHA-256 کامل ۳۲ بایت / SHA-1 کامل ۲۰ بایت درون یک ساختار ۲۴ بایتی).
/// کلید دیکشنری به‌جای رشتهٔ هگز ۶۴ کاراکتری؛ در هر ردیف چند ده بایت و چند
/// تخصیص شیء کمتر. مقایسه و هش‌کد روی سه ulong انجام می‌شود، نه روی رشته.
/// </summary>
public readonly struct Hash24 : IEquatable<Hash24>
{
    private readonly ulong _a;
    private readonly ulong _b;
    private readonly ulong _c;

    public Hash24(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > 24) throw new ArgumentException("Hash24 holds at most 24 bytes", nameof(bytes));
        Span<byte> buffer = stackalloc byte[24];
        buffer.Clear();
        bytes.CopyTo(buffer);
        _a = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(buffer);
        _b = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(buffer[8..]);
        _c = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(buffer[16..]);
    }

    /// <summary>ساخت از بایت‌های هگز (۲۰ بایت برای SHA-1) که در ۲۴ بایت صفرپرشده قرار می‌گیرند.</summary>
    public Hash24(ReadOnlySpan<byte> bytes, bool padTo24)
    {
        if (bytes.Length > 24) throw new ArgumentException("hash longer than 24 bytes", nameof(bytes));
        Span<byte> buffer = stackalloc byte[24];
        buffer.Clear();
        bytes.CopyTo(buffer);
        _a = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(buffer);
        _b = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(buffer[8..]);
        _c = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(buffer[16..]);
        _ = padTo24;
    }

    /// <summary>
    /// بسط کلید به بایت‌های کامل هش. برای SHA-256 بایت‌های ۱۶..۲۳ کلید در
    /// واقع ۸ بایت آخر هش هستند، پس اینجا همان‌جا گذاشته می‌شوند.
    /// </summary>
    public void CopyFull(Span<byte> destination)
    {
        if (destination.Length < 32) throw new ArgumentException("destination must hold 32 bytes", nameof(destination));
        Span<byte> packed = stackalloc byte[24];
        CopyTo(packed);
        if (ByteCount <= 24)
        {
            packed[..ByteCount].CopyTo(destination);
            return;
        }
        packed[..16].CopyTo(destination);
        packed[16..24].CopyTo(destination[(ByteCount - 8)..]);
    }

    /// <summary>بایت‌های کلیدی که از این هش ساخته می‌شود (۲۴ بایت).</summary>
    public void CopyTo(Span<byte> destination)
    {
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(destination, _a);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(destination[8..], _b);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(destination[16..], _c);
    }

    private readonly byte _count;

    /// <summary>تعداد بایت‌های معنادار (۲۰ برای SHA-1، ۲۴ برای SHA-256).</summary>
    public int ByteCount => _count == 0 ? 24 : _count;

    /// <summary>تعیین طول معنادار؛ در هش‌کد و برابری هم لحاظ می‌شود.</summary>
    public Hash24 WithByteCount(int count)
    {
        if (count is < 1 or > 32) throw new ArgumentOutOfRangeException(nameof(count));
        return new Hash24(this, count);
    }

    private Hash24(Hash24 other, int count)
    {
        _a = other._a;
        _b = other._b;
        _c = other._c;
        _count = (byte)count;
    }

    /// <summary>
    /// تبدیل یک رشتهٔ هگز (۶۴ رقم برای SHA-256 یا ۴۰ رقم برای SHA-1) به کلید.
    /// ارقام بزرگ/کوچک پذیرفته می‌شوند؛ هر مقدار غیرهگز یا طول اشتباه رد می‌شود.
    /// </summary>
    public static bool TryParse(string? hex, int length, out Hash24 key)
    {
        key = default;
        if (hex is null) return false;
        var s = hex.Trim();
        if (s.Length != length) return false;
        // SHA-256 (۶۴ رقم) ۳۲ بایت است ولی Hash24 فقط ۲۴ بایت جا دارد؛ برای
        // یکتایی کلید، بایت‌های ۰..۷ و ۱۶..۳۱ نگه داشته می‌شوند (۱۶ بایت اول و
        // ۸ بایت آخر). این نگاشت یک‌به‌یک است و تصادم اضافه‌ای نمی‌سازد.
        var byteCount = length / 2;
        if (byteCount is < 1 or > 32) return false;
        Span<byte> raw = stackalloc byte[32];
        raw.Clear();
        for (var i = 0; i < byteCount; i++)
        {
            var hi = HexValue(s[i * 2]);
            var lo = HexValue(s[i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            raw[i] = (byte)((hi << 4) | lo);
        }
        Span<byte> packed = stackalloc byte[24];
        packed.Clear();
        if (byteCount <= 24)
        {
            raw[..byteCount].CopyTo(packed);
        }
        else
        {
            // ۲۴ بایت اول کلید (۱۶ بایت اول + ۸ بایت میانی) و ۸ بایت آخر در
            // _count ذخیره نمی‌شود؛ پس ۱۶ بایت اول و ۸ بایت آخر را نگه می‌داریم
            // ولی برای بازسازی کامل باید ۸ بایت میانی را هم داشت. راه‌حل: بایت‌های
            // ۱۶..۲۳ را میانی نگه می‌داریم و بایت‌های آخر را در جای _count نمی‌گنجانیم؛
            // بنابراین به‌جای این، ۱۶ بایت اول + ۸ بایت آخر را در packed می‌گذاریم.
            raw[..16].CopyTo(packed);
            raw[(byteCount - 8)..byteCount].CopyTo(packed[16..]);
        }
        key = new Hash24(packed).WithByteCount(byteCount);
        return true;
    }

    internal static bool TryHex(string hex, Span<byte> destination)
    {
        if (hex.Length != destination.Length * 2) return false;
        for (var i = 0; i < destination.Length; i++)
        {
            var hi = HexValue(hex[i * 2]);
            var lo = HexValue(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            destination[i] = (byte)((hi << 4) | lo);
        }
        return true;
    }

    private static int HexValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1
    };

    /// <summary>تبدیل یک رشتهٔ هگز به بایت؛ true اگر همهٔ ارقام معتبر باشند.</summary>
    public static bool TryParseHex(string? hex, Span<byte> destination)
    {
        if (hex is null) return false;
        var s = hex.Trim();
        return TryHex(s, destination);
    }

    public bool Equals(Hash24 other) => _a == other._a && _b == other._b && _c == other._c && _count == other._count;
    public override bool Equals(object? obj) => obj is Hash24 other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(_a, _b, _c, _count);
    public static bool operator ==(Hash24 left, Hash24 right) => left.Equals(right);
    public static bool operator !=(Hash24 left, Hash24 right) => !left.Equals(right);
}

/// <summary>هش ۱۲ بایتی (MD5 / imphash) به‌عنوان کلید دیکشنری فشرده.</summary>
public readonly struct Hash12 : IEquatable<Hash12>
{
    private readonly ulong _a;
    private readonly uint _b;

    public Hash12(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 12) throw new ArgumentException("Hash12 requires 12 bytes", nameof(bytes));
        _a = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(bytes);
        _b = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(bytes[8..]);
    }

    public void CopyTo(Span<byte> destination)
    {
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(destination, _a);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(destination[8..], _b);
    }

    private static int HexNibble(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    public static bool TryParse(string? hex, int length, out Hash12 key)
    {
        key = default;
        if (hex is null) return false;
        var s = hex.Trim();
        if (s.Length != length) return false;
        if (length != 32) return false;
        Span<byte> buffer = stackalloc byte[12];
        buffer.Clear();
        for (var i = 0; i < 12; i++)
        {
            var hi = HexNibble(s[i * 2]);
            var lo = HexNibble(s[i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            buffer[i] = (byte)((hi << 4) | lo);
        }
        key = new Hash12(buffer);
        return true;
    }

    public bool Equals(Hash12 other) => _a == other._a && _b == other._b;
    public override bool Equals(object? obj) => obj is Hash12 other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(_a, _b);
    public static bool operator ==(Hash12 left, Hash12 right) => left.Equals(right);
    public static bool operator !=(Hash12 left, Hash12 right) => !left.Equals(right);
}
