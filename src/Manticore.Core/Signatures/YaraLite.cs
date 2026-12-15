using System.Text;

namespace Manticore.Core.Signatures;

public enum YaraPatternKind { Text, Hex }

public sealed class YaraPattern
{
    public required string Identifier { get; init; }
    public required YaraPatternKind Kind { get; init; }
    public required byte[] Bytes { get; init; }
    /// <summary>برای الگوی hex: ۱ یعنی این بایت مقایسه شود، ۰ یعنی wildcard.</summary>
    public byte[]? Mask { get; init; }
    public bool NoCase { get; init; }
    public bool Wide { get; init; }
}

/// <summary>
/// یک قاعده‌ی YARA-سازگار در زیرمجموعه‌ای امن و محدود.
/// هر چیزی خارج از این زیرمجموعه در زمان بارگذاری رد می‌شود تا قاعده‌ی نیمه‌فهم
/// هرگز باعث تشخیص کاذب یا هزینه‌ی بی‌کران نشود.
/// </summary>
public sealed class YaraRule
{
    public const int MaxRuleLength = 32 * 1024;
    public const int MaxPatterns = 128;

    public string Name { get; private init; } = "";
    public string? Family { get; private init; }
    public string? Description { get; private init; }
    public long? MinSize { get; private init; }
    public long? MaxSize { get; private init; }
    public IReadOnlyList<YaraPattern> Patterns { get; private init; } = Array.Empty<YaraPattern>();

    private int _required;
    private string[]? _nameFilter;
    private int _magicOffset;
    private int _magicWidth;
    private uint _magicValue;
    private bool _magicNotEqual;

    public bool NeedsCaseFold => Patterns.Any(p => p.NoCase);

    public static YaraRule Parse(string source)
    {
        if (string.IsNullOrWhiteSpace(source)) throw new FormatException("empty rule");
        if (source.Length > MaxRuleLength) throw new FormatException("rule exceeds size limit");
        var text = StripComments(source);

        var headerAt = text.IndexOf("rule", StringComparison.Ordinal);
        if (headerAt < 0) throw new FormatException("missing 'rule'");

        var nameStart = headerAt + 4;
        while (nameStart < text.Length && char.IsWhiteSpace(text[nameStart])) nameStart++;
        var nameEnd = nameStart;
        while (nameEnd < text.Length && (char.IsLetterOrDigit(text[nameEnd]) || text[nameEnd] == '_')) nameEnd++;
        if (nameEnd == nameStart) throw new FormatException("missing rule name");
        var name = text[nameStart..nameEnd];

        var bodyStart = text.IndexOf('{', nameEnd);
        if (bodyStart < 0) throw new FormatException("missing rule body");
        var bodyEnd = FindClosingBrace(text, bodyStart);
        if (bodyEnd < 0) throw new FormatException("unterminated rule body");
        var body = text[(bodyStart + 1)..bodyEnd];

        var strings = new List<YaraPattern>();
        string? family = null, description = null;
        long? minSize = null, maxSize = null;
        var required = -1;
        string[]? nameFilter = null;
        var magicSet = false;
        var magicOffset = 0;
        var magicWidth = 2;
        var magicValue = 0u;
        var magicNotEqual = false;

        var normalized = System.Text.RegularExpressions.Regex.Replace(
            body, @"(?im)^[ \t]*(meta|strings|condition)[ \t]*:[ \t]*$", "\n$1\n");
        normalized = System.Text.RegularExpressions.Regex.Replace(
            normalized, @"[ \t]+(meta|strings|condition)[ \t]*:[ \t]*", "\n$1\n");
        var tokens = System.Text.RegularExpressions.Regex.Split(
            normalized, @"(?im)^[ \t]*(meta|strings|condition)[ \t]*$");

        var conditionText = new List<string>();
        for (var t = 1; t + 1 < tokens.Length; t += 2)
        {
            var sectionName = tokens[t].Trim();
            var content = tokens[t + 1];
            if (sectionName == "meta")
            {
                foreach (System.Text.RegularExpressions.Match match in System.Text.RegularExpressions.Regex.Matches(
                             content, @"(\w+)\s*=\s*""([^""]*)"""))
                {
                    if (match.Groups[1].Value == "family") family = match.Groups[2].Value;
                    else if (match.Groups[1].Value == "description") description = match.Groups[2].Value;
                }
                continue;
            }

            if (sectionName == "strings")
            {
                var definitions = System.Text.RegularExpressions.Regex.Split(
                    content, @"(?=\$[A-Za-z0-9_]+\s*=)");
                foreach (var definition in definitions)
                {
                    var patternText = definition.Trim();
                    if (patternText.Length == 0) continue;
                    if (!patternText.StartsWith('$')) throw new FormatException("invalid string definition");
                    var eq = patternText.IndexOf('=');
                    if (eq <= 1) throw new FormatException("invalid string definition");
                    var id = patternText[..eq].Trim();
                    var value = patternText[(eq + 1)..].Trim();
                    if (id.Any(c => !(char.IsLetterOrDigit(c) || c is '_' or '$' or '@' or '*')))
                        throw new FormatException("invalid string identifier");
                    if (value.StartsWith('{'))
                    {
                        var close = value.IndexOf('}');
                        if (close < 0) throw new FormatException("unterminated hex pattern");
                        strings.Add(ParseHex(id, value[1..close]));
                    }
                    else
                    {
                        strings.Add(ParseText(id, value));
                    }
                    if (strings.Count > MaxPatterns) throw new FormatException("too many patterns");
                }
                continue;
            }

            conditionText.Add(content);
        }

        var clauses = string.Join(' ', conditionText)
            .Split(" and ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var rawClause in clauses)
        {
            var clause = System.Text.RegularExpressions.Regex.Replace(rawClause, @"\s+", " ").Trim().TrimEnd(';');
            if (clause.Length == 0) continue;
            if (clause.Equals("any of them", StringComparison.Ordinal)) { required = 1; continue; }
            if (clause.Equals("all of them", StringComparison.Ordinal)) { required = int.MaxValue; continue; }
            if (TryParseCountOfThem(clause, out var count)) { required = count; continue; }
            if (TryParseNamedAny(clause, out var names)) { required = 1; nameFilter = names; continue; }
            if (TryParseSize(clause, out var isUpperBound, out var size))
            {
                if (isUpperBound) maxSize = size; else minSize = size;
                continue;
            }
            if (TryParseMagic(clause, out var mOffset, out var width, out var value, out var notEqual))
            {
                magicSet = true; magicOffset = mOffset; magicWidth = width; magicValue = value; magicNotEqual = notEqual;
                continue;
            }
            throw new FormatException($"unsupported condition clause: {clause}");
        }

        if (strings.Count == 0) throw new FormatException("rule has no patterns");
        if (required <= 0) throw new FormatException("condition selects nothing");
        if (required == int.MaxValue) required = strings.Count;
        if (required > strings.Count) required = strings.Count;

        return new YaraRule
        {
            Name = name,
            Family = family,
            Description = description,
            MinSize = minSize,
            MaxSize = maxSize,
            Patterns = strings,
            _required = required,
            _nameFilter = nameFilter,
            _magicOffset = magicOffset,
            _magicWidth = magicWidth,
            _magicValue = magicValue,
            _magicNotEqual = magicNotEqual,
            _magicSet = magicSet
        };
    }

    private bool _magicSet;

    /// <summary>اجرای قاعده با ساخت خودکار نسخه‌ی بزرگ‌حرف در صورت نیاز.</summary>
    public bool Matches(ReadOnlySpan<byte> data, out string? matchedIdentifier)
    {
        if (!NeedsCaseFold) return Matches(data, default, out matchedIdentifier);
        var folded = new byte[data.Length];
        for (var i = 0; i < data.Length; i++)
        {
            var b = data[i];
            folded[i] = b is >= (byte)'a' and <= (byte)'z' ? (byte)(b - 32) : b;
        }
        return Matches(data, folded, out matchedIdentifier);
    }

    /// <summary>اجرای قاعده روی بایت‌های فایل؛ upper فقط وقتی لازم است ساخته می‌شود.</summary>
    public bool Matches(ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper, out string? matchedIdentifier)
    {
        matchedIdentifier = null;
        if (MinSize is { } min && data.Length < min) return false;
        if (MaxSize is { } max && data.Length > max) return false;
        if (_magicSet)
        {
            if (_magicWidth == 2)
            {
                if (_magicOffset + 2 > data.Length) return false;
                var value = (uint)(data[_magicOffset] | data[_magicOffset + 1] << 8);
                if ((value == _magicValue) == _magicNotEqual) return false;
            }
            else
            {
                if (_magicOffset + 4 > data.Length) return false;
                var value = (uint)(data[_magicOffset] | data[_magicOffset + 1] << 8
                                   | data[_magicOffset + 2] << 16 | data[_magicOffset + 3] << 24);
                if ((value == _magicValue) == _magicNotEqual) return false;
            }
        }

        var matched = 0;
        foreach (var pattern in Patterns)
        {
            if (_nameFilter is not null && !_nameFilter.Any(f => pattern.Identifier.StartsWith(f, StringComparison.Ordinal)))
                continue;
            if (!FindPattern(data, upper, pattern)) continue;
            matched++;
            matchedIdentifier ??= pattern.Identifier;
            if (matched >= _required) return true;
        }
        return false;
    }

    private static bool FindPattern(ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper, YaraPattern pattern)
    {
        if (pattern.Bytes.Length == 0 || pattern.Bytes.Length > data.Length) return false;
        if (pattern.Kind == YaraPatternKind.Hex)
        {
            var mask = pattern.Mask!;
            var limit = data.Length - pattern.Bytes.Length;
            for (var i = 0; i <= limit; i++)
            {
                var hit = true;
                for (var j = 0; j < pattern.Bytes.Length; j++)
                {
                    if (mask[j] == 0) continue;
                    if ((data[i + j] & mask[j]) != (pattern.Bytes[j] & mask[j])) { hit = false; break; }
                }
                if (hit) return true;
            }
            return false;
        }

        if (pattern.Wide)
        {
            var haystack = pattern.NoCase ? upper : data;
            if (pattern.NoCase && upper.IsEmpty) return false;
            var needle = pattern.Bytes;
            if (needle.Length > haystack.Length) return false;
            var limit = haystack.Length - needle.Length;
            for (var i = 0; i <= limit; i++)
                if (haystack.Slice(i, needle.Length).SequenceEqual(needle)) return true;
            return false;
        }

        if (pattern.NoCase)
        {
            if (upper.IsEmpty) return false;
            return upper.IndexOf(pattern.Bytes) >= 0;
        }
        return data.IndexOf(pattern.Bytes) >= 0;
    }

    private static YaraPattern ParseText(string id, string value)
    {
        var noCase = false;
        var wide = false;
        var endQuote = FindQuoteEnd(value);
        if (endQuote < 0) throw new FormatException("unterminated string");
        var literal = Unescape(value[1..endQuote]);
        foreach (var modifier in value[(endQuote + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            switch (modifier)
            {
                case "nocase": noCase = true; break;
                case "wide": wide = true; break;
                case "ascii": break;
                case "fullword": break;
                default: throw new FormatException($"unsupported string modifier: {modifier}");
            }
        }

        var chars = noCase ? literal.ToUpperInvariant() : literal;
        var bytes = wide ? WideBytes(chars) : Encoding.ASCII.GetBytes(chars);
        if (bytes.Length == 0 || bytes.Length > 4096) throw new FormatException("string pattern out of bounds");
        return new YaraPattern { Identifier = id, Kind = YaraPatternKind.Text, Bytes = bytes, NoCase = noCase, Wide = wide };
    }

    private static byte[] WideBytes(string text)
    {
        var bytes = new byte[text.Length * 2];
        for (var i = 0; i < text.Length; i++)
        {
            bytes[i * 2] = (byte)(text[i] & 0xFF);
            bytes[i * 2 + 1] = 0;
        }
        return bytes;
    }

    private static YaraPattern ParseHex(string id, string hex)
    {
        var tokens = hex.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0 || tokens.Length > 4096) throw new FormatException("hex pattern out of bounds");
        var bytes = new byte[tokens.Length];
        var mask = new byte[tokens.Length];
        for (var i = 0; i < tokens.Length; i++)
        {
            var token = tokens[i];
            if (token.Length != 2) throw new FormatException("hex token must be two nibbles");
            for (var nibble = 0; nibble < 2; nibble++)
            {
                var c = token[nibble];
                if (c == '?') continue;
                if (!Uri.IsHexDigit(c)) throw new FormatException("invalid hex token");
                var value = (byte)Convert.ToInt32(c.ToString(), 16);
                bytes[i] |= (byte)(nibble == 0 ? value << 4 : value);
                mask[i] |= (byte)(nibble == 0 ? 0xF0 : 0x0F);
            }
        }
        return new YaraPattern { Identifier = id, Kind = YaraPatternKind.Hex, Bytes = bytes, Mask = mask };
    }

    private static string Unescape(string literal)
    {
        var builder = new StringBuilder(literal.Length);
        for (var i = 0; i < literal.Length; i++)
        {
            var c = literal[i];
            if (c != '\\') { builder.Append(c); continue; }
            if (i + 1 >= literal.Length) throw new FormatException("trailing escape");
            var next = literal[++i];
            switch (next)
            {
                case 'n': builder.Append('\n'); break;
                case 'r': builder.Append('\r'); break;
                case 't': builder.Append('\t'); break;
                case '\\': builder.Append('\\'); break;
                case '"': builder.Append('"'); break;
                case 'x' when i + 2 < literal.Length:
                    builder.Append((char)Convert.ToInt32(literal.Substring(i + 1, 2), 16));
                    i += 2;
                    break;
                default: throw new FormatException($"unsupported escape: \\{next}");
            }
        }
        return builder.ToString();
    }

    private static int FindQuoteEnd(string value)
    {
        for (var i = 1; i < value.Length; i++)
        {
            if (value[i] == '\\') { i++; continue; }
            if (value[i] == '"') return i;
        }
        return -1;
    }

    private static (string Key, string Value) SplitAssignment(string line)
    {
        var eq = line.IndexOf('=');
        if (eq <= 0) throw new FormatException("invalid meta line");
        return (line[..eq].Trim(), line[(eq + 1)..].Trim());
    }

    private static bool TryParseCountOfThem(string clause, out int count)
    {
        count = 0;
        if (!clause.EndsWith(" of them", StringComparison.Ordinal)) return false;
        return int.TryParse(clause[..^" of them".Length].Trim(), out count) && count > 0;
    }

    private static bool TryParseNamedAny(string clause, out string[] names)
    {
        names = Array.Empty<string>();
        const string prefix = "any of (";
        if (!clause.StartsWith(prefix, StringComparison.Ordinal) || !clause.EndsWith(')')) return false;
        var inner = clause[prefix.Length..^1];
        names = inner.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(n => n.TrimStart('$').TrimEnd('*'))
            .Where(n => n.Length > 0)
            .ToArray();
        return names.Length > 0;
    }

    private static bool TryParseSize(string clause, out bool isUpperBound, out long size)
    {
        isUpperBound = false;
        size = 0;
        if (!clause.StartsWith("filesize", StringComparison.Ordinal)) return false;
        var rest = clause["filesize".Length..].Trim();
        if (rest.StartsWith('<')) isUpperBound = true;
        else if (!rest.StartsWith('>')) throw new FormatException("filesize comparison must be < or >");
        var number = rest[1..].Trim();
        var multiplier = 1L;
        if (number.EndsWith("KB", StringComparison.OrdinalIgnoreCase)) { multiplier = 1024; number = number[..^2]; }
        else if (number.EndsWith("MB", StringComparison.OrdinalIgnoreCase)) { multiplier = 1024 * 1024; number = number[..^2]; }
        if (!long.TryParse(number.Trim(), out var value) || value < 0) throw new FormatException("invalid filesize value");
        size = value * multiplier;
        return true;
    }

    private static bool TryParseMagic(string clause, out int offset, out int width, out uint value, out bool notEqual)
    {
        offset = 0; width = 2; value = 0; notEqual = false;
        var open = clause.IndexOf('(');
        if (open < 0 || !clause.StartsWith("uint", StringComparison.Ordinal)) return false;
        var close = clause.IndexOf(')', open);
        if (close < 0) return false;
        var type = clause[4..open].Trim();
        width = type switch { "16" => 2, "32" => 4, _ => throw new FormatException("only uint16/uint32 are supported") };
        if (!int.TryParse(clause[(open + 1)..close].Trim(), out offset) || offset < 0)
            throw new FormatException("invalid magic offset");
        var comparison = clause[(close + 1)..].Trim();
        if (comparison.StartsWith("!=")) notEqual = true;
        else if (!comparison.StartsWith("==")) throw new FormatException("magic comparison must be == or !=");
        var literal = comparison[2..].Trim();
        value = literal.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? Convert.ToUInt32(literal[2..], 16)
            : uint.Parse(literal);
        return true;
    }

    private static string StripComments(string source)
    {
        var builder = new StringBuilder(source.Length);
        var inString = false;
        for (var i = 0; i < source.Length; i++)
        {
            var c = source[i];
            if (inString)
            {
                builder.Append(c);
                if (c == '\\' && i + 1 < source.Length) builder.Append(source[++i]);
                else if (c == '"') inString = false;
                continue;
            }
            if (c == '"') { inString = true; builder.Append(c); continue; }
            if (c == '/' && i + 1 < source.Length && source[i + 1] == '/')
            {
                while (i < source.Length && source[i] != '\n') i++;
                builder.Append('\n');
                continue;
            }
            builder.Append(c);
        }
        return builder.ToString();
    }

    private static int FindClosingBrace(string text, int open)
    {
        var depth = 0;
        for (var i = open; i < text.Length; i++)
        {
            if (text[i] == '{') depth++;
            else if (text[i] == '}' && --depth == 0) return i;
        }
        return -1;
    }
}
