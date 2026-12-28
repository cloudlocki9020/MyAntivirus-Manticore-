using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Manticore.Core.Signatures;

public enum YaraPatternKind { Text, Hex, Regex }

/// <summary>
/// بودجهٔ زمان تطبیق regex در یک فایل. هر الگوی regex حداکثر ۲۵۰ میلی‌ثانیه
/// طول می‌کشد (RegexMatchTimeoutException)، اما با هزاران قاعدهٔ regex در پایگاه
/// یک فایل می‌توانست اسکن را دقیقه‌ها معلق کند (DoS روی محافظت لحظه‌ای).
/// این بودجه جمع زمان تطبیق regex یک فایل را سقف‌دار می‌کند؛ پس از آن
/// تطبیق‌های regex بعدی «بی‌تطبیق» برمی‌گردند و اسکن ادامه پیدا می‌کند.
/// </summary>
public sealed class RegexBudget
{
    /// <summary>سقف کل زمان تطبیق regex برای یک فایل (پیش‌فرض).</summary>
    public static readonly TimeSpan DefaultLimit = TimeSpan.FromMilliseconds(1500);

    private readonly long _deadlineTicks;
    private bool _exhausted;

    private RegexBudget(long deadlineTicks) => _deadlineTicks = deadlineTicks;

    public static RegexBudget Start(TimeSpan limit) =>
        new(Environment.TickCount64 + (long)Math.Max(1, limit.TotalMilliseconds));

    public static RegexBudget Start() => Start(DefaultLimit);

    /// <summary>آیا بودجه تمام شده است؟ (پس از این نقطه هیچ regex دیگری اجرا نمی‌شود.)</summary>
    public bool IsExhausted
    {
        get
        {
            if (_exhausted) return true;
            if (Environment.TickCount64 < _deadlineTicks) return false;
            _exhausted = true;
            return true;
        }
    }
}

internal sealed class RegexWindowCache
{
    private string? _latin1;

    /// <summary>بودجهٔ زمان regex این فایل؛ در اولین استفاده ساخته می‌شود.</summary>
    public RegexBudget Budget { get; } = RegexBudget.Start();

    public string Latin1(ReadOnlySpan<byte> data)
    {
        if (_latin1 is not null) return _latin1;
        var length = Math.Min(data.Length, YaraRule.MaxRegexBytes);
        _latin1 = Encoding.Latin1.GetString(data[..length]);
        return _latin1;
    }
}

public sealed class YaraPattern
{
    public required string Identifier { get; init; }
    public required YaraPatternKind Kind { get; init; }
    public required byte[] Bytes { get; init; }
    /// <summary>برای الگوی hex: ۱ یعنی این بایت مقایسه شود، ۰ یعنی wildcard.</summary>
    public byte[]? Mask { get; init; }
    public Regex? Expression { get; init; }
    public bool NoCase { get; init; }
    public bool Wide { get; init; }
    public bool FullWord { get; init; }
    public bool Xor { get; init; }
    public byte XorMin { get; init; } = 1;
    public byte XorMax { get; init; } = 255;
    /// <summary>Literal byte substring that must occur whenever the pattern matches; used by the multi-pattern prefilter.</summary>
    public byte[]? Anchor { get; init; }
    /// <summary>Offset of <see cref="Anchor"/> inside the pattern (non-zero for hex patterns).</summary>
    public int AnchorOffset { get; init; }
    /// <summary>پیمایهٔ ascii wide: علاوه بر نسخهٔ ASCII، این نسخهٔ UTF-16LE هم باید جست‌وجو شود.</summary>
    public byte[]? AltBytes { get; init; }
    public bool AsciiAndWide => AltBytes is not null;
    internal Regex? AnchoredExpression { get; init; }

    internal bool VerifyAnchorHit(ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper, int anchorPosition, RegexWindowCache cache)
    {
        if (Anchor is null) return false;
        var start = anchorPosition - AnchorOffset;
        if (start < 0) return false;
        if (Kind == YaraPatternKind.Hex)
        {
            var mask = Mask!;
            if (start + Bytes.Length > data.Length) return false;
            for (var j = 0; j < Bytes.Length; j++)
            {
                if (mask[j] == 0) continue;
                if ((data[start + j] & mask[j]) != (Bytes[j] & mask[j])) return false;
            }
            return true;
        }
        if (Kind == YaraPatternKind.Regex)
        {
            if (Wide || AnchoredExpression is null || start >= YaraRule.MaxRegexBytes) return false;
            if (cache.Budget.IsExhausted) return false;
            var text = cache.Latin1(data);
            return YaraRule.MatchAnchoredRegex(data, this, start, text, cache.Budget);
        }
        if (NoCase && !upper.IsEmpty)
        {
            if (start + Bytes.Length > upper.Length) return false;
            if (!upper.Slice(start, Bytes.Length).SequenceEqual(Bytes)) return false;
        }
        else if (NoCase)
        {
            if (!YaraRule.EqualsFolded(data, start, Bytes)) return false;
        }
        else
        {
            if (start + Bytes.Length > data.Length) return false;
            if (!data.Slice(start, Bytes.Length).SequenceEqual(Bytes)) return false;
        }
        if (!FullWord) return true;
        return Wide
            ? YaraRule.HasWideWordBoundary(data, start, Bytes.Length)
            : YaraRule.HasAsciiWordBoundary(data, start, Bytes.Length);
    }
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
    private bool _requirePe;
    private (string Op, int Value)? _sectionCountCheck;
    private Dictionary<string, PatternConstraint>? _constraints;
    private (string Library, string Function)[]? _requiredImports;
    private string[]? _exactRequired;
    private string[]? _excluded;
    private bool _hasOfRequirement;

    private readonly struct PatternConstraint
    {
        public int? At { get; init; }
        public bool HasRange { get; init; }
        public int Start { get; init; }
        public int End { get; init; }
    }

    public bool NeedsCaseFold => _needsCaseFold;
    public bool HasPatternConstraints => _constraints is { Count: > 0 };
    public bool CanUseAnchorIndex => _canUseAnchorIndex;

    /// <summary>
    /// آیا الگوهای nocase این قاعده را می‌توان روی بافر حروف‌بزرگ‌شده (upper) با
    /// ایندکس تطبیق داد؟ رگکس nocase و الگوهای wide از این مسیر کنار گذاشته
    /// می‌شوند، چون رگکس به حساسیت به بزرگی/کوچکی خودش نیاز دارد و بافر upper
    /// آن را خراب می‌کرد.
    /// </summary>
    public bool CaseFoldableForIndex => _caseFoldableForIndex;

    /// <summary>در زمان ساخت محاسبه می‌شود؛ پیش‌تر هر بار روی کل الگوها LINQ اجرا می‌شد.</summary>
    private bool _needsCaseFold;
    private bool _canUseAnchorIndex;
    private bool _caseFoldableForIndex;

    // الگوهای رگکس ثابت با گزینه‌های از پیش کامپایل‌شده: پیش‌تر هر قاعده‌ی بارگذاری‌شده
    // ۵ بار یک رگکس تازه می‌ساخت (بارگذاری پایگاه ۲۱۵قاعده‌ای = بیش از هزار ساخت).
    // Regex.Split جایگاه‌های تطبیق را به‌عنوان جداکننده برمی‌گرداند، پس این الگو
    // باید فقط بخش «برچسب» را بگیرد (نه تا انتهای خط) وگرنه محتوای بخش گم می‌شود.
    private static readonly Regex SectionLineRegex = new(
        @"(?im)^[ \t]*(meta|strings|condition)[ \t]*:", RegexOptions.Compiled);
    private static readonly Regex SectionSplitRegex = new(
        @"(?im)^[ \t]*(meta|strings|condition)[ \t]*$", RegexOptions.Compiled);
    private static readonly Regex InlineSectionRegex = new(
        @"[ \t]+(meta|strings|condition)[ \t]*:[ \t]*", RegexOptions.Compiled);
    private static readonly Regex MetaPairRegex = new(
        @"(\w+)\s*=\s*""([^""]*)""", RegexOptions.Compiled);
    private static readonly Regex StringDefinitionSplitRegex = new(
        @"(?=\$[A-Za-z0-9_]+\s*=)", RegexOptions.Compiled);
    private static readonly Regex WhitespaceRunRegex = new(@"\s+", RegexOptions.Compiled);

    public static YaraRule Parse(string source)
    {
        if (string.IsNullOrWhiteSpace(source)) throw new FormatException("empty rule");
        if (source.Length > MaxRuleLength) throw new FormatException("rule exceeds size limit");
        var text = StripComments(source);

        // کلمه‌ی کلیدی rule باید در ابتدای یک کلمه باشد (نه داخل متن meta یا نام قاعده) و
        // بعد از آن یک شناسه‌ی معتبر بیاید. جست‌وجوی ساده‌ی IndexOf می‌توانست «rule» را
        // داخل یک رشته‌ی meta پیدا کند و پارس را از جای غلط شروع کند.
        var headerAt = FindRuleKeyword(text);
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
        var requirePe = false;
        (string Op, int Value)? sectionCheck = null;
        Dictionary<string, PatternConstraint>? constraints = null;
        List<string>? constrainedIds = null;
        var hasOfClause = false;
        List<(string Library, string Function)>? requiredImports = null;
        List<string>? exactRequired = null;
        List<string>? excluded = null;

        var normalized = SectionLineRegex.Replace(body, "\n$1\n");
        normalized = InlineSectionRegex.Replace(normalized, "\n$1\n");
        var tokens = SectionSplitRegex.Split(normalized);

        var conditionText = new List<string>();
        for (var t = 1; t + 1 < tokens.Length; t += 2)
        {
            var sectionName = tokens[t].Trim();
            var content = tokens[t + 1];
            if (sectionName == "meta")
            {
                foreach (System.Text.RegularExpressions.Match match in MetaPairRegex.Matches(content))
                {
                    if (match.Groups[1].Value is "family" or "threat_name" or "malware_family") family = match.Groups[2].Value;
                    else if (match.Groups[1].Value == "description") description = match.Groups[2].Value;
                }
                continue;
            }

            if (sectionName == "strings")
            {
                var definitions = StringDefinitionSplitRegex.Split(content);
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
            var clause = WhitespaceRunRegex.Replace(rawClause, " ").Trim().TrimEnd(';');
            if (clause.Length == 0) continue;
            if (clause.Equals("any of them", StringComparison.Ordinal)) { required = 1; hasOfClause = true; continue; }
            if (clause.Equals("all of them", StringComparison.Ordinal)) { required = int.MaxValue; hasOfClause = true; continue; }
            if (TryParseCountOfThem(clause, out var count)) { required = count; hasOfClause = true; continue; }
            if (TryParseNamedAny(clause, out var names)) { required = 1; nameFilter = names; hasOfClause = true; continue; }
            if (TryParseNamedCount(clause, out var namedCount, out var namedNames))
            {
                required = namedCount;
                nameFilter = namedNames;
                hasOfClause = true;
                continue;
            }
            if (TryParsePeImport(clause, out var importLibrary, out var importFunction))
            {
                requiredImports ??= new List<(string, string)>();
                requiredImports.Add((importLibrary, importFunction));
                continue;
            }
            if (TryParseSize(clause, out var isUpperBound, out var size))
            {
                if (isUpperBound) maxSize = size == 0 ? -1 : size - 1;
                else minSize = size == long.MaxValue ? long.MaxValue : size + 1;
                continue;
            }
            if (TryParseMagic(clause, out var mOffset, out var width, out var value, out var notEqual))
            {
                magicSet = true; magicOffset = mOffset; magicWidth = width; magicValue = value; magicNotEqual = notEqual;
                continue;
            }
            if (clause.Equals("pe.is_pe", StringComparison.Ordinal)) { requirePe = true; continue; }
            if (TryParsePeSections(clause, out var sectionOp, out var sectionValue))
            {
                sectionCheck = (sectionOp, sectionValue);
                continue;
            }
            if (TryParsePatternConstraint(clause, out var constraintId, out var constraint))
            {
                constraints ??= new Dictionary<string, PatternConstraint>(StringComparer.Ordinal);
                constraints[constraintId] = constraint;
                constrainedIds ??= new List<string>();
                if (!constrainedIds.Contains(constraintId)) constrainedIds.Add(constraintId);
                continue;
            }
            // تک‌شناسه (مثل "$img") یا وایلدکارد آن (مثل "$a*"): همهٔ فهرست‌شده‌ها باید تطبیق کنند
            if (clause.StartsWith('$') && clause.Length > 1
                && clause.Skip(1).All(c => char.IsLetterOrDigit(c) || c is '_' or '@' or '*'))
            {
                exactRequired ??= new List<string>();
                if (!exactRequired.Contains(clause)) exactRequired.Add(clause);
                continue;
            }
            throw new FormatException($"unsupported condition clause: {clause}");
        }

        if (constraints is not null && !hasOfClause && exactRequired is not { Count: > 0 })
        {
            required = constrainedIds!.Count;
            nameFilter = constrainedIds.ToArray();
        }

        if (strings.Count == 0) throw new FormatException("rule has no patterns");
        var hasOfRequirement = hasOfClause || required > 0;
        if (!hasOfRequirement && exactRequired is not { Count: > 0 })
            throw new FormatException("condition selects nothing");
        if (required < 0) required = 0;
        if (required == int.MaxValue) required = strings.Count;
        if (required > strings.Count) required = strings.Count;

        var needsCaseFold = false;
        var canUseAnchorIndex = constraints is not { Count: > 0 } && excluded is not { Count: > 0 };
        var caseFoldableForIndex = true;
        foreach (var pattern in strings)
        {
            if (pattern.Kind == YaraPatternKind.Text && pattern.NoCase && !pattern.Xor)
                needsCaseFold = true;
            if (canUseAnchorIndex && (pattern.Anchor is not { Length: >= 2 } || pattern.AsciiAndWide))
                canUseAnchorIndex = false;
            // الگوهای متنی nocase روی بافر upper امن‌اند (VerifyAnchorHit با
            // upper مقایسه می‌کند)؛ ولی رگکس nocase به حساسیت بزرگی/کوچکی خودش
            // نیاز دارد و بافر upper تطبیق را خراب می‌کند (تست واقعی
            // Rule_AnchorIndex_...: /XYZZ/i روی «xyzz»). پس رگکس
            // همیشه در سبد nocase می‌ماند و الگوهای wide همان‌جا می‌مانند.
            if (pattern.NoCase && !pattern.Xor
                && (pattern.Wide || pattern.Kind != YaraPatternKind.Text))
                caseFoldableForIndex = false;
        }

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
            _magicSet = magicSet,
            _requirePe = requirePe,
            _sectionCountCheck = sectionCheck,
            _constraints = constraints,
            _requiredImports = requiredImports?.ToArray(),
            _exactRequired = exactRequired?.ToArray(),
            _excluded = excluded?.ToArray(),
            _hasOfRequirement = hasOfRequirement,
            _needsCaseFold = needsCaseFold,
            _canUseAnchorIndex = canUseAnchorIndex,
            _caseFoldableForIndex = caseFoldableForIndex
        };
    }

    private bool _magicSet;

    /// <summary>اجرای قاعده با ساخت خودکار نسخه‌ی بزرگ‌حرف در صورت نیاز.</summary>
    public bool Matches(ReadOnlySpan<byte> data, out string? matchedIdentifier)
    {
        if (!NeedsCaseFold) return Matches(data, default, out matchedIdentifier);
        // بافر upper از استخر اجاره می‌شود تا قاعدهٔ nocase در مسیر داغ (الگوهای
        // فاقد لنگر) یک تخصیص heap در هر بار نداشته باشد.
        var rented = ArrayPool<byte>.Shared.Rent(Math.Max(1, data.Length));
        try
        {
            var folded = rented.AsSpan(0, data.Length);
            for (var i = 0; i < data.Length; i++)
            {
                var b = data[i];
                folded[i] = b is >= (byte)'a' and <= (byte)'z' ? (byte)(b - 32) : b;
            }
            return Matches(data, folded, out matchedIdentifier);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented, clearArray: false);
        }
    }

    /// <summary>اجرای قاعده روی بایت‌های فایل؛ upper فقط وقتی لازم است ساخته می‌شود.</summary>
    public bool Matches(ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper, out string? matchedIdentifier)
    {
        matchedIdentifier = null;
        if (!RuleLevelChecksPass(data)) return false;

        var matched = 0;
        // مسیر داغ: بدون List<string> و بدون LINQ؛ شناسه‌های تطبیق‌خورده در یک
        // آرایهٔ اجاره‌شده از استخر نگه داشته می‌شوند (قاعده‌ها حداکثر ۱۲۸ الگو دارند).
        var matchedCount = 0;
        var matchedIds = ArrayPool<string>.Shared.Rent(Math.Max(1, Patterns.Count));
        try
        {
            // بودجهٔ زمان regex یک فایل: با هزاران قاعدهٔ regex در پایگاه، یک فایل
            // می‌توانست اسکن را دقیقه‌ها معلق کند. پس از پایان بودجه، الگوهای
            // regex بعدی بی‌تطبیق برمی‌گردند و بقیهٔ الگوها (متن/هکس/هش) عادی
            // ادامه می‌دهند.
            RegexBudget? budget = null;
            foreach (var pattern in Patterns)
            {
                // بودجه فقط وقتی ساخته می‌شود که واقعاً الگوی regex در میان باشد؛
                // قاعده‌های متنی/هکس مسیر داغ‌اند و نباید هزینهٔ اضافه بدهند.
                if (budget is null && pattern.Kind == YaraPatternKind.Regex) budget = RegexBudget.Start();
                var hit = _constraints is not null && _constraints.TryGetValue(pattern.Identifier, out var constraint)
                    ? MatchesConstraint(data, upper, pattern, constraint, budget)
                    : FindPattern(data, upper, pattern, budget);
                if (!hit) continue;
                if (IsExcluded(pattern.Identifier)) return false;
                matchedIds[matchedCount++] = pattern.Identifier;
                if (_nameFilter is null || InFilter(pattern.Identifier))
                {
                    matched++;
                    matchedIdentifier ??= pattern.Identifier;
                }
            }
            if (!ExactRequiredSatisfied(matchedIds.AsSpan(0, matchedCount))) return false;
            if (_hasOfRequirement && matched < _required) return false;
            return matched > 0 || _exactRequired is { Length: > 0 };
        }
        finally
        {
            ArrayPool<string>.Shared.Return(matchedIds, clearArray: false);
        }
    }

    private bool IsExcluded(string identifier)
    {
        if (_excluded is null) return false;
        foreach (var filter in _excluded)
            if (IdentifierMatches(identifier, filter)) return true;
        return false;
    }

    private bool InFilter(string identifier)
    {
        if (_nameFilter is null) return true;
        foreach (var filter in _nameFilter)
            if (IdentifierMatches(identifier, filter)) return true;
        return false;
    }

    /// <summary>هر شناسهٔ الزامی باید در فهرست تطبیق‌خورده‌ها باشد (بدون LINQ).</summary>
    private bool ExactRequiredSatisfied(ReadOnlySpan<string> matchedIds)
    {
        if (_exactRequired is null) return true;
        foreach (var required in _exactRequired)
        {
            var found = false;
            for (var i = 0; i < matchedIds.Length; i++)
            {
                if (!IdentifierMatches(matchedIds[i], required)) continue;
                found = true;
                break;
            }
            if (!found) return false;
        }
        return true;
    }

    /// <summary>
    /// ارزیابی شرط قاعده با استفاده از نتیجه‌ی تطبیق هر الگو از ایندکس لنگر، بدون اسکن مجدد فایل.
    /// </summary>
    /// <param name="budget">
    /// بودجهٔ زمان regex که بین همهٔ قاعده‌های یک فایل مشترک است؛ اگر تمام شود،
    /// نتیجهٔ الگوهای regex این قاعده نادیده گرفته می‌شود تا یک فایل با هزاران
    /// قاعدهٔ regex اسکن را معلق نکند.
    /// </param>
    internal bool MatchesWithPatternResults(ReadOnlySpan<byte> data, ReadOnlySpan<bool> patternMatches,
        out string? matchedIdentifier, RegexBudget? budget = null)
    {
        if (patternMatches.Length != Patterns.Count)
            throw new ArgumentException("pattern match count does not match rule patterns", nameof(patternMatches));
        matchedIdentifier = null;
        if (!RuleLevelChecksPass(data)) return false;

        var matched = 0;
        var matchedCount = 0;
        var matchedIds = ArrayPool<string>.Shared.Rent(Math.Max(1, Patterns.Count));
        try
        {
            for (var i = 0; i < Patterns.Count; i++)
            {
                if (!patternMatches[i]) continue;
                var pattern = Patterns[i];
                // بودجهٔ regex تمام شده: الگوهای regex دیگر «تطبیق» حساب نمی‌شوند
                // (الگوهای متنی/هکس که از ایندکس آمده‌اند دست‌نخورده می‌مانند).
                if (budget is not null && pattern.Kind == YaraPatternKind.Regex && budget.IsExhausted) continue;
                if (IsExcluded(pattern.Identifier)) return false;
                matchedIds[matchedCount++] = pattern.Identifier;
                if (_nameFilter is null || InFilter(pattern.Identifier))
                {
                    matched++;
                    matchedIdentifier ??= pattern.Identifier;
                }
            }
            if (!ExactRequiredSatisfied(matchedIds.AsSpan(0, matchedCount))) return false;
            if (_hasOfRequirement && matched < _required) return false;
            return matched > 0 || _exactRequired is { Length: > 0 };
        }
        finally
        {
            ArrayPool<string>.Shared.Return(matchedIds, clearArray: false);
        }
    }

    private bool RuleLevelChecksPass(ReadOnlySpan<byte> data)
    {
        if (MinSize is { } min && data.Length < min) return false;
        if (MaxSize is { } max && data.Length > max) return false;
        if (_requirePe && !IsPe(data)) return false;
        if (_sectionCountCheck is { } sectionCheck
            && !CompareInt(PeSectionCount(data), sectionCheck.Op, sectionCheck.Value))
            return false;
        if (_requiredImports is { Length: > 0 })
        {
            var pe = PeAnalyzer.Analyze(data);
            if (!pe.IsPe) return false;
            foreach (var (library, function) in _requiredImports)
            {
                var expectedLibrary = library.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                    ? library[..^4]
                    : library;
                var found = false;
                foreach (var import in pe.Imports)
                {
                    var dot = import.IndexOf('.');
                    if (dot <= 0) continue;
                    if (!import[..dot].Equals(expectedLibrary, StringComparison.OrdinalIgnoreCase)) continue;
                    if (function == "*" || import[(dot + 1)..].Equals(function, StringComparison.OrdinalIgnoreCase))
                    {
                        found = true;
                        break;
                    }
                }
                if (!found) return false;
            }
        }
        if (_magicSet)
        {
            if (_magicWidth == 2)
            {
                if ((long)_magicOffset + 2 > data.Length) return false;
                var value = (uint)(data[_magicOffset] | data[_magicOffset + 1] << 8);
                if ((value == _magicValue) == _magicNotEqual) return false;
            }
            else
            {
                if ((long)_magicOffset + 4 > data.Length) return false;
                var value = (uint)(data[_magicOffset] | data[_magicOffset + 1] << 8
                                   | data[_magicOffset + 2] << 16 | data[_magicOffset + 3] << 24);
                if ((value == _magicValue) == _magicNotEqual) return false;
            }
        }
        return true;
    }

    private static bool MatchesConstraint(ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper,
        YaraPattern pattern, PatternConstraint constraint, RegexBudget? budget = null)
    {
        if (constraint.At is { } at) return MatchAt(data, upper, pattern, at, budget);
        if (constraint.HasRange)
        {
            var start = Math.Max(0, constraint.Start);
            var end = Math.Min(data.Length - 1, constraint.End);
            if (start > end || start >= data.Length) return false;
            var length = end - start + 1;
            var slice = data.Slice(start, length);
            var upperSlice = upper.IsEmpty ? upper : upper.Slice(start, length);
            return FindPattern(slice, upperSlice, pattern, budget);
        }
        return FindPattern(data, upper, pattern, budget);
    }

    private static bool MatchAt(ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper, YaraPattern pattern, int offset,
        RegexBudget? budget = null)
    {
        if (pattern.Kind == YaraPatternKind.Regex) return MatchRegexAt(data, pattern, offset, budget);
        if (offset < 0 || offset + pattern.Bytes.Length > data.Length) return false;
        if (pattern.Kind == YaraPatternKind.Hex)
        {
            var mask = pattern.Mask!;
            for (var j = 0; j < pattern.Bytes.Length; j++)
            {
                if (mask[j] == 0) continue;
                if ((data[offset + j] & mask[j]) != (pattern.Bytes[j] & mask[j])) return false;
            }
            return true;
        }
        if (pattern.NoCase && !upper.IsEmpty)
        {
            if (!upper.Slice(offset, pattern.Bytes.Length).SequenceEqual(pattern.Bytes)) return false;
        }
        else if (pattern.NoCase)
        {
            if (!EqualsFolded(data, offset, pattern.Bytes)) return false;
        }
        else
        {
            if (!data.Slice(offset, pattern.Bytes.Length).SequenceEqual(pattern.Bytes)) return false;
        }
        if (!pattern.FullWord) return true;
        return pattern.Wide
            ? HasWideWordBoundary(data, offset, pattern.Bytes.Length)
            : HasAsciiWordBoundary(data, offset, pattern.Bytes.Length);
    }

    private static bool IsPe(ReadOnlySpan<byte> data)
    {
        if (data.Length < 64 || data[0] != (byte)'M' || data[1] != (byte)'Z') return false;
        var lfanew = ReadInt32(data, 0x3C);
        if (lfanew < 0 || lfanew + 24 > data.Length) return false;
        return data[lfanew] == (byte)'P' && data[lfanew + 1] == (byte)'E'
            && data[lfanew + 2] == 0 && data[lfanew + 3] == 0;
    }

    private static int PeSectionCount(ReadOnlySpan<byte> data)
    {
        if (!IsPe(data)) return -1;
        var lfanew = ReadInt32(data, 0x3C);
        return data[lfanew + 6] | data[lfanew + 7] << 8;
    }

    private static int ReadInt32(ReadOnlySpan<byte> data, int offset) =>
        data[offset] | data[offset + 1] << 8 | data[offset + 2] << 16 | data[offset + 3] << 24;

    private static bool CompareInt(int actual, string op, int expected) => op switch
    {
        "<" => actual < expected,
        "<=" => actual <= expected,
        ">" => actual > expected,
        ">=" => actual >= expected,
        "==" => actual == expected,
        "!=" => actual != expected,
        _ => false
    };

    private static readonly string[] PeSectionOps = { ">=", "<=", "==", "!=", ">", "<" };

    private static bool TryParsePeSections(string clause, out string op, out int value)
    {
        op = string.Empty;
        value = 0;
        const string prefix = "pe.number_of_sections";
        if (!clause.StartsWith(prefix, StringComparison.Ordinal)) return false;
        var rest = clause[prefix.Length..].Trim();
        foreach (var candidate in PeSectionOps)
        {
            if (!rest.StartsWith(candidate, StringComparison.Ordinal)) continue;
            var number = rest[candidate.Length..].Trim();
            if (!int.TryParse(number, out value) || value < 0) return false;
            op = candidate;
            return true;
        }
        return false;
    }

    private static bool TryParsePatternConstraint(string clause, out string identifier, out PatternConstraint constraint)
    {
        identifier = string.Empty;
        constraint = default;
        if (!clause.StartsWith('$')) return false;
        var atIndex = clause.IndexOf(" at ", StringComparison.Ordinal);
        if (atIndex > 1)
        {
            identifier = clause[..atIndex].Trim();
            if (!int.TryParse(clause[(atIndex + 4)..].Trim(), out var offset) || offset < 0) return false;
            constraint = new PatternConstraint { At = offset };
            return true;
        }
        var inIndex = clause.IndexOf(" in (", StringComparison.Ordinal);
        if (inIndex > 1 && clause.EndsWith(')'))
        {
            identifier = clause[..inIndex].Trim();
            var range = clause[(inIndex + 5)..^1];
            var dots = range.IndexOf("..", StringComparison.Ordinal);
            if (dots <= 0) return false;
            if (!int.TryParse(range[..dots].Trim(), out var start) || start < 0) return false;
            if (!int.TryParse(range[(dots + 2)..].Trim(), out var end) || end < start) return false;
            constraint = new PatternConstraint { HasRange = true, Start = start, End = end };
            return true;
        }
        return false;
    }

    private static bool FindPattern(ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper, YaraPattern pattern,
        RegexBudget? budget = null)
    {
        if (pattern.Kind == YaraPatternKind.Regex) return FindRegex(data, pattern, budget);
        if (pattern.Bytes.Length == 0 || pattern.Bytes.Length > data.Length) return false;
        if (pattern.Kind == YaraPatternKind.Hex)
            return FindHex(data, pattern);
        if (pattern.Xor)
            return FindXor(data, pattern);
        if (pattern.AsciiAndWide)
        {
            // «ascii wide»: دو نسخهٔ همان الگو با بایت‌های متفاوت. شیء الگو فقط
            // وقتی ساخته می‌شود که مسیر ساده (بدون تخصیص) کافی نباشد، چون این
            // مسیر برای هر نامزد در هر بایت صدا زده می‌شود.
            if (FindTextCore(data, upper, pattern, pattern.Bytes, pattern.Wide)) return true;
            return FindTextCore(data, upper, pattern, pattern.AltBytes!, true);
        }

        return FindTextCore(data, upper, pattern, pattern.Bytes, pattern.Wide);
    }

    /// <summary>
    /// هستهٔ جست‌وجوی متنی؛ بدون ساخت شیء جدید، پس برای مسیر داغ (ایندکس
    /// چندالگویی که به ازای هر نامزد در هر بایت صدا زده می‌شود) تخصیص ندارد.
    /// </summary>
    private static bool FindTextCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper, YaraPattern pattern,
        ReadOnlySpan<byte> needle, bool wide)
    {
        var foldedSearch = pattern.NoCase && upper.IsEmpty;
        if (wide)
        {
            var haystack = foldedSearch ? data : pattern.NoCase ? upper : data;
            if (needle.Length > haystack.Length) return false;
            var maxStart = haystack.Length - needle.Length;
            if (foldedSearch)
            {
                var position = 0;
                while (position <= maxStart)
                {
                    var found = IndexOfFolded(data, needle, position);
                    if (found < 0 || found > maxStart) return false;
                    if (!pattern.FullWord || HasWideWordBoundary(data, found, needle.Length)) return true;
                    position = found + 1;
                }
                return false;
            }
            var anchorLength = Math.Min(needle.Length, 8);
            var anchor = needle[..anchorLength];
            var position2 = 0;
            while (position2 <= maxStart)
            {
                var offset = haystack.Slice(position2, maxStart - position2 + anchorLength).IndexOf(anchor);
                if (offset < 0) return false;
                var start = position2 + offset;
                if (haystack.Slice(start, needle.Length).SequenceEqual(needle)
                    && (!pattern.FullWord || HasWideWordBoundary(data, start, needle.Length)))
                    return true;
                position2 = start + 1;
            }
            return false;
        }

        if (foldedSearch)
        {
            if (!pattern.FullWord) return IndexOfFolded(data, needle, 0) >= 0;
            var foldedFrom = 0;
            while (foldedFrom + needle.Length <= data.Length)
            {
                var found = IndexOfFolded(data, needle, foldedFrom);
                if (found < 0 || found + needle.Length > data.Length) return false;
                if (HasAsciiWordBoundary(data, found, needle.Length)) return true;
                foldedFrom = found + 1;
            }
            return false;
        }
        var hay = pattern.NoCase ? upper : data;
        if (!pattern.FullWord) return hay.IndexOf(needle) >= 0;
        var searchFrom = 0;
        while (searchFrom + needle.Length <= hay.Length)
        {
            var found = hay[searchFrom..].IndexOf(needle);
            if (found < 0) return false;
            var start = searchFrom + found;
            if (HasAsciiWordBoundary(hay, start, needle.Length)) return true;
            searchFrom = start + 1;
        }
        return false;
    }

    private static byte FoldAscii(byte value) =>
        value is >= (byte)'a' and <= (byte)'z' ? (byte)(value - 32) : value;

    internal static bool EqualsFolded(ReadOnlySpan<byte> data, int start, ReadOnlySpan<byte> needle)
    {
        if (start < 0 || start + needle.Length > data.Length) return false;
        for (var i = 0; i < needle.Length; i++)
            if (FoldAscii(data[start + i]) != needle[i]) return false;
        return true;
    }

    private static int IndexOfFolded(ReadOnlySpan<byte> data, ReadOnlySpan<byte> needle, int from)
    {
        if (needle.Length == 0) return from <= data.Length ? from : -1;
        if (from < 0) from = 0;
        var first = needle[0];
        // «first» در YaraPattern همیشه ASCII-بزرگ‌شده است (UpperAscii در زمان
        // تجزیه)، پس هر دو حالت کوچک/بزرگ آن باید پذیرفته شود.
        var firstLower = first is >= (byte)'A' and <= (byte)'Z' ? (byte)(first + 32) : first;
        var last = data.Length - needle.Length;
        for (var i = from; i <= last; i++)
        {
            var b = data[i];
            if (b != first && b != firstLower) continue;
            var equal = true;
            for (var j = 1; j < needle.Length; j++)
            {
                if (FoldAscii(data[i + j]) != needle[j]) { equal = false; break; }
            }
            if (equal) return i;
        }
        return -1;
    }

    internal static bool HasAsciiWordBoundary(ReadOnlySpan<byte> haystack, int start, int length)
    {
        if (start > 0 && IsWordByte(haystack[start - 1])) return false;
        var end = start + length;
        if (end < haystack.Length && IsWordByte(haystack[end])) return false;
        return true;
    }

    internal static bool HasWideWordBoundary(ReadOnlySpan<byte> haystack, int start, int length)
    {
        if (start >= 2 && IsWideWordByte(haystack, start - 2)) return false;
        var end = start + length;
        if (end + 1 < haystack.Length && IsWideWordByte(haystack, end)) return false;
        return true;
    }

    private static bool IsWideWordByte(ReadOnlySpan<byte> haystack, int index) =>
        haystack[index + 1] == 0 && IsWordByte(haystack[index]);

    private static bool IsWordByte(byte value) =>
        value is (>= (byte)'a' and <= (byte)'z') or (>= (byte)'A' and <= (byte)'Z')
            or (>= (byte)'0' and <= (byte)'9') or (byte)'_';

    private static YaraPattern ParseText(string id, string value)
    {
        if (value.StartsWith('/')) return ParseRegex(id, value);
        var noCase = false;
        var wide = false;
        var ascii = false;
        var fullWord = false;
        var xor = false;
        byte xorMin = 1, xorMax = 255;
        var endQuote = FindQuoteEnd(value);
        if (endQuote < 0) throw new FormatException("unterminated string");
        var literal = Unescape(value[1..endQuote]);
        foreach (var modifier in value[(endQuote + 1)..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            switch (modifier)
            {
                case "nocase": noCase = true; break;
                case "wide": wide = true; break;
                case "ascii": ascii = true; break;
                case "fullword": fullWord = true; break;
                case "xor":
                    xor = true;
                    xorMin = 1;
                    xorMax = 255;
                    break;
                default:
                    if (modifier.StartsWith("xor(", StringComparison.Ordinal) && modifier.EndsWith(')'))
                    {
                        var inner = modifier[4..^1].Trim();
                        var dash = inner.IndexOf('-');
                        if (dash >= 0)
                        {
                            if (!TryParseXorByte(inner[..dash], out xorMin)
                                || !TryParseXorByte(inner[(dash + 1)..], out xorMax)
                                || xorMin > xorMax)
                                throw new FormatException($"invalid xor range: {modifier}");
                        }
                        else
                        {
                            if (!TryParseXorByte(inner, out xorMin)) throw new FormatException($"invalid xor key: {modifier}");
                            xorMax = xorMin;
                        }
                        xor = true;
                    }
                    else throw new FormatException($"unsupported string modifier: {modifier}");
                    break;
            }
        }

        var normalized = noCase ? UpperAscii(literal) : literal;
        // YARA semantics: "ascii wide" searches BOTH encodings; "wide" alone searches UTF-16LE only.
        byte[] bytes;
        byte[]? alt = null;
        if (wide && ascii)
        {
            bytes = Encoding.Latin1.GetBytes(normalized);
            alt = WideBytes(normalized);
        }
        else
        {
            bytes = wide ? WideBytes(normalized) : Encoding.Latin1.GetBytes(normalized);
        }
        if (bytes.Length == 0 || bytes.Length > 4096) throw new FormatException("string pattern out of bounds");
        if (alt is { Length: 0 or > 4096 }) throw new FormatException("string pattern out of bounds");
        return new YaraPattern
        {
            Identifier = id, Kind = YaraPatternKind.Text, Bytes = bytes, AltBytes = alt,
            NoCase = noCase, Wide = wide, FullWord = fullWord,
            Xor = xor, XorMin = xorMin, XorMax = xorMax,
            Anchor = xor ? null : bytes, AnchorOffset = 0
        };
    }

    /// <summary>
    /// آیا رگکس «همه‌گیر» است (روی تقریباً هر متنی تطبیق می‌دهد)؟ چنین الگوهایی از
    /// فیدهای عمومی (yara-rules) می‌آیند و هر فایل متنی سالمی را تهدید می‌کنند؛
    /// نمونهٔ واقعی: <c>/([\w\.-]+)/ wide ascii</c> با نام <c>yara-rules.domain</c>
    /// که روی فایل «hello» تشخیص داد.
    /// </summary>
    internal static bool IsCatchAllRegex(string body)
    {
        // رگکس دارای کمیت‌ساز «+» یا «*» روی یک کلاس کاراکتری (\w/\d/\s/[...])
        // و بدون هیچ رشتهٔ ثابت معناداری: نشانهٔ «هر چیزی را تطبیق بده».
        var hasQuantifiedClass = body.Contains("]+", StringComparison.Ordinal)
            || body.Contains("]*", StringComparison.Ordinal)
            || body.Contains(")+", StringComparison.Ordinal)
            || body.Contains(")*", StringComparison.Ordinal)
            || body.Contains("\\w+", StringComparison.Ordinal)
            || body.Contains("\\d+", StringComparison.Ordinal)
            || body.Contains("\\s+", StringComparison.Ordinal);
        if (!hasQuantifiedClass) return false;
        // اگر داخل رگکس یک رشتهٔ لفظی با طول ≥ ۳ باشد، الگو خاص است نه همه‌گیر.
        var literalRun = 0;
        for (var i = 0; i < body.Length; i++)
        {
            var c = body[i];
            if (c == '\\') { i++; literalRun = 0; continue; }
            if (char.IsLetterOrDigit(c)) { if (++literalRun >= 3) return false; }
            else literalRun = 0;
        }
        return true;
    }

    private static YaraPattern ParseRegex(string id, string value)
    {
        var close = -1;
        for (var i = 1; i < value.Length; i++)
        {
            if (value[i] == '\\') { i++; continue; }
            if (value[i] == '/') { close = i; break; }
        }
        if (close <= 1) throw new FormatException("unterminated regex");
        var body = value[1..close];
        if (body.Length > 1024) throw new FormatException("regex too long");
        var rest = value[(close + 1)..];
        var noCase = false;
        var wide = false;
        var fullWord = false;
        var singleLine = false;
        var tokens = rest.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (var t = 0; t < tokens.Length; t++)
        {
            var token = tokens[t];
            if (t == 0 && !token.Equals("ascii", StringComparison.Ordinal) && !token.Equals("wide", StringComparison.Ordinal)
                && !token.Equals("nocase", StringComparison.Ordinal) && !token.Equals("fullword", StringComparison.Ordinal))
            {
                foreach (var flag in token)
                {
                    switch (flag)
                    {
                        case 'i': noCase = true; break;
                        case 's': singleLine = true; break;
                        default: throw new FormatException($"unsupported regex flag: {flag}");
                    }
                }
                continue;
            }
            switch (token)
            {
                case "nocase": noCase = true; break;
                case "wide": wide = true; break;
                case "ascii": break;
                case "fullword": fullWord = true; break;
                default: throw new FormatException($"unsupported string modifier: {token}");
            }
        }

        var options = RegexOptions.CultureInvariant;
        if (noCase) options |= RegexOptions.IgnoreCase;
        if (singleLine) options |= RegexOptions.Singleline;
        Regex expression;
        try
        {
            expression = new Regex(body, options, TimeSpan.FromMilliseconds(250));
        }
        catch (ArgumentException ex)
        {
            throw new FormatException($"invalid regex: {ex.Message}");
        }
        var bytes = Encoding.Latin1.GetBytes(body);
        if (bytes.Length == 0) throw new FormatException("empty regex");
        if (IsCatchAllRegex(body)) throw new FormatException("catch-all regex is not a usable signature");
        var anchor = wide ? null : ExtractRegexAnchor(body, noCase);
        Regex? anchoredExpression = null;
        if (anchor is not null)
        {
            try
            {
                anchoredExpression = new Regex(@"\G(?:" + body + ")", options, TimeSpan.FromMilliseconds(250));
            }
            catch (ArgumentException)
            {
                anchor = null;
            }
        }
        return new YaraPattern
        {
            Identifier = id, Kind = YaraPatternKind.Regex, Bytes = bytes, Expression = expression,
            NoCase = noCase, Wide = wide, FullWord = fullWord,
            Anchor = anchor, AnchorOffset = 0, AnchoredExpression = anchoredExpression
        };
    }

    private static byte[]? ExtractRegexAnchor(string body, bool noCase)
    {
        if (HasTopLevelAlternation(body)) return null;
        var anchor = new List<byte>(32);
        var i = 0;
        while (i < body.Length && anchor.Count < 32)
        {
            byte value;
            int afterAtom;
            var c = body[i];
            if (c == '\\')
            {
                if (i + 1 >= body.Length) break;
                var next = body[i + 1];
                if (next == 'x' && i + 3 < body.Length && Uri.IsHexDigit(body[i + 2]) && Uri.IsHexDigit(body[i + 3]))
                {
                    value = (byte)Convert.ToInt32(body.Substring(i + 2, 2), 16);
                    afterAtom = i + 4;
                }
                else if (next is 't' or 'n' or 'r')
                {
                    value = next switch { 't' => 0x09, 'n' => 0x0A, _ => 0x0D };
                    afterAtom = i + 2;
                }
                else if (next is '.' or '\\' or '+' or '*' or '?' or '(' or ')' or '[' or ']' or '{' or '}' or '|' or '^' or '$' or '-' or '/' or ':' or '=' or '!' or '<' or '>' or ',' or '"' or '\'' or '#' or '%' or '&' or '~' or ';' or '`' or '@')
                {
                    value = (byte)next;
                    afterAtom = i + 2;
                }
                else break;
            }
            else if (c is '^' or '$' or '.' or '[' or ']' or '(' or ')' or '*' or '+' or '?' or '{' or '}' or '|')
            {
                break;
            }
            else
            {
                if (c > 0xFF) break;
                value = (byte)c;
                afterAtom = i + 1;
            }

            if (afterAtom < body.Length)
            {
                var q = body[afterAtom];
                if (q is '?' or '*') break;
                if (q == '{')
                {
                    if (!TryParseQuantifierMin(body, afterAtom, out var minCopies) || minCopies == 0) break;
                    anchor.Add(noCase ? UpperByte(value) : value);
                    break;
                }
                if (q == '+')
                {
                    anchor.Add(noCase ? UpperByte(value) : value);
                    break;
                }
            }
            anchor.Add(noCase ? UpperByte(value) : value);
            i = afterAtom;
        }
        return anchor.Count >= 2 ? anchor.ToArray() : null;
    }

    private static bool HasTopLevelAlternation(string body)
    {
        var depth = 0;
        var inClass = false;
        for (var i = 0; i < body.Length; i++)
        {
            var c = body[i];
            if (c == '\\') { i++; continue; }
            if (inClass)
            {
                if (c == ']') inClass = false;
                continue;
            }
            switch (c)
            {
                case '[': inClass = true; break;
                case '(': depth++; break;
                case ')': if (depth > 0) depth--; break;
                case '|' when depth == 0: return true;
            }
        }
        return false;
    }

    private static byte UpperByte(byte value) => value is >= (byte)'a' and <= (byte)'z' ? (byte)(value - 32) : value;

    private static bool TryParseQuantifierMin(string body, int brace, out int minCopies)
    {
        minCopies = 0;
        var close = body.IndexOf('}', brace + 1);
        if (close < 0) return false;
        var inner = body[(brace + 1)..close];
        var comma = inner.IndexOf(',');
        var minText = comma >= 0 ? inner[..comma] : inner;
        return int.TryParse(minText, out minCopies) && minCopies >= 0;
    }

    internal const int MaxRegexBytes = 4 * 1024 * 1024;

    private static bool FindRegex(ReadOnlySpan<byte> data, YaraPattern pattern, RegexBudget? budget = null)
    {
        if (pattern.Expression is null || data.Length == 0) return false;
        if (budget is not null && budget.IsExhausted) return false;
        var length = Math.Min(data.Length, MaxRegexBytes);
        try
        {
            if (pattern.Wide)
            {
                if ((length & 1) == 1) length--;
                var text = Encoding.Unicode.GetString(data[..length]);
                for (var match = pattern.Expression.Match(text); match.Success; match = match.NextMatch())
                {
                    var start = match.Index * 2;
                    if (!pattern.FullWord || HasWideWordBoundary(data, start, match.Length * 2)) return true;
                }
                return false;
            }
            var ascii = Encoding.Latin1.GetString(data[..length]);
            for (var match = pattern.Expression.Match(ascii); match.Success; match = match.NextMatch())
            {
                if (!pattern.FullWord || HasAsciiWordBoundary(data, match.Index, match.Length)) return true;
            }
            return false;
        }
        catch (RegexMatchTimeoutException) { return false; }
    }

    internal static bool MatchAnchoredRegex(ReadOnlySpan<byte> data, YaraPattern pattern, int start, string text,
        RegexBudget? budget = null)
    {
        if (pattern.AnchoredExpression is null || start < 0 || start >= data.Length || start >= text.Length) return false;
        if (budget is not null && budget.IsExhausted) return false;
        try
        {
            var match = pattern.AnchoredExpression.Match(text, start, text.Length - start);
            if (!match.Success || match.Index != start) return false;
            return !pattern.FullWord || HasAsciiWordBoundary(data, start, match.Length);
        }
        catch (RegexMatchTimeoutException) { return false; }
    }

    internal static bool MatchRegexAt(ReadOnlySpan<byte> data, YaraPattern pattern, int offset,
        RegexBudget? budget = null)
    {
        if (pattern.Expression is null || offset < 0 || offset >= data.Length) return false;
        if (budget is not null && budget.IsExhausted) return false;
        var length = Math.Min(data.Length - offset, MaxRegexBytes);
        try
        {
            if (pattern.Wide)
            {
                if ((length & 1) == 1) length--;
                var text = Encoding.Unicode.GetString(data.Slice(offset, length));
                var match = pattern.Expression.Match(text);
                if (!match.Success || match.Index != 0) return false;
                return !pattern.FullWord || HasWideWordBoundary(data, offset, match.Length * 2);
            }
            var ascii = Encoding.Latin1.GetString(data.Slice(offset, length));
            var asciiMatch = pattern.Expression.Match(ascii);
            if (!asciiMatch.Success || asciiMatch.Index != 0) return false;
            return !pattern.FullWord || HasAsciiWordBoundary(data, offset, asciiMatch.Length);
        }
        catch (RegexMatchTimeoutException) { return false; }
    }

    private static string UpperAscii(string text)
    {
        var chars = text.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
            if (chars[i] is >= 'a' and <= 'z') chars[i] = (char)(chars[i] - 32);
        return new string(chars);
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

    private static bool FindXor(ReadOnlySpan<byte> data, YaraPattern pattern)
    {
        var bytes = pattern.Bytes;
        var minKey = pattern.XorMin == 0 ? 0 : pattern.XorMin;
        var maxKey = pattern.XorMax;
        if (maxKey < minKey || bytes.Length > data.Length) return false;
        var limit = data.Length - bytes.Length;
        for (var start = 0; start <= limit; start++)
        {
            var key = (byte)(data[start] ^ bytes[0]);
            if (key < minKey || key > maxKey) continue;
            var hit = true;
            for (var j = 1; j < bytes.Length; j++)
            {
                var decoded = (byte)(data[start + j] ^ key);
                if (pattern.NoCase)
                {
                    if (FoldAscii(decoded) != FoldAscii(bytes[j])) { hit = false; break; }
                }
                else if (decoded != bytes[j]) { hit = false; break; }
            }
            if (!hit) continue;
            if (pattern.FullWord)
            {
                if (pattern.Wide)
                {
                    if (!HasWideWordBoundary(data, start, bytes.Length)) continue;
                }
                else if (!HasAsciiWordBoundary(data, start, bytes.Length)) continue;
            }
            return true;
        }
        return false;
    }

    private static bool FindHex(ReadOnlySpan<byte> data, YaraPattern pattern)
    {
        var bytes = pattern.Bytes;
        var mask = pattern.Mask!;
        var limit = data.Length - bytes.Length;
        var (bestStart, bestLength) = LongestExactRun(mask);

        if (bestLength >= 2)
        {
            var anchorLength = Math.Min(bestLength, 8);
            var anchor = bytes.AsSpan(bestStart, anchorLength);
            var maxAnchorStart = limit + bestStart;
            var position = 0;
            while (position <= maxAnchorStart)
            {
                var window = data.Slice(position, maxAnchorStart - position + anchorLength);
                var offset = window.IndexOf(anchor);
                if (offset < 0) return false;
                var anchorStart = position + offset;
                var start = anchorStart - bestStart;
                if (start >= 0 && start <= limit)
                {
                    var hit = true;
                    for (var j = 0; j < bytes.Length; j++)
                    {
                        if (mask[j] == 0) continue;
                        if ((data[start + j] & mask[j]) != (bytes[j] & mask[j])) { hit = false; break; }
                    }
                    if (hit) return true;
                }
                position = anchorStart + 1;
            }
            return false;
        }

        for (var i = 0; i <= limit; i++)
        {
            var hit = true;
            for (var j = 0; j < bytes.Length; j++)
            {
                if (mask[j] == 0) continue;
                if ((data[i + j] & mask[j]) != (bytes[j] & mask[j])) { hit = false; break; }
            }
            if (hit) return true;
        }
        return false;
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
        var (anchorStart, anchorLength) = LongestExactRun(mask);
        byte[]? anchor = null;
        var anchorOffset = 0;
        if (anchorLength >= 2)
        {
            anchor = bytes.AsSpan(anchorStart, Math.Min(anchorLength, 16)).ToArray();
            anchorOffset = anchorStart;
        }
        return new YaraPattern
        {
            Identifier = id, Kind = YaraPatternKind.Hex, Bytes = bytes, Mask = mask,
            Anchor = anchor, AnchorOffset = anchorOffset
        };
    }

    private static (int Start, int Length) LongestExactRun(byte[] mask)
    {
        var bestStart = -1;
        var bestLength = 0;
        var runStart = -1;
        var runLength = 0;
        for (var j = 0; j < mask.Length; j++)
        {
            if (mask[j] == 0xFF)
            {
                if (runStart < 0) { runStart = j; runLength = 0; }
                runLength++;
                if (runLength > bestLength) { bestLength = runLength; bestStart = runStart; }
            }
            else
            {
                runStart = -1;
                runLength = 0;
            }
        }
        return (bestStart, bestLength);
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
                case 'x':
                    if (i + 2 >= literal.Length) throw new FormatException("incomplete hex escape");
                    if (!Uri.IsHexDigit(literal[i + 1]) || !Uri.IsHexDigit(literal[i + 2]))
                        throw new FormatException("invalid hex escape");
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

    private static bool IdentifierMatches(string identifier, string filter) =>
        identifier.StartsWith(filter, StringComparison.Ordinal)
        || identifier.TrimStart('$').StartsWith(filter, StringComparison.Ordinal);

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
        names = SplitNameList(clause[prefix.Length..^1]);
        return names.Length > 0;
    }

    /// <summary>فهرست نام‌های داخل «( ... )» را بدون LINQ به آرایه تبدیل می‌کند.</summary>
    private static string[] SplitNameList(string inner)
    {
        var parts = inner.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var list = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            var name = part.TrimStart('$').TrimEnd('*');
            if (name.Length > 0) list.Add(name);
        }
        return list.ToArray();
    }

    private static bool TryParseXorByte(string text, out byte value)
    {
        value = 0;
        text = text.Trim();
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return byte.TryParse(text[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
        return byte.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    private static bool TryParseNamedCount(string clause, out int count, out string[] names)
    {
        count = 0;
        names = Array.Empty<string>();
        var marker = clause.IndexOf(" of (", StringComparison.Ordinal);
        if (marker <= 0 || !clause.EndsWith(')')) return false;
        if (!int.TryParse(clause[..marker].Trim(), out count) || count <= 0) return false;
        var inner = clause[(marker + " of (".Length)..^1];
        names = SplitNameList(inner);
        return names.Length > 0;
    }

    private static bool TryParsePeImport(string clause, out string library, out string function)
    {
        library = "";
        function = "*";
        const string prefix = "pe.imports(";
        if (!clause.StartsWith(prefix, StringComparison.Ordinal) || !clause.EndsWith(')')) return false;
        var inner = clause[prefix.Length..^1].Trim();
        if (inner.Length < 2 || inner[0] != '"') return false;
        var close = FindQuoteEnd(inner);
        if (close < 0) return false;
        library = inner[1..close].Trim();
        if (library.Length == 0) return false;
        var rest = inner[(close + 1)..].Trim();
        if (rest.Length == 0) return true;
        if (!rest.StartsWith(',')) return false;
        rest = rest[1..].Trim();
        if (rest.Length < 2 || rest[0] != '"') return false;
        var close2 = FindQuoteEnd(rest);
        if (close2 < 0) return false;
        function = rest[1..close2].Trim();
        return function.Length > 0;
    }

    private static bool IsPatternReference(string clause, out string reference, out bool negated)
    {
        reference = "";
        negated = false;
        var value = clause.Trim();
        if (value.StartsWith("not ", StringComparison.OrdinalIgnoreCase))
        {
            negated = true;
            value = value[4..].TrimStart();
        }
        if (value.Length < 2 || value[0] != '$') return false;
        for (var i = 1; i < value.Length; i++)
        {
            var c = value[i];
            if (!(char.IsLetterOrDigit(c) || c is '_' or '*')) return false;
        }
        reference = value;
        return true;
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
        try { size = checked(value * multiplier); }
        catch (OverflowException) { throw new FormatException("filesize value out of range"); }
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
        if (!int.TryParse(clause[(open + 1)..close].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out offset) || offset < 0)
            throw new FormatException("invalid magic offset");
        var comparison = clause[(close + 1)..].Trim();
        if (comparison.StartsWith("!=")) notEqual = true;
        else if (!comparison.StartsWith("==")) throw new FormatException("magic comparison must be == or !=");
        var literal = comparison[2..].Trim();
        var parsed = literal.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? uint.TryParse(literal[2..], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value)
            : uint.TryParse(literal, NumberStyles.None, CultureInfo.InvariantCulture, out value);
        if (!parsed) throw new FormatException("invalid magic value");
        return true;
    }

    /// <summary>
    /// Finds the "rule" keyword that starts a rule header: it must be at the start of the
    /// text or preceded by a non-identifier character, followed by whitespace and a valid
    /// identifier, and outside string literals.
    /// </summary>
    private static int FindRuleKeyword(string text)
    {
        var inString = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (inString)
            {
                if (c == '\\' && i + 1 < text.Length) { i++; continue; }
                if (c == '"') inString = false;
                continue;
            }
            if (c == '"') { inString = true; continue; }
            if (c != 'r' || i + 3 >= text.Length) continue;
            if (text[i + 1] != 'u' || text[i + 2] != 'l' || text[i + 3] != 'e') continue;
            if (i > 0 && (char.IsLetterOrDigit(text[i - 1]) || text[i - 1] == '_')) continue;
            var j = i + 4;
            while (j < text.Length && char.IsWhiteSpace(text[j])) j++;
            if (j == i + 4) continue;                      // "ruleFoo" is not the keyword
            if (j >= text.Length) continue;
            if (!(char.IsLetter(text[j]) || text[j] == '_')) continue;
            return i;
        }
        return -1;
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
            if (c == '/' && i + 1 < source.Length && source[i + 1] == '*')
            {
                i += 2;
                while (i + 1 < source.Length && !(source[i] == '*' && source[i + 1] == '/')) i++;
                i = i + 1 < source.Length ? i + 1 : source.Length - 1;
                builder.Append(' ');
                continue;
            }
            builder.Append(c);
        }
        return builder.ToString();
    }

    private static int FindClosingBrace(string text, int open)
    {
        var depth = 0;
        var inString = false;
        for (var i = open; i < text.Length; i++)
        {
            var c = text[i];
            if (inString)
            {
                if (c == '\\') { i++; continue; }
                if (c == '"') inString = false;
                continue;
            }
            if (c == '"') { inString = true; continue; }
            if (c == '{') depth++;
            else if (c == '}' && --depth == 0) return i;
        }
        return -1;
    }
}
