using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Manticore.Core.Signatures;

/// <summary>یک امضای شناخته‌شده در پایگاه امضا.</summary>
public sealed class SignatureEntry
{
    public required string Name { get; set; }
    public string? Sha256 { get; set; }
    /// <summary>هش SHA-1 (۴۰ رقم هگز) برای IOCهای قدیمی‌تر و فیدهای بالغ.</summary>
    public string? Sha1 { get; set; }
    public string? Md5 { get; set; }
    [JsonPropertyName("pattern")] public string? Pattern { get; set; }
    public string Severity { get; set; } = "High";
    public string Description { get; set; } = string.Empty;

    /// <summary>imphash فایل‌های PE؛ برای تشخیص نمونه‌های هم‌خانواده با ایمپورت یکسان.</summary>
    public string? Imphash { get; set; }
    /// <summary>sketch فازی برای تشخیص واریانت‌های تغییر‌یافته.</summary>
    public string? FuzzyHash { get; set; }
    /// <summary>هش فازی ssdeep برای تطبیق واریانت‌های نزدیک.</summary>
    public string? SsdeepHash { get; set; }
    /// <summary>قاعده‌ی YARA-سازگار (زیرمجموعه‌ی امن).</summary>
    public string? Rule { get; set; }
    public string? Family { get; set; }
    public string? Vendor { get; set; }
    public string? Cve { get; set; }
    /// <summary>۰ تا ۱۰۰؛ امضاهای کم‌اطمینان فقط هشدار می‌دهند.</summary>
    public int Confidence { get; set; } = 80;
    /// <summary>حداقل شباهت فازی برای این امضا (پیش‌فرض ۰٫۸۵).</summary>
    public double FuzzyThreshold { get; set; } = 0.85;

    /// <summary>شناسهٔ فید یا منبعی که این امضا از آن آمده؛ خالی یعنی پایگاه امضاشدهٔ پایه.</summary>
    public string? Source { get; set; }
    /// <summary>زمان ورود امضا به پایگاه (UTC)؛ برای رد کردن ورودی‌های کهنه و ممیزی.</summary>
    public DateTime? ImportedAt { get; set; }
    /// <summary>این امضا از یک فید عمومی تأییدنشده آمده و در گزارش‌ها باید با احتیاط نمایش داده شود.</summary>
    public bool Untrusted { get; set; }
}

/// <summary>پایگاه امضای موتور Manticore.</summary>
public sealed class SignatureDatabase
{
    public const int MaxEntries = 500_000;
    public const int MaxFileBytes = 64 * 1024 * 1024;
    public const int MaxPatternBytes = 4096;
    public const int MaxSourceBytes = 64 * 1024;
    private const int MaxAnchorBytes = 32;
    private const int MaxIndexedAnchors = 500_000;

    public string Version { get; set; } = "0";
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
    public List<SignatureEntry> Entries { get; set; } = new();

    /// <summary>
    /// هش‌ها «فشرده» نگه‌داری می‌شوند: کلید رشته‌ی هگز نیست، بلکه ۲۴ بایت دودویی
    /// (SHA-256 و SHA-1) یا ۱۲ بایت (MD5/imphash) است. هر کلید رشته‌ای ۶۴ کاراکتر
    /// برای SHA-256 یعنی ۱۵۰+ بایت در هر ردیف؛ نسخهٔ دودویی یک‌سوم آن است و
    /// جست‌وجو هم سریع‌تر است. نمای رشته‌ای (Sha256Map و…) فقط برای سازگاری و
    /// تست‌هاست و روی همان جدول دودویی ساخته می‌شود.
    /// </summary>
    [JsonIgnore] public Dictionary<Hash24, SignatureEntry> Sha256Index { get; private set; } = new();
    [JsonIgnore] public Dictionary<Hash24, SignatureEntry> Sha1Index { get; private set; } = new();
    [JsonIgnore] public Dictionary<Hash12, SignatureEntry> Md5Index { get; private set; } = new();
    [JsonIgnore] public Dictionary<Hash12, SignatureEntry> ImphashIndex { get; private set; } = new();

    [JsonIgnore] public Dictionary<string, SignatureEntry> Sha256Map => _sha256Map ??= BuildStringMap(Sha256Index, 64);
    [JsonIgnore] public Dictionary<string, SignatureEntry> Sha1Map => _sha1Map ??= BuildStringMap(Sha1Index, 40);
    [JsonIgnore] public Dictionary<string, SignatureEntry> Md5Map => _md5Map ??= BuildStringMap12(Md5Index, 32);
    [JsonIgnore] public Dictionary<string, SignatureEntry> ImphashMap => _imphashMap ??= BuildStringMap12(ImphashIndex, 32);
    [JsonIgnore] private Dictionary<string, SignatureEntry>? _sha256Map;
    [JsonIgnore] private Dictionary<string, SignatureEntry>? _sha1Map;
    [JsonIgnore] private Dictionary<string, SignatureEntry>? _md5Map;
    [JsonIgnore] private Dictionary<string, SignatureEntry>? _imphashMap;

    private static Dictionary<string, SignatureEntry> BuildStringMap(Dictionary<Hash24, SignatureEntry> source, int hexLength)
    {
        // نمای رشته‌ای فقط برای سازگاری API ساخته می‌شود؛ کلید فشرده ۲۴ بایتی
        // نمی‌تواند همهٔ ۶۴ رقم SHA-256 را بازساخت. برای هر ورودی، هگز اصلی از
        // خود رکورد خوانده می‌شود تا کلید رشته‌ای دقیقاً همان چیزی باشد که
        // فراخواننده انتظار دارد.
        var map = new Dictionary<string, SignatureEntry>(source.Count, StringComparer.OrdinalIgnoreCase);
        Span<byte> buffer = stackalloc byte[32];
        foreach (var kv in source)
        {
            var hex = hexLength == 64 ? kv.Value.Sha256 : hexLength == 40 ? kv.Value.Sha1 : null;
            if (!string.IsNullOrWhiteSpace(hex))
            {
                map[hex.Trim().ToLowerInvariant()] = kv.Value;
                continue;
            }
            buffer.Clear();
            kv.Key.CopyFull(buffer);
            map[Convert.ToHexString(buffer[..(hexLength / 2)]).ToLowerInvariant()] = kv.Value;
        }
        return map;
    }

    private static Dictionary<string, SignatureEntry> BuildStringMap12(Dictionary<Hash12, SignatureEntry> source, int hexLength)
    {
        var map = new Dictionary<string, SignatureEntry>(source.Count, StringComparer.OrdinalIgnoreCase);
        Span<byte> buffer = stackalloc byte[12];
        foreach (var kv in source)
        {
            var hex = hexLength == 32 ? (kv.Value.Md5 ?? kv.Value.Imphash) : null;
            if (!string.IsNullOrWhiteSpace(hex))
            {
                map[hex.Trim().ToLowerInvariant()] = kv.Value;
                continue;
            }
            buffer.Clear();
            kv.Key.CopyTo(buffer);
            map[Convert.ToHexString(buffer[..(hexLength / 2)]).ToLowerInvariant()] = kv.Value;
        }
        return map;
    }
    [JsonIgnore] public List<(byte[] Bytes, SignatureEntry Source)> Patterns { get; private set; } = new();
    [JsonIgnore] public List<(string Sketch, SignatureEntry Source)> FuzzyEntries { get; private set; } = new();
    [JsonIgnore] public List<(string Signature, SignatureEntry Source)> SsdeepEntries { get; private set; } = new();
    [JsonIgnore] public List<(YaraRule Rule, SignatureEntry Source)> Rules { get; private set; } = new();
    [JsonIgnore] public List<string> LoadWarnings { get; } = new();
    [JsonIgnore] public bool NeedsCaseFold { get; private set; }
    [JsonIgnore] public int IndexedRuleCount { get; private set; }
    [JsonIgnore] public int FallbackRuleCount { get; private set; }
    [JsonIgnore] public int IndexedPatternCount { get; private set; }

    [JsonIgnore] private MultiPatternIndex _patternIndex = new();
    [JsonIgnore] private MultiPatternIndex _ruleCsIndex = new();
    [JsonIgnore] private MultiPatternIndex _ruleNocaseIndex = new();
    // اسلات‌های nocase که باید روی بافر حروف‌بزرگ‌شده (upper) جست‌وجو شوند؛
    // الگوهای wide و رگکس nocase به ایندکس حساس به بزرگی/کوچکی می‌مانند.
    [JsonIgnore] private MultiPatternIndex _ruleFoldIndex = new();
    [JsonIgnore] private YaraPattern[] _slotPatterns = Array.Empty<YaraPattern>();
    [JsonIgnore] private int[] _slotRule = Array.Empty<int>();
    [JsonIgnore] private int[] _ruleSlotStart = Array.Empty<int>();
    [JsonIgnore] private int[] _ruleSlotCount = Array.Empty<int>();
    [JsonIgnore] private int _slotCount;
    [JsonIgnore] private bool _released;

    /// <summary>
    /// ایندکس‌ها آزاد شده‌اند و با نخستین نیاز دوباره ساخته می‌شوند. اسکن
    /// (Detect / ScanFile) پیش از استفاده این را صدا می‌زند تا فراخواننده
    /// مجبور نباشد نگران وضعیت ایندکس باشد.
    /// </summary>
    public void EnsureIndexes()
    {
        // قاعده: یا هر دو ساختار مشتق (الگو/قاعده/هش) ساخته‌اند، یا هیچ‌کدام.
        // اگر _slotCount صفر باشد ولی Rules پر باشد یعنی ایندکس‌ها ناقص‌اند
        // (مثلاً پس از آزادسازی) و باید بازسازی شوند؛ وگرنه تطبیق قاعده‌ها
        // با آرایهٔ slot خالی IndexOutOfRangeException می‌دهد.
        // همچنین اگر ایندکس‌های Aho-Corasick هنوز slotهایی می‌شناسند که در
        // آرایه‌های slot نیستند (ایندکس کهنه)، باید بازسازی شود.
        lock (_indexGate)
        {
            if (_released || (Rules.Count > 0 && _slotCount == 0)) { RebuildIndexCore(); return; }
            if (_slotCount > 0
                && (_slotPatterns.Length != _slotCount || _slotRule.Length != _slotCount
                    || _ruleCsIndex.PatternCount > _slotCount || _ruleNocaseIndex.PatternCount > _slotCount
                    || _ruleFoldIndex.PatternCount > _slotCount))
                RebuildIndexCore();
        }
    }

    /// <summary>
    /// شمارش اسلات‌های هر سه ایندکس قاعده (cs / fold / nocase). فقط برای تست و
    /// گزارش مصرف حافظه: نشان می‌دهد الگوهای nocase در کدام سبد ثبت شده‌اند.
    /// </summary>
    [JsonIgnore] internal (int Cs, int Fold, int Nocase) RuleIndexBuckets =>
        (_ruleCsIndex.PatternCount, _ruleFoldIndex.PatternCount, _ruleNocaseIndex.PatternCount);

    /// <summary>تعداد گره‌های هر سه ایندکس قاعده (برای تست تفکیک سبدها).</summary>
    [JsonIgnore] internal (int Cs, int Fold, int Nocase) RuleIndexNodes =>
        (_ruleCsIndex.NodeCount, _ruleFoldIndex.NodeCount, _ruleNocaseIndex.NodeCount);

    /// <summary>آیا ایندکس‌ها همین حالا در حافظه هستند؟ (برای تست و پایش حافظه)</summary>
    [JsonIgnore] public bool IndexesReleased => _released;

    /// <summary>تعداد گره‌های ایندکس چندالگویی (برای گزارش مصرف حافظه).</summary>
    [JsonIgnore] public int IndexNodeCount => _patternIndex.NodeCount + _ruleCsIndex.NodeCount
                                                + _ruleNocaseIndex.NodeCount + _ruleFoldIndex.NodeCount;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 32
    };

    public int Count => Entries.Count;
    [JsonIgnore] public int Sha1Count => Sha1Index.Count;

    /// <summary>جست‌وجوی هش SHA-256 در جدول دودویی فشرده.</summary>
    public bool TryGetSha256(string hex, out SignatureEntry? entry)
    {
        entry = null;
        return Hash24.TryParse(hex, 64, out var key) && Sha256Index.TryGetValue(key, out entry);
    }

    /// <summary>جست‌وجوی هش SHA-1 در جدول دودویی فشرده.</summary>
    public bool TryGetSha1(string hex, out SignatureEntry? entry)
    {
        entry = null;
        return Hash24.TryParse(hex, 40, out var key) && Sha1Index.TryGetValue(key, out entry);
    }

    /// <summary>جست‌وجوی هش MD5 در جدول دودویی فشرده.</summary>
    public bool TryGetMd5(string hex, out SignatureEntry? entry)
    {
        entry = null;
        return Hash12.TryParse(hex, 32, out var key) && Md5Index.TryGetValue(key, out entry);
    }

    /// <summary>جست‌وجوی imphash در جدول دودویی فشرده.</summary>
    public bool TryGetImphash(string hex, out SignatureEntry? entry)
    {
        entry = null;
        return Hash12.TryParse(hex, 32, out var key) && ImphashIndex.TryGetValue(key, out entry);
    }

    /// <summary>
    /// آزادکردن ایندکس‌ها و کش‌های مشتق‌شده (الگو، قاعده، هش). پس از آن
    /// <see cref="RebuildIndex"/> دوباره می‌سازد؛ برای رهاسازی حافظه پس از
    /// جایگزینی پایگاه یا در حالت بی‌کاری سنگین به کار می‌رود.
    /// </summary>
    public void ReleaseIndexes()
    {
        // زیر همان قفل بازسازی: MatchRules/MatchPlainPatterns عکس‌برداری خود را زیر
        // این قفل می‌گیرند، پس آزادسازی نمی‌تواند وسط یک تطبیق ساختارها را عوض کند.
        lock (_indexGate)
        {
            ReleaseIndexesCore();
        }
    }

    private void ReleaseIndexesCore()
    {
        _released = true;
        _patternIndex = new MultiPatternIndex();
        _ruleCsIndex = new MultiPatternIndex();
        _ruleNocaseIndex = new MultiPatternIndex();
        _ruleFoldIndex = new MultiPatternIndex();
        _slotPatterns = Array.Empty<YaraPattern>();
        _slotRule = Array.Empty<int>();
        _ruleSlotStart = Array.Empty<int>();
        _ruleSlotCount = Array.Empty<int>();
        _slotCount = 0;
        // Entries می‌ماند (داده‌ی اصلی)؛ فقط ساختارهای مشتق‌شده آزاد می‌شوند.
        Patterns = new();
        FuzzyEntries = new();
        SsdeepEntries = new();
        Rules = new();
        _released = true;
        Sha256Index = new();
        Sha1Index = new();
        Md5Index = new();
        ImphashIndex = new();
        _sha256Map = null;
        _sha1Map = null;
        _md5Map = null;
        _imphashMap = null;
        IndexedRuleCount = 0;
        FallbackRuleCount = 0;
        IndexedPatternCount = 0;
    }

    /// <summary>
    /// قفل بازسازی ایندکس. اسکن‌ها هم‌زمان با <see cref="ReplaceDatabase"/> اجرا
    /// می‌شوند؛ بدون این قفل، دو بازسازی هم‌زمان آرایه‌های slot را وسط کار یکی
    /// می‌برند و تطبیق قاعده با IndexOutOfRangeException می‌افتد (باگ واقعی).
    /// </summary>
    private readonly object _indexGate = new();

    /// <summary>ساخت ایندکس‌های جست‌وجوی سریع با اعتبارسنجی هر ورودی.</summary>
    public void RebuildIndex()
    {
        lock (_indexGate)
        {
            RebuildIndexCore();
        }
    }

    private void RebuildIndexCore()
    {
        Sha256Index = new();
        Sha1Index = new();
        Md5Index = new();
        ImphashIndex = new();
        _sha256Map = null;
        _sha1Map = null;
        _md5Map = null;
        _imphashMap = null;
        Patterns = new();
        FuzzyEntries = new();
        SsdeepEntries = new();
        Rules = new();
        LoadWarnings.Clear();
        _released = false;
        NeedsCaseFold = false;

        if (Entries.Count > MaxEntries)
            throw new InvalidDataException($"signature database exceeds {MaxEntries} entries");

        foreach (var e in Entries)
        {
            if (string.IsNullOrWhiteSpace(e.Name)) continue;
            if (Hash24.TryParse(e.Sha256, 64, out var sha256Key)) Sha256Index[sha256Key] = e;
            else if (!string.IsNullOrWhiteSpace(e.Sha256)) LoadWarnings.Add($"{e.Name}: invalid sha256");

            if (Hash24.TryParse(e.Sha1, 40, out var sha1Key)) Sha1Index[sha1Key] = e;
            else if (!string.IsNullOrWhiteSpace(e.Sha1)) LoadWarnings.Add($"{e.Name}: invalid sha1");

            if (Hash12.TryParse(e.Md5, 32, out var md5Key)) Md5Index[md5Key] = e;
            else if (!string.IsNullOrWhiteSpace(e.Md5)) LoadWarnings.Add($"{e.Name}: invalid md5");

            if (Hash12.TryParse(e.Imphash, 32, out var imphashKey)) ImphashIndex[imphashKey] = e;
            else if (!string.IsNullOrWhiteSpace(e.Imphash)) LoadWarnings.Add($"{e.Name}: invalid imphash");

            if (!string.IsNullOrWhiteSpace(e.Pattern))
            {
                var bytes = Encoding.Latin1.GetBytes(e.Pattern);
                if (bytes.Length is >= 3 and <= MaxPatternBytes) Patterns.Add((bytes, e));
                else LoadWarnings.Add($"{e.Name}: pattern length out of bounds");
            }

            if (FuzzyHash.IsValidSketch(e.FuzzyHash)) FuzzyEntries.Add((e.FuzzyHash!, e));
            else if (!string.IsNullOrWhiteSpace(e.FuzzyHash)) LoadWarnings.Add($"{e.Name}: invalid fuzzy hash");

            if (Ssdeep.IsValidSignature(e.SsdeepHash)) SsdeepEntries.Add((e.SsdeepHash!, e));
            else if (!string.IsNullOrWhiteSpace(e.SsdeepHash)) LoadWarnings.Add($"{e.Name}: invalid ssdeep hash");

            if (!string.IsNullOrWhiteSpace(e.Rule))
            {
                try
                {
                    var rule = YaraRule.Parse(e.Rule);
                    Rules.Add((rule, e));
                    NeedsCaseFold |= rule.NeedsCaseFold;
                }
                catch (FormatException ex)
                {
                    LoadWarnings.Add($"{e.Name}: rule rejected ({ex.Message})");
                }
            }
        }

        Rules = Rules
            .OrderByDescending(r => SeverityRank(r.Source.Severity))
            .ThenByDescending(r => r.Source.Confidence)
            .ToList();
        BuildIndexes();
    }

    private void BuildIndexes()
    {
        _patternIndex = new MultiPatternIndex();
        _ruleCsIndex = new MultiPatternIndex();
        _ruleNocaseIndex = new MultiPatternIndex();
        _ruleFoldIndex = new MultiPatternIndex();
        for (var i = 0; i < Patterns.Count; i++)
        {
            var bytes = Patterns[i].Bytes;
            var anchor = bytes.Length > MaxAnchorBytes ? bytes.AsSpan(0, MaxAnchorBytes) : bytes;
            _patternIndex.Add(anchor, i);
        }
        _patternIndex.Build();
        IndexedPatternCount = _patternIndex.PatternCount;

        var slotPatterns = new List<YaraPattern>();
        var slotRules = new List<int>();
        _ruleSlotStart = new int[Rules.Count];
        _ruleSlotCount = new int[Rules.Count];
        Array.Fill(_ruleSlotStart, -1);
        IndexedRuleCount = 0;
        FallbackRuleCount = 0;
        for (var ri = 0; ri < Rules.Count; ri++)
        {
            var rule = Rules[ri].Rule;
            if (!rule.CanUseAnchorIndex || slotPatterns.Count > MaxIndexedAnchors - rule.Patterns.Count)
            {
                FallbackRuleCount++;
                continue;
            }
            var start = slotPatterns.Count;
            foreach (var pattern in rule.Patterns)
            {
                var anchor = pattern.Anchor!;
                var indexed = anchor.Length > MaxAnchorBytes ? anchor.AsSpan(0, MaxAnchorBytes) : anchor;
                var slot = slotPatterns.Count;
                slotPatterns.Add(pattern);
                slotRules.Add(ri);
                if (!pattern.NoCase) _ruleCsIndex.Add(indexed, slot);
                else if (rule.CaseFoldableForIndex) _ruleFoldIndex.Add(indexed, slot);
                else _ruleNocaseIndex.Add(indexed, slot);
            }
            _ruleSlotStart[ri] = start;
            _ruleSlotCount[ri] = rule.Patterns.Count;
            IndexedRuleCount++;
        }
        _ruleCsIndex.Build();
        _ruleNocaseIndex.Build();
        _ruleFoldIndex.Build();
        _slotPatterns = slotPatterns.ToArray();
        _slotRule = slotRules.ToArray();
        _slotCount = slotPatterns.Count;
    }

    /// <summary>
    /// وضعیت یک عبور تطبیق قواعد. متدهای محلی (local function) در C# نمی‌توانند
    /// پارامترهای ref-like (ReadOnlySpan) را در delegate بگیرند (CS9108)، بنابراین
    /// داده به‌صورت ReadOnlyMemory در یک شیء نگه داشته می‌شود که فقط در همان فراخوانی
    /// MatchRules عمر می‌کند؛ داده کپی نمی‌شود و Span روی همان حافظه ساخته می‌شود.
    /// </summary>
    private sealed class HitContext
    {
        private readonly ReadOnlyMemory<byte> _data;
        private readonly ReadOnlyMemory<byte> _upper;
        private readonly bool[] _matched;
        private readonly bool[] _hits;
        private readonly int[] _slotRule;
        private readonly YaraPattern[] _slotPatterns;
        private readonly RegexWindowCache _regexCache;
        private readonly int _yieldEvery;
        private readonly CancellationToken _ct;
        private int _hitsSeen;

        public HitContext(ReadOnlyMemory<byte> data, ReadOnlyMemory<byte> upper,
            bool[] matched, bool[] hits, int[] slotRule, YaraPattern[] slotPatterns,
            RegexWindowCache regexCache, int yieldEvery, CancellationToken ct)
        {
            _data = data;
            _upper = upper;
            _matched = matched;
            _hits = hits;
            _slotRule = slotRule;
            _slotPatterns = slotPatterns;
            _regexCache = regexCache;
            _yieldEvery = yieldEvery;
            _ct = ct;
        }

        public void Handle(int slot, int anchorPosition)
        {
            // هر سه آرایه باید slot را پوشش دهند؛ ایندکسِ کهنه (پس از آزادسازی
            // یا جایگزینی پایگاه) slotهایی می‌دهد که در آرایه‌های تازه نیستند.
            // نبودِ این گارد در لاگ واقعی ۲۲۰ بار IndexOutOfRangeException داد.
            if ((uint)slot >= (uint)_matched.Length) return;
            if ((uint)slot >= (uint)_slotRule.Length) return;
            if ((uint)slot >= (uint)_slotPatterns.Length) return;
            if (_matched[slot]) return;
            // هر چند هزار تطبیق، سهمیهٔ انصاف بررسی می‌شود تا اسکن یک فایل
            // بزرگ پنجره/ماوس را قفل نکند.
            if ((++_hitsSeen & _yieldEvery) == 0) Scheduling.ScanFairness.Shared.Yield(_ct);
            var pattern = _slotPatterns[slot];
            if (!pattern.VerifyAnchorHit(_data.Span, _upper.Span, anchorPosition, _regexCache)) return;
            var ruleIndex = _slotRule[slot];
            if ((uint)ruleIndex >= (uint)_hits.Length) return;
            _matched[slot] = true;
            _hits[ruleIndex] = true;
        }
    }

    /// <summary>وضعیت عبور تطبیق الگوهای ساده (MatchPlainPatterns).</summary>
    private sealed class PlainHitContext
    {
        private readonly int _patternCount;
        private readonly CancellationToken _ct;
        private int _hits;
        public int Best { get; private set; } = int.MaxValue;

        public PlainHitContext(int patternCount, CancellationToken ct)
        {
            _patternCount = patternCount;
            _ct = ct;
        }

        public void Handle(int idx)
        {
            if ((uint)idx >= (uint)_patternCount) return;
            if (idx < Best) Best = idx;
            if (Best == 0) return;
            if ((++_hits & 0x7FFF) == 0) Scheduling.ScanFairness.Shared.Yield(_ct);
        }
    }

    /// <summary>تطبیق همه‌ی قواعد در یک عبور با ایندکس لنگر؛ بدون قطع خاموش و بدون اسکن مجدد فایل.</summary>
    public (YaraRule Rule, SignatureEntry Source, string? Identifier)? MatchRules(
        ReadOnlySpan<byte> data, ReadOnlySpan<byte> upper, CancellationToken ct = default)
    {
        // ایندکس‌ها ممکن است آزاد شده باشند (ReleaseIndexes پس از جایگزینی پایگاه)؛
        // پیش از تطبیق دوباره ساخته می‌شوند تا slotMatched هرگز کوچک‌تر از slotهای
        // ثبت‌شده در ایندکس نباشد (علت IndexOutOfRangeException در لاگ واقعی).
        // عکس‌برداری از وضعیت ایندکس زیر قفل: اگر جایگزینی پایگاه همین حالا
        // ایندکس را بازسازی کند، این تطبیق با آرایه‌های همان نسل کار می‌کند و
        // slotهای نسل بعدی وارد آرایه‌های قدیمی نمی‌شوند (ریشهٔ IndexOutOfRange).
        bool[]? slotMatched;
        bool[] ruleHit;
        YaraPattern[] slotPatterns;
        int[] slotRule;
        int[] ruleSlotStart;
        int[] ruleSlotCount;
        MultiPatternIndex csIndex;
        MultiPatternIndex nocaseIndex;
        MultiPatternIndex foldIndex;
        (YaraRule Rule, SignatureEntry Source)[] rules;
        int slotCount;
        int ruleCount;
        lock (_indexGate)
        {
            if (_released || (Rules.Count > 0 && _slotCount == 0)) RebuildIndexCore();
            if (Rules.Count == 0) return null;
            slotCount = _slotCount;
            ruleCount = Rules.Count;
            slotPatterns = _slotPatterns;
            slotRule = _slotRule;
            ruleSlotStart = _ruleSlotStart;
            ruleSlotCount = _ruleSlotCount;
            // snapshot کامل از همهٔ ساختارهایی که پایین‌تر خوانده می‌شوند: اگر نخ
            // دیگری همین حالا ReleaseIndexes/RebuildIndex را اجرا کند، این تطبیق با
            // نسل خودش کار می‌کند و به فهرست خالی Rules یا ایندکس آزادشده نمی‌رسد
            // (ریشهٔ ArgumentOutOfRangeException/IndexOutOfRangeException در لاگ واقعی).
            csIndex = _ruleCsIndex;
            nocaseIndex = _ruleNocaseIndex;
            foldIndex = _ruleFoldIndex;
            rules = new (YaraRule, SignatureEntry)[ruleCount];
            for (var i = 0; i < ruleCount; i++) rules[i] = Rules[i];
        }
        slotMatched = slotCount > 0 ? ArrayPool<bool>.Shared.Rent(slotCount) : null;
        ruleHit = ArrayPool<bool>.Shared.Rent(ruleCount);
        if (slotMatched is not null) Array.Clear(slotMatched, 0, slotCount);
        Array.Clear(ruleHit, 0, ruleCount);
        try
        {
            // بودجهٔ زمان regex برای کل این فایل: هم مسیر ایندکس لنگر و هم
            // مسیر قاعده‌های بدون لنگر از همین بودجه استفاده می‌کنند.
            var regexCache = new RegexWindowCache();
            if (slotCount > 0)
            {
                var matched = slotMatched!;
                var hits = ruleHit;
                var yieldEvery = 1 << 15;
                // داده‌های span را نمی‌توان داخل local function (که به delegate تبدیل
                // می‌شود) گرفت: CS9108. بنابراین یک context با فیلدهای ReadOnlyMemory
                // می‌سازیم که فقط داخل همین بلوک عمر می‌کند؛ داده کپی نمی‌شود
                // (ReadOnlyMemory فقط به همان بافر ارجاع می‌دهد و Span روی همان حافظه
                // ساخته می‌شود).
                var hitContext = new HitContext(
                    data.ToArray(), upper.ToArray(),
                    matched, hits, slotRule, slotPatterns,
                    regexCache, yieldEvery, ct);
                void OnHit(int slot, int anchorPosition) => hitContext.Handle(slot, anchorPosition);
                var maxVisits = Math.Max(65_536L, data.Length * 8L);
                var visits = 0L;
                csIndex.Scan(data, false, OnHit, ct, ref visits, maxVisits);
                // اسلات‌های سبد nocase: الگوهای nocase/wide/rgx که لنگرشان با
                // حروف بزرگ ثبت شده. پیش‌تر این سبد با foldUpper: false روی دادهٔ
                // خام اسکن می‌شد و الگوی nocase با حرف کوچک در داده هرگز نامزد
                // نمی‌شد (تست واقعی: RegexNoCase روی «xyzz»). foldUpper: true
                // همان رفتار نخستین را برمی‌گرداند و بافر upper هم دست‌نخورده می‌ماند.
                nocaseIndex.Scan(data, true, OnHit, ct, ref visits, maxVisits);
                // اسلات‌های nocase هم مثل قبل روی دادهٔ خام با foldUpper اسکن می‌شوند؛
                // دلیلش تست Engine_LargeFileOver64MiB_... است: آن تست بافر upper را
                // خالی می‌دهد چون فایل ۶۵ مگابایتی از سقف MaxCaseFoldBytes (۶۴MiB)
                // بزرگ‌تر است. اگر به upper نیاز بود (مثلاً مسیر رگکس) از foldBuffer
                // استفاده می‌شود؛ در غیر این صورت foldUpper ارزان‌تر است.
                if (upper.Length == data.Length)
                    foldIndex.Scan(upper, false, OnHit, ct, ref visits, maxVisits);
                else
                    foldIndex.Scan(data, true, OnHit, ct, ref visits, maxVisits);
                // اگر بودجهٔ بازدید تمام شد، اسکن نیمه‌کاره رها نمی‌شود: با جدول
                // انتقال کامل (DFA) تا انتهای داده ادامه می‌یابد تا هیچ نامزدی از
                // دست نرود و زمان هم خطی بماند.
                if (visits >= maxVisits)
                {
                    csIndex.ScanCompleteRest(data, false, OnHit, ct);
                    nocaseIndex.ScanCompleteRest(data, true, OnHit, ct);
                    if (upper.Length == data.Length)
                        foldIndex.ScanCompleteRest(upper, false, OnHit, ct);
                    else
                        foldIndex.ScanCompleteRest(data, true, OnHit, ct);
                }
            }
            for (var ri = 0; ri < ruleCount; ri++)
            {
                ct.ThrowIfCancellationRequested();
                var (rule, source) = rules[ri];
                var start = ruleSlotStart[ri];
                if (start >= 0)
                {
                    if (!ruleHit[ri]) continue;
                    // بازهٔ slot این قاعده باید در آرایه‌های slot جا شود؛ ایندکس کهنه
                    // می‌تواند start/count را بزرگ‌تر از آرایهٔ اجاره‌شده بدهد.
                    if (start > slotCount || ruleSlotCount[ri] < 0
                        || start + ruleSlotCount[ri] > slotCount) continue;
                    var results = slotMatched!.AsSpan(start, ruleSlotCount[ri]);
                    if (!rule.MatchesWithPatternResults(data, results, out var identifier, regexCache.Budget)) continue;
                    return (rule, source, identifier);
                }
                if (!rule.Matches(data, upper, out var identifier2)) continue;
                return (rule, source, identifier2);
            }
            return null;
        }
        finally
        {
            if (slotMatched is not null) ArrayPool<bool>.Shared.Return(slotMatched);
            ArrayPool<bool>.Shared.Return(ruleHit);
        }
    }

    /// <summary>تطبیق همه‌ی الگوهای ساده در یک عبور با ایندکس چندالگویی، بدون سقف تعداد.</summary>
    public SignatureEntry? MatchPlainPatterns(ReadOnlySpan<byte> data, CancellationToken ct = default)
    {
        // عکس‌برداری زیر قفل، مثل MatchRules: ایندکس و فهرست الگوها باید از یک
        // نسل باشند وگرنه index می‌تواند از Patterns بیرون بزند.
        MultiPatternIndex index;
        int patternCount;
        SignatureEntry[] patterns;
        lock (_indexGate)
        {
            if (_released || (Rules.Count > 0 && _slotCount == 0)) RebuildIndexCore();
            if (Patterns.Count == 0) return null;
            index = _patternIndex;
            patternCount = Patterns.Count;
            // snapshot فهرست الگوها: ReleaseIndexes هم‌زمان Patterns را با فهرست خالی
            // عوض می‌کند و خواندن Patterns[best] پایین‌تر ArgumentOutOfRangeException
            // می‌داد (باگ واقعی لاگ).
            patterns = new SignatureEntry[patternCount];
            for (var i = 0; i < patternCount; i++) patterns[i] = Patterns[i].Source;
        }
        long visits = 0;
        // بودجهٔ بازدید = ۲× طول داده: هر بایت حداکثر یک بازدید «عادی» دارد؛
        // اگر الگوهای کوتاه پرتکرار چند نامزد در هر بایت بسازند (بیش از ۲ برابر)
        // بودجه تمام می‌شود و مسیر DFA (خطی) جای اسکن با حلقهٔ failure را می‌گیرد.
        var maxVisits = Math.Max(65_536L, data.Length * 2L);
        // state را در کلاس نگه می‌داریم (نه متغیر محلی که با delegate گرفته
        // می‌شود) تا Handle بتواند best/hits را مستقیم به‌روز کند.
        var plainContext = new PlainHitContext(patternCount, ct);
        void OnHit(int idx, int _) => plainContext.Handle(idx);
        index.Scan(data, false, OnHit, ct, ref visits, maxVisits);
        // بودجهٔ بازدید تمام شد (الگوهای کوتاه پرتکرار): بقیهٔ داده با جدول انتقال
        // کامل (DFA) خوانده می‌شود تا هیچ الگویی از دست نرود و زمان خطی بماند.
        if (visits >= maxVisits) index.ScanCompleteRest(data, false, OnHit, ct);
        var best = plainContext.Best;
        if (best == int.MaxValue) return null;
        return best < patterns.Length ? patterns[best] : null;
    }

    private static int SeverityRank(string? severity) => severity?.Trim().ToLowerInvariant() switch
    {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0
    };

    public static SignatureDatabase LoadFromFile(string path) => LoadFromFile(path, MaxFileBytes);

    /// <summary>
    /// بارگذاری پایگاه از هر دو قالب: JSON (<c>signatures.json</c>) و فشرده
    /// (<c>signatures.mcd</c>). قالب فشرده چند برابر کوچک‌تر و سریع‌تر بار می‌شود.
    /// </summary>
    public static SignatureDatabase LoadFromFile(string path, int maxBytes)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("signature database not found", path);
        if (CompactDb.IsCompactFile(path)) return CompactDb.Load(path);
        if (info.Length > maxBytes) throw new InvalidDataException($"signature database exceeds {maxBytes} bytes");

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var db = JsonSerializer.Deserialize<SignatureDatabase>(stream, JsonOpts)
                 ?? throw new InvalidDataException($"Invalid signature database: {path}");
        db.RebuildIndex();
        return db;
    }

    /// <summary>خواندن پایگاه فشردهٔ <c>.mcd</c> (بدون حدس قالب).</summary>
    public static SignatureDatabase LoadCompact(string path) => CompactDb.Load(path);

    /// <summary>ذخیره به فرمت فشرده در مسیر داده‌شده.</summary>
    public void SaveCompact(string path) => CompactDb.Save(this, path);

    /// <summary>آیا مسیر یک پایگاه فشرده است؟</summary>
    public static bool IsCompactFile(string path) => CompactDb.IsCompactFile(path);

    public static SignatureDatabase Parse(string json)
    {
        if (Encoding.UTF8.GetByteCount(json) > MaxFileBytes)
            throw new InvalidDataException($"signature database exceeds {MaxFileBytes} bytes");
        var db = JsonSerializer.Deserialize<SignatureDatabase>(json, JsonOpts)
                 ?? throw new InvalidDataException("Invalid signature database document");
        db.RebuildIndex();
        return db;
    }

    public void SaveToFile(string path)
    {
        UpdatedAt = DateTime.UtcNow;
        // اگر پسوند فشرده باشد، قالب ستونی نوشته می‌شود؛ وگرنه JSON مثل قبل.
        if (path.EndsWith(".mcd", StringComparison.OrdinalIgnoreCase))
        {
            CompactDb.Save(this, path);
            return;
        }
        File.WriteAllText(path, JsonSerializer.Serialize(this, JsonOpts));
    }

    /// <summary>ادغام امن: امضاهای موجود حفظ و تکراری‌ها بر اساس sha256/نام حذف می‌شوند.</summary>
    public SignatureDatabase Merge(IEnumerable<SignatureEntry> incoming, string version, int maxEntries = MaxEntries)
    {
        var merged = new SignatureDatabase { Version = version, UpdatedAt = DateTime.UtcNow, Entries = new List<SignatureEntry>(Entries) };
        // تکراری‌گیری با کلیدهای دودویی فشرده (نه رشتهٔ هگز) تا حافظهٔ موقت هم کمتر شود.
        var seenSha = new HashSet<Hash24>();
        var seenSha1 = new HashSet<Hash24>();
        var seenMd5 = new HashSet<Hash12>();
        foreach (var e in Entries)
        {
            if (Hash24.TryParse(e.Sha256, 64, out var k)) seenSha.Add(k);
            if (Hash24.TryParse(e.Sha1, 40, out var k1)) seenSha1.Add(k1);
            if (Hash12.TryParse(e.Md5, 32, out var k2)) seenMd5.Add(k2);
        }
        var seenNames = new HashSet<string>(Entries.Select(e => e.Name), StringComparer.OrdinalIgnoreCase);
        foreach (var entry in incoming)
        {
            if (merged.Entries.Count >= maxEntries) break;
            if (string.IsNullOrWhiteSpace(entry.Name) || !seenNames.Add(entry.Name)) continue;
            if (Hash24.TryParse(entry.Sha256, 64, out var s256) && !seenSha.Add(s256)) continue;
            if (Hash12.TryParse(entry.Md5, 32, out var m5) && !seenMd5.Add(m5)) continue;
            if (Hash24.TryParse(entry.Sha1, 40, out var s1) && !seenSha1.Add(s1)) continue;
            merged.Entries.Add(entry);
        }
        merged.RebuildIndex();
        return merged;
    }

    private static bool IsHex(string? value, int length) =>
        value is not null && value.Trim().Length == length && value.Trim().All(Uri.IsHexDigit);
}
