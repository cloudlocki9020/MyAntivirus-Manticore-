namespace Manticore.Core.Signatures;

/// <summary>
/// Aho-Corasick byte-pattern index used to prefilter signatures in one pass over a file.
/// Children of every node are stored in a flat 256-slot table once the index is built, so
/// lookups during a scan are O(1) instead of a linear walk of a linked edge list.
/// </summary>
public sealed class MultiPatternIndex
{
    // During construction edges are a linked list (sparse, few edges per node).
    private readonly List<int> _head = new() { -1 };
    private readonly List<byte> _edgeChar = new();
    private readonly List<int> _edgeTo = new();
    private readonly List<int> _edgeNext = new();
    private readonly List<int> _outHead = new() { -1 };
    private readonly List<int> _outValue = new();
    private readonly List<int> _outLength = new();
    private readonly List<int> _outNext = new();
    private List<int> _fail = new();
    private List<int> _outLink = new();

    // Built lookup tables: _goto[node * 256 + byte] = child node or -1.
    private int[]? _goto;
    // Optional dense transition table: _goDense[node * 256 + byte] = next state (never -1).
    private int[]? _goDense;
    private bool _dense;
    private int[]? _rootNext;
    private bool _built;
    private bool _denseRefused;
    private const int MaxDenseNodes = 1_000_000; // ~1 GB worst case; far above the shipped DB

    public int PatternCount { get; private set; }


    /// <summary>تعداد گره‌های خودکار (برای گزارش مصرف حافظهٔ ایندکس).</summary>
    public int NodeCount => _head.Count;

    public void Add(ReadOnlySpan<byte> pattern, int value)
    {
        if (pattern.IsEmpty) throw new ArgumentException("empty pattern", nameof(pattern));
        if (_built) throw new InvalidOperationException("index already built");
        var node = 0;
        foreach (var b in pattern)
        {
            var child = FindChildSparse(node, b);
            if (child < 0)
            {
                child = _head.Count;
                _head.Add(-1);
                _outHead.Add(-1);
                _edgeChar.Add(b);
                _edgeTo.Add(child);
                _edgeNext.Add(_head[node]);
                _head[node] = _edgeChar.Count - 1;
            }
            node = child;
        }
        _outValue.Add(value);
        _outLength.Add(pattern.Length);
        _outNext.Add(_outHead[node]);
        _outHead[node] = _outValue.Count - 1;
        PatternCount++;
    }

    public void Build()
    {
        if (_built) return;
        var nodes = _head.Count;
        // یک ردیف ۲۵۶تایی برای هر گره ساخته می‌شود؛ اگر تعداد گره‌ها از سقف منطقی
        // (بیش از حد حافظه‌ی قابل‌قبول) بگذرد، ایندکس ساخته نمی‌شود و فراخواننده باید
        // به جست‌وجوی خطی برگردد تا حافظه بی‌مرز مصرف نشود.
        if (nodes > MaxDenseNodes) { _denseRefused = true; _built = true; return; }
        _fail = new List<int>(nodes);
        _outLink = new List<int>(nodes);
        for (var i = 0; i < nodes; i++)
        {
            _fail.Add(0);
            _outLink.Add(-1);
        }

        // Dense child table: one 256-entry row per node, filled from the sparse edge list.
        _goto = new int[nodes * 256];
        Array.Fill(_goto, -1);
        for (var u = 0; u < nodes; u++)
        {
            for (var e = _head[u]; e >= 0; e = _edgeNext[e])
                _goto[u * 256 + _edgeChar[e]] = _edgeTo[e];
        }

        _rootNext = new int[256];
        Array.Copy(_goto, 0, _rootNext, 0, 256);

        var queue = new Queue<int>();
        for (var e = _head[0]; e >= 0; e = _edgeNext[e])
        {
            var child = _edgeTo[e];
            _outLink[child] = _outHead[0] >= 0 ? 0 : -1;
            queue.Enqueue(child);
        }
        while (queue.Count > 0)
        {
            var u = queue.Dequeue();
            for (var e = _head[u]; e >= 0; e = _edgeNext[e])
            {
                var c = _edgeChar[e];
                var v = _edgeTo[e];
                var f = _fail[u];
                var target = f == 0 ? _rootNext[c] : _goto[f * 256 + c];
                while (target < 0 && f != 0)
                {
                    f = _fail[f];
                    target = f == 0 ? _rootNext[c] : _goto[f * 256 + c];
                }
                _fail[v] = target >= 0 && target != v ? target : 0;
                _outLink[v] = _outHead[_fail[v]] >= 0 ? _fail[v] : _outLink[_fail[v]];
                queue.Enqueue(v);
            }
        }
        _built = true;
    }

    public void Scan(ReadOnlySpan<byte> data, bool foldUpper, Action<int, int> onMatch, CancellationToken ct = default)
    {
        long visits = 0;
        Scan(data, foldUpper, onMatch, ct, ref visits, long.MaxValue);
    }

    /// <summary>
    /// مثل <see cref="Scan(ReadOnlySpan{byte},bool,Action{int,int},CancellationToken)"/> با یک
    /// «بودجهٔ بازدید»: هر نامزدی که روی هر بایت پیدا می‌شود یک بازدید حساب می‌کند. اگر
    /// داده‌ای غیرمعمول بودجه را بسوزاند (الگوهای کوتاه پرتکرار)، اسکن بی‌درنگ به
    /// تطبیق کامل یک‌گذری (Dfa) می‌سوئیچ می‌کند تا هیچ امضایی از دست نرود و زمان
    /// اجرا هم درجهٔ دوم نشود.
    /// </summary>
    public void Scan(ReadOnlySpan<byte> data, bool foldUpper, Action<int, int> onMatch, CancellationToken ct,
        ref long visits, long maxVisits)
    {
        if (!_built) Build();
        if (PatternCount == 0 || data.IsEmpty) return;
        if (_denseRefused) { ScanSparse(data, foldUpper, onMatch, ct); return; }
        if (_goto is null || _fail is null || _outLink is null || _rootNext is null)
        {
            // ایندکس در وضعیت DFA است ولی جدول کاملش در دسترس نیست: با مسیر
            // اسپارس ادامه بده (پیش از هر بررسی دیگری تا این حالت هرگز به
            // حلقهٔ failure با جدول تهی نرسد).
            ScanFallback(data, foldUpper, onMatch, ct, 0);
            return;
        }
        // جدول انتقال کامل (DFA) همیشه از این‌جا استفاده می‌شود: ساختش تنبل است
        // (فقط بار اول) و مسیر اسکنش هر بایت یک lookup بدون حلقهٔ failure است.
        // این مسیر برای همهٔ داده‌ها سریع‌تر از مسیر اسپارس است، پس بودجهٔ بازدید
        // فقط در صورت شکست ساخت DFA معنا دارد.
        if (!_denseRefused && EnsureDfa() is not null)
        {
            ScanComplete(data, foldUpper, onMatch, ct);
            return;
        }
        var transition = _goto!;
        var rootNext = _rootNext!;
        var go = transition;
        var state = 0;
        if (go.Length < 256) { ScanFallback(data, foldUpper, onMatch, ct, 0); return; }
        if (_denseRefused || PatternCount == 0) return;
        // سقف «بازدید» را از فراخواننده داریم؛ اگر maxVisits خیلی بزرگ باشد (مسیر
        // بدون بودجه) همین حلقه کافی است. شمارش بازدید فقط وقتی معنا دارد که
        // داده بزرگ باشد؛ برای داده‌های کوچک هزینه‌ای ندارد.
        for (var i = 0; i < data.Length; i++)
        {
            if (ct.CanBeCanceled && (i & 0xFFFF) == 0xFFFF) ct.ThrowIfCancellationRequested();
            var c = data[i];
            if (foldUpper && c is >= (byte)'a' and <= (byte)'z') c -= 32;
            var next = state == 0 ? rootNext[c] : go[state * 256 + c];
            while (next < 0 && state != 0)
            {
                state = _fail[state];
                next = state == 0 ? rootNext[c] : go[state * 256 + c];
            }
            state = next >= 0 ? next : 0;
            var outNode = _outHead[state] >= 0 ? state : _outLink[state];
            if (outNode >= 0) visits++;
            while (outNode >= 0)
            {
                for (var o = _outHead[outNode]; o >= 0; o = _outNext[o])
                    onMatch(_outValue[o], i - _outLength[o] + 1);
                outNode = _outLink[outNode];
            }
            if (visits > maxVisits)
            {
                visits = long.MaxValue;
                var rest = data[(i + 1)..];
                if (EnsureDfa() is not null)
                    ScanComplete(rest, foldUpper, onMatch, ct, i + 1);
                else
                    ScanFallback(rest, foldUpper, onMatch, ct, i + 1);
                return;
            }
        }
    }

    /// <summary>
    /// تطبیق کامل یک‌گذری با جدول انتقال از پیش‌ساخته (DFA): هر بایت دقیقاً یک
    /// lookup، بدون حلقهٔ failure. برای داده‌هایی که بودجهٔ بازدید را می‌سوزانند
    /// (مثلاً فایل متنی پر از الگوهای کوتاه) زمان اجرا خطی می‌ماند.
    /// </summary>
    private void ScanComplete(ReadOnlySpan<byte> data, bool foldUpper, Action<int, int> onMatch, CancellationToken ct, int baseOffset = 0)
    {
        var dfa = _goDense ?? EnsureDfa();
        if (dfa is null)
        {
            // DFA ساخته نشد (گره‌ها بیش از سقف): همان اسکن با حلقهٔ failure ادامه
            // می‌یابد تا مسیر فراخوانی هرگز به ScanSparse (که آن هم _rootNext و
            // جدول اسپارس را ندارد) نیفتد.
            ScanFallback(data, foldUpper, onMatch, ct, baseOffset);
            return;
        }
        var state = 0;
        for (var i = 0; i < data.Length; i++)
        {
            if (ct.CanBeCanceled && (i & 0xFFFF) == 0xFFFF) ct.ThrowIfCancellationRequested();
            var c = data[i];
            if (foldUpper && c is >= (byte)'a' and <= (byte)'z') c -= 32;
            state = dfa[state * 256 + c];
            var outNode = _outHead[state] >= 0 ? state : _outLink[state];
            while (outNode >= 0)
            {
                for (var o = _outHead[outNode]; o >= 0; o = _outNext[o])
                    onMatch(_outValue[o], baseOffset + i - _outLength[o] + 1);
                outNode = _outLink[outNode];
            }
        }
    }

    /// <summary>Fallback used only when the dense table was refused for size: same automaton,
    /// child lookup through the sparse edge list.</summary>
    private void ScanSparse(ReadOnlySpan<byte> data, bool foldUpper, Action<int, int> onMatch, CancellationToken ct)
    {
        var state = 0;
        for (var i = 0; i < data.Length; i++)
        {
            if (ct.CanBeCanceled && (i & 0xFFFF) == 0xFFFF) ct.ThrowIfCancellationRequested();
            var c = data[i];
            if (foldUpper && c is >= (byte)'a' and <= (byte)'z') c -= 32;
            var next = state == 0 ? RootChild(c) : FindChildSparse(state, c);
            while (next < 0 && state != 0)
            {
                state = _fail[state];
                next = state == 0 ? RootChild(c) : FindChildSparse(state, c);
            }
            state = next >= 0 ? next : 0;
            var outNode = _outHead[state] >= 0 ? state : _outLink[state];
            while (outNode >= 0)
            {
                for (var o = _outHead[outNode]; o >= 0; o = _outNext[o])
                    onMatch(_outValue[o], i - _outLength[o] + 1);
                outNode = _outLink[outNode];
            }
        }
    }

    /// <summary>ادامهٔ اسکن با حلقهٔ failure وقتی جدول کامل در دسترس نیست (بدون بودجه).</summary>
    private void ScanFallback(ReadOnlySpan<byte> data, bool foldUpper, Action<int, int> onMatch, CancellationToken ct, int baseOffset)
    {
        var rootNext = _rootNext;
        var go = _goto;
        if (rootNext is null || go is null)
        {
            var sparse = new int[_head.Count * 256];
            Array.Fill(sparse, -1);
            for (var u = 0; u < _head.Count; u++)
                for (var e = _head[u]; e >= 0; e = _edgeNext[e])
                    sparse[u * 256 + _edgeChar[e]] = _edgeTo[e];
            go = _goto = sparse;
            if (rootNext is null)
            {
                rootNext = new int[256];
                Array.Fill(rootNext, -1);
                for (var c = 0; c < 256; c++) rootNext[c] = go[c];
                _rootNext = rootNext;
            }
        }
        var state = 0;
        for (var i = 0; i < data.Length; i++)
        {
            if (ct.CanBeCanceled && (i & 0xFFFF) == 0xFFFF) ct.ThrowIfCancellationRequested();
            var c = data[i];
            if (foldUpper && c is >= (byte)'a' and <= (byte)'z') c -= 32;
            var next = state == 0 ? rootNext[c] : go[state * 256 + c];
            while (next < 0 && state != 0)
            {
                state = _fail[state];
                next = state == 0 ? rootNext[c] : go[state * 256 + c];
            }
            state = next >= 0 ? next : 0;
            var outNode = _outHead[state] >= 0 ? state : _outLink[state];
            while (outNode >= 0)
            {
                for (var o = _outHead[outNode]; o >= 0; o = _outNext[o])
                    onMatch(_outValue[o], baseOffset + i - _outLength[o] + 1);
                outNode = _outLink[outNode];
            }
        }
    }

    /// <summary>
    /// پس از تمام‌شدن بودجهٔ بازدید: کل داده را با جدول انتقال کامل (DFA) از
    /// ابتدا می‌خواند و همهٔ نامزدها را می‌دهد. حالت اتومات در ابتدای داده صفر
    /// است، پس دوباره‌خواندن از صفر همان نتیجهٔ یک اسکن کاملِ بدون سقف را می‌دهد.
    /// </summary>
    public void ScanCompleteRest(ReadOnlySpan<byte> data, bool foldUpper, Action<int, int> onMatch, CancellationToken ct)
    {
        if (!_built) Build();
        if (PatternCount == 0 || data.IsEmpty) return;
        if (_denseRefused) { ScanSparse(data, foldUpper, onMatch, ct); return; }
        // جدول کامل ممکن است از قبل ساخته شده باشد؛ اگر نه ساخته می‌شود.
        if (_goDense is null) EnsureDfa();
        ScanComplete(data, foldUpper, onMatch, ct, 0);
    }

    /// <summary>
    /// جدول انتقال کامل (DFA) را می‌سازد: <c>goDense[state * 256 + byte]</c> مستقیماً
    /// حالت بعدی را می‌دهد (هرگز ۱- نیست). ساختنش گران است، پس فقط در صورت نیاز
    /// (بودجهٔ بازدید تمام‌شده) ساخته می‌شود و پس از آن همهٔ اسکن‌ها خطی می‌مانند.
    /// </summary>
    private int[]? EnsureDfa()
    {
        if (_dense && _goDense is not null) return _goDense;
        if (_denseRefused) return null;
        // اگر جدول اسپارس (goto) دیگر وجود ندارد (پس از ساخت DFA رها شده)،
        // دوباره از روی گراف اسپارس ساخته می‌شود.
        // جدول اسپارس ممکن است پس از ساخته‌شدن DFA آزاد شده باشد؛ از گراف اصلی
        // (head/edge) دوباره ساخته می‌شود. «_goto is null» خودش نشانی از آزادشدن
        // است، پس این بازسازی باید بی‌قید و شرط انجام شود.
        var sparse = _goto;
        if (sparse is null)
        {
            sparse = new int[_head.Count * 256];
            Array.Fill(sparse, -1);
            for (var u = 0; u < _head.Count; u++)
                for (var e = _head[u]; e >= 0; e = _edgeNext[e])
                    sparse[u * 256 + _edgeChar[e]] = _edgeTo[e];
            _goto = sparse;
        }
        var nodes = _head.Count;
        if (_fail is null || _outLink is null) return null;
        if (nodes > MaxDenseNodes) return null;
        var dense = new int[nodes * 256];
        // محاسبهٔ جدول انتقال کامل در BFS: برای هر گره و هر بایت، حالت بعدی یا
        // فرزند خود گره است یا انتقال کاملِ گرهٔ failure (که چون BFS است از قبل
        // ساخته شده). هزینه O(gره × ۲۵۶) با دسترسی O(1) به‌جای حلقهٔ failure.
        var queue = new Queue<int>();
        for (var c = 0; c < 256; c++)
        {
            var child = sparse[c];
            dense[c] = child >= 0 ? child : 0;
            if (child >= 0) queue.Enqueue(child);
        }
        while (queue.Count > 0)
        {
            var u = queue.Dequeue();
            var failRow = _fail[u] * 256;
            var row = u * 256;
            for (var c = 0; c < 256; c++)
            {
                var child = sparse[row + c];
                dense[row + c] = child >= 0 ? child : dense[failRow + c];
                if (child >= 0) queue.Enqueue(child);
            }
        }
        // ردیف‌های جدول اسپارس دیگر لازم نیستند؛ حافظه‌ی دو جدول ۲۵۶تایی هم‌زمان
        // نگه داشته نمی‌شود (هر کدام یک مگابایت به ازای هر ~۴ هزار گره).
        _goto = null;
        _goDense = dense;
        _dense = true;
        return dense;
    }

    private int RootChild(byte value)
    {
        if (_rootNext is not null) return _rootNext[value];
        for (var e = _head[0]; e >= 0; e = _edgeNext[e])
            if (_edgeChar[e] == value) return _edgeTo[e];
        return -1;
    }

    private int FindChildSparse(int node, byte value)
    {
        for (var e = _head[node]; e >= 0; e = _edgeNext[e])
            if (_edgeChar[e] == value) return _edgeTo[e];
        return -1;
    }
}
