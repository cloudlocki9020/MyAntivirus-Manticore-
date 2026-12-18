namespace Manticore.Core.Signatures;

/// <summary>Aho-Corasick byte-pattern index used to prefilter signatures in one pass over a file.</summary>
internal sealed class MultiPatternIndex
{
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
    private int[]? _rootNext;
    private bool _built;

    public int PatternCount { get; private set; }

    public void Add(ReadOnlySpan<byte> pattern, int value)
    {
        if (pattern.IsEmpty) throw new ArgumentException("empty pattern", nameof(pattern));
        if (_built) throw new InvalidOperationException("index already built");
        var node = 0;
        foreach (var b in pattern)
        {
            var child = FindChild(node, b);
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
        _fail = new List<int>(nodes);
        _outLink = new List<int>(nodes);
        for (var i = 0; i < nodes; i++)
        {
            _fail.Add(0);
            _outLink.Add(-1);
        }
        _rootNext = new int[256];
        Array.Fill(_rootNext, -1);
        var queue = new Queue<int>();
        for (var e = _head[0]; e >= 0; e = _edgeNext[e])
        {
            var child = _edgeTo[e];
            _rootNext[_edgeChar[e]] = child;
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
                var target = f == 0 ? _rootNext[c] : FindChild(f, c);
                while (target < 0 && f != 0)
                {
                    f = _fail[f];
                    target = f == 0 ? _rootNext[c] : FindChild(f, c);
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
        if (!_built) Build();
        if (PatternCount == 0 || data.IsEmpty) return;
        var rootNext = _rootNext!;
        var state = 0;
        for (var i = 0; i < data.Length; i++)
        {
            if (ct.CanBeCanceled && (i & 0xFFFF) == 0xFFFF) ct.ThrowIfCancellationRequested();
            var c = data[i];
            if (foldUpper && c is >= (byte)'a' and <= (byte)'z') c -= 32;
            var next = state == 0 ? rootNext[c] : FindChild(state, c);
            while (next < 0 && state != 0)
            {
                state = _fail[state];
                next = state == 0 ? rootNext[c] : FindChild(state, c);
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

    private int FindChild(int node, byte value)
    {
        if (node == 0 && _rootNext is not null) return _rootNext[value];
        for (var e = _head[node]; e >= 0; e = _edgeNext[e])
            if (_edgeChar[e] == value) return _edgeTo[e];
        return -1;
    }
}
