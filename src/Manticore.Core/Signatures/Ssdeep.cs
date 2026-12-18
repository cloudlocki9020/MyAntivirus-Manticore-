using System.Globalization;
using System.Text;

namespace Manticore.Core.Signatures;

/// <summary>
/// هش فازی ssdeep (context-triggered piecewise hashing) مطابق libfuzzy، به‌عنوان
/// هش فازی دوم در کنار <see cref="FuzzyHash"/> برای تشخیص واریانت‌های نزدیک.
/// </summary>
public static class Ssdeep
{
    public const int MaxAnalyzedBytes = 8 * 1024 * 1024;
    private const int SpamSumLength = 64;
    private const int RollingWindow = 7;
    private const int MinBlockSize = 3;
    private const int NumBlockHashes = 31;
    private const byte HashInit = 0x27;
    private const uint HashPrime = 0x01000193;
    private const string B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    public static string Compute(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0 || data.Length > MaxAnalyzedBytes) return string.Empty;
        var state = new State();
        state.SetTotalInputLength((ulong)data.Length);
        state.Update(data);
        return state.Digest();
    }

    public static string Compute(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length <= 0 || stream.Length > MaxAnalyzedBytes) return string.Empty;
            var buffer = new byte[stream.Length];
            stream.ReadExactly(buffer);
            return Compute(buffer);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return string.Empty;
        }
    }

    public static bool IsValidSignature(string? signature)
    {
        if (string.IsNullOrEmpty(signature) || signature.Length > 140) return false;
        var parts = signature.Split(':');
        if (parts.Length != 3) return false;
        if (!ulong.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var blockSize) || blockSize == 0) return false;
        foreach (var hash in new[] { parts[1], parts[2] })
        {
            if (hash.Length > SpamSumLength) return false;
            foreach (var ch in hash) if (B64.IndexOf(ch) < 0) return false;
        }
        return true;
    }

    /// <summary>امتیاز شباهت ۰ تا ۱۰۰ مطابق fuzzy_compare در libfuzzy؛ -1 برای امضای نامعتبر.</summary>
    public static int Compare(string? left, string? right)
    {
        if (!TryParse(left, out var b1, out var left1, out var left2) ||
            !TryParse(right, out var b2, out var right1, out var right2)) return -1;

        var h1a = EliminateSequences(left1);
        var h1b = EliminateSequences(left2);
        var h2a = EliminateSequences(right1);
        var h2b = EliminateSequences(right2);

        if (b1 == b2 && h1a == h2a && h1b == h2b) return 100;

        if (b1 == b2)
            return Math.Max(ScoreStrings(h1a, h2a, b1), ScoreStrings(h1b, h2b, b1 * 2));
        if (b1 * 2 == b2)
            return ScoreStrings(h2a, h1b, b2);
        if (b2 * 2 == b1)
            return ScoreStrings(h1a, h2b, b1);
        return 0;
    }

    private static bool TryParse(string? sig, out ulong blockSize, out string first, out string second)
    {
        blockSize = 0;
        first = string.Empty;
        second = string.Empty;
        if (!IsValidSignature(sig)) return false;
        var parts = sig!.Split(':');
        blockSize = ulong.Parse(parts[0], CultureInfo.InvariantCulture);
        first = parts[1];
        second = parts[2];
        return true;
    }

    private static string EliminateSequences(string s)
    {
        var sb = new StringBuilder(s.Length);
        var hasPrev = false;
        var prev = '\0';
        var seq = 0;
        foreach (var ch in s)
        {
            if (!hasPrev)
            {
                sb.Append(ch);
                prev = ch;
                hasPrev = true;
                continue;
            }
            if (ch == prev)
            {
                seq++;
                if (seq >= 3) continue;
                sb.Append(ch);
            }
            else
            {
                sb.Append(ch);
                seq = 0;
                prev = ch;
            }
        }
        return sb.ToString();
    }

    private static bool HasCommonSubstring(string a, string b)
    {
        if (a.Length < RollingWindow || b.Length < RollingWindow) return false;
        for (var i = 0; i + RollingWindow <= a.Length; i++)
            for (var j = 0; j + RollingWindow <= b.Length; j++)
                if (string.CompareOrdinal(a, i, b, j, RollingWindow) == 0) return true;
        return false;
    }

    private static int EditDistance(string a, string b)
    {
        var prev = new int[b.Length + 1];
        var cur = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++) prev[j] = j;
        for (var i = 1; i <= a.Length; i++)
        {
            cur[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var cost = a[i - 1] == b[j - 1] ? 0 : 1;
                cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            (prev, cur) = (cur, prev);
        }
        return prev[b.Length];
    }

    private static int ScoreStrings(string s1, string s2, ulong blockSize)
    {
        if (!HasCommonSubstring(s1, s2)) return 0;
        var score = EditDistance(s1, s2);
        var minLen = (uint)Math.Min(s1.Length, s2.Length);
        score = (score * SpamSumLength) / (s1.Length + s2.Length);
        score = (100 * score) / SpamSumLength;
        score = 100 - score;
        if (blockSize >= (ulong)((99 + RollingWindow) / RollingWindow * MinBlockSize)) return score;
        if (score > (int)(blockSize / MinBlockSize * minLen)) score = (int)(blockSize / MinBlockSize * minLen);
        return score;
    }

    private struct RollState
    {
        public byte[] Window;
        public uint H1, H2, H3;
        public int N;
    }

    private sealed class BlockHash
    {
        public int Dindex;
        public readonly char[] Digest = new char[SpamSumLength];
        public char HalfDigest;
        public byte H;
        public byte HalfH;
    }

    private sealed class State
    {
        private ulong _totalSize;
        private ulong _fixedSize;
        private ulong _reduceBorder;
        private int _bhStart;
        private int _bhEnd = 1;
        private int _bhEndLimit = NumBlockHashes - 1;
        private bool _sizeFixed;
        private bool _needLastHash;
        private uint _rollMask;
        private readonly BlockHash[] _bh = new BlockHash[NumBlockHashes];
        private RollState _roll;
        private byte _lastH;

        public State()
        {
            for (var i = 0; i < NumBlockHashes; i++) _bh[i] = new BlockHash();
            _bh[0].H = HashInit;
            _bh[0].HalfH = HashInit;
            _reduceBorder = (ulong)MinBlockSize * SpamSumLength;
            _roll = new RollState { Window = new byte[RollingWindow] };
        }

        public void SetTotalInputLength(ulong totalFixedLength)
        {
            var bi = 0;
            _sizeFixed = true;
            _fixedSize = totalFixedLength;
            while ((ulong)BlockSize(bi) * SpamSumLength < totalFixedLength)
            {
                bi++;
                if (bi == NumBlockHashes - 2) break;
            }
            bi++;
            _bhEndLimit = bi;
        }

        private static uint BlockSize(int index) => (uint)MinBlockSize << index;

        private static byte SumHash(byte c, byte h) =>
            (byte)((unchecked(h * HashPrime) ^ (uint)(c & 0x3f)) & 0x3f);

        private void RollHash(byte c)
        {
            unchecked
            {
                _roll.H2 -= _roll.H1;
                _roll.H2 += RollingWindow * (uint)c;
                _roll.H1 += c;
                _roll.H1 -= _roll.Window[_roll.N];
                _roll.Window[_roll.N] = c;
                _roll.N++;
                if (_roll.N == RollingWindow) _roll.N = 0;
                _roll.H3 <<= 5;
                _roll.H3 ^= c;
            }
        }

        private uint RollSum() => unchecked(_roll.H1 + _roll.H2 + _roll.H3);

        private void TryForkBlockHash()
        {
            var obh = _bh[_bhEnd - 1];
            if (_bhEnd <= _bhEndLimit)
            {
                var nbh = _bh[_bhEnd];
                nbh.H = obh.H;
                nbh.HalfH = obh.HalfH;
                nbh.HalfDigest = '\0';
                nbh.Dindex = 0;
                Array.Clear(nbh.Digest, 0, nbh.Digest.Length);
                _bhEnd++;
            }
            else if (_bhEnd == NumBlockHashes && !_needLastHash)
            {
                _needLastHash = true;
                _lastH = obh.H;
            }
        }

        private void TryReduceBlockHash()
        {
            if (_bhEnd - _bhStart < 2) return;
            if (_reduceBorder >= (_sizeFixed ? _fixedSize : _totalSize)) return;
            if (_bh[_bhStart + 1].Dindex < SpamSumLength / 2) return;
            _bhStart++;
            _reduceBorder *= 2;
            _rollMask = _rollMask * 2 + 1;
        }

        public void EngineStep(byte c)
        {
            RollHash(c);
            var horg = unchecked(RollSum() + 1);
            var h = horg / MinBlockSize;

            for (var i = _bhStart; i < _bhEnd; i++)
            {
                _bh[i].H = SumHash(c, _bh[i].H);
                _bh[i].HalfH = SumHash(c, _bh[i].HalfH);
            }
            if (_needLastHash) _lastH = SumHash(c, _lastH);

            if (horg == 0) return;
            if ((h & _rollMask) != 0) return;
            if (horg % MinBlockSize != 0) return;
            h >>= _bhStart;

            var idx = _bhStart;
            do
            {
                if (_bh[idx].Dindex == 0) TryForkBlockHash();
                var bh = _bh[idx];
                bh.Digest[bh.Dindex] = B64[bh.H];
                bh.HalfDigest = B64[bh.HalfH];
                if (bh.Dindex < SpamSumLength - 1)
                {
                    bh.Dindex++;
                    bh.H = HashInit;
                    if (bh.Dindex < SpamSumLength / 2)
                    {
                        bh.HalfH = HashInit;
                        bh.HalfDigest = '\0';
                    }
                }
                else
                {
                    TryReduceBlockHash();
                }
                if ((h & 1) != 0) break;
                h >>= 1;
            } while (++idx < _bhEnd);
        }

        public void Update(ReadOnlySpan<byte> data)
        {
            _totalSize += (ulong)data.Length;
            for (var i = 0; i < data.Length; i++) EngineStep(data[i]);
        }

        public string Digest()
        {
            var bi = _bhStart;
            var h = RollSum();
            while ((ulong)BlockSize(bi) * SpamSumLength < _totalSize) bi++;
            if (bi >= _bhEnd) bi = _bhEnd - 1;
            while (bi > _bhStart && _bh[bi].Dindex < SpamSumLength / 2) bi--;

            var sb = new StringBuilder();
            sb.Append(BlockSize(bi)).Append(':');
            var d1 = _bh[bi];
            for (var i = 0; i < d1.Dindex; i++) sb.Append(d1.Digest[i]);
            var ch = h != 0 ? B64[d1.H] : '\0';
            if (ch != '\0') sb.Append(ch);
            sb.Append(':');
            if (bi < _bhEnd - 1)
            {
                bi++;
                var d2 = _bh[bi];
                var sz = d2.Dindex;
                if (sz > SpamSumLength / 2 - 1) sz = SpamSumLength / 2 - 1;
                for (var i = 0; i < sz; i++) sb.Append(d2.Digest[i]);
                var ch2 = h != 0 ? B64[d2.HalfH] : d2.HalfDigest;
                if (ch2 != '\0') sb.Append(ch2);
            }
            else if (h != 0)
            {
                sb.Append(bi == 0 ? B64[_bh[bi].H] : B64[_lastH]);
            }
            return sb.ToString();
        }
    }
}
