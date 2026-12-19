namespace Glacier.Codec.Compression.Entropy;

using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

/// <summary>
/// Pure C#, Native AOT, zero-allocation 56-bit Fixed-Point Range Decoder (Arithmetic Decoder).
/// Bit-exact inverse of <see cref="RangeEncoder"/>.
/// </summary>
public ref struct RangeDecoder
{
    /// <summary>Maximum power-of-two CDF precision (<c>1U &lt;&lt; 31</c>).</summary>
    public const int MaxTotalBits = RangeEncoder.MaxTotalBits;

    private const ulong ActiveMask = 0x00FF_FFFF_FFFF_FFFFUL;
    private const ulong Top = 1UL << 48;

    private readonly ReadOnlySpan<byte> _source;
    private int _position;
    private ulong _code;
    private ulong _range;

    /// <summary>Total compressed bytes consumed from the source buffer so far.</summary>
    public readonly int BytesConsumed => _position;

    /// <summary>
    /// Initializes a new range decoder reading directly from <paramref name="source"/>.
    /// </summary>
    public RangeDecoder(ReadOnlySpan<byte> source)
    {
        _source = source;
        _position = 0;
        _range = ActiveMask;

        ulong code = 0;
        for (int i = 0; i < RangeEncoder.FlushOverheadBytes; i++)
        {
            code = (code << 8) | ReadByteOrZero();
        }
        _code = code;
    }

    /// <summary>
    /// Computes the current target cumulative frequency in <c>[0, (1 &lt;&lt; totalBits) - 1]</c>
    /// for a power-of-two CDF without modifying decoder state.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly uint GetTarget(int totalBits)
    {
        if (totalBits is < 1 or > MaxTotalBits)
            throw new ArgumentOutOfRangeException(nameof(totalBits), $"totalBits must be in [1, {MaxTotalBits}].");

        ulong scale = _range >> totalBits;
        ulong target = _code / scale;
        uint maxTarget = (1U << totalBits) - 1U;
        return target < maxTarget ? (uint)target : maxTarget;
    }

    /// <summary>
    /// Advances the decoder state after identifying the symbol with range <c>[cdfLow, cdfLow + freq)</c>
    /// out of <c>1 &lt;&lt; totalBits</c>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Update(uint cdfLow, uint freq, int totalBits)
    {
        if (totalBits is < 1 or > MaxTotalBits)
            throw new ArgumentOutOfRangeException(nameof(totalBits), $"totalBits must be in [1, {MaxTotalBits}].");
        if (freq == 0)
            throw new ArgumentOutOfRangeException(nameof(freq), "Frequency must be >= 1.");
        if ((ulong)cdfLow + freq > (1UL << totalBits))
            throw new ArgumentOutOfRangeException(nameof(freq), "cdfLow + freq exceeds 1 << totalBits.");

        ulong scale = _range >> totalBits;
        _code -= scale * cdfLow;
        _range = scale * freq;

        while (_range < Top)
        {
            _code = (_code << 8) | ReadByteOrZero();
            _range <<= 8;
        }
    }

    /// <summary>
    /// Decodes one symbol from a power-of-two cumulative distribution table <paramref name="cdf"/>.
    /// Uses O(log V) binary search.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Decode(ReadOnlySpan<uint> cdf, int totalBits)
    {
        uint target = GetTarget(totalBits);
        int symbol = QuantizedCdf.FindSymbol(cdf, target);
        uint low = cdf[symbol];
        uint freq = cdf[symbol + 1] - low;
        Update(low, freq, totalBits);
        return symbol;
    }

    /// <summary>
    /// Decodes one symbol from a validated <see cref="QuantizedCdf"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Decode(QuantizedCdf cdf)
    {
        return Decode(cdf.Values, cdf.TotalBits);
    }

    /// <summary>
    /// Computes the current target cumulative frequency in <c>[0, total - 1]</c>
    /// for an arbitrary non-power-of-two <paramref name="total"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly uint GetTargetWithTotal(uint total)
    {
        if (total == 0)
            throw new ArgumentOutOfRangeException(nameof(total), "Total frequency must be >= 1.");

        ulong scale = _range / total;
        ulong target = _code / scale;
        uint maxTarget = total - 1U;
        return target < maxTarget ? (uint)target : maxTarget;
    }

    /// <summary>
    /// Advances the decoder state for an arbitrary <paramref name="total"/> (&gt;= 1).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void UpdateWithTotal(uint cdfLow, uint freq, uint total)
    {
        if (total == 0)
            throw new ArgumentOutOfRangeException(nameof(total), "Total frequency must be >= 1.");
        if (freq == 0)
            throw new ArgumentOutOfRangeException(nameof(freq), "Frequency must be >= 1.");
        if ((ulong)cdfLow + freq > total)
            throw new ArgumentOutOfRangeException(nameof(freq), "cdfLow + freq exceeds total.");

        ulong scale = _range / total;
        _code -= scale * cdfLow;
        _range = scale * freq;

        while (_range < Top)
        {
            _code = (_code << 8) | ReadByteOrZero();
            _range <<= 8;
        }
    }

    /// <summary>
    /// Decodes one symbol from a cumulative distribution table with arbitrary <paramref name="total"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int DecodeWithTotal(ReadOnlySpan<uint> cdf, uint total)
    {
        uint target = GetTargetWithTotal(total);
        int symbol = QuantizedCdf.FindSymbol(cdf, target);
        uint low = cdf[symbol];
        uint freq = cdf[symbol + 1] - low;
        UpdateWithTotal(low, freq, total);
        return symbol;
    }

    /// <summary>
    /// Decodes a uniformly distributed integer in <c>[0, alphabetSize)</c>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public uint DecodeUniform(uint alphabetSize)
    {
        if (alphabetSize <= 1)
        {
            return 0;
        }

        uint symbol = GetTargetWithTotal(alphabetSize);
        UpdateWithTotal(symbol, 1U, alphabetSize);
        return symbol;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private byte ReadByteOrZero()
    {
        int pos = _position;
        if ((uint)pos < (uint)_source.Length)
        {
            _position = pos + 1;
            return _source[pos];
        }
        return 0;
    }
}
