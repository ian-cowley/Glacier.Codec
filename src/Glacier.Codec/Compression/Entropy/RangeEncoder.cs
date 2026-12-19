namespace Glacier.Codec.Compression.Entropy;

using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

/// <summary>
/// Pure C#, Native AOT, zero-allocation 56-bit carry-safe Fixed-Point Range Encoder (Arithmetic Coder).
/// Supports power-of-two CDF precisions up to 2^31 (<see cref="MaxTotalBits"/> = 31) for both
/// 256-symbol byte models and high-vocabulary neural predictors (up to 152K+ tokens) with &lt; 0.001% coding overhead.
/// </summary>
public ref struct RangeEncoder
{
    /// <summary>Maximum power-of-two CDF precision (<c>1U &lt;&lt; 31</c>).</summary>
    public const int MaxTotalBits = 31;

    /// <summary>Number of trailing bytes emitted by <see cref="Flush"/> to finalize the 56-bit state.</summary>
    public const int FlushOverheadBytes = 7;

    private const ulong ActiveMask = 0x00FF_FFFF_FFFF_FFFFUL;
    private const ulong Top = 1UL << 48;
    private const ulong CarryBoundary = 0x00FF_0000_0000_0000UL;

    private readonly Span<byte> _destination;
    private int _position;
    private ulong _low;
    private ulong _range;
    private byte _cache;
    private ulong _cacheSize;
    private bool _flushed;

    /// <summary>Total compressed bytes written to the destination buffer so far.</summary>
    public readonly int BytesWritten => _position;

    /// <summary>Number of carry-buffered bytes currently pending emission (will be written on carry resolution or <see cref="Flush"/>).</summary>
    public readonly ulong PendingBytes => _cacheSize;

    /// <summary>
    /// Initializes a new range encoder writing directly into <paramref name="destination"/>.
    /// </summary>
    public RangeEncoder(Span<byte> destination)
    {
        _destination = destination;
        _position = 0;
        _low = 0;
        _range = ActiveMask;
        _cache = 0;
        _cacheSize = 0;
        _flushed = false;
    }

    /// <summary>
    /// Encodes a symbol defined by its cumulative frequency range <c>[cdfLow, cdfLow + freq)</c>
    /// out of <c>1 &lt;&lt; totalBits</c>.
    /// </summary>
    /// <param name="cdfLow">Lower cumulative frequency (<c>cdf[symbol]</c>).</param>
    /// <param name="freq">Symbol frequency (<c>cdf[symbol + 1] - cdf[symbol]</c>); must be &gt;= 1.</param>
    /// <param name="totalBits">Log2 of total frequency mass (<c>1..31</c>).</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Encode(uint cdfLow, uint freq, int totalBits)
    {
        if (_flushed)
            throw new InvalidOperationException("Cannot encode after Flush().");
        if (totalBits is < 1 or > MaxTotalBits)
            throw new ArgumentOutOfRangeException(nameof(totalBits), $"totalBits must be in [1, {MaxTotalBits}].");
        if (freq == 0)
            throw new ArgumentOutOfRangeException(nameof(freq), "Frequency must be >= 1.");
        if ((ulong)cdfLow + freq > (1UL << totalBits))
            throw new ArgumentOutOfRangeException(nameof(freq), "cdfLow + freq exceeds 1 << totalBits.");

        ulong scale = _range >> totalBits;
        _low += scale * cdfLow;
        _range = scale * freq;

        while (_range < Top)
        {
            ShiftLow();
            _range <<= 8;
        }
    }

    /// <summary>
    /// Encodes <paramref name="symbol"/> using a power-of-two cumulative distribution table <paramref name="cdf"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Encode(int symbol, ReadOnlySpan<uint> cdf, int totalBits)
    {
        uint low = cdf[symbol];
        uint freq = cdf[symbol + 1] - low;
        if (freq == 0)
        {
            ThrowZeroFrequency();
        }
        Encode(low, freq, totalBits);
    }

    /// <summary>
    /// Encodes <paramref name="symbol"/> using a validated <see cref="QuantizedCdf"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Encode(int symbol, QuantizedCdf cdf)
    {
        Encode(symbol, cdf.Values, cdf.TotalBits);
    }

    /// <summary>
    /// Encodes a symbol defined by <c>[cdfLow, cdfLow + freq)</c> out of an arbitrary <paramref name="total"/> (&gt;= 1).
    /// Useful for dynamic adaptive models whose total count is not a power of two.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void EncodeWithTotal(uint cdfLow, uint freq, uint total)
    {
        if (_flushed)
            throw new InvalidOperationException("Cannot encode after Flush().");
        if (total == 0)
            throw new ArgumentOutOfRangeException(nameof(total), "Total frequency must be >= 1.");
        if (freq == 0)
            throw new ArgumentOutOfRangeException(nameof(freq), "Frequency must be >= 1.");
        if ((ulong)cdfLow + freq > total)
            throw new ArgumentOutOfRangeException(nameof(freq), "cdfLow + freq exceeds total.");

        ulong scale = _range / total;
        _low += scale * cdfLow;
        _range = scale * freq;

        while (_range < Top)
        {
            ShiftLow();
            _range <<= 8;
        }
    }

    /// <summary>
    /// Encodes a uniformly distributed integer in <c>[0, alphabetSize)</c>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void EncodeUniform(uint value, uint alphabetSize)
    {
        if (alphabetSize <= 1)
        {
            return;
        }

        EncodeWithTotal(value, 1U, alphabetSize);
    }

    /// <summary>
    /// Flushes all pending carry-buffered and 56-bit state bytes to the destination buffer.
    /// Must be called exactly once after encoding all symbols.
    /// </summary>
    /// <returns>Total number of compressed bytes written to the destination buffer.</returns>
    public int Flush()
    {
        if (_flushed)
        {
            return _position;
        }

        _flushed = true;

        for (int i = 0; i < FlushOverheadBytes; i++)
        {
            ShiftLow();
        }

        if (_cacheSize > 0)
        {
            WriteByte(_cache);
            if (_cacheSize > 1)
            {
                WriteRun(0xFF, _cacheSize - 1);
            }
            _cacheSize = 0;
        }

        return _position;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ShiftLow()
    {
        ulong low56 = _low & ActiveMask;
        uint carry = (uint)(_low >> 56);

        if (_cacheSize == 0)
        {
            // First byte shifted out: initial _low + _range < 2^56 guarantees carry == 0.
            _cache = (byte)(low56 >> 48);
            _cacheSize = 1;
        }
        else if (low56 < CarryBoundary || carry != 0)
        {
            WriteByte((byte)(_cache + carry));
            if (_cacheSize > 1)
            {
                WriteRun((byte)(0xFF + carry), _cacheSize - 1);
            }
            _cache = (byte)(low56 >> 48);
            _cacheSize = 1;
        }
        else
        {
            _cacheSize++;
        }

        _low = (low56 << 8) & ActiveMask;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void WriteByte(byte value)
    {
        if ((uint)_position >= (uint)_destination.Length)
        {
            ThrowDestinationTooSmall();
        }

        _destination[_position++] = value;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WriteRun(byte value, ulong count)
    {
        if (count > (ulong)(_destination.Length - _position))
        {
            ThrowDestinationTooSmall();
        }

        int n = (int)count;
        _destination.Slice(_position, n).Fill(value);
        _position += n;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowDestinationTooSmall() =>
        throw new ArgumentException("Destination buffer is too small for range-encoded output.");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowZeroFrequency() =>
        throw new ArgumentException("Symbol frequency must be >= 1.");
}
