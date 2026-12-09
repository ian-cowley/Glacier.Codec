namespace Glacier.Codec.Compression.Entropy;

using System;
using System.Runtime.CompilerServices;

/// <summary>
/// Context order for <see cref="AdaptiveByteModel"/> and <see cref="AdaptiveRangeCodec"/>.
/// </summary>
public enum AdaptiveByteOrder : byte
{
    /// <summary>Order-0 unigram adaptive byte predictor (256 symbols, ~544 B state).</summary>
    Order0 = 0,

    /// <summary>Order-1 bigram context-adaptive byte predictor (256 contexts x 256 symbols, ~140 KB state).</summary>
    Order1 = 1
}

/// <summary>
/// Zero-allocation, Native AOT 16x16 block-sum adaptive byte probability model for range coding.
/// Provides O(1) frequency updates, &lt;= 30-addition CDF queries, and guaranteed frequency &gt;= 1 per byte.
/// </summary>
public ref struct AdaptiveByteModel
{
    /// <summary>Number of <see cref="ushort"/> elements required per context (256 counts + 16 block sums + 1 total).</summary>
    public const int StridePerContext = 273;

    private const int CountsOffset = 0;
    private const int BlockSumsOffset = 256;
    private const int TotalOffset = 272;

    private const ushort DefaultIncrement = 16;
    private const ushort MaxTotal = 16384;

    private readonly Span<ushort> _storage;
    private readonly int _contextMask;

    /// <summary>Context order of this model.</summary>
    public readonly AdaptiveByteOrder Order => _contextMask == 0 ? AdaptiveByteOrder.Order0 : AdaptiveByteOrder.Order1;

    /// <summary>Returns the required <see cref="ushort"/> buffer length for the specified <paramref name="order"/>.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int GetRequiredStorageLength(AdaptiveByteOrder order) =>
        order == AdaptiveByteOrder.Order0 ? StridePerContext : 256 * StridePerContext;

    /// <summary>
    /// Initializes an adaptive byte model backed by caller-provided <paramref name="storage"/>.
    /// </summary>
    public AdaptiveByteModel(Span<ushort> storage, AdaptiveByteOrder order)
    {
        int required = GetRequiredStorageLength(order);
        if (storage.Length < required)
        {
            throw new ArgumentException($"Storage span must have length >= {required} for {order}.", nameof(storage));
        }

        _storage = storage.Slice(0, required);
        _contextMask = order == AdaptiveByteOrder.Order0 ? 0 : 0xFF;
        Reset();
    }

    /// <summary>Resets all contexts to a uniform distribution (count = 1 for every byte, total = 256).</summary>
    public void Reset()
    {
        int contextCount = _contextMask + 1;
        for (int c = 0; c < contextCount; c++)
        {
            int baseIdx = c * StridePerContext;
            _storage.Slice(baseIdx + CountsOffset, 256).Fill(1);
            _storage.Slice(baseIdx + BlockSumsOffset, 16).Fill(16);
            _storage[baseIdx + TotalOffset] = 256;
        }
    }

    /// <summary>Returns the current total frequency for <paramref name="context"/>.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly uint GetTotal(int context)
    {
        int baseIdx = (context & _contextMask) * StridePerContext;
        return _storage[baseIdx + TotalOffset];
    }

    /// <summary>
    /// Queries <c>[cdfLow, cdfLow + freq)</c> and <paramref name="total"/> for <paramref name="symbol"/>
    /// in <paramref name="context"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void GetSymbolRange(int context, byte symbol, out uint cdfLow, out uint freq, out uint total)
    {
        int baseIdx = (context & _contextMask) * StridePerContext;
        int block = symbol >> 4;
        int blockStart = block << 4;

        uint low = 0;
        int bsIdx = baseIdx + BlockSumsOffset;
        for (int b = 0; b < block; b++)
        {
            low += _storage[bsIdx + b];
        }

        int cIdx = baseIdx + CountsOffset;
        for (int s = blockStart; s < symbol; s++)
        {
            low += _storage[cIdx + s];
        }

        cdfLow = low;
        freq = _storage[cIdx + symbol];
        total = _storage[baseIdx + TotalOffset];
    }

    /// <summary>
    /// Decodes the byte symbol matching <paramref name="target"/> in <paramref name="context"/>,
    /// returning its <paramref name="cdfLow"/> and <paramref name="freq"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly byte FindSymbolAndRange(int context, uint target, out uint cdfLow, out uint freq)
    {
        int baseIdx = (context & _contextMask) * StridePerContext;
        int bsIdx = baseIdx + BlockSumsOffset;

        uint low = 0;
        int block = 0;
        while (block < 15)
        {
            uint blockSum = _storage[bsIdx + block];
            if (target < low + blockSum)
            {
                break;
            }
            low += blockSum;
            block++;
        }

        int sym = block << 4;
        int endSym = sym + 15;
        int cIdx = baseIdx + CountsOffset;
        while (sym < endSym)
        {
            uint c = _storage[cIdx + sym];
            if (target < low + c)
            {
                cdfLow = low;
                freq = c;
                return (byte)sym;
            }
            low += c;
            sym++;
        }

        cdfLow = low;
        freq = _storage[cIdx + endSym];
        return (byte)endSym;
    }

    /// <summary>
    /// Updates the adaptive counts for <paramref name="symbol"/> in <paramref name="context"/>,
    /// rescaling by half (preserving floor &gt;= 1) when total reaches the cap.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Update(int context, byte symbol)
    {
        int baseIdx = (context & _contextMask) * StridePerContext;
        int totalIdx = baseIdx + TotalOffset;
        int newTotal = _storage[totalIdx] + DefaultIncrement;

        _storage[baseIdx + CountsOffset + symbol] += DefaultIncrement;
        _storage[baseIdx + BlockSumsOffset + (symbol >> 4)] += DefaultIncrement;
        _storage[totalIdx] = (ushort)newTotal;

        if (newTotal >= MaxTotal)
        {
            RescaleContext(baseIdx);
        }
    }

    /// <summary>
    /// Computes the online Shannon surprisal in bits (<c>-log2(freq / total)</c>) of <paramref name="symbol"/>
    /// in <paramref name="context"/> prior to updating.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly double ComputeSurprisalBits(int context, byte symbol)
    {
        int baseIdx = (context & _contextMask) * StridePerContext;
        uint freq = _storage[baseIdx + CountsOffset + symbol];
        uint total = _storage[baseIdx + TotalOffset];
        return Math.Log2((double)total / freq);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void RescaleContext(int baseIdx)
    {
        int cIdx = baseIdx + CountsOffset;
        int bsIdx = baseIdx + BlockSumsOffset;
        ushort grandTotal = 0;

        for (int b = 0; b < 16; b++)
        {
            ushort blockSum = 0;
            int start = b << 4;
            for (int i = 0; i < 16; i++)
            {
                ushort c = (ushort)((_storage[cIdx + start + i] + 1) >> 1);
                if (c == 0) c = 1;
                _storage[cIdx + start + i] = c;
                blockSum += c;
            }
            _storage[bsIdx + b] = blockSum;
            grandTotal += blockSum;
        }

        _storage[baseIdx + TotalOffset] = grandTotal;
    }
}
