namespace Glacier.Codec.Compression.Entropy;

using System;
using System.Runtime.CompilerServices;

/// <summary>
/// Zero-allocation fixed-point cumulative distribution function (CDF) view over a <see cref="ReadOnlySpan{UInt32}"/>.
/// Guarantees every symbol has frequency &gt;= 1 and total mass equals <c>1 &lt;&lt; TotalBits</c>.
/// </summary>
public readonly ref struct QuantizedCdf
{
    /// <summary>Minimum supported bit precision for power-of-two CDFs.</summary>
    public const int MinTotalBits = 1;

    /// <summary>Maximum supported bit precision for power-of-two CDFs (Total up to 2^31).</summary>
    public const int MaxTotalBits = 31;

    /// <summary>Cumulative frequency array of length <c>SymbolCount + 1</c>, where <c>Values[0] == 0</c> and <c>Values[^1] == Total</c>.</summary>
    public ReadOnlySpan<uint> Values { get; }

    /// <summary>Log2 of the total frequency mass (<c>1..31</c>).</summary>
    public int TotalBits { get; }

    /// <summary>Total cumulative frequency mass (<c>1U &lt;&lt; TotalBits</c>).</summary>
    public uint Total => 1U << TotalBits;

    /// <summary>Number of symbols represented by this CDF.</summary>
    public int SymbolCount => Values.Length - 1;

    /// <summary>
    /// Wraps a fixed-point CDF span.
    /// </summary>
    /// <param name="cdf">Cumulative frequencies of length <c>SymbolCount + 1</c>.</param>
    /// <param name="totalBits">Log2 of total frequency mass (<c>1..31</c>).</param>
    /// <param name="validate">When true, verifies monotonicity, floor &gt;= 1, and exact total mass.</param>
    public QuantizedCdf(ReadOnlySpan<uint> cdf, int totalBits, bool validate = true)
    {
        if (totalBits < MinTotalBits || totalBits > MaxTotalBits)
        {
            throw new ArgumentOutOfRangeException(nameof(totalBits), $"TotalBits must be between {MinTotalBits} and {MaxTotalBits}.");
        }

        if (cdf.Length < 2)
        {
            throw new ArgumentException("CDF must contain at least 2 entries (at least 1 symbol).", nameof(cdf));
        }

        if (validate && !IsValid(cdf, totalBits))
        {
            throw new ArgumentException("CDF is not strictly monotonic with cdf[0] == 0 and cdf[^1] == (1 << totalBits).", nameof(cdf));
        }

        Values = cdf;
        TotalBits = totalBits;
    }

    /// <summary>Returns the non-zero frequency of <paramref name="symbol"/>.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public uint GetFrequency(int symbol) => Values[symbol + 1] - Values[symbol];

    /// <summary>
    /// Finds the unique symbol <c>s</c> such that <c>Values[s] &lt;= target &lt; Values[s + 1]</c> via binary search.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int FindSymbol(uint target) => FindSymbol(Values, target);

    /// <summary>
    /// Finds the unique symbol <c>s</c> such that <c>cdf[s] &lt;= target &lt; cdf[s + 1]</c> via O(log V) binary search.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int FindSymbol(ReadOnlySpan<uint> cdf, uint target)
    {
        int lo = 0;
        int hi = cdf.Length - 2;
        while (lo < hi)
        {
            int mid = lo + ((hi - lo + 1) >> 1);
            if (cdf[mid] <= target)
            {
                lo = mid;
            }
            else
            {
                hi = mid - 1;
            }
        }

        return lo;
    }

    /// <summary>
    /// Validates that <paramref name="cdf"/> has <c>cdf[0] == 0</c>, <c>cdf[^1] == (1U &lt;&lt; totalBits)</c>,
    /// and is strictly increasing (every symbol has frequency &gt;= 1).
    /// </summary>
    public static bool IsValid(ReadOnlySpan<uint> cdf, int totalBits)
    {
        if (totalBits < MinTotalBits || totalBits > MaxTotalBits || cdf.Length < 2)
        {
            return false;
        }

        uint total = 1U << totalBits;
        if (cdf[0] != 0 || cdf[^1] != total)
        {
            return false;
        }

        uint prev = 0;
        for (int i = 1; i < cdf.Length; i++)
        {
            uint cur = cdf[i];
            if (cur <= prev)
            {
                return false;
            }
            prev = cur;
        }

        return true;
    }

    /// <summary>
    /// Deterministically quantizes a non-negative probability vector into a strictly monotonic fixed-point CDF
    /// with total mass <c>1 &lt;&lt; totalBits</c> and guaranteed frequency &gt;= 1 for every symbol.
    /// Uses single-pass fixed-order cumulative rounding (zero heap allocation).
    /// </summary>
    /// <param name="probabilities">Non-negative probability weights of length <c>V</c>.</param>
    /// <param name="destinationCdf">Output buffer of length at least <c>V + 1</c>.</param>
    /// <param name="totalBits">Log2 of total frequency mass (<c>1..31</c>). Must satisfy <c>(1UL &lt;&lt; totalBits) &gt;= V</c>.</param>
    public static void QuantizeProbabilities(
        ReadOnlySpan<float> probabilities,
        Span<uint> destinationCdf,
        int totalBits)
    {
        if (totalBits < MinTotalBits || totalBits > MaxTotalBits)
        {
            throw new ArgumentOutOfRangeException(nameof(totalBits), $"TotalBits must be between {MinTotalBits} and {MaxTotalBits}.");
        }

        int vocabSize = probabilities.Length;
        if (vocabSize < 1)
        {
            throw new ArgumentException("Probabilities span must not be empty.", nameof(probabilities));
        }

        if (destinationCdf.Length < vocabSize + 1)
        {
            throw new ArgumentException("Destination CDF span must have length >= probabilities.Length + 1.", nameof(destinationCdf));
        }

        ulong total = 1UL << totalBits;
        if ((ulong)vocabSize > total)
        {
            throw new ArgumentException($"Total frequency 2^{totalBits} ({total}) is smaller than vocabulary size ({vocabSize}); increase totalBits.", nameof(totalBits));
        }

        // Fixed-order FP64 summation for strict cross-call determinism.
        double sum = 0.0;
        for (int i = 0; i < vocabSize; i++)
        {
            float p = probabilities[i];
            if (float.IsFinite(p) && p > 0f)
            {
                sum += p;
            }
        }

        ulong distributable = total - (ulong)vocabSize;
        destinationCdf[0] = 0;

        if (sum <= 0.0 || !double.IsFinite(sum))
        {
            // Fallback to deterministic uniform distribution.
            double invVocab = (double)distributable / vocabSize;
            for (int i = 0; i < vocabSize; i++)
            {
                ulong target = (ulong)(i + 1) + (ulong)((i + 1) * invVocab + 0.5);
                ulong minAllowed = (ulong)destinationCdf[i] + 1UL;
                ulong maxAllowed = total - (ulong)(vocabSize - 1 - i);
                if (target < minAllowed) target = minAllowed;
                if (target > maxAllowed) target = maxAllowed;
                destinationCdf[i + 1] = (uint)target;
            }
            destinationCdf[vocabSize] = (uint)total;
            return;
        }

        double scale = distributable / sum;
        double cumProb = 0.0;
        for (int i = 0; i < vocabSize; i++)
        {
            float p = probabilities[i];
            if (float.IsFinite(p) && p > 0f)
            {
                cumProb += p;
            }

            ulong target = (ulong)(i + 1) + (ulong)(cumProb * scale + 0.5);
            ulong minAllowed = (ulong)destinationCdf[i] + 1UL;
            ulong maxAllowed = total - (ulong)(vocabSize - 1 - i);
            if (target < minAllowed) target = minAllowed;
            if (target > maxAllowed) target = maxAllowed;
            destinationCdf[i + 1] = (uint)target;
        }

        destinationCdf[vocabSize] = (uint)total;
    }

    /// <summary>
    /// Deterministically converts raw neural logits into a strictly monotonic fixed-point CDF
    /// via numerically stable fixed-order softmax + cumulative rounding (zero heap allocation).
    /// </summary>
    public static void QuantizeLogits(
        ReadOnlySpan<float> logits,
        Span<uint> destinationCdf,
        int totalBits,
        float temperature = 1.0f)
    {
        if (totalBits < MinTotalBits || totalBits > MaxTotalBits)
        {
            throw new ArgumentOutOfRangeException(nameof(totalBits), $"TotalBits must be between {MinTotalBits} and {MaxTotalBits}.");
        }

        if (!float.IsFinite(temperature) || temperature <= 0f)
        {
            throw new ArgumentOutOfRangeException(nameof(temperature), "Temperature must be finite and positive.");
        }

        int vocabSize = logits.Length;
        if (vocabSize < 1)
        {
            throw new ArgumentException("Logits span must not be empty.", nameof(logits));
        }

        if (destinationCdf.Length < vocabSize + 1)
        {
            throw new ArgumentException("Destination CDF span must have length >= logits.Length + 1.", nameof(destinationCdf));
        }

        ulong total = 1UL << totalBits;
        if ((ulong)vocabSize > total)
        {
            throw new ArgumentException($"Total frequency 2^{totalBits} ({total}) is smaller than vocabulary size ({vocabSize}); increase totalBits.", nameof(totalBits));
        }

        double invTemp = 1.0 / temperature;
        double maxLogit = double.NegativeInfinity;
        for (int i = 0; i < vocabSize; i++)
        {
            float v = logits[i];
            if (float.IsFinite(v))
            {
                double scaled = v * invTemp;
                if (scaled > maxLogit) maxLogit = scaled;
            }
        }

        ulong distributable = total - (ulong)vocabSize;
        destinationCdf[0] = 0;

        if (double.IsNegativeInfinity(maxLogit))
        {
            // All logits non-finite -> deterministic uniform distribution.
            double invVocab = (double)distributable / vocabSize;
            for (int i = 0; i < vocabSize; i++)
            {
                ulong target = (ulong)(i + 1) + (ulong)((i + 1) * invVocab + 0.5);
                ulong minAllowed = (ulong)destinationCdf[i] + 1UL;
                ulong maxAllowed = total - (ulong)(vocabSize - 1 - i);
                if (target < minAllowed) target = minAllowed;
                if (target > maxAllowed) target = maxAllowed;
                destinationCdf[i + 1] = (uint)target;
            }
            destinationCdf[vocabSize] = (uint)total;
            return;
        }

        // Pass 1: fixed-order partition function Z = sum(exp((logit_i / T) - maxLogit)).
        double sumExp = 0.0;
        for (int i = 0; i < vocabSize; i++)
        {
            float v = logits[i];
            if (float.IsFinite(v))
            {
                sumExp += Math.Exp(v * invTemp - maxLogit);
            }
        }

        // Pass 2: fixed-order cumulative rounding directly into destinationCdf.
        double scale = distributable / sumExp;
        double cumExp = 0.0;
        for (int i = 0; i < vocabSize; i++)
        {
            float v = logits[i];
            if (float.IsFinite(v))
            {
                cumExp += Math.Exp(v * invTemp - maxLogit);
            }

            ulong target = (ulong)(i + 1) + (ulong)(cumExp * scale + 0.5);
            ulong minAllowed = (ulong)destinationCdf[i] + 1UL;
            ulong maxAllowed = total - (ulong)(vocabSize - 1 - i);
            if (target < minAllowed) target = minAllowed;
            if (target > maxAllowed) target = maxAllowed;
            destinationCdf[i + 1] = (uint)target;
        }

        destinationCdf[vocabSize] = (uint)total;
    }

    /// <summary>
    /// Computes the exact Shannon surprisal in bits (<c>-log2(freq / Total)</c>) for <paramref name="symbol"/> under <paramref name="cdf"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static double ComputeSurprisalBits(ReadOnlySpan<uint> cdf, int symbol, int totalBits)
    {
        uint freq = cdf[symbol + 1] - cdf[symbol];
        return totalBits - Math.Log2(freq);
    }
}
