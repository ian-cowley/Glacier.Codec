namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Runtime.CompilerServices;

/// <summary>
/// Constant-time Reed-Muller RM(1,7) and shortened Reed-Solomon concatenated error-correcting codec for HQC.
/// </summary>
internal static class HqcCoding
{
    public static void CodeEncode(Span<ulong> em, ReadOnlySpan<byte> m, HqcParameters p)
    {
        Span<byte> tmp = stackalloc byte[p.N1];
        tmp.Clear();
        ReedSolomonEncode(tmp, m, p);
        ReedMullerEncode(em, tmp, p);
    }

    public static void CodeDecode(Span<byte> m, ReadOnlySpan<ulong> em, HqcParameters p)
    {
        Span<byte> tmp = stackalloc byte[p.N1];
        tmp.Clear();
        ReedMullerDecode(tmp, em, p);
        ReedSolomonDecode(m, tmp, p);
    }

    internal static void ReedMullerEncode(Span<ulong> cdw, ReadOnlySpan<byte> msg, HqcParameters p)
    {
        int mult = p.Multiplicity;
        for (int i = 0; i < p.N1; i++)
        {
            int baseIdx = 2 * i * mult;
            RmEncodeByte(cdw.Slice(baseIdx, 2), msg[i]);
            for (int copy = 1; copy < mult; copy++)
            {
                cdw[baseIdx + 2 * copy] = cdw[baseIdx];
                cdw[baseIdx + 2 * copy + 1] = cdw[baseIdx + 1];
            }
        }
    }

    internal static void ReedMullerDecode(Span<byte> msg, ReadOnlySpan<ulong> cdw, HqcParameters p)
    {
        int mult = p.Multiplicity;
        Span<ushort> expanded = stackalloc ushort[128];
        Span<ushort> transform = stackalloc ushort[128];

        for (int i = 0; i < p.N1; i++)
        {
            RmExpandAndSum(expanded, cdw.Slice(2 * i * mult, 2 * mult), mult);
            RmHadamard(expanded, transform);
            transform[0] = (ushort)(transform[0] - 64 * mult);
            msg[i] = RmFindPeaks(transform);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint Bit0Mask(int x) => unchecked((uint)(-(x & 1)));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void RmEncodeByte(Span<ulong> cword, byte message)
    {
        uint firstWord = Bit0Mask(message >> 7);
        firstWord ^= Bit0Mask(message >> 0) & 0xAAAAAAAAu;
        firstWord ^= Bit0Mask(message >> 1) & 0xCCCCCCCCu;
        firstWord ^= Bit0Mask(message >> 2) & 0xF0F0F0F0u;
        firstWord ^= Bit0Mask(message >> 3) & 0xFF00FF00u;
        firstWord ^= Bit0Mask(message >> 4) & 0xFFFF0000u;

        cword[0] = firstWord;
        firstWord ^= Bit0Mask(message >> 5);
        cword[0] |= (ulong)firstWord << 32;
        firstWord ^= Bit0Mask(message >> 6);
        cword[1] = (ulong)firstWord << 32;
        firstWord ^= Bit0Mask(message >> 5);
        cword[1] |= firstWord;
    }

    private static void RmExpandAndSum(Span<ushort> dest, ReadOnlySpan<ulong> src, int multiplicity)
    {
        for (int part = 0; part < 2; part++)
        {
            ulong word = src[part];
            for (int bit = 0; bit < 64; bit++)
            {
                dest[part * 64 + bit] = (ushort)((word >> bit) & 1UL);
            }
        }

        for (int copy = 1; copy < multiplicity; copy++)
        {
            for (int part = 0; part < 2; part++)
            {
                ulong word = src[2 * copy + part];
                for (int bit = 0; bit < 64; bit++)
                {
                    dest[part * 64 + bit] += (ushort)((word >> bit) & 1UL);
                }
            }
        }
    }

    private static void RmHadamard(Span<ushort> src, Span<ushort> dst)
    {
        Span<ushort> p1 = src;
        Span<ushort> p2 = dst;
        for (int pass = 0; pass < 7; pass++)
        {
            for (int i = 0; i < 64; i++)
            {
                ushort a = p1[2 * i];
                ushort b = p1[2 * i + 1];
                p2[i] = (ushort)(a + b);
                p2[i + 64] = (ushort)(a - b);
            }
            Span<ushort> tmp = p1;
            p1 = p2;
            p2 = tmp;
        }
    }

    private static byte RmFindPeaks(ReadOnlySpan<ushort> transform)
    {
        ushort peakAbs = 0;
        ushort peak = 0;
        ushort pos = 0;
        for (ushort i = 0; i < 128; i++)
        {
            ushort t = transform[i];
            ushort signMask = unchecked((ushort)(-(t >> 15)));
            ushort abs = (ushort)(t ^ (signMask & (t ^ (ushort)(0 - t))));
            ushort mask = unchecked((ushort)(-(((ushort)(peakAbs - abs)) >> 15)));
            peak ^= (ushort)(mask & (peak ^ t));
            pos ^= (ushort)(mask & (pos ^ i));
            peakAbs ^= (ushort)(mask & (peakAbs ^ abs));
        }

        pos |= (ushort)(128 & unchecked((ushort)((peak >> 15) - 1)));
        return (byte)pos;
    }

    internal static void ReedSolomonEncode(Span<byte> cdw, ReadOnlySpan<byte> msg, HqcParameters p)
    {
        Span<ushort> tmp = stackalloc ushort[p.G];
        byte[] rsPoly = p.RsPolyCoefs;
        cdw.Slice(0, p.N1).Clear();

        for (int i = 0; i < p.K; i++)
        {
            byte gateValue = (byte)(msg[p.K - 1 - i] ^ cdw[p.N1 - p.K - 1]);
            for (int j = 0; j < p.G; j++)
            {
                tmp[j] = HqcGf256.Mul(gateValue, rsPoly[j]);
            }

            for (int k = p.N1 - p.K - 1; k > 0; k--)
            {
                cdw[k] = (byte)(cdw[k - 1] ^ tmp[k]);
            }

            cdw[0] = (byte)tmp[0];
        }

        msg.Slice(0, p.K).CopyTo(cdw.Slice(p.N1 - p.K, p.K));
    }

    internal static void ReedSolomonDecode(Span<byte> msg, Span<byte> cdw, HqcParameters p)
    {
        Span<ushort> syndromes = stackalloc ushort[2 * p.Delta];
        Span<ushort> sigma = stackalloc ushort[1 << p.Fft];
        Span<byte> error = stackalloc byte[1 << HqcParameters.ParamM];
        Span<ushort> z = stackalloc ushort[p.N1];
        Span<ushort> errorValues = stackalloc ushort[p.N1];

        syndromes.Clear();
        sigma.Clear();
        error.Clear();
        z.Clear();
        errorValues.Clear();

        ComputeSyndromes(syndromes, cdw, p);
        ushort deg = ComputeElp(sigma, syndromes, p);
        ComputeRoots(error, sigma, p);
        ComputeZPoly(z, sigma, deg, syndromes, p);
        ComputeErrorValues(errorValues, z, error, p);
        CorrectErrors(cdw, errorValues, p.N1);

        cdw.Slice(p.G - 1, p.K).CopyTo(msg.Slice(0, p.K));
    }

    private static void ComputeSyndromes(Span<ushort> syndromes, ReadOnlySpan<byte> cdw, HqcParameters p)
    {
        int stride = p.N1 - 1;
        ushort[] alphaPow = p.AlphaIjPow;
        for (int i = 0; i < 2 * p.Delta; i++)
        {
            int rowOff = i * stride;
            ushort acc = cdw[0];
            for (int j = 1; j < p.N1; j++)
            {
                acc ^= HqcGf256.Mul(cdw[j], alphaPow[rowOff + j - 1]);
            }
            syndromes[i] = acc;
        }
    }

    private static ushort ComputeElp(Span<ushort> sigma, ReadOnlySpan<ushort> syndromes, HqcParameters p)
    {
        int delta = p.Delta;
        ushort degSigma = 0;
        ushort degSigmaP = 0;
        ushort degSigmaCopy;
        Span<ushort> sigmaCopy = stackalloc ushort[delta + 1];
        Span<ushort> xSigmaP = stackalloc ushort[delta + 1];
        sigmaCopy.Clear();
        xSigmaP.Clear();
        xSigmaP[1] = 1;

        ushort pp = unchecked((ushort)-1);
        ushort dP = 1;
        ushort d = syndromes[0];

        sigma[0] = 1;
        for (ushort mu = 0; mu < 2 * delta; mu++)
        {
            sigma.Slice(0, delta).CopyTo(sigmaCopy);
            degSigmaCopy = degSigma;

            ushort dd = HqcGf256.Mul(d, HqcGf256.Inverse(dP));

            for (int i = 1; i <= mu + 1 && i <= delta; i++)
            {
                sigma[i] ^= HqcGf256.Mul(dd, xSigmaP[i]);
            }

            ushort degX = (ushort)(mu - pp);
            ushort degXSigmaP = (ushort)(degX + degSigmaP);

            ushort mask1 = unchecked((ushort)(-((ushort)(-d) >> 15)));
            ushort mask2 = unchecked((ushort)(-((ushort)(degSigma - degXSigmaP) >> 15)));
            ushort mask12 = (ushort)(mask1 & mask2);

            degSigma ^= (ushort)(mask12 & (degXSigmaP ^ degSigma));

            if (mu == 2 * delta - 1)
            {
                break;
            }

            pp ^= (ushort)(mask12 & (mu ^ pp));
            dP ^= (ushort)(mask12 & (d ^ dP));
            for (int i = delta; i > 0; i--)
            {
                xSigmaP[i] = (ushort)((mask12 & sigmaCopy[i - 1]) ^ ((ushort)~mask12 & xSigmaP[i - 1]));
            }

            degSigmaP ^= (ushort)(mask12 & (degSigmaCopy ^ degSigmaP));
            d = syndromes[mu + 1];

            for (int i = 1; i <= mu + 1 && i <= delta; i++)
            {
                d ^= HqcGf256.Mul(sigma[i], syndromes[mu + 1 - i]);
            }
        }

        return degSigma;
    }

    private static void ComputeRoots(Span<byte> error, ReadOnlySpan<ushort> sigma, HqcParameters p)
    {
        Span<ushort> w = stackalloc ushort[1 << HqcParameters.ParamM];
        w.Clear();
        HqcGf256.Fft(w, sigma, p.Delta + 1, p.Fft);
        HqcGf256.FftRetrieveErrorPoly(error, w);
    }

    private static void ComputeZPoly(
        Span<ushort> z,
        ReadOnlySpan<ushort> sigma,
        ushort degree,
        ReadOnlySpan<ushort> syndromes,
        HqcParameters p)
    {
        int delta = p.Delta;
        z[0] = 1;

        for (int i = 1; i < delta + 1; i++)
        {
            ushort mask = unchecked((ushort)(-((ushort)(i - degree - 1) >> 15)));
            z[i] = (ushort)(mask & sigma[i]);
        }

        z[1] ^= syndromes[0];

        for (int i = 2; i <= delta; i++)
        {
            ushort mask = unchecked((ushort)(-((ushort)(i - degree - 1) >> 15)));
            z[i] ^= (ushort)(mask & syndromes[i - 1]);

            for (int j = 1; j < i; j++)
            {
                z[i] ^= (ushort)(mask & HqcGf256.Mul(sigma[j], syndromes[i - j - 1]));
            }
        }
    }

    private static void ComputeErrorValues(
        Span<ushort> errorValues,
        ReadOnlySpan<ushort> z,
        ReadOnlySpan<byte> error,
        HqcParameters p)
    {
        int delta = p.Delta;
        Span<ushort> betaJ = stackalloc ushort[delta];
        Span<ushort> eJ = stackalloc ushort[delta];
        betaJ.Clear();
        eJ.Clear();

        ushort deltaCounter = 0;
        for (int i = 0; i < p.N1; i++)
        {
            ushort found = 0;
            ushort mask1 = unchecked((ushort)((-(int)error[i]) >> 31));
            for (int j = 0; j < delta; j++)
            {
                ushort mask2 = unchecked((ushort)(~((-(j ^ deltaCounter)) >> 31)));
                betaJ[j] += (ushort)(mask1 & mask2 & HqcGf256.GfExp[i]);
                found += (ushort)(mask1 & mask2 & 1);
            }
            deltaCounter += found;
        }

        ushort deltaRealValue = deltaCounter;

        for (int i = 0; i < delta; i++)
        {
            ushort tmp1 = 1;
            ushort tmp2 = 1;
            ushort inverse = HqcGf256.Inverse(betaJ[i]);
            ushort inversePowerJ = 1;

            for (int j = 1; j <= delta; j++)
            {
                inversePowerJ = HqcGf256.Mul(inversePowerJ, inverse);
                tmp1 ^= HqcGf256.Mul(inversePowerJ, z[j]);
            }

            for (int k = 1; k < delta; k++)
            {
                tmp2 = HqcGf256.Mul(tmp2, (ushort)(1 ^ HqcGf256.Mul(inverse, betaJ[(i + k) % delta])));
            }

            ushort mask1 = unchecked((ushort)((short)(i - deltaRealValue) >> 15));
            eJ[i] = (ushort)(mask1 & HqcGf256.Mul(tmp1, HqcGf256.Inverse(tmp2)));
        }

        deltaCounter = 0;
        for (int i = 0; i < p.N1; i++)
        {
            ushort found = 0;
            ushort mask1 = unchecked((ushort)((-(int)error[i]) >> 31));
            for (int j = 0; j < delta; j++)
            {
                ushort mask2 = unchecked((ushort)(~((-(j ^ deltaCounter)) >> 31)));
                errorValues[i] += (ushort)(mask1 & mask2 & eJ[j]);
                found += (ushort)(mask1 & mask2 & 1);
            }
            deltaCounter += found;
        }
    }

    private static void CorrectErrors(Span<byte> cdw, ReadOnlySpan<ushort> errorValues, int n1)
    {
        for (int i = 0; i < n1; i++)
        {
            cdw[i] ^= (byte)errorValues[i];
        }
    }
}
