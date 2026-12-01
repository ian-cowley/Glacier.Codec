namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Runtime.CompilerServices;

/// <summary>
/// Constant-time GF(2^8) arithmetic (primitive polynomial 0x11D = 1 + x^2 + x^3 + x^4 + x^8)
/// and additive Fast Fourier Transform (Gao-Mateer / Bernstein-Chou-Schwabe) for HQC Reed-Solomon decoding.
/// </summary>
internal static class HqcGf256
{
    private const int ParamM = 8;
    private const int GfPoly = 0x11D;
    private const int GfPolyWt = 5;
    private const int GfPolyM2 = 4;
    private const int GfMulOrder = 255;

    internal static readonly ushort[] GfExp =
    [
        1, 2, 4, 8, 16, 32, 64, 128, 29, 58, 116, 232, 205, 135, 19, 38, 76, 152, 45, 90, 180, 117, 234, 201, 143, 3,
        6, 12, 24, 48, 96, 192, 157, 39, 78, 156, 37, 74, 148, 53, 106, 212, 181, 119, 238, 193, 159, 35, 70, 140, 5,
        10, 20, 40, 80, 160, 93, 186, 105, 210, 185, 111, 222, 161, 95, 190, 97, 194, 153, 47, 94, 188, 101, 202, 137,
        15, 30, 60, 120, 240, 253, 231, 211, 187, 107, 214, 177, 127, 254, 225, 223, 163, 91, 182, 113, 226, 217, 175,
        67, 134, 17, 34, 68, 136, 13, 26, 52, 104, 208, 189, 103, 206, 129, 31, 62, 124, 248, 237, 199, 147, 59, 118,
        236, 197, 151, 51, 102, 204, 133, 23, 46, 92, 184, 109, 218, 169, 79, 158, 33, 66, 132, 21, 42, 84, 168, 77,
        154, 41, 82, 164, 85, 170, 73, 146, 57, 114, 228, 213, 183, 115, 230, 209, 191, 99, 198, 145, 63, 126, 252,
        229, 215, 179, 123, 246, 241, 255, 227, 219, 171, 75, 150, 49, 98, 196, 149, 55, 110, 220, 165, 87, 174, 65,
        130, 25, 50, 100, 200, 141, 7, 14, 28, 56, 112, 224, 221, 167, 83, 166, 81, 162, 89, 178, 121, 242, 249, 239,
        195, 155, 43, 86, 172, 69, 138, 9, 18, 36, 72, 144, 61, 122, 244, 245, 247, 243, 251, 235, 203, 139, 11, 22,
        44, 88, 176, 125, 250, 233, 207, 131, 27, 54, 108, 216, 173, 71, 142, 1, 2, 4
    ];

    internal static readonly ushort[] GfLog =
    [
        0, 0, 1, 25, 2, 50, 26, 198, 3, 223, 51, 238, 27, 104, 199, 75, 4, 100, 224, 14, 52, 141, 239, 129, 28, 193,
        105, 248, 200, 8, 76, 113, 5, 138, 101, 47, 225, 36, 15, 33, 53, 147, 142, 218, 240, 18, 130, 69, 29, 181,
        194, 125, 106, 39, 249, 185, 201, 154, 9, 120, 77, 228, 114, 166, 6, 191, 139, 98, 102, 221, 48, 253, 226,
        152, 37, 179, 16, 145, 34, 136, 54, 208, 148, 206, 143, 150, 219, 189, 241, 210, 19, 92, 131, 56, 70, 64, 30,
        66, 182, 163, 195, 72, 126, 110, 107, 58, 40, 84, 250, 133, 186, 61, 202, 94, 155, 159, 10, 21, 121, 43, 78,
        212, 229, 172, 115, 243, 167, 87, 7, 112, 192, 247, 140, 128, 99, 13, 103, 74, 222, 237, 49, 197, 254, 24,
        227, 165, 153, 119, 38, 184, 180, 124, 17, 68, 146, 217, 35, 32, 137, 46, 55, 63, 209, 91, 149, 188, 207,
        205, 144, 135, 151, 178, 220, 252, 190, 97, 242, 86, 211, 171, 20, 42, 93, 158, 132, 60, 57, 83, 71, 109, 65,
        162, 31, 45, 67, 216, 183, 123, 164, 118, 196, 23, 73, 236, 127, 12, 111, 246, 108, 161, 59, 82, 41, 157, 85,
        170, 251, 96, 134, 177, 187, 204, 62, 90, 203, 89, 95, 176, 156, 169, 160, 81, 11, 245, 22, 235, 122, 117, 44,
        215, 79, 174, 213, 233, 230, 231, 173, 232, 116, 214, 244, 234, 168, 80, 88, 175
    ];

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort TrailingZeroBitsCount(ushort a)
    {
        int tmp = 0;
        int mask = 0xFFFF;
        for (int i = 0; i < 14; i++)
        {
            int bitZero = 1 - ((a >> i) & 1);
            tmp += bitZero & mask;
            mask &= -bitZero;
        }
        return (ushort)tmp;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort GfReduce(ulong x, int degX)
    {
        int steps = (degX - (ParamM - 1) + GfPolyM2 - 1) / GfPolyM2;
        for (int i = 0; i < steps; i++)
        {
            ulong mod = x >> ParamM;
            x &= (1UL << ParamM) - 1;
            x ^= mod;

            ushort z1 = 0;
            ushort rmdr = GfPoly ^ 1;
            for (int j = GfPolyWt - 2; j > 0; j--)
            {
                ushort z2 = TrailingZeroBitsCount(rmdr);
                int dist = z2 - z1;
                mod <<= dist;
                x ^= mod;
                rmdr ^= (ushort)(1 << z2);
                z1 = z2;
            }
        }
        return (ushort)x;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Mul(ushort a, ushort b)
    {
        byte a8 = (byte)a;
        byte b8 = (byte)b;

        Span<uint> u = stackalloc uint[4];
        u[0] = 0;
        u[1] = (uint)(b8 & 0x7F);
        u[2] = u[1] << 1;
        u[3] = u[2] ^ u[1];

        uint tmp1 = (uint)(a8 & 3);
        uint g = 0;
        for (int i = 0; i < 4; i++)
        {
            uint tmp2 = unchecked(tmp1 - (uint)i);
            uint eq = (uint)(0 - (1 - ((tmp2 | unchecked(0 - tmp2)) >> 31)));
            g ^= u[i] & eq;
        }

        uint l = g;
        uint h = 0;
        for (int i = 2; i < 8; i += 2)
        {
            g = 0;
            tmp1 = (uint)((a8 >> i) & 3);
            for (int j = 0; j < 4; j++)
            {
                uint tmp2 = unchecked(tmp1 - (uint)j);
                uint eq = (uint)(0 - (1 - ((tmp2 | unchecked(0 - tmp2)) >> 31)));
                g ^= u[j] & eq;
            }
            l ^= g << i;
            h ^= g >> (8 - i);
        }

        uint mask = unchecked((uint)(-((b8 >> 7) & 1)));
        l ^= ((uint)a8 << 7) & mask;
        h ^= ((uint)a8 >> 1) & mask;

        uint combined = (l & 0xFFu) ^ ((h & 0xFFu) << 8);
        return GfReduce(combined, 2 * (ParamM - 1));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Square(ushort a)
    {
        uint b = a;
        uint s = b & 1u;
        for (int i = 1; i < ParamM; i++)
        {
            b <<= 1;
            s ^= b & (1u << (2 * i));
        }
        return GfReduce(s, 2 * (ParamM - 1));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Inverse(ushort a)
    {
        ushort inv = Square(a);       // a^2
        ushort tmp1 = Mul(inv, a);    // a^3
        inv = Square(inv);            // a^4
        ushort tmp2 = Mul(inv, tmp1); // a^7
        tmp1 = Mul(inv, tmp2);        // a^11
        inv = Mul(tmp1, inv);         // a^15
        inv = Square(inv);            // a^30
        inv = Square(inv);            // a^60
        inv = Square(inv);            // a^120
        inv = Mul(inv, tmp2);         // a^127
        inv = Square(inv);            // a^254
        return inv;
    }

    private static void ComputeFftBetas(Span<ushort> betas)
    {
        for (int i = 0; i < ParamM - 1; i++)
        {
            betas[i] = (ushort)(1 << (ParamM - 1 - i));
        }
    }

    private static void ComputeSubsetSums(Span<ushort> subsetSums, ReadOnlySpan<ushort> set, int setSize)
    {
        subsetSums[0] = 0;
        for (int i = 0; i < setSize; i++)
        {
            int count = 1 << i;
            for (int j = 0; j < count; j++)
            {
                subsetSums[count + j] = (ushort)(set[i] ^ subsetSums[j]);
            }
        }
    }

    private static void Radix(Span<ushort> f0, Span<ushort> f1, ReadOnlySpan<ushort> f, int mf, int paramFft)
    {
        switch (mf)
        {
            case 4:
                f0[4] = (ushort)(f[8] ^ f[12]);
                f0[6] = (ushort)(f[12] ^ f[14]);
                f0[7] = (ushort)(f[14] ^ f[15]);
                f1[5] = (ushort)(f[11] ^ f[13]);
                f1[6] = (ushort)(f[13] ^ f[14]);
                f1[7] = f[15];
                f0[5] = (ushort)(f[10] ^ f[12] ^ f1[5]);
                f1[4] = (ushort)(f[9] ^ f[13] ^ f0[5]);

                f0[0] = f[0];
                f1[3] = (ushort)(f[7] ^ f[11] ^ f[15]);
                f0[3] = (ushort)(f[6] ^ f[10] ^ f[14] ^ f1[3]);
                f0[2] = (ushort)(f[4] ^ f0[4] ^ f0[3] ^ f1[3]);
                f1[1] = (ushort)(f[3] ^ f[5] ^ f[9] ^ f[13] ^ f1[3]);
                f1[2] = (ushort)(f[3] ^ f1[1] ^ f0[3]);
                f0[1] = (ushort)(f[2] ^ f0[2] ^ f1[1]);
                f1[0] = (ushort)(f[1] ^ f0[1]);
                break;

            case 3:
                f0[0] = f[0];
                f0[2] = (ushort)(f[4] ^ f[6]);
                f0[3] = (ushort)(f[6] ^ f[7]);
                f1[1] = (ushort)(f[3] ^ f[5] ^ f[7]);
                f1[2] = (ushort)(f[5] ^ f[6]);
                f1[3] = f[7];
                f0[1] = (ushort)(f[2] ^ f0[2] ^ f1[1]);
                f1[0] = (ushort)(f[1] ^ f0[1]);
                break;

            case 2:
                f0[0] = f[0];
                f0[1] = (ushort)(f[2] ^ f[3]);
                f1[0] = (ushort)(f[1] ^ f0[1]);
                f1[1] = f[3];
                break;

            case 1:
                f0[0] = f[0];
                f1[0] = f[1];
                break;

            default:
                RadixBig(f0, f1, f, mf, paramFft);
                break;
        }
    }

    private static void RadixBig(Span<ushort> f0, Span<ushort> f1, ReadOnlySpan<ushort> f, int mf, int paramFft)
    {
        int halfBig = 1 << (paramFft - 2);
        Span<ushort> q = stackalloc ushort[2 * halfBig + 1];
        Span<ushort> r = stackalloc ushort[2 * halfBig + 1];
        Span<ushort> q0 = stackalloc ushort[halfBig];
        Span<ushort> q1 = stackalloc ushort[halfBig];
        Span<ushort> r0 = stackalloc ushort[halfBig];
        Span<ushort> r1 = stackalloc ushort[halfBig];

        int n = 1 << (mf - 2);
        f.Slice(3 * n, n).CopyTo(q.Slice(0, n));
        f.Slice(3 * n, n).CopyTo(q.Slice(n, n));
        f.Slice(0, 2 * n).CopyTo(r.Slice(0, 2 * n));

        for (int i = 0; i < n; i++)
        {
            q[i] ^= f[2 * n + i];
            r[n + i] ^= q[i];
        }

        Radix(q0, q1, q, mf - 1, paramFft);
        Radix(r0, r1, r, mf - 1, paramFft);

        r0.Slice(0, n).CopyTo(f0.Slice(0, n));
        q0.Slice(0, n).CopyTo(f0.Slice(n, n));
        r1.Slice(0, n).CopyTo(f1.Slice(0, n));
        q1.Slice(0, n).CopyTo(f1.Slice(n, n));
    }

    private static void FftRec(
        Span<ushort> w,
        Span<ushort> f,
        int fCoeffs,
        int m,
        int mf,
        ReadOnlySpan<ushort> betas,
        int paramFft)
    {
        int halfFft = 1 << (paramFft - 2);
        Span<ushort> f0 = stackalloc ushort[halfFft];
        Span<ushort> f1 = stackalloc ushort[halfFft];
        Span<ushort> gammas = stackalloc ushort[ParamM - 2];
        Span<ushort> deltas = stackalloc ushort[ParamM - 2];
        Span<ushort> gammasSums = stackalloc ushort[1 << (ParamM - 2)];
        Span<ushort> u = stackalloc ushort[1 << (ParamM - 2)];
        Span<ushort> v = stackalloc ushort[1 << (ParamM - 2)];
        Span<ushort> tmp = stackalloc ushort[ParamM - (paramFft - 1)];

        if (mf == 1)
        {
            for (int i = 0; i < m; i++)
            {
                tmp[i] = Mul(betas[i], f[1]);
            }

            w[0] = f[0];
            int x = 1;
            for (int j = 0; j < m; j++)
            {
                for (int k = 0; k < x; k++)
                {
                    w[x + k] = (ushort)(w[k] ^ tmp[j]);
                }
                x <<= 1;
            }
            return;
        }

        if (betas[m - 1] != 1)
        {
            ushort betaMPow = 1;
            int x = 1 << mf;
            for (int i = 1; i < x; i++)
            {
                betaMPow = Mul(betaMPow, betas[m - 1]);
                f[i] = Mul(betaMPow, f[i]);
            }
        }

        Radix(f0, f1, f, mf, paramFft);

        for (int i = 0; i + 1 < m; i++)
        {
            gammas[i] = Mul(betas[i], Inverse(betas[m - 1]));
            deltas[i] = (ushort)(Square(gammas[i]) ^ gammas[i]);
        }

        ComputeSubsetSums(gammasSums, gammas, m - 1);

        FftRec(u, f0, (fCoeffs + 1) / 2, m - 1, mf - 1, deltas, paramFft);

        int half = 1 << (m - 1);
        if (fCoeffs <= 3)
        {
            w[0] = u[0];
            w[half] = (ushort)(u[0] ^ f1[0]);
            for (int i = 1; i < half; i++)
            {
                w[i] = (ushort)(u[i] ^ Mul(gammasSums[i], f1[0]));
                w[half + i] = (ushort)(w[i] ^ f1[0]);
            }
        }
        else
        {
            FftRec(v, f1, fCoeffs / 2, m - 1, mf - 1, deltas, paramFft);

            v.Slice(0, half).CopyTo(w.Slice(half, half));
            w[0] = u[0];
            w[half] ^= u[0];
            for (int i = 1; i < half; i++)
            {
                w[i] = (ushort)(u[i] ^ Mul(gammasSums[i], v[i]));
                w[half + i] ^= w[i];
            }
        }
    }

    public static void Fft(Span<ushort> w, ReadOnlySpan<ushort> f, int fCoeffs, int paramFft)
    {
        Span<ushort> betas = stackalloc ushort[ParamM - 1];
        Span<ushort> betasSums = stackalloc ushort[1 << (ParamM - 1)];
        Span<ushort> f0 = stackalloc ushort[1 << (paramFft - 1)];
        Span<ushort> f1 = stackalloc ushort[1 << (paramFft - 1)];
        Span<ushort> deltas = stackalloc ushort[ParamM - 1];
        Span<ushort> u = stackalloc ushort[1 << (ParamM - 1)];
        Span<ushort> v = stackalloc ushort[1 << (ParamM - 1)];

        ComputeFftBetas(betas);
        ComputeSubsetSums(betasSums, betas, ParamM - 1);
        Radix(f0, f1, f, paramFft, paramFft);

        for (int i = 0; i < ParamM - 1; i++)
        {
            deltas[i] = (ushort)(Square(betas[i]) ^ betas[i]);
        }

        FftRec(u, f0, (fCoeffs + 1) / 2, ParamM - 1, paramFft - 1, deltas, paramFft);
        FftRec(v, f1, fCoeffs / 2, ParamM - 1, paramFft - 1, deltas, paramFft);

        int k = 1 << (ParamM - 1);
        v.Slice(0, k).CopyTo(w.Slice(k, k));
        w[0] = u[0];
        w[k] ^= u[0];

        for (int i = 1; i < k; i++)
        {
            w[i] = (ushort)(u[i] ^ Mul(betasSums[i], v[i]));
            w[k + i] ^= w[i];
        }
    }

    public static void FftRetrieveErrorPoly(Span<byte> error, ReadOnlySpan<ushort> w)
    {
        Span<ushort> gammas = stackalloc ushort[ParamM - 1];
        Span<ushort> gammasSums = stackalloc ushort[1 << (ParamM - 1)];

        ComputeFftBetas(gammas);
        ComputeSubsetSums(gammasSums, gammas, ParamM - 1);

        int k = 1 << (ParamM - 1);
        error[0] ^= (byte)(1 ^ ((ushort)(-w[0]) >> 15));
        error[0] ^= (byte)(1 ^ ((ushort)(-w[k]) >> 15));

        for (int i = 1; i < k; i++)
        {
            int index = GfMulOrder - GfLog[gammasSums[i]];
            error[index] ^= (byte)(1 ^ ((ushort)(-w[i]) >> 15));

            index = GfMulOrder - GfLog[gammasSums[i] ^ 1];
            error[index] ^= (byte)(1 ^ ((ushort)(-w[k + i]) >> 15));
        }
    }
}
