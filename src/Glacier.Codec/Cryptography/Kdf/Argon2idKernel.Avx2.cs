namespace Glacier.Codec.Cryptography.Kdf;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;

/// <summary>
/// AVX2 256-bit SIMD implementation of Argon2id block compression function G (RFC 9106).
/// Operates on 4 64-bit lanes simultaneously with zero heap allocations.
/// </summary>
internal static class Argon2idKernelAvx2
{
    private const byte Perm1230 = 0b00_11_10_01; // [1, 2, 3, 0]
    private const byte Perm2301 = 0b01_00_11_10; // [2, 3, 0, 1]
    private const byte Perm3012 = 0b10_01_00_11; // [3, 0, 1, 2]

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<ulong> RotR(Vector256<ulong> x, int shift)
    {
        return Vector256.ShiftRightLogical(x, shift) | Vector256.ShiftLeft(x, 64 - shift);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<ulong> RotR32(Vector256<ulong> x)
    {
        return Avx2.Shuffle(x.AsUInt32(), 0b10_11_00_01).AsUInt64();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GB_Avx2(
        ref Vector256<ulong> a,
        ref Vector256<ulong> b,
        ref Vector256<ulong> c,
        ref Vector256<ulong> d)
    {
        Vector256<ulong> prod = Avx2.Multiply(a.AsUInt32(), b.AsUInt32()).AsUInt64();
        a = a + b + prod + prod;
        d = RotR32(d ^ a);

        prod = Avx2.Multiply(c.AsUInt32(), d.AsUInt32()).AsUInt64();
        c = c + d + prod + prod;
        b = RotR(b ^ c, 24);

        prod = Avx2.Multiply(a.AsUInt32(), b.AsUInt32()).AsUInt64();
        a = a + b + prod + prod;
        d = RotR(d ^ a, 16);

        prod = Avx2.Multiply(c.AsUInt32(), d.AsUInt32()).AsUInt64();
        c = c + d + prod + prod;
        b = RotR(b ^ c, 63);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void P_Avx2(
        ref Vector256<ulong> va,
        ref Vector256<ulong> vb,
        ref Vector256<ulong> vc,
        ref Vector256<ulong> vd)
    {
        // 1. Column GB rounds
        GB_Avx2(ref va, ref vb, ref vc, ref vd);

        // 2. Diagonal permutations
        vb = Avx2.Permute4x64(vb, Perm1230);
        vc = Avx2.Permute4x64(vc, Perm2301);
        vd = Avx2.Permute4x64(vd, Perm3012);

        // 3. Diagonal GB rounds
        GB_Avx2(ref va, ref vb, ref vc, ref vd);

        // 4. Reverse diagonal permutations
        vb = Avx2.Permute4x64(vb, Perm3012);
        vc = Avx2.Permute4x64(vc, Perm2301);
        vd = Avx2.Permute4x64(vd, Perm1230);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static unsafe void MixCoreAvx2(Vector256<ulong>* rVec, Vector256<ulong>* xVec, Vector256<ulong>* yVec)
    {
        // 1. R = X ^ Y (32 vectors of 256 bits = 1024 bytes)
        for (int i = 0; i < 32; i++)
        {
            rVec[i] = xVec[i] ^ yVec[i];
        }

        // 2. Row-wise passes: 8 rows of 16 ulongs (4 Vector256<ulong> each)
        for (int row = 0; row < 8; row++)
        {
            int baseIdx = row * 4;
            P_Avx2(
                ref rVec[baseIdx + 0],
                ref rVec[baseIdx + 1],
                ref rVec[baseIdx + 2],
                ref rVec[baseIdx + 3]);
        }

        // 3. Column-wise passes: 4 column pairs processed two columns at a time in AVX2
        for (int c = 0; c < 4; c++)
        {
            Vector256<ulong> a0 = rVec[0 * 4 + c], a1 = rVec[1 * 4 + c];
            Vector256<ulong> a2 = rVec[2 * 4 + c], a3 = rVec[3 * 4 + c];
            Vector256<ulong> a4 = rVec[4 * 4 + c], a5 = rVec[5 * 4 + c];
            Vector256<ulong> a6 = rVec[6 * 4 + c], a7 = rVec[7 * 4 + c];

            Vector256<ulong> e01 = Avx2.Permute2x128(a0.AsByte(), a1.AsByte(), 0x20).AsUInt64();
            Vector256<ulong> e23 = Avx2.Permute2x128(a2.AsByte(), a3.AsByte(), 0x20).AsUInt64();
            Vector256<ulong> e45 = Avx2.Permute2x128(a4.AsByte(), a5.AsByte(), 0x20).AsUInt64();
            Vector256<ulong> e67 = Avx2.Permute2x128(a6.AsByte(), a7.AsByte(), 0x20).AsUInt64();

            Vector256<ulong> o01 = Avx2.Permute2x128(a0.AsByte(), a1.AsByte(), 0x31).AsUInt64();
            Vector256<ulong> o23 = Avx2.Permute2x128(a2.AsByte(), a3.AsByte(), 0x31).AsUInt64();
            Vector256<ulong> o45 = Avx2.Permute2x128(a4.AsByte(), a5.AsByte(), 0x31).AsUInt64();
            Vector256<ulong> o67 = Avx2.Permute2x128(a6.AsByte(), a7.AsByte(), 0x31).AsUInt64();

            P_Avx2(ref e01, ref e23, ref e45, ref e67);
            P_Avx2(ref o01, ref o23, ref o45, ref o67);

            rVec[0 * 4 + c] = Avx2.Permute2x128(e01.AsByte(), o01.AsByte(), 0x20).AsUInt64();
            rVec[1 * 4 + c] = Avx2.Permute2x128(e01.AsByte(), o01.AsByte(), 0x31).AsUInt64();
            rVec[2 * 4 + c] = Avx2.Permute2x128(e23.AsByte(), o23.AsByte(), 0x20).AsUInt64();
            rVec[3 * 4 + c] = Avx2.Permute2x128(e23.AsByte(), o23.AsByte(), 0x31).AsUInt64();
            rVec[4 * 4 + c] = Avx2.Permute2x128(e45.AsByte(), o45.AsByte(), 0x20).AsUInt64();
            rVec[5 * 4 + c] = Avx2.Permute2x128(e45.AsByte(), o45.AsByte(), 0x31).AsUInt64();
            rVec[6 * 4 + c] = Avx2.Permute2x128(e67.AsByte(), o67.AsByte(), 0x20).AsUInt64();
            rVec[7 * 4 + c] = Avx2.Permute2x128(e67.AsByte(), o67.AsByte(), 0x31).AsUInt64();
        }
    }

    /// <summary>
    /// AVX2 accelerated block compression: dest = G(x, y).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static unsafe void MixBlock(ulong* dest, ulong* x, ulong* y)
    {
        ulong* r = stackalloc ulong[128];
        Vector256<ulong>* rVec = (Vector256<ulong>*)r;
        Vector256<ulong>* xVec = (Vector256<ulong>*)x;
        Vector256<ulong>* yVec = (Vector256<ulong>*)y;

        MixCoreAvx2(rVec, xVec, yVec);

        // Output: dest = Z ^ R
        Vector256<ulong>* destVec = (Vector256<ulong>*)dest;
        for (int i = 0; i < 32; i++)
        {
            destVec[i] = rVec[i] ^ (xVec[i] ^ yVec[i]);
        }

        CryptographicOperations.ZeroMemory(new Span<byte>(r, 1024));
    }

    /// <summary>
    /// AVX2 accelerated block compression with accumulation: dest ^= G(x, y).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static unsafe void MixBlockXor(ulong* dest, ulong* x, ulong* y)
    {
        ulong* r = stackalloc ulong[128];
        Vector256<ulong>* rVec = (Vector256<ulong>*)r;
        Vector256<ulong>* xVec = (Vector256<ulong>*)x;
        Vector256<ulong>* yVec = (Vector256<ulong>*)y;

        MixCoreAvx2(rVec, xVec, yVec);

        Vector256<ulong>* destVec = (Vector256<ulong>*)dest;
        for (int i = 0; i < 32; i++)
        {
            destVec[i] ^= rVec[i] ^ (xVec[i] ^ yVec[i]);
        }

        CryptographicOperations.ZeroMemory(new Span<byte>(r, 1024));
    }
}
