namespace Glacier.Codec.Cryptography.ChaCha20Poly1305;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

/// <summary>
/// AVX-512 16-way parallel ChaCha20 keystream and XOR kernel (1024 bytes per iteration).
/// </summary>
internal static unsafe class ChaCha20KernelAvx512
{
    private const uint C0 = 0x61707865;
    private const uint C1 = 0x3320646e;
    private const uint C2 = 0x79622d32;
    private const uint C3 = 0x6b206574;

    public static bool IsSupported => Avx512F.IsSupported && BitConverter.IsLittleEndian;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void QuarterRound(
        ref Vector512<uint> a,
        ref Vector512<uint> b,
        ref Vector512<uint> c,
        ref Vector512<uint> d)
    {
        a += b; d = Avx512F.RotateLeft(d ^ a, 16);
        c += d; b = Avx512F.RotateLeft(b ^ c, 12);
        a += b; d = Avx512F.RotateLeft(d ^ a, 8);
        c += d; b = Avx512F.RotateLeft(b ^ c, 7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Transpose4x4In128(
        Vector512<uint> a, Vector512<uint> b, Vector512<uint> c, Vector512<uint> d,
        out Vector512<uint> t0, out Vector512<uint> t1, out Vector512<uint> t2, out Vector512<uint> t3)
    {
        Vector512<uint> u0 = Avx512F.UnpackLow(a, b);
        Vector512<uint> u1 = Avx512F.UnpackHigh(a, b);
        Vector512<uint> u2 = Avx512F.UnpackLow(c, d);
        Vector512<uint> u3 = Avx512F.UnpackHigh(c, d);

        t0 = Avx512F.UnpackLow(u0.AsUInt64(), u2.AsUInt64()).AsUInt32();
        t1 = Avx512F.UnpackHigh(u0.AsUInt64(), u2.AsUInt64()).AsUInt32();
        t2 = Avx512F.UnpackLow(u1.AsUInt64(), u3.AsUInt64()).AsUInt32();
        t3 = Avx512F.UnpackHigh(u1.AsUInt64(), u3.AsUInt64()).AsUInt32();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorAndStore4Blocks(
        Vector512<uint> a, Vector512<uint> b, Vector512<uint> c, Vector512<uint> d,
        byte* pSrcBase, byte* pDstBase, int blockStrideBytes)
    {
        Vector512<uint> p0 = Avx512F.Shuffle4x128(a, b, 0x44);
        Vector512<uint> p1 = Avx512F.Shuffle4x128(c, d, 0x44);
        Vector512<uint> p2 = Avx512F.Shuffle4x128(a, b, 0xEE);
        Vector512<uint> p3 = Avx512F.Shuffle4x128(c, d, 0xEE);

        Vector512<uint> k0 = Avx512F.Shuffle4x128(p0, p1, 0x88);
        Vector512<uint> k1 = Avx512F.Shuffle4x128(p0, p1, 0xDD);
        Vector512<uint> k2 = Avx512F.Shuffle4x128(p2, p3, 0x88);
        Vector512<uint> k3 = Avx512F.Shuffle4x128(p2, p3, 0xDD);

        (Vector512.Load((uint*)(pSrcBase + 0 * blockStrideBytes))  ^ k0).Store((uint*)(pDstBase + 0 * blockStrideBytes));
        (Vector512.Load((uint*)(pSrcBase + 4 * blockStrideBytes))  ^ k1).Store((uint*)(pDstBase + 4 * blockStrideBytes));
        (Vector512.Load((uint*)(pSrcBase + 8 * blockStrideBytes))  ^ k2).Store((uint*)(pDstBase + 8 * blockStrideBytes));
        (Vector512.Load((uint*)(pSrcBase + 12 * blockStrideBytes)) ^ k3).Store((uint*)(pDstBase + 12 * blockStrideBytes));
    }

    /// <summary>
    /// Encrypts or decrypts 16 contiguous 64-byte ChaCha20 blocks (1024 bytes) in parallel using AVX-512.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void Crypt16Blocks(
        ReadOnlySpan<byte> key,
        uint counter,
        ReadOnlySpan<byte> nonce,
        byte* pSrc,
        byte* pDst)
    {
        Vector512<uint> orig0 = Vector512.Create(C0);
        Vector512<uint> orig1 = Vector512.Create(C1);
        Vector512<uint> orig2 = Vector512.Create(C2);
        Vector512<uint> orig3 = Vector512.Create(C3);

        Vector512<uint> orig4  = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(0, 4)));
        Vector512<uint> orig5  = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(4, 4)));
        Vector512<uint> orig6  = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(8, 4)));
        Vector512<uint> orig7  = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(12, 4)));
        Vector512<uint> orig8  = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(16, 4)));
        Vector512<uint> orig9  = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(20, 4)));
        Vector512<uint> orig10 = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(24, 4)));
        Vector512<uint> orig11 = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(28, 4)));

        Vector512<uint> orig12 = Vector512.Create(
            counter + 0, counter + 1, counter + 2, counter + 3,
            counter + 4, counter + 5, counter + 6, counter + 7,
            counter + 8, counter + 9, counter + 10, counter + 11,
            counter + 12, counter + 13, counter + 14, counter + 15);
        Vector512<uint> orig13 = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(0, 4)));
        Vector512<uint> orig14 = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(4, 4)));
        Vector512<uint> orig15 = Vector512.Create(BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(8, 4)));

        Vector512<uint> x0 = orig0, x1 = orig1, x2 = orig2, x3 = orig3;
        Vector512<uint> x4 = orig4, x5 = orig5, x6 = orig6, x7 = orig7;
        Vector512<uint> x8 = orig8, x9 = orig9, x10 = orig10, x11 = orig11;
        Vector512<uint> x12 = orig12, x13 = orig13, x14 = orig14, x15 = orig15;

        for (int r = 0; r < 10; r++)
        {
            QuarterRound(ref x0, ref x4, ref x8,  ref x12);
            QuarterRound(ref x1, ref x5, ref x9,  ref x13);
            QuarterRound(ref x2, ref x6, ref x10, ref x14);
            QuarterRound(ref x3, ref x7, ref x11, ref x15);

            QuarterRound(ref x0, ref x5, ref x10, ref x15);
            QuarterRound(ref x1, ref x6, ref x11, ref x12);
            QuarterRound(ref x2, ref x7, ref x8,  ref x13);
            QuarterRound(ref x3, ref x4, ref x9,  ref x14);
        }

        x0 += orig0;   x1 += orig1;   x2 += orig2;   x3 += orig3;
        x4 += orig4;   x5 += orig5;   x6 += orig6;   x7 += orig7;
        x8 += orig8;   x9 += orig9;   x10 += orig10; x11 += orig11;
        x12 += orig12; x13 += orig13; x14 += orig14; x15 += orig15;

        Transpose4x4In128(x0,  x1,  x2,  x3,  out Vector512<uint> t0,  out Vector512<uint> t1,  out Vector512<uint> t2,  out Vector512<uint> t3);
        Transpose4x4In128(x4,  x5,  x6,  x7,  out Vector512<uint> t4,  out Vector512<uint> t5,  out Vector512<uint> t6,  out Vector512<uint> t7);
        Transpose4x4In128(x8,  x9,  x10, x11, out Vector512<uint> t8,  out Vector512<uint> t9,  out Vector512<uint> t10, out Vector512<uint> t11);
        Transpose4x4In128(x12, x13, x14, x15, out Vector512<uint> t12, out Vector512<uint> t13, out Vector512<uint> t14, out Vector512<uint> t15);

        XorAndStore4Blocks(t0, t4, t8,  t12, pSrc + 0 * 64, pDst + 0 * 64, 64);
        XorAndStore4Blocks(t1, t5, t9,  t13, pSrc + 1 * 64, pDst + 1 * 64, 64);
        XorAndStore4Blocks(t2, t6, t10, t14, pSrc + 2 * 64, pDst + 2 * 64, 64);
        XorAndStore4Blocks(t3, t7, t11, t15, pSrc + 3 * 64, pDst + 3 * 64, 64);
    }
}
