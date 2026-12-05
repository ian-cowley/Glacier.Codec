namespace Glacier.Codec.Cryptography.ChaCha20Poly1305;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

/// <summary>
/// Vectorized SIMD ChaCha20 quarter-rounds and 8-way AVX2 block generation.
/// </summary>
internal static unsafe class ChaCha20KernelAvx2
{
    private const uint C0 = 0x61707865;
    private const uint C1 = 0x3320646e;
    private const uint C2 = 0x79622d32;
    private const uint C3 = 0x6b206574;

    public static bool IsSupported => Avx2.IsSupported && BitConverter.IsLittleEndian;

    private static readonly Vector128<uint> Permute1 = Vector128.Create(1u, 2u, 3u, 0u);
    private static readonly Vector128<uint> Permute2 = Vector128.Create(2u, 3u, 0u, 1u);
    private static readonly Vector128<uint> Permute3 = Vector128.Create(3u, 0u, 1u, 2u);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<uint> RotL(Vector128<uint> v, int shift) =>
        (v << shift) | (v >>> (32 - shift));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> RotL256(Vector256<uint> v, int shift) =>
        (v << shift) | (v >>> (32 - shift));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QuarterRound(
        ref Vector128<uint> a,
        ref Vector128<uint> b,
        ref Vector128<uint> c,
        ref Vector128<uint> d)
    {
        a += b; d = RotL(d ^ a, 16);
        c += d; b = RotL(b ^ c, 12);
        a += b; d = RotL(d ^ a, 8);
        c += d; b = RotL(b ^ c, 7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QuarterRound256(
        ref Vector256<uint> a,
        ref Vector256<uint> b,
        ref Vector256<uint> c,
        ref Vector256<uint> d)
    {
        a += b; d = RotL256(d ^ a, 16);
        c += d; b = RotL256(b ^ c, 12);
        a += b; d = RotL256(d ^ a, 8);
        c += d; b = RotL256(b ^ c, 7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Transpose8x8AndXorHalf(
        Vector256<uint> r0, Vector256<uint> r1, Vector256<uint> r2, Vector256<uint> r3,
        Vector256<uint> r4, Vector256<uint> r5, Vector256<uint> r6, Vector256<uint> r7,
        byte* pSrcBase, byte* pDstBase)
    {
        Vector256<uint> u0 = Avx2.UnpackLow(r0, r1);
        Vector256<uint> u1 = Avx2.UnpackHigh(r0, r1);
        Vector256<uint> u2 = Avx2.UnpackLow(r2, r3);
        Vector256<uint> u3 = Avx2.UnpackHigh(r2, r3);
        Vector256<uint> u4 = Avx2.UnpackLow(r4, r5);
        Vector256<uint> u5 = Avx2.UnpackHigh(r4, r5);
        Vector256<uint> u6 = Avx2.UnpackLow(r6, r7);
        Vector256<uint> u7 = Avx2.UnpackHigh(r6, r7);

        Vector256<uint> q0 = Avx2.UnpackLow(u0.AsUInt64(), u2.AsUInt64()).AsUInt32();
        Vector256<uint> q1 = Avx2.UnpackHigh(u0.AsUInt64(), u2.AsUInt64()).AsUInt32();
        Vector256<uint> q2 = Avx2.UnpackLow(u1.AsUInt64(), u3.AsUInt64()).AsUInt32();
        Vector256<uint> q3 = Avx2.UnpackHigh(u1.AsUInt64(), u3.AsUInt64()).AsUInt32();
        Vector256<uint> q4 = Avx2.UnpackLow(u4.AsUInt64(), u6.AsUInt64()).AsUInt32();
        Vector256<uint> q5 = Avx2.UnpackHigh(u4.AsUInt64(), u6.AsUInt64()).AsUInt32();
        Vector256<uint> q6 = Avx2.UnpackLow(u5.AsUInt64(), u7.AsUInt64()).AsUInt32();
        Vector256<uint> q7 = Avx2.UnpackHigh(u5.AsUInt64(), u7.AsUInt64()).AsUInt32();

        Vector256<uint> k0 = Avx2.Permute2x128(q0, q4, 0x20);
        Vector256<uint> k1 = Avx2.Permute2x128(q1, q5, 0x20);
        Vector256<uint> k2 = Avx2.Permute2x128(q2, q6, 0x20);
        Vector256<uint> k3 = Avx2.Permute2x128(q3, q7, 0x20);
        Vector256<uint> k4 = Avx2.Permute2x128(q0, q4, 0x31);
        Vector256<uint> k5 = Avx2.Permute2x128(q1, q5, 0x31);
        Vector256<uint> k6 = Avx2.Permute2x128(q2, q6, 0x31);
        Vector256<uint> k7 = Avx2.Permute2x128(q3, q7, 0x31);

        (Vector256.Load((uint*)(pSrcBase + 0 * 64)) ^ k0).Store((uint*)(pDstBase + 0 * 64));
        (Vector256.Load((uint*)(pSrcBase + 1 * 64)) ^ k1).Store((uint*)(pDstBase + 1 * 64));
        (Vector256.Load((uint*)(pSrcBase + 2 * 64)) ^ k2).Store((uint*)(pDstBase + 2 * 64));
        (Vector256.Load((uint*)(pSrcBase + 3 * 64)) ^ k3).Store((uint*)(pDstBase + 3 * 64));
        (Vector256.Load((uint*)(pSrcBase + 4 * 64)) ^ k4).Store((uint*)(pDstBase + 4 * 64));
        (Vector256.Load((uint*)(pSrcBase + 5 * 64)) ^ k5).Store((uint*)(pDstBase + 5 * 64));
        (Vector256.Load((uint*)(pSrcBase + 6 * 64)) ^ k6).Store((uint*)(pDstBase + 6 * 64));
        (Vector256.Load((uint*)(pSrcBase + 7 * 64)) ^ k7).Store((uint*)(pDstBase + 7 * 64));
    }

    /// <summary>
    /// Encrypts or decrypts 8 contiguous 64-byte ChaCha20 blocks (512 bytes) in parallel using AVX2.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void Crypt8Blocks(
        ReadOnlySpan<byte> key,
        uint counter,
        ReadOnlySpan<byte> nonce,
        byte* pSrc,
        byte* pDst)
    {
        Vector256<uint> orig0 = Vector256.Create(C0);
        Vector256<uint> orig1 = Vector256.Create(C1);
        Vector256<uint> orig2 = Vector256.Create(C2);
        Vector256<uint> orig3 = Vector256.Create(C3);

        Vector256<uint> orig4  = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(0, 4)));
        Vector256<uint> orig5  = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(4, 4)));
        Vector256<uint> orig6  = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(8, 4)));
        Vector256<uint> orig7  = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(12, 4)));
        Vector256<uint> orig8  = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(16, 4)));
        Vector256<uint> orig9  = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(20, 4)));
        Vector256<uint> orig10 = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(24, 4)));
        Vector256<uint> orig11 = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(28, 4)));

        Vector256<uint> orig12 = Vector256.Create(
            counter + 0, counter + 1, counter + 2, counter + 3,
            counter + 4, counter + 5, counter + 6, counter + 7);
        Vector256<uint> orig13 = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(0, 4)));
        Vector256<uint> orig14 = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(4, 4)));
        Vector256<uint> orig15 = Vector256.Create(BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(8, 4)));

        Vector256<uint> x0 = orig0, x1 = orig1, x2 = orig2, x3 = orig3;
        Vector256<uint> x4 = orig4, x5 = orig5, x6 = orig6, x7 = orig7;
        Vector256<uint> x8 = orig8, x9 = orig9, x10 = orig10, x11 = orig11;
        Vector256<uint> x12 = orig12, x13 = orig13, x14 = orig14, x15 = orig15;

        for (int r = 0; r < 10; r++)
        {
            QuarterRound256(ref x0, ref x4, ref x8,  ref x12);
            QuarterRound256(ref x1, ref x5, ref x9,  ref x13);
            QuarterRound256(ref x2, ref x6, ref x10, ref x14);
            QuarterRound256(ref x3, ref x7, ref x11, ref x15);

            QuarterRound256(ref x0, ref x5, ref x10, ref x15);
            QuarterRound256(ref x1, ref x6, ref x11, ref x12);
            QuarterRound256(ref x2, ref x7, ref x8,  ref x13);
            QuarterRound256(ref x3, ref x4, ref x9,  ref x14);
        }

        x0 += orig0;   x1 += orig1;   x2 += orig2;   x3 += orig3;
        x4 += orig4;   x5 += orig5;   x6 += orig6;   x7 += orig7;
        x8 += orig8;   x9 += orig9;   x10 += orig10; x11 += orig11;
        x12 += orig12; x13 += orig13; x14 += orig14; x15 += orig15;

        Transpose8x8AndXorHalf(x0, x1, x2, x3, x4, x5, x6, x7, pSrc, pDst);
        Transpose8x8AndXorHalf(x8, x9, x10, x11, x12, x13, x14, x15, pSrc + 32, pDst + 32);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void GenerateBlock128(
        ReadOnlySpan<byte> key,
        uint counter,
        ReadOnlySpan<byte> nonce,
        Span<byte> destination)
    {
        uint k0 = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(0, 4));
        uint k1 = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(4, 4));
        uint k2 = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(8, 4));
        uint k3 = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(12, 4));
        uint k4 = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(16, 4));
        uint k5 = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(20, 4));
        uint k6 = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(24, 4));
        uint k7 = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(28, 4));

        uint n0 = BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(0, 4));
        uint n1 = BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(4, 4));
        uint n2 = BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(8, 4));

        Vector128<uint> orig0 = Vector128.Create(C0, C1, C2, C3);
        Vector128<uint> orig1 = Vector128.Create(k0, k1, k2, k3);
        Vector128<uint> orig2 = Vector128.Create(k4, k5, k6, k7);
        Vector128<uint> orig3 = Vector128.Create(counter, n0, n1, n2);

        Vector128<uint> r0 = orig0;
        Vector128<uint> r1 = orig1;
        Vector128<uint> r2 = orig2;
        Vector128<uint> r3 = orig3;

        for (int r = 0; r < 10; r++)
        {
            // Column round
            QuarterRound(ref r0, ref r1, ref r2, ref r3);

            // Diagonal round: permute rows 1, 2, 3
            r1 = Vector128.Shuffle(r1, Permute1);
            r2 = Vector128.Shuffle(r2, Permute2);
            r3 = Vector128.Shuffle(r3, Permute3);

            QuarterRound(ref r0, ref r1, ref r2, ref r3);

            // Inverse permute rows 1, 2, 3
            r1 = Vector128.Shuffle(r1, Permute3);
            r2 = Vector128.Shuffle(r2, Permute2);
            r3 = Vector128.Shuffle(r3, Permute1);
        }

        (r0 + orig0).AsByte().CopyTo(destination.Slice(0, 16));
        (r1 + orig1).AsByte().CopyTo(destination.Slice(16, 16));
        (r2 + orig2).AsByte().CopyTo(destination.Slice(32, 16));
        (r3 + orig3).AsByte().CopyTo(destination.Slice(48, 16));
    }
}
