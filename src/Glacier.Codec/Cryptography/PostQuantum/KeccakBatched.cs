namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;
using Glacier.Codec.Hardware;

/// <summary>
/// 4-way AVX2 (<see cref="Vector256{T}"/>) and 8-way AVX-512 (<see cref="Vector512{T}"/>) SIMD-batched
/// Keccak-f[1600] sponge kernels for ML-KEM, ML-DSA, and SLH-DSA.
/// </summary>
internal static unsafe class KeccakBatched
{
    private static readonly ulong[] s_rc =
    [
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
        0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
        0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL
    ];

    public static bool IsAvx512Supported
        => BitConverter.IsLittleEndian && CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512F && CpuCapabilities.HasVector512;

    public static bool IsAvx2Supported
        => BitConverter.IsLittleEndian && CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && CpuCapabilities.HasVector256;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<ulong> RotL4x(Vector256<ulong> v, int shift)
        => Vector256.ShiftLeft(v, shift) | Vector256.ShiftRightLogical(v, 64 - shift);

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void Permute4x(Vector256<ulong>* a)
    {
        for (int round = 0; round < 24; round++)
        {
            Vector256<ulong> c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
            Vector256<ulong> c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
            Vector256<ulong> c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
            Vector256<ulong> c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
            Vector256<ulong> c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];

            Vector256<ulong> d0 = c4 ^ RotL4x(c1, 1);
            Vector256<ulong> d1 = c0 ^ RotL4x(c2, 1);
            Vector256<ulong> d2 = c1 ^ RotL4x(c3, 1);
            Vector256<ulong> d3 = c2 ^ RotL4x(c4, 1);
            Vector256<ulong> d4 = c3 ^ RotL4x(c0, 1);

            Vector256<ulong> a0 = a[0] ^ d0, a1 = a[1] ^ d1, a2 = a[2] ^ d2, a3 = a[3] ^ d3, a4 = a[4] ^ d4;
            Vector256<ulong> a5 = a[5] ^ d0, a6 = a[6] ^ d1, a7 = a[7] ^ d2, a8 = a[8] ^ d3, a9 = a[9] ^ d4;
            Vector256<ulong> a10 = a[10] ^ d0, a11 = a[11] ^ d1, a12 = a[12] ^ d2, a13 = a[13] ^ d3, a14 = a[14] ^ d4;
            Vector256<ulong> a15 = a[15] ^ d0, a16 = a[16] ^ d1, a17 = a[17] ^ d2, a18 = a[18] ^ d3, a19 = a[19] ^ d4;
            Vector256<ulong> a20 = a[20] ^ d0, a21 = a[21] ^ d1, a22 = a[22] ^ d2, a23 = a[23] ^ d3, a24 = a[24] ^ d4;

            Vector256<ulong> b0 = a0;
            Vector256<ulong> b1 = RotL4x(a6, 44);
            Vector256<ulong> b2 = RotL4x(a12, 43);
            Vector256<ulong> b3 = RotL4x(a18, 21);
            Vector256<ulong> b4 = RotL4x(a24, 14);

            Vector256<ulong> b5 = RotL4x(a3, 28);
            Vector256<ulong> b6 = RotL4x(a9, 20);
            Vector256<ulong> b7 = RotL4x(a10, 3);
            Vector256<ulong> b8 = RotL4x(a16, 45);
            Vector256<ulong> b9 = RotL4x(a22, 61);

            Vector256<ulong> b10 = RotL4x(a1, 1);
            Vector256<ulong> b11 = RotL4x(a7, 6);
            Vector256<ulong> b12 = RotL4x(a13, 25);
            Vector256<ulong> b13 = RotL4x(a19, 8);
            Vector256<ulong> b14 = RotL4x(a20, 18);

            Vector256<ulong> b15 = RotL4x(a4, 27);
            Vector256<ulong> b16 = RotL4x(a5, 36);
            Vector256<ulong> b17 = RotL4x(a11, 10);
            Vector256<ulong> b18 = RotL4x(a17, 15);
            Vector256<ulong> b19 = RotL4x(a23, 56);

            Vector256<ulong> b20 = RotL4x(a2, 62);
            Vector256<ulong> b21 = RotL4x(a8, 55);
            Vector256<ulong> b22 = RotL4x(a14, 39);
            Vector256<ulong> b23 = RotL4x(a15, 41);
            Vector256<ulong> b24 = RotL4x(a21, 2);

            a[0] = b0 ^ (~b1 & b2) ^ Vector256.Create(s_rc[round]);
            a[1] = b1 ^ (~b2 & b3);
            a[2] = b2 ^ (~b3 & b4);
            a[3] = b3 ^ (~b4 & b0);
            a[4] = b4 ^ (~b0 & b1);

            a[5] = b5 ^ (~b6 & b7);
            a[6] = b6 ^ (~b7 & b8);
            a[7] = b7 ^ (~b8 & b9);
            a[8] = b8 ^ (~b9 & b5);
            a[9] = b9 ^ (~b5 & b6);

            a[10] = b10 ^ (~b11 & b12);
            a[11] = b11 ^ (~b12 & b13);
            a[12] = b12 ^ (~b13 & b14);
            a[13] = b13 ^ (~b14 & b10);
            a[14] = b14 ^ (~b10 & b11);

            a[15] = b15 ^ (~b16 & b17);
            a[16] = b16 ^ (~b17 & b18);
            a[17] = b17 ^ (~b18 & b19);
            a[18] = b18 ^ (~b19 & b15);
            a[19] = b19 ^ (~b15 & b16);

            a[20] = b20 ^ (~b21 & b22);
            a[21] = b21 ^ (~b22 & b23);
            a[22] = b22 ^ (~b23 & b24);
            a[23] = b23 ^ (~b24 & b20);
            a[24] = b24 ^ (~b20 & b21);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void Permute8x(Vector512<ulong>* a)
    {
        for (int round = 0; round < 24; round++)
        {
            Vector512<ulong> c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
            Vector512<ulong> c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
            Vector512<ulong> c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
            Vector512<ulong> c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
            Vector512<ulong> c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];

            Vector512<ulong> d0 = c4 ^ Avx512F.RotateLeft(c1, 1);
            Vector512<ulong> d1 = c0 ^ Avx512F.RotateLeft(c2, 1);
            Vector512<ulong> d2 = c1 ^ Avx512F.RotateLeft(c3, 1);
            Vector512<ulong> d3 = c2 ^ Avx512F.RotateLeft(c4, 1);
            Vector512<ulong> d4 = c3 ^ Avx512F.RotateLeft(c0, 1);

            Vector512<ulong> a0 = a[0] ^ d0, a1 = a[1] ^ d1, a2 = a[2] ^ d2, a3 = a[3] ^ d3, a4 = a[4] ^ d4;
            Vector512<ulong> a5 = a[5] ^ d0, a6 = a[6] ^ d1, a7 = a[7] ^ d2, a8 = a[8] ^ d3, a9 = a[9] ^ d4;
            Vector512<ulong> a10 = a[10] ^ d0, a11 = a[11] ^ d1, a12 = a[12] ^ d2, a13 = a[13] ^ d3, a14 = a[14] ^ d4;
            Vector512<ulong> a15 = a[15] ^ d0, a16 = a[16] ^ d1, a17 = a[17] ^ d2, a18 = a[18] ^ d3, a19 = a[19] ^ d4;
            Vector512<ulong> a20 = a[20] ^ d0, a21 = a[21] ^ d1, a22 = a[22] ^ d2, a23 = a[23] ^ d3, a24 = a[24] ^ d4;

            Vector512<ulong> b0 = a0;
            Vector512<ulong> b1 = Avx512F.RotateLeft(a6, 44);
            Vector512<ulong> b2 = Avx512F.RotateLeft(a12, 43);
            Vector512<ulong> b3 = Avx512F.RotateLeft(a18, 21);
            Vector512<ulong> b4 = Avx512F.RotateLeft(a24, 14);

            Vector512<ulong> b5 = Avx512F.RotateLeft(a3, 28);
            Vector512<ulong> b6 = Avx512F.RotateLeft(a9, 20);
            Vector512<ulong> b7 = Avx512F.RotateLeft(a10, 3);
            Vector512<ulong> b8 = Avx512F.RotateLeft(a16, 45);
            Vector512<ulong> b9 = Avx512F.RotateLeft(a22, 61);

            Vector512<ulong> b10 = Avx512F.RotateLeft(a1, 1);
            Vector512<ulong> b11 = Avx512F.RotateLeft(a7, 6);
            Vector512<ulong> b12 = Avx512F.RotateLeft(a13, 25);
            Vector512<ulong> b13 = Avx512F.RotateLeft(a19, 8);
            Vector512<ulong> b14 = Avx512F.RotateLeft(a20, 18);

            Vector512<ulong> b15 = Avx512F.RotateLeft(a4, 27);
            Vector512<ulong> b16 = Avx512F.RotateLeft(a5, 36);
            Vector512<ulong> b17 = Avx512F.RotateLeft(a11, 10);
            Vector512<ulong> b18 = Avx512F.RotateLeft(a17, 15);
            Vector512<ulong> b19 = Avx512F.RotateLeft(a23, 56);

            Vector512<ulong> b20 = Avx512F.RotateLeft(a2, 62);
            Vector512<ulong> b21 = Avx512F.RotateLeft(a8, 55);
            Vector512<ulong> b22 = Avx512F.RotateLeft(a14, 39);
            Vector512<ulong> b23 = Avx512F.RotateLeft(a15, 41);
            Vector512<ulong> b24 = Avx512F.RotateLeft(a21, 2);

            a[0] = b0 ^ (~b1 & b2) ^ Vector512.Create(s_rc[round]);
            a[1] = b1 ^ (~b2 & b3);
            a[2] = b2 ^ (~b3 & b4);
            a[3] = b3 ^ (~b4 & b0);
            a[4] = b4 ^ (~b0 & b1);

            a[5] = b5 ^ (~b6 & b7);
            a[6] = b6 ^ (~b7 & b8);
            a[7] = b7 ^ (~b8 & b9);
            a[8] = b8 ^ (~b9 & b5);
            a[9] = b9 ^ (~b5 & b6);

            a[10] = b10 ^ (~b11 & b12);
            a[11] = b11 ^ (~b12 & b13);
            a[12] = b12 ^ (~b13 & b14);
            a[13] = b13 ^ (~b14 & b10);
            a[14] = b14 ^ (~b10 & b11);

            a[15] = b15 ^ (~b16 & b17);
            a[16] = b16 ^ (~b17 & b18);
            a[17] = b17 ^ (~b18 & b19);
            a[18] = b18 ^ (~b19 & b15);
            a[19] = b19 ^ (~b15 & b16);

            a[20] = b20 ^ (~b21 & b22);
            a[21] = b21 ^ (~b22 & b23);
            a[22] = b22 ^ (~b23 & b24);
            a[23] = b23 ^ (~b24 & b20);
            a[24] = b24 ^ (~b20 & b21);
        }
    }

    /// <summary>
    /// Batched ML-KEM SampleNTT: samples <paramref name="count"/> polynomials into <paramref name="aHat"/> (stride 256).
    /// </summary>
    public static void SampleNTTBatch(
        ReadOnlySpan<byte> rho,
        ReadOnlySpan<byte> jCoords,
        ReadOnlySpan<byte> iCoords,
        short* aHat,
        int count)
    {
        if (IsAvx512Supported && count >= 8)
        {
            int idx = 0;
            while (idx + 8 <= count)
            {
                SampleNTT8x(rho, jCoords.Slice(idx, 8), iCoords.Slice(idx, 8), aHat + idx * 256);
                idx += 8;
            }
            if (IsAvx2Supported && idx + 4 <= count)
            {
                SampleNTT4x(rho, jCoords.Slice(idx, 4), iCoords.Slice(idx, 4), aHat + idx * 256);
                idx += 4;
            }
            for (; idx < count; idx++)
            {
                KeccakSponge.SampleNTT(rho, jCoords[idx], iCoords[idx], new Span<short>(aHat + idx * 256, 256));
            }
            return;
        }

        if (IsAvx2Supported && count >= 4)
        {
            int idx = 0;
            while (idx + 4 <= count)
            {
                SampleNTT4x(rho, jCoords.Slice(idx, 4), iCoords.Slice(idx, 4), aHat + idx * 256);
                idx += 4;
            }
            for (; idx < count; idx++)
            {
                KeccakSponge.SampleNTT(rho, jCoords[idx], iCoords[idx], new Span<short>(aHat + idx * 256, 256));
            }
            return;
        }

        for (int idx = 0; idx < count; idx++)
        {
            KeccakSponge.SampleNTT(rho, jCoords[idx], iCoords[idx], new Span<short>(aHat + idx * 256, 256));
        }
    }

    private static void SampleNTT8x(ReadOnlySpan<byte> rho, ReadOnlySpan<byte> jCoords, ReadOnlySpan<byte> iCoords, short* aHatBase)
    {
        Vector512<ulong>* state = stackalloc Vector512<ulong>[25];
        ulong* buf = stackalloc ulong[8 * 21];
        int* counts = stackalloc int[8];
        Span<ulong> blockU64 = stackalloc ulong[21];
        Span<byte> block = MemoryMarshal.AsBytes(blockU64);

        try
        {
            for (int w = 0; w < 25; w++) state[w] = Vector512<ulong>.Zero;
            fixed (byte* pRho = rho)
            {
                state[0] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pRho));
                state[1] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pRho + 8));
                state[2] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pRho + 16));
                state[3] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pRho + 24));
            }

            state[4] = Vector512.Create(
                (ulong)jCoords[0] | ((ulong)iCoords[0] << 8) | 0x1F0000UL,
                (ulong)jCoords[1] | ((ulong)iCoords[1] << 8) | 0x1F0000UL,
                (ulong)jCoords[2] | ((ulong)iCoords[2] << 8) | 0x1F0000UL,
                (ulong)jCoords[3] | ((ulong)iCoords[3] << 8) | 0x1F0000UL,
                (ulong)jCoords[4] | ((ulong)iCoords[4] << 8) | 0x1F0000UL,
                (ulong)jCoords[5] | ((ulong)iCoords[5] << 8) | 0x1F0000UL,
                (ulong)jCoords[6] | ((ulong)iCoords[6] << 8) | 0x1F0000UL,
                (ulong)jCoords[7] | ((ulong)iCoords[7] << 8) | 0x1F0000UL);
            state[20] = Vector512.Create(0x80000000_00000000UL);

            for (int l = 0; l < 8; l++) counts[l] = 0;

            while (true)
            {
                Permute8x(state);
                for (int w = 0; w < 21; w++)
                {
                    state[w].Store(buf + w * 8);
                }

                bool allDone = true;
                for (int l = 0; l < 8; l++)
                {
                    int cnt = counts[l];
                    if (cnt >= 256) continue;

                    short* dst = aHatBase + l * 256;
                    for (int w = 0; w < 21; w++) blockU64[w] = buf[w * 8 + l];

                    for (int p = 0; p + 3 <= 168 && cnt < 256; p += 3)
                    {
                        uint d1 = (uint)(block[p] | ((block[p + 1] & 0x0F) << 8));
                        uint d2 = (uint)((block[p + 1] >> 4) | (block[p + 2] << 4));
                        if (d1 < 3329) dst[cnt++] = (short)d1;
                        if (d2 < 3329 && cnt < 256) dst[cnt++] = (short)d2;
                    }
                    counts[l] = cnt;
                    if (cnt < 256) allDone = false;
                }

                if (allDone) break;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 64));
            CryptographicOperations.ZeroMemory(new Span<byte>(buf, 8 * 21 * 8));
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static void SampleNTT4x(ReadOnlySpan<byte> rho, ReadOnlySpan<byte> jCoords, ReadOnlySpan<byte> iCoords, short* aHatBase)
    {
        Vector256<ulong>* state = stackalloc Vector256<ulong>[25];
        ulong* buf = stackalloc ulong[4 * 21];
        int* counts = stackalloc int[4];
        Span<ulong> blockU64 = stackalloc ulong[21];
        Span<byte> block = MemoryMarshal.AsBytes(blockU64);

        try
        {
            for (int w = 0; w < 25; w++) state[w] = Vector256<ulong>.Zero;
            fixed (byte* pRho = rho)
            {
                state[0] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pRho));
                state[1] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pRho + 8));
                state[2] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pRho + 16));
                state[3] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pRho + 24));
            }

            state[4] = Vector256.Create(
                (ulong)jCoords[0] | ((ulong)iCoords[0] << 8) | 0x1F0000UL,
                (ulong)jCoords[1] | ((ulong)iCoords[1] << 8) | 0x1F0000UL,
                (ulong)jCoords[2] | ((ulong)iCoords[2] << 8) | 0x1F0000UL,
                (ulong)jCoords[3] | ((ulong)iCoords[3] << 8) | 0x1F0000UL);
            state[20] = Vector256.Create(0x80000000_00000000UL);

            for (int l = 0; l < 4; l++) counts[l] = 0;

            while (true)
            {
                Permute4x(state);
                for (int w = 0; w < 21; w++)
                {
                    state[w].Store(buf + w * 4);
                }

                bool allDone = true;
                for (int l = 0; l < 4; l++)
                {
                    int cnt = counts[l];
                    if (cnt >= 256) continue;

                    short* dst = aHatBase + l * 256;
                    for (int w = 0; w < 21; w++) blockU64[w] = buf[w * 4 + l];

                    for (int p = 0; p + 3 <= 168 && cnt < 256; p += 3)
                    {
                        uint d1 = (uint)(block[p] | ((block[p + 1] & 0x0F) << 8));
                        uint d2 = (uint)((block[p + 1] >> 4) | (block[p + 2] << 4));
                        if (d1 < 3329) dst[cnt++] = (short)d1;
                        if (d2 < 3329 && cnt < 256) dst[cnt++] = (short)d2;
                    }
                    counts[l] = cnt;
                    if (cnt < 256) allDone = false;
                }

                if (allDone) break;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 32));
            CryptographicOperations.ZeroMemory(new Span<byte>(buf, 4 * 21 * 8));
            CryptographicOperations.ZeroMemory(block);
        }
    }

    /// <summary>
    /// Batched ML-KEM PRF_2(sigma, startN..startN+count-1): squeezes 128 bytes per lane into <paramref name="out128Flat"/>.
    /// </summary>
    public static void Prf2Batch(ReadOnlySpan<byte> sigma, byte startN, int count, Span<byte> out128Flat)
    {
        int idx = 0;
        if (IsAvx512Supported && count >= 8)
        {
            while (idx + 8 <= count)
            {
                Prf2_8x(sigma, (byte)(startN + idx), out128Flat.Slice(idx * 128, 8 * 128));
                idx += 8;
            }
        }
        if (IsAvx2Supported && idx + 4 <= count)
        {
            while (idx + 4 <= count)
            {
                Prf2_4x(sigma, (byte)(startN + idx), out128Flat.Slice(idx * 128, 4 * 128));
                idx += 4;
            }
        }
        for (; idx < count; idx++)
        {
            KeccakSponge.Prf2(sigma, (byte)(startN + idx), out128Flat.Slice(idx * 128, 128));
        }
    }

    private static void Prf2_8x(ReadOnlySpan<byte> sigma, byte startN, Span<byte> out128x8)
    {
        Vector512<ulong>* state = stackalloc Vector512<ulong>[25];
        ulong* buf = stackalloc ulong[8 * 16];
        try
        {
            for (int w = 0; w < 25; w++) state[w] = Vector512<ulong>.Zero;
            fixed (byte* pSig = sigma)
            {
                state[0] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSig));
                state[1] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSig + 8));
                state[2] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSig + 16));
                state[3] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSig + 24));
            }
            state[4] = Vector512.Create(
                (ulong)(byte)(startN + 0) | 0x1F00UL,
                (ulong)(byte)(startN + 1) | 0x1F00UL,
                (ulong)(byte)(startN + 2) | 0x1F00UL,
                (ulong)(byte)(startN + 3) | 0x1F00UL,
                (ulong)(byte)(startN + 4) | 0x1F00UL,
                (ulong)(byte)(startN + 5) | 0x1F00UL,
                (ulong)(byte)(startN + 6) | 0x1F00UL,
                (ulong)(byte)(startN + 7) | 0x1F00UL);
            state[16] = Vector512.Create(0x80000000_00000000UL);

            Permute8x(state);
            for (int w = 0; w < 16; w++) state[w].Store(buf + w * 8);

            fixed (byte* dstBase = out128x8)
            {
                for (int l = 0; l < 8; l++)
                {
                    ulong* dst = (ulong*)(dstBase + l * 128);
                    for (int w = 0; w < 16; w++) dst[w] = buf[w * 8 + l];
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 64));
            CryptographicOperations.ZeroMemory(new Span<byte>(buf, 8 * 16 * 8));
        }
    }

    private static void Prf2_4x(ReadOnlySpan<byte> sigma, byte startN, Span<byte> out128x4)
    {
        Vector256<ulong>* state = stackalloc Vector256<ulong>[25];
        ulong* buf = stackalloc ulong[4 * 16];
        try
        {
            for (int w = 0; w < 25; w++) state[w] = Vector256<ulong>.Zero;
            fixed (byte* pSig = sigma)
            {
                state[0] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSig));
                state[1] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSig + 8));
                state[2] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSig + 16));
                state[3] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSig + 24));
            }
            state[4] = Vector256.Create(
                (ulong)(byte)(startN + 0) | 0x1F00UL,
                (ulong)(byte)(startN + 1) | 0x1F00UL,
                (ulong)(byte)(startN + 2) | 0x1F00UL,
                (ulong)(byte)(startN + 3) | 0x1F00UL);
            state[16] = Vector256.Create(0x80000000_00000000UL);

            Permute4x(state);
            for (int w = 0; w < 16; w++) state[w].Store(buf + w * 4);

            fixed (byte* dstBase = out128x4)
            {
                for (int l = 0; l < 4; l++)
                {
                    ulong* dst = (ulong*)(dstBase + l * 128);
                    for (int w = 0; w < 16; w++) dst[w] = buf[w * 4 + l];
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 32));
            CryptographicOperations.ZeroMemory(new Span<byte>(buf, 4 * 16 * 8));
        }
    }

    /// <summary>
    /// Batched ML-DSA ExpandA: rejection-samples <paramref name="count"/> polynomials from SHAKE-128(rho || j || i).
    /// </summary>
    public static void ExpandABatchMlDsa(
        ReadOnlySpan<byte> rho32,
        ReadOnlySpan<byte> jCoords,
        ReadOnlySpan<byte> iCoords,
        Span<int> aHat,
        int count)
    {
        fixed (int* aPtr = aHat)
        {
            int idx = 0;
            if (IsAvx512Supported && count >= 8)
            {
                while (idx + 8 <= count)
                {
                    ExpandAMlDsa8x(rho32, jCoords.Slice(idx, 8), iCoords.Slice(idx, 8), aPtr + idx * 256);
                    idx += 8;
                }
            }
            if (IsAvx2Supported && idx + 4 <= count)
            {
                while (idx + 4 <= count)
                {
                    ExpandAMlDsa4x(rho32, jCoords.Slice(idx, 4), iCoords.Slice(idx, 4), aPtr + idx * 256);
                    idx += 4;
                }
            }
            if (idx < count)
            {
                Span<byte> seed = stackalloc byte[34];
                Span<byte> block = stackalloc byte[168];
                rho32.CopyTo(seed.Slice(0, 32));
                for (; idx < count; idx++)
                {
                    seed[32] = jCoords[idx];
                    seed[33] = iCoords[idx];
                    using var sponge = new KeccakSponge(rateInBytes: 168);
                    sponge.Absorb(seed);
                    sponge.Pad(0x1F);
                    int c = 0;
                    int* dst = aPtr + idx * 256;
                    while (c < 256)
                    {
                        sponge.Squeeze(block);
                        for (int p = 0; p + 3 <= 168 && c < 256; p += 3)
                        {
                            int val = block[p] | (block[p + 1] << 8) | ((block[p + 2] & 0x7F) << 16);
                            if (val < MlDsaEngine.Q) dst[c++] = val;
                        }
                    }
                }
            }
        }
    }

    private static void ExpandAMlDsa8x(ReadOnlySpan<byte> rho32, ReadOnlySpan<byte> jCoords, ReadOnlySpan<byte> iCoords, int* aHatBase)
    {
        Vector512<ulong>* state = stackalloc Vector512<ulong>[25];
        ulong* buf = stackalloc ulong[8 * 21];
        int* counts = stackalloc int[8];

        for (int w = 0; w < 25; w++) state[w] = Vector512<ulong>.Zero;
        fixed (byte* pRho = rho32)
        {
            state[0] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pRho));
            state[1] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pRho + 8));
            state[2] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pRho + 16));
            state[3] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pRho + 24));
        }

        state[4] = Vector512.Create(
            (ulong)jCoords[0] | ((ulong)iCoords[0] << 8) | 0x1F0000UL,
            (ulong)jCoords[1] | ((ulong)iCoords[1] << 8) | 0x1F0000UL,
            (ulong)jCoords[2] | ((ulong)iCoords[2] << 8) | 0x1F0000UL,
            (ulong)jCoords[3] | ((ulong)iCoords[3] << 8) | 0x1F0000UL,
            (ulong)jCoords[4] | ((ulong)iCoords[4] << 8) | 0x1F0000UL,
            (ulong)jCoords[5] | ((ulong)iCoords[5] << 8) | 0x1F0000UL,
            (ulong)jCoords[6] | ((ulong)iCoords[6] << 8) | 0x1F0000UL,
            (ulong)jCoords[7] | ((ulong)iCoords[7] << 8) | 0x1F0000UL);
        state[20] = Vector512.Create(0x80000000_00000000UL);

        for (int l = 0; l < 8; l++) counts[l] = 0;
        Span<ulong> blockU64 = stackalloc ulong[21];
        Span<byte> block = MemoryMarshal.AsBytes(blockU64);

        while (true)
        {
            Permute8x(state);
            for (int w = 0; w < 21; w++) state[w].Store(buf + w * 8);

            bool allDone = true;
            for (int l = 0; l < 8; l++)
            {
                int cnt = counts[l];
                if (cnt >= 256) continue;

                int* dst = aHatBase + l * 256;
                for (int w = 0; w < 21; w++) blockU64[w] = buf[w * 8 + l];

                for (int p = 0; p + 3 <= 168 && cnt < 256; p += 3)
                {
                    int val = block[p] | (block[p + 1] << 8) | ((block[p + 2] & 0x7F) << 16);
                    if (val < MlDsaEngine.Q) dst[cnt++] = val;
                }
                counts[l] = cnt;
                if (cnt < 256) allDone = false;
            }

            if (allDone) break;
        }
    }

    private static void ExpandAMlDsa4x(ReadOnlySpan<byte> rho32, ReadOnlySpan<byte> jCoords, ReadOnlySpan<byte> iCoords, int* aHatBase)
    {
        Vector256<ulong>* state = stackalloc Vector256<ulong>[25];
        ulong* buf = stackalloc ulong[4 * 21];
        int* counts = stackalloc int[4];

        for (int w = 0; w < 25; w++) state[w] = Vector256<ulong>.Zero;
        fixed (byte* pRho = rho32)
        {
            state[0] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pRho));
            state[1] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pRho + 8));
            state[2] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pRho + 16));
            state[3] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pRho + 24));
        }

        state[4] = Vector256.Create(
            (ulong)jCoords[0] | ((ulong)iCoords[0] << 8) | 0x1F0000UL,
            (ulong)jCoords[1] | ((ulong)iCoords[1] << 8) | 0x1F0000UL,
            (ulong)jCoords[2] | ((ulong)iCoords[2] << 8) | 0x1F0000UL,
            (ulong)jCoords[3] | ((ulong)iCoords[3] << 8) | 0x1F0000UL);
        state[20] = Vector256.Create(0x80000000_00000000UL);

        for (int l = 0; l < 4; l++) counts[l] = 0;
        Span<ulong> blockU64 = stackalloc ulong[21];
        Span<byte> block = MemoryMarshal.AsBytes(blockU64);

        while (true)
        {
            Permute4x(state);
            for (int w = 0; w < 21; w++) state[w].Store(buf + w * 4);

            bool allDone = true;
            for (int l = 0; l < 4; l++)
            {
                int cnt = counts[l];
                if (cnt >= 256) continue;

                int* dst = aHatBase + l * 256;
                for (int w = 0; w < 21; w++) blockU64[w] = buf[w * 4 + l];

                for (int p = 0; p + 3 <= 168 && cnt < 256; p += 3)
                {
                    int val = block[p] | (block[p + 1] << 8) | ((block[p + 2] & 0x7F) << 16);
                    if (val < MlDsaEngine.Q) dst[cnt++] = val;
                }
                counts[l] = cnt;
                if (cnt < 256) allDone = false;
            }

            if (allDone) break;
        }
    }

    /// <summary>
    /// Batched SHAKE-256(seed64 || uint16(startIdx + lane)) squeezing <paramref name="outputBytesPerLane"/> bytes per lane.
    /// Used by ML-DSA ExpandMask (640 B/lane).
    /// </summary>
    public static void Shake256Seed66Batch(ReadOnlySpan<byte> seed64, int startIdx, int count, int outputBytesPerLane, Span<byte> outputFlat)
    {
        int idx = 0;
        if (IsAvx512Supported && count >= 8)
        {
            while (idx + 8 <= count)
            {
                Shake256Seed66_8x(seed64, startIdx + idx, outputBytesPerLane, outputFlat.Slice(idx * outputBytesPerLane, 8 * outputBytesPerLane));
                idx += 8;
            }
        }
        if (IsAvx2Supported && idx + 4 <= count)
        {
            while (idx + 4 <= count)
            {
                Shake256Seed66_4x(seed64, startIdx + idx, outputBytesPerLane, outputFlat.Slice(idx * outputBytesPerLane, 4 * outputBytesPerLane));
                idx += 4;
            }
        }
        Span<byte> seed = stackalloc byte[66];
        seed64.CopyTo(seed.Slice(0, 64));
        try
        {
            for (; idx < count; idx++)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(seed.Slice(64, 2), (ushort)(startIdx + idx));
                KeccakSponge.Shake256(seed, outputFlat.Slice(idx * outputBytesPerLane, outputBytesPerLane));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    private static void Shake256Seed66_8x(ReadOnlySpan<byte> seed64, int startIdx, int outBytes, Span<byte> outFlat)
    {
        Vector512<ulong>* state = stackalloc Vector512<ulong>[25];
        ulong* buf = stackalloc ulong[8 * 17];
        try
        {
            for (int w = 0; w < 25; w++) state[w] = Vector512<ulong>.Zero;
            fixed (byte* pSeed = seed64)
            {
                for (int w = 0; w < 8; w++) state[w] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSeed + (w << 3)));
            }
            state[8] = Vector512.Create(
                (ulong)(ushort)(startIdx + 0) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 1) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 2) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 3) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 4) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 5) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 6) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 7) | 0x1F0000UL);
            state[16] = Vector512.Create(0x80000000_00000000UL);

            int written = 0;
            fixed (byte* dstBase = outFlat)
            {
                while (written < outBytes)
                {
                    Permute8x(state);
                    for (int w = 0; w < 17; w++) state[w].Store(buf + w * 8);

                    int take = Math.Min(136, outBytes - written);
                    int fullWords = take >> 3;
                    for (int l = 0; l < 8; l++)
                    {
                        byte* dst = dstBase + l * outBytes + written;
                        for (int w = 0; w < fullWords; w++)
                        {
                            Unsafe.WriteUnaligned(dst + (w << 3), buf[w * 8 + l]);
                        }
                        if ((take & 7) != 0)
                        {
                            ulong lastWord = buf[fullWords * 8 + l];
                            for (int b = 0; b < (take & 7); b++)
                            {
                                dst[(fullWords << 3) + b] = (byte)(lastWord >> (b << 3));
                            }
                        }
                    }
                    written += take;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 64));
            CryptographicOperations.ZeroMemory(new Span<byte>(buf, 8 * 17 * 8));
        }
    }

    private static void Shake256Seed66_4x(ReadOnlySpan<byte> seed64, int startIdx, int outBytes, Span<byte> outFlat)
    {
        Vector256<ulong>* state = stackalloc Vector256<ulong>[25];
        ulong* buf = stackalloc ulong[4 * 17];
        try
        {
            for (int w = 0; w < 25; w++) state[w] = Vector256<ulong>.Zero;
            fixed (byte* pSeed = seed64)
            {
                for (int w = 0; w < 8; w++) state[w] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSeed + (w << 3)));
            }
            state[8] = Vector256.Create(
                (ulong)(ushort)(startIdx + 0) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 1) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 2) | 0x1F0000UL,
                (ulong)(ushort)(startIdx + 3) | 0x1F0000UL);
            state[16] = Vector256.Create(0x80000000_00000000UL);

            int written = 0;
            fixed (byte* dstBase = outFlat)
            {
                while (written < outBytes)
                {
                    Permute4x(state);
                    for (int w = 0; w < 17; w++) state[w].Store(buf + w * 4);

                    int take = Math.Min(136, outBytes - written);
                    int fullWords = take >> 3;
                    for (int l = 0; l < 4; l++)
                    {
                        byte* dst = dstBase + l * outBytes + written;
                        for (int w = 0; w < fullWords; w++)
                        {
                            Unsafe.WriteUnaligned(dst + (w << 3), buf[w * 4 + l]);
                        }
                        if ((take & 7) != 0)
                        {
                            ulong lastWord = buf[fullWords * 4 + l];
                            for (int b = 0; b < (take & 7); b++)
                            {
                                dst[(fullWords << 3) + b] = (byte)(lastWord >> (b << 3));
                            }
                        }
                    }
                    written += take;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 32));
            CryptographicOperations.ZeroMemory(new Span<byte>(buf, 4 * 17 * 8));
        }
    }

    /// <summary>
    /// Batched SLH-DSA WOTS+ chain generation: executes PRF(pkSeed, skSeed, adrs[i]) followed by
    /// <paramref name="steps"/> applications of F(pkSeed, adrs[i], chain[i]) across 8/4 chains in parallel.
    /// </summary>
    public static void SlhWotsPrfAndChainBatch(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> skAdrsTemplate32,
        ReadOnlySpan<byte> chainAdrsTemplate32,
        int n,
        int len,
        int steps,
        Span<byte> destFlat)
    {
        int idx = 0;
        if (IsAvx512Supported && len >= 8)
        {
            while (idx + 8 <= len)
            {
                SlhWotsBatch8x(pkSeed, skSeed, skAdrsTemplate32, chainAdrsTemplate32, n, idx, steps, destFlat.Slice(idx * n, 8 * n));
                idx += 8;
            }
        }
        if (IsAvx2Supported && idx + 4 <= len)
        {
            while (idx + 4 <= len)
            {
                SlhWotsBatch4x(pkSeed, skSeed, skAdrsTemplate32, chainAdrsTemplate32, n, idx, steps, destFlat.Slice(idx * n, 4 * n));
                idx += 4;
            }
        }
        if (idx < len)
        {
            SlhWotsScalarTail(pkSeed, skSeed, skAdrsTemplate32, chainAdrsTemplate32, n, idx, len, steps, destFlat);
        }
    }

    private static void SlhWotsBatch8x(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> skAdrs32,
        ReadOnlySpan<byte> chainAdrs32,
        int n,
        int startChain,
        int steps,
        Span<byte> dest8x)
    {
        int nWords = n >> 3; // 2 or 4
        Vector512<ulong>* state = stackalloc Vector512<ulong>[25];
        try
        {
            fixed (byte* pPk = pkSeed, pSk = skSeed, pSkAdrs = skAdrs32, pChAdrs = chainAdrs32)
            {
                Vector512<ulong> pk0 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPk));
                Vector512<ulong> pk1 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPk + 8));
                Vector512<ulong> pk2 = nWords == 4 ? Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPk + 16)) : default;
                Vector512<ulong> pk3 = nWords == 4 ? Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPk + 24)) : default;

                Vector512<ulong> a0 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSkAdrs));
                Vector512<ulong> a1 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSkAdrs + 8));
                Vector512<ulong> a2 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSkAdrs + 16));

                Vector512<ulong> adrs3Prf = Vector512.Create(
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 0)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 1)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 2)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 3)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 4)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 5)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 6)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 7)));

                // 1. Prf(pkSeed, skAdrs, skSeed)
                for (int w = 0; w < 25; w++) state[w] = Vector512<ulong>.Zero;
                state[0] = pk0; state[1] = pk1;
                if (nWords == 4) { state[2] = pk2; state[3] = pk3; }
                state[nWords + 0] = a0;
                state[nWords + 1] = a1;
                state[nWords + 2] = a2;
                state[nWords + 3] = adrs3Prf;
                for (int w = 0; w < nWords; w++)
                {
                    state[nWords + 4 + w] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSk + (w << 3)));
                }
                state[2 * nWords + 4] = Vector512.Create(0x1FUL);
                state[16] = Vector512.Create(0x80000000_00000000UL);
                Permute8x(state);

                Vector512<ulong> m0 = state[0];
                Vector512<ulong> m1 = state[1];
                Vector512<ulong> m2 = nWords == 4 ? state[2] : default;
                Vector512<ulong> m3 = nWords == 4 ? state[3] : default;

                // 2. Chain steps of F(pkSeed, chainAdrs, m)
                Vector512<ulong> c0 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pChAdrs));
                Vector512<ulong> c1 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pChAdrs + 8));
                Vector512<ulong> c2 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pChAdrs + 16));

                for (int step = 0; step < steps; step++)
                {
                    ulong hashPart = (ulong)BinaryPrimitives.ReverseEndianness((uint)step) << 32;
                    Vector512<ulong> adrs3Chain = adrs3Prf | Vector512.Create(hashPart);

                    for (int w = 0; w < 25; w++) state[w] = Vector512<ulong>.Zero;
                    state[0] = pk0; state[1] = pk1;
                    if (nWords == 4) { state[2] = pk2; state[3] = pk3; }
                    state[nWords + 0] = c0;
                    state[nWords + 1] = c1;
                    state[nWords + 2] = c2;
                    state[nWords + 3] = adrs3Chain;
                    state[nWords + 4] = m0;
                    state[nWords + 5] = m1;
                    if (nWords == 4) { state[nWords + 6] = m2; state[nWords + 7] = m3; }
                    state[2 * nWords + 4] = Vector512.Create(0x1FUL);
                    state[16] = Vector512.Create(0x80000000_00000000UL);

                    Permute8x(state);
                    m0 = state[0];
                    m1 = state[1];
                    if (nWords == 4) { m2 = state[2]; m3 = state[3]; }
                }

                ulong* outBuf = stackalloc ulong[4 * 8];
                m0.Store(outBuf);
                m1.Store(outBuf + 8);
                if (nWords == 4) { m2.Store(outBuf + 16); m3.Store(outBuf + 24); }

                fixed (byte* dstBase = dest8x)
                {
                    for (int l = 0; l < 8; l++)
                    {
                        ulong* dst = (ulong*)(dstBase + l * n);
                        for (int w = 0; w < nWords; w++) dst[w] = outBuf[w * 8 + l];
                    }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 64));
        }
    }

    private static void SlhWotsBatch4x(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> skAdrs32,
        ReadOnlySpan<byte> chainAdrs32,
        int n,
        int startChain,
        int steps,
        Span<byte> dest4x)
    {
        int nWords = n >> 3;
        Vector256<ulong>* state = stackalloc Vector256<ulong>[25];
        try
        {
            fixed (byte* pPk = pkSeed, pSk = skSeed, pSkAdrs = skAdrs32, pChAdrs = chainAdrs32)
            {
                Vector256<ulong> pk0 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPk));
                Vector256<ulong> pk1 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPk + 8));
                Vector256<ulong> pk2 = nWords == 4 ? Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPk + 16)) : default;
                Vector256<ulong> pk3 = nWords == 4 ? Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPk + 24)) : default;

                Vector256<ulong> a0 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSkAdrs));
                Vector256<ulong> a1 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSkAdrs + 8));
                Vector256<ulong> a2 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSkAdrs + 16));

                Vector256<ulong> adrs3Prf = Vector256.Create(
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 0)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 1)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 2)),
                    (ulong)BinaryPrimitives.ReverseEndianness((uint)(startChain + 3)));

                for (int w = 0; w < 25; w++) state[w] = Vector256<ulong>.Zero;
                state[0] = pk0; state[1] = pk1;
                if (nWords == 4) { state[2] = pk2; state[3] = pk3; }
                state[nWords + 0] = a0;
                state[nWords + 1] = a1;
                state[nWords + 2] = a2;
                state[nWords + 3] = adrs3Prf;
                for (int w = 0; w < nWords; w++)
                {
                    state[nWords + 4 + w] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSk + (w << 3)));
                }
                state[2 * nWords + 4] = Vector256.Create(0x1FUL);
                state[16] = Vector256.Create(0x80000000_00000000UL);
                Permute4x(state);

                Vector256<ulong> m0 = state[0];
                Vector256<ulong> m1 = state[1];
                Vector256<ulong> m2 = nWords == 4 ? state[2] : default;
                Vector256<ulong> m3 = nWords == 4 ? state[3] : default;

                Vector256<ulong> c0 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pChAdrs));
                Vector256<ulong> c1 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pChAdrs + 8));
                Vector256<ulong> c2 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pChAdrs + 16));

                for (int step = 0; step < steps; step++)
                {
                    ulong hashPart = (ulong)BinaryPrimitives.ReverseEndianness((uint)step) << 32;
                    Vector256<ulong> adrs3Chain = adrs3Prf | Vector256.Create(hashPart);

                    for (int w = 0; w < 25; w++) state[w] = Vector256<ulong>.Zero;
                    state[0] = pk0; state[1] = pk1;
                    if (nWords == 4) { state[2] = pk2; state[3] = pk3; }
                    state[nWords + 0] = c0;
                    state[nWords + 1] = c1;
                    state[nWords + 2] = c2;
                    state[nWords + 3] = adrs3Chain;
                    state[nWords + 4] = m0;
                    state[nWords + 5] = m1;
                    if (nWords == 4) { state[nWords + 6] = m2; state[nWords + 7] = m3; }
                    state[2 * nWords + 4] = Vector256.Create(0x1FUL);
                    state[16] = Vector256.Create(0x80000000_00000000UL);

                    Permute4x(state);
                    m0 = state[0];
                    m1 = state[1];
                    if (nWords == 4) { m2 = state[2]; m3 = state[3]; }
                }

                ulong* outBuf = stackalloc ulong[4 * 4];
                m0.Store(outBuf);
                m1.Store(outBuf + 4);
                if (nWords == 4) { m2.Store(outBuf + 8); m3.Store(outBuf + 12); }

                fixed (byte* dstBase = dest4x)
                {
                    for (int l = 0; l < 4; l++)
                    {
                        ulong* dst = (ulong*)(dstBase + l * n);
                        for (int w = 0; w < nWords; w++) dst[w] = outBuf[w * 4 + l];
                    }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 32));
        }
    }

    private static void SlhWotsScalarTail(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> skAdrsTemplate32,
        ReadOnlySpan<byte> chainAdrsTemplate32,
        int n,
        int startIdx,
        int len,
        int steps,
        Span<byte> destFlat)
    {
        Span<byte> skAdrs = stackalloc byte[32];
        Span<byte> chainAdrs = stackalloc byte[32];
        Span<byte> sk = stackalloc byte[n];
        skAdrsTemplate32.CopyTo(skAdrs);
        chainAdrsTemplate32.CopyTo(chainAdrs);

        try
        {
            for (int i = startIdx; i < len; i++)
            {
                BinaryPrimitives.WriteUInt32BigEndian(skAdrs.Slice(24, 4), (uint)i);
                using (var sponge = new KeccakSponge(136))
                {
                    sponge.Absorb(pkSeed);
                    sponge.Absorb(skAdrs);
                    sponge.Absorb(skSeed);
                    sponge.Pad(0x1F);
                    sponge.Squeeze(sk);
                }

                Span<byte> dst = destFlat.Slice(i * n, n);
                sk.CopyTo(dst);
                BinaryPrimitives.WriteUInt32BigEndian(chainAdrs.Slice(24, 4), (uint)i);
                for (int s = 0; s < steps; s++)
                {
                    BinaryPrimitives.WriteUInt32BigEndian(chainAdrs.Slice(28, 4), (uint)s);
                    using var fSponge = new KeccakSponge(136);
                    fSponge.Absorb(pkSeed);
                    fSponge.Absorb(chainAdrs);
                    fSponge.Absorb(dst);
                    fSponge.Pad(0x1F);
                    fSponge.Squeeze(dst);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sk);
        }
    }

    /// <summary>
    /// Batched SLH-DSA FORS leaf generation: computes 8 or 4 consecutive FORS leaves
    /// (PRF -> F) in parallel using AVX-512 / AVX2.
    /// </summary>
    public static void SlhForsLeaves8x(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> prfAdrsTemplate32,
        ReadOnlySpan<byte> leafAdrsTemplate32,
        int n,
        uint absStartLeafIdx,
        Span<byte> leaves8x)
    {
        int nWords = n >> 3;
        Vector512<ulong>* state = stackalloc Vector512<ulong>[25];
        try
        {
            fixed (byte* pPk = pkSeed, pSk = skSeed, pPrfA = prfAdrsTemplate32, pLeafA = leafAdrsTemplate32)
            {
                Vector512<ulong> pk0 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPk));
                Vector512<ulong> pk1 = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPk + 8));
                Vector512<ulong> pk2 = nWords == 4 ? Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPk + 16)) : default;
                Vector512<ulong> pk3 = nWords == 4 ? Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPk + 24)) : default;

                Vector512<ulong> adrs3 = Vector512.Create(
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 0) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 1) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 2) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 3) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 4) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 5) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 6) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 7) << 32);

                // 1. PRF(pkSeed, prfAdrs, skSeed)
                for (int w = 0; w < 25; w++) state[w] = Vector512<ulong>.Zero;
                state[0] = pk0; state[1] = pk1;
                if (nWords == 4) { state[2] = pk2; state[3] = pk3; }
                state[nWords + 0] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPrfA));
                state[nWords + 1] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPrfA + 8));
                state[nWords + 2] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pPrfA + 16));
                state[nWords + 3] = adrs3;
                for (int w = 0; w < nWords; w++)
                {
                    state[nWords + 4 + w] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pSk + (w << 3)));
                }
                state[2 * nWords + 4] = Vector512.Create(0x1FUL);
                state[16] = Vector512.Create(0x80000000_00000000UL);
                Permute8x(state);

                Vector512<ulong> sk0 = state[0];
                Vector512<ulong> sk1 = state[1];
                Vector512<ulong> sk2 = nWords == 4 ? state[2] : default;
                Vector512<ulong> sk3 = nWords == 4 ? state[3] : default;

                // 2. F(pkSeed, nodeAdrs, sk)
                for (int w = 0; w < 25; w++) state[w] = Vector512<ulong>.Zero;
                state[0] = pk0; state[1] = pk1;
                if (nWords == 4) { state[2] = pk2; state[3] = pk3; }
                state[nWords + 0] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pLeafA));
                state[nWords + 1] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pLeafA + 8));
                state[nWords + 2] = Vector512.Create(Unsafe.ReadUnaligned<ulong>(pLeafA + 16));
                state[nWords + 3] = adrs3;
                state[nWords + 4] = sk0;
                state[nWords + 5] = sk1;
                if (nWords == 4) { state[nWords + 6] = sk2; state[nWords + 7] = sk3; }
                state[2 * nWords + 4] = Vector512.Create(0x1FUL);
                state[16] = Vector512.Create(0x80000000_00000000UL);
                Permute8x(state);

                ulong* outBuf = stackalloc ulong[4 * 8];
                state[0].Store(outBuf);
                state[1].Store(outBuf + 8);
                if (nWords == 4) { state[2].Store(outBuf + 16); state[3].Store(outBuf + 24); }

                fixed (byte* dstBase = leaves8x)
                {
                    for (int l = 0; l < 8; l++)
                    {
                        ulong* dst = (ulong*)(dstBase + l * n);
                        for (int w = 0; w < nWords; w++) dst[w] = outBuf[w * 8 + l];
                    }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 64));
        }
    }

    public static void SlhForsLeaves4x(
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> prfAdrsTemplate32,
        ReadOnlySpan<byte> leafAdrsTemplate32,
        int n,
        uint absStartLeafIdx,
        Span<byte> leaves4x)
    {
        int nWords = n >> 3;
        Vector256<ulong>* state = stackalloc Vector256<ulong>[25];
        try
        {
            fixed (byte* pPk = pkSeed, pSk = skSeed, pPrfA = prfAdrsTemplate32, pLeafA = leafAdrsTemplate32)
            {
                Vector256<ulong> pk0 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPk));
                Vector256<ulong> pk1 = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPk + 8));
                Vector256<ulong> pk2 = nWords == 4 ? Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPk + 16)) : default;
                Vector256<ulong> pk3 = nWords == 4 ? Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPk + 24)) : default;

                Vector256<ulong> adrs3 = Vector256.Create(
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 0) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 1) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 2) << 32,
                    (ulong)BinaryPrimitives.ReverseEndianness(absStartLeafIdx + 3) << 32);

                for (int w = 0; w < 25; w++) state[w] = Vector256<ulong>.Zero;
                state[0] = pk0; state[1] = pk1;
                if (nWords == 4) { state[2] = pk2; state[3] = pk3; }
                state[nWords + 0] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPrfA));
                state[nWords + 1] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPrfA + 8));
                state[nWords + 2] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pPrfA + 16));
                state[nWords + 3] = adrs3;
                for (int w = 0; w < nWords; w++)
                {
                    state[nWords + 4 + w] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pSk + (w << 3)));
                }
                state[2 * nWords + 4] = Vector256.Create(0x1FUL);
                state[16] = Vector256.Create(0x80000000_00000000UL);
                Permute4x(state);

                Vector256<ulong> sk0 = state[0];
                Vector256<ulong> sk1 = state[1];
                Vector256<ulong> sk2 = nWords == 4 ? state[2] : default;
                Vector256<ulong> sk3 = nWords == 4 ? state[3] : default;

                for (int w = 0; w < 25; w++) state[w] = Vector256<ulong>.Zero;
                state[0] = pk0; state[1] = pk1;
                if (nWords == 4) { state[2] = pk2; state[3] = pk3; }
                state[nWords + 0] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pLeafA));
                state[nWords + 1] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pLeafA + 8));
                state[nWords + 2] = Vector256.Create(Unsafe.ReadUnaligned<ulong>(pLeafA + 16));
                state[nWords + 3] = adrs3;
                state[nWords + 4] = sk0;
                state[nWords + 5] = sk1;
                if (nWords == 4) { state[nWords + 6] = sk2; state[nWords + 7] = sk3; }
                state[2 * nWords + 4] = Vector256.Create(0x1FUL);
                state[16] = Vector256.Create(0x80000000_00000000UL);
                Permute4x(state);

                ulong* outBuf = stackalloc ulong[4 * 4];
                state[0].Store(outBuf);
                state[1].Store(outBuf + 4);
                if (nWords == 4) { state[2].Store(outBuf + 8); state[3].Store(outBuf + 12); }

                fixed (byte* dstBase = leaves4x)
                {
                    for (int l = 0; l < 4; l++)
                    {
                        ulong* dst = (ulong*)(dstBase + l * n);
                        for (int w = 0; w < nWords; w++) dst[w] = outBuf[w * 4 + l];
                    }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(state, 25 * 32));
        }
    }
}
