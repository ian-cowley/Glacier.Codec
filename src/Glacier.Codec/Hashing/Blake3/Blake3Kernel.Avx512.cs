namespace Glacier.Codec.Hashing.Blake3;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

/// <summary>
/// Genuine 16-way parallel chunk compression kernel for BLAKE3 across 512-bit AVX-512 vector registers.
/// Compresses 16 independent full 1024-byte chunks (16384 bytes total) concurrently across 16 Vector512 registers.
/// Delivers ultra-high-throughput multi-chunk execution using hardware vprold/vprord rotations.
/// </summary>
internal static unsafe class Blake3KernelAvx512
{
    public static bool IsSupported => Avx512F.IsSupported && Avx512BW.IsSupported && BitConverter.IsLittleEndian;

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
    private static void Transpose16x16(Span<Vector512<uint>> m)
    {
        Transpose4x4In128(m[0],  m[1],  m[2],  m[3],  out Vector512<uint> t0,  out Vector512<uint> t1,  out Vector512<uint> t2,  out Vector512<uint> t3);
        Transpose4x4In128(m[4],  m[5],  m[6],  m[7],  out Vector512<uint> t4,  out Vector512<uint> t5,  out Vector512<uint> t6,  out Vector512<uint> t7);
        Transpose4x4In128(m[8],  m[9],  m[10], m[11], out Vector512<uint> t8,  out Vector512<uint> t9,  out Vector512<uint> t10, out Vector512<uint> t11);
        Transpose4x4In128(m[12], m[13], m[14], m[15], out Vector512<uint> t12, out Vector512<uint> t13, out Vector512<uint> t14, out Vector512<uint> t15);

        TransposeCross128(t0, t4, t8,  t12, out m[0], out m[4], out m[8],  out m[12]);
        TransposeCross128(t1, t5, t9,  t13, out m[1], out m[5], out m[9],  out m[13]);
        TransposeCross128(t2, t6, t10, t14, out m[2], out m[6], out m[10], out m[14]);
        TransposeCross128(t3, t7, t11, t15, out m[3], out m[7], out m[11], out m[15]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void TransposeCross128(
        Vector512<uint> a, Vector512<uint> b, Vector512<uint> c, Vector512<uint> d,
        out Vector512<uint> o0, out Vector512<uint> o1, out Vector512<uint> o2, out Vector512<uint> o3)
    {
        Vector512<uint> p0 = Avx512F.Shuffle4x128(a, b, 0x44);
        Vector512<uint> p1 = Avx512F.Shuffle4x128(c, d, 0x44);
        Vector512<uint> p2 = Avx512F.Shuffle4x128(a, b, 0xEE);
        Vector512<uint> p3 = Avx512F.Shuffle4x128(c, d, 0xEE);

        o0 = Avx512F.Shuffle4x128(p0, p1, 0x88);
        o1 = Avx512F.Shuffle4x128(p0, p1, 0xDD);
        o2 = Avx512F.Shuffle4x128(p2, p3, 0x88);
        o3 = Avx512F.Shuffle4x128(p2, p3, 0xDD);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Store16Cvs(Span<Vector512<uint>> cv, byte* outCvs)
    {
        Transpose4x4In128(cv[0], cv[1], cv[2], cv[3], out Vector512<uint> t0, out Vector512<uint> t1, out Vector512<uint> t2, out Vector512<uint> t3);
        Transpose4x4In128(cv[4], cv[5], cv[6], cv[7], out Vector512<uint> t4, out Vector512<uint> t5, out Vector512<uint> t6, out Vector512<uint> t7);

        Store4ChunksCvs(t0, t4, outCvs + 0 * 32);
        Store4ChunksCvs(t1, t5, outCvs + 1 * 32);
        Store4ChunksCvs(t2, t6, outCvs + 2 * 32);
        Store4ChunksCvs(t3, t7, outCvs + 3 * 32);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Store4ChunksCvs(Vector512<uint> lo, Vector512<uint> hi, byte* outCvsBase)
    {
        Vector256.Create(Avx512F.ExtractVector128(lo, 0), Avx512F.ExtractVector128(hi, 0)).Store((uint*)(outCvsBase + 0 * 32));
        Vector256.Create(Avx512F.ExtractVector128(lo, 1), Avx512F.ExtractVector128(hi, 1)).Store((uint*)(outCvsBase + 4 * 32));
        Vector256.Create(Avx512F.ExtractVector128(lo, 2), Avx512F.ExtractVector128(hi, 2)).Store((uint*)(outCvsBase + 8 * 32));
        Vector256.Create(Avx512F.ExtractVector128(lo, 3), Avx512F.ExtractVector128(hi, 3)).Store((uint*)(outCvsBase + 12 * 32));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void G_Avx512(
        ref Vector512<uint> a, ref Vector512<uint> b,
        ref Vector512<uint> c, ref Vector512<uint> d,
        Vector512<uint> x, Vector512<uint> y)
    {
        a = a + b + x;
        d = Avx512F.RotateRight(d ^ a, 16);
        c = c + d;
        b = Avx512F.RotateRight(b ^ c, 12);
        a = a + b + y;
        d = Avx512F.RotateRight(d ^ a, 8);
        c = c + d;
        b = Avx512F.RotateRight(b ^ c, 7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ExecuteRounds_Avx512(Span<Vector512<uint>> v, ReadOnlySpan<Vector512<uint>> m)
    {
        // Round 0
        G_Avx512(ref v[0], ref v[4], ref v[8],  ref v[12], m[0],  m[1]);
        G_Avx512(ref v[1], ref v[5], ref v[9],  ref v[13], m[2],  m[3]);
        G_Avx512(ref v[2], ref v[6], ref v[10], ref v[14], m[4],  m[5]);
        G_Avx512(ref v[3], ref v[7], ref v[11], ref v[15], m[6],  m[7]);
        G_Avx512(ref v[0], ref v[5], ref v[10], ref v[15], m[8],  m[9]);
        G_Avx512(ref v[1], ref v[6], ref v[11], ref v[12], m[10], m[11]);
        G_Avx512(ref v[2], ref v[7], ref v[8],  ref v[13], m[12], m[13]);
        G_Avx512(ref v[3], ref v[4], ref v[9],  ref v[14], m[14], m[15]);

        // Round 1
        G_Avx512(ref v[0], ref v[4], ref v[8],  ref v[12], m[2],  m[6]);
        G_Avx512(ref v[1], ref v[5], ref v[9],  ref v[13], m[3],  m[10]);
        G_Avx512(ref v[2], ref v[6], ref v[10], ref v[14], m[7],  m[0]);
        G_Avx512(ref v[3], ref v[7], ref v[11], ref v[15], m[4],  m[13]);
        G_Avx512(ref v[0], ref v[5], ref v[10], ref v[15], m[1],  m[11]);
        G_Avx512(ref v[1], ref v[6], ref v[11], ref v[12], m[12], m[5]);
        G_Avx512(ref v[2], ref v[7], ref v[8],  ref v[13], m[9],  m[14]);
        G_Avx512(ref v[3], ref v[4], ref v[9],  ref v[14], m[15], m[8]);

        // Round 2
        G_Avx512(ref v[0], ref v[4], ref v[8],  ref v[12], m[3],  m[4]);
        G_Avx512(ref v[1], ref v[5], ref v[9],  ref v[13], m[10], m[12]);
        G_Avx512(ref v[2], ref v[6], ref v[10], ref v[14], m[13], m[2]);
        G_Avx512(ref v[3], ref v[7], ref v[11], ref v[15], m[7],  m[14]);
        G_Avx512(ref v[0], ref v[5], ref v[10], ref v[15], m[6],  m[5]);
        G_Avx512(ref v[1], ref v[6], ref v[11], ref v[12], m[9],  m[0]);
        G_Avx512(ref v[2], ref v[7], ref v[8],  ref v[13], m[11], m[15]);
        G_Avx512(ref v[3], ref v[4], ref v[9],  ref v[14], m[8],  m[1]);

        // Round 3
        G_Avx512(ref v[0], ref v[4], ref v[8],  ref v[12], m[10], m[7]);
        G_Avx512(ref v[1], ref v[5], ref v[9],  ref v[13], m[12], m[9]);
        G_Avx512(ref v[2], ref v[6], ref v[10], ref v[14], m[14], m[3]);
        G_Avx512(ref v[3], ref v[7], ref v[11], ref v[15], m[13], m[15]);
        G_Avx512(ref v[0], ref v[5], ref v[10], ref v[15], m[4],  m[0]);
        G_Avx512(ref v[1], ref v[6], ref v[11], ref v[12], m[11], m[2]);
        G_Avx512(ref v[2], ref v[7], ref v[8],  ref v[13], m[5],  m[8]);
        G_Avx512(ref v[3], ref v[4], ref v[9],  ref v[14], m[1],  m[6]);

        // Round 4
        G_Avx512(ref v[0], ref v[4], ref v[8],  ref v[12], m[12], m[13]);
        G_Avx512(ref v[1], ref v[5], ref v[9],  ref v[13], m[9],  m[11]);
        G_Avx512(ref v[2], ref v[6], ref v[10], ref v[14], m[15], m[10]);
        G_Avx512(ref v[3], ref v[7], ref v[11], ref v[15], m[14], m[8]);
        G_Avx512(ref v[0], ref v[5], ref v[10], ref v[15], m[7],  m[2]);
        G_Avx512(ref v[1], ref v[6], ref v[11], ref v[12], m[5],  m[3]);
        G_Avx512(ref v[2], ref v[7], ref v[8],  ref v[13], m[0],  m[1]);
        G_Avx512(ref v[3], ref v[4], ref v[9],  ref v[14], m[6],  m[4]);

        // Round 5
        G_Avx512(ref v[0], ref v[4], ref v[8],  ref v[12], m[9],  m[14]);
        G_Avx512(ref v[1], ref v[5], ref v[9],  ref v[13], m[11], m[5]);
        G_Avx512(ref v[2], ref v[6], ref v[10], ref v[14], m[8],  m[12]);
        G_Avx512(ref v[3], ref v[7], ref v[11], ref v[15], m[15], m[1]);
        G_Avx512(ref v[0], ref v[5], ref v[10], ref v[15], m[13], m[3]);
        G_Avx512(ref v[1], ref v[6], ref v[11], ref v[12], m[0],  m[10]);
        G_Avx512(ref v[2], ref v[7], ref v[8],  ref v[13], m[2],  m[6]);
        G_Avx512(ref v[3], ref v[4], ref v[9],  ref v[14], m[4],  m[7]);

        // Round 6
        G_Avx512(ref v[0], ref v[4], ref v[8],  ref v[12], m[11], m[15]);
        G_Avx512(ref v[1], ref v[5], ref v[9],  ref v[13], m[5],  m[0]);
        G_Avx512(ref v[2], ref v[6], ref v[10], ref v[14], m[1],  m[9]);
        G_Avx512(ref v[3], ref v[7], ref v[11], ref v[15], m[8],  m[6]);
        G_Avx512(ref v[0], ref v[5], ref v[10], ref v[15], m[14], m[10]);
        G_Avx512(ref v[1], ref v[6], ref v[11], ref v[12], m[2],  m[12]);
        G_Avx512(ref v[2], ref v[7], ref v[8],  ref v[13], m[3],  m[4]);
        G_Avx512(ref v[3], ref v[4], ref v[9],  ref v[14], m[7],  m[13]);
    }

    /// <summary>
    /// Compresses 16 independent full 1024-byte chunks in lockstep across 16 AVX-512 lanes.
    /// Writes 16 32-byte chaining values (512 bytes total) into <paramref name="outCvs"/>.
    /// </summary>
    /// <param name="chunksBase">Pointer to base address of 16 contiguous 1024-byte chunks (16384 bytes).</param>
    /// <param name="startChunkIndex">Base 64-bit chunk counter for the first chunk.</param>
    /// <param name="key">Pointer to 8 32-bit chaining value words.</param>
    /// <param name="flags">Operational state flags.</param>
    /// <param name="outCvs">Destination pointer for 16 32-byte chaining values.</param>
    public static void Hash16Chunks(
        byte* chunksBase, ulong startChunkIndex, uint* key, uint flags, byte* outCvs)
    {
        Span<Vector512<uint>> cv = stackalloc Vector512<uint>[8];
        for (int i = 0; i < 8; i++)
        {
            cv[i] = Vector512.Create(key[i]);
        }

        Vector512<uint> counterLow = Vector512.Create(
            (uint)(startChunkIndex + 0),
            (uint)(startChunkIndex + 1),
            (uint)(startChunkIndex + 2),
            (uint)(startChunkIndex + 3),
            (uint)(startChunkIndex + 4),
            (uint)(startChunkIndex + 5),
            (uint)(startChunkIndex + 6),
            (uint)(startChunkIndex + 7),
            (uint)(startChunkIndex + 8),
            (uint)(startChunkIndex + 9),
            (uint)(startChunkIndex + 10),
            (uint)(startChunkIndex + 11),
            (uint)(startChunkIndex + 12),
            (uint)(startChunkIndex + 13),
            (uint)(startChunkIndex + 14),
            (uint)(startChunkIndex + 15));

        Vector512<uint> counterHigh = Vector512.Create(
            (uint)((startChunkIndex + 0) >> 32),
            (uint)((startChunkIndex + 1) >> 32),
            (uint)((startChunkIndex + 2) >> 32),
            (uint)((startChunkIndex + 3) >> 32),
            (uint)((startChunkIndex + 4) >> 32),
            (uint)((startChunkIndex + 5) >> 32),
            (uint)((startChunkIndex + 6) >> 32),
            (uint)((startChunkIndex + 7) >> 32),
            (uint)((startChunkIndex + 8) >> 32),
            (uint)((startChunkIndex + 9) >> 32),
            (uint)((startChunkIndex + 10) >> 32),
            (uint)((startChunkIndex + 11) >> 32),
            (uint)((startChunkIndex + 12) >> 32),
            (uint)((startChunkIndex + 13) >> 32),
            (uint)((startChunkIndex + 14) >> 32),
            (uint)((startChunkIndex + 15) >> 32));

        Vector512<uint> iv0 = Vector512.Create(0x6A09E667u);
        Vector512<uint> iv1 = Vector512.Create(0xBB67AE85u);
        Vector512<uint> iv2 = Vector512.Create(0x3C6EF372u);
        Vector512<uint> iv3 = Vector512.Create(0xA54FF53Au);
        Vector512<uint> blockLen64 = Vector512.Create(64u);

        Span<Vector512<uint>> v = stackalloc Vector512<uint>[16];
        Span<Vector512<uint>> m = stackalloc Vector512<uint>[16];

        for (int b = 0; b < 16; b++)
        {
            uint blockFlags = flags;
            if (b == 0) blockFlags |= (uint)Blake3Flags.ChunkStart;
            if (b == 15) blockFlags |= (uint)Blake3Flags.ChunkEnd;

            v[0] = cv[0];
            v[1] = cv[1];
            v[2] = cv[2];
            v[3] = cv[3];
            v[4] = cv[4];
            v[5] = cv[5];
            v[6] = cv[6];
            v[7] = cv[7];
            v[8] = iv0;
            v[9] = iv1;
            v[10] = iv2;
            v[11] = iv3;
            v[12] = counterLow;
            v[13] = counterHigh;
            v[14] = blockLen64;
            v[15] = Vector512.Create(blockFlags);

            for (int c = 0; c < 16; c++)
            {
                m[c] = Vector512.Load((uint*)(chunksBase + (c * Blake3Constants.ChunkSize) + (b * Blake3Constants.BlockSize)));
            }
            Transpose16x16(m);

            ExecuteRounds_Avx512(v, m);

            for (int i = 0; i < 8; i++)
            {
                cv[i] = v[i] ^ v[i + 8];
            }
        }

        // Store 16 32-byte chaining values
        Store16Cvs(cv, outCvs);
    }

    /// <summary>
    /// Compresses 16 independent 64-byte parent blocks concurrently across 16 AVX-512 lanes.
    /// Writes 16 32-byte chaining values (512 bytes) into <paramref name="outCvs"/>.
    /// </summary>
    public static void Compress16Parents(byte* parentBlocksBase, uint* key, uint flags, byte* outCvs)
    {
        Span<Vector512<uint>> v = stackalloc Vector512<uint>[16];
        Span<Vector512<uint>> m = stackalloc Vector512<uint>[16];

        for (int i = 0; i < 8; i++)
            v[i] = Vector512.Create(key[i]);

        v[8]  = Vector512.Create(0x6A09E667u);
        v[9]  = Vector512.Create(0xBB67AE85u);
        v[10] = Vector512.Create(0x3C6EF372u);
        v[11] = Vector512.Create(0xA54FF53Au);
        v[12] = Vector512<uint>.Zero; // counter low = 0
        v[13] = Vector512<uint>.Zero; // counter high = 0
        v[14] = Vector512.Create(64u); // blockLen = 64
        v[15] = Vector512.Create(flags);

        // Load message words across 16 parent blocks and transpose 16x16 in-register
        for (int c = 0; c < 16; c++)
        {
            m[c] = Vector512.Load((uint*)(parentBlocksBase + (c * 64)));
        }
        Transpose16x16(m);

        ExecuteRounds_Avx512(v, m);

        Span<Vector512<uint>> cv = stackalloc Vector512<uint>[8];
        for (int i = 0; i < 8; i++)
            cv[i] = v[i] ^ v[i + 8];

        // Store 16 32-byte parent chaining values
        Store16Cvs(cv, outCvs);
    }
}
