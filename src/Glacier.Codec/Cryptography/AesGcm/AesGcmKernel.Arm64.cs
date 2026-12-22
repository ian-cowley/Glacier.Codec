namespace Glacier.Codec.Cryptography.AesGcm;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Security.Cryptography;
using Aes = System.Runtime.Intrinsics.Arm.Aes;

/// <summary>
/// ARM64 hardware-accelerated AES-256 block encryption (fully unrolled 8-way/4-way round-interleaved AESE+AESMC)
/// and GF(2^128) carryless multiplication GHASH using ARMv8 Cryptographic PMULL extensions with pure-NEON Montgomery reduction.
/// </summary>
internal static unsafe class AesGcmKernelArm64
{
    private static readonly Vector128<byte> ByteReverseMask128 = Vector128.Create(
        (byte)15, (byte)14, (byte)13, (byte)12, (byte)11, (byte)10, (byte)9, (byte)8,
        (byte)7,  (byte)6,  (byte)5,  (byte)4,  (byte)3,  (byte)2,  (byte)1, (byte)0);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Vector128<byte> EncryptBlock(Vector128<byte>* rk, Vector128<byte> state)
    {
        state = Aes.MixColumns(Aes.Encrypt(state, rk[0]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[1]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[2]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[3]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[4]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[5]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[6]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[7]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[8]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[9]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[10]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[11]));
        state = Aes.MixColumns(Aes.Encrypt(state, rk[12]));
        state = Aes.Encrypt(state, rk[13]);
        return AdvSimd.Xor(state, rk[14]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Round4(
        Vector128<byte> k,
        ref Vector128<byte> b0,
        ref Vector128<byte> b1,
        ref Vector128<byte> b2,
        ref Vector128<byte> b3)
    {
        b0 = Aes.MixColumns(Aes.Encrypt(b0, k));
        b1 = Aes.MixColumns(Aes.Encrypt(b1, k));
        b2 = Aes.MixColumns(Aes.Encrypt(b2, k));
        b3 = Aes.MixColumns(Aes.Encrypt(b3, k));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Encrypt4Blocks(
        Vector128<byte>* rk,
        ref Vector128<byte> b0,
        ref Vector128<byte> b1,
        ref Vector128<byte> b2,
        ref Vector128<byte> b3)
    {
        Round4(rk[0], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[1], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[2], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[3], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[4], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[5], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[6], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[7], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[8], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[9], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[10], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[11], ref b0, ref b1, ref b2, ref b3);
        Round4(rk[12], ref b0, ref b1, ref b2, ref b3);

        Vector128<byte> k13 = rk[13];
        Vector128<byte> k14 = rk[14];
        b0 = AdvSimd.Xor(Aes.Encrypt(b0, k13), k14);
        b1 = AdvSimd.Xor(Aes.Encrypt(b1, k13), k14);
        b2 = AdvSimd.Xor(Aes.Encrypt(b2, k13), k14);
        b3 = AdvSimd.Xor(Aes.Encrypt(b3, k13), k14);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Round8(
        Vector128<byte> k,
        ref Vector128<byte> b0,
        ref Vector128<byte> b1,
        ref Vector128<byte> b2,
        ref Vector128<byte> b3,
        ref Vector128<byte> b4,
        ref Vector128<byte> b5,
        ref Vector128<byte> b6,
        ref Vector128<byte> b7)
    {
        b0 = Aes.MixColumns(Aes.Encrypt(b0, k));
        b1 = Aes.MixColumns(Aes.Encrypt(b1, k));
        b2 = Aes.MixColumns(Aes.Encrypt(b2, k));
        b3 = Aes.MixColumns(Aes.Encrypt(b3, k));
        b4 = Aes.MixColumns(Aes.Encrypt(b4, k));
        b5 = Aes.MixColumns(Aes.Encrypt(b5, k));
        b6 = Aes.MixColumns(Aes.Encrypt(b6, k));
        b7 = Aes.MixColumns(Aes.Encrypt(b7, k));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Encrypt8Blocks(
        Vector128<byte>* rk,
        ref Vector128<byte> b0,
        ref Vector128<byte> b1,
        ref Vector128<byte> b2,
        ref Vector128<byte> b3,
        ref Vector128<byte> b4,
        ref Vector128<byte> b5,
        ref Vector128<byte> b6,
        ref Vector128<byte> b7)
    {
        Round8(rk[0], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[1], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[2], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[3], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[4], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[5], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[6], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[7], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[8], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[9], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[10], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[11], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
        Round8(rk[12], ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);

        Vector128<byte> k13 = rk[13];
        Vector128<byte> k14 = rk[14];
        b0 = AdvSimd.Xor(Aes.Encrypt(b0, k13), k14);
        b1 = AdvSimd.Xor(Aes.Encrypt(b1, k13), k14);
        b2 = AdvSimd.Xor(Aes.Encrypt(b2, k13), k14);
        b3 = AdvSimd.Xor(Aes.Encrypt(b3, k13), k14);
        b4 = AdvSimd.Xor(Aes.Encrypt(b4, k13), k14);
        b5 = AdvSimd.Xor(Aes.Encrypt(b5, k13), k14);
        b6 = AdvSimd.Xor(Aes.Encrypt(b6, k13), k14);
        b7 = AdvSimd.Xor(Aes.Encrypt(b7, k13), k14);
    }

    /// <summary>
    /// Pure-NEON 2-PMULL GF(2^128) reduction modulo x^128 + x^127 + x^126 + x^121 + 1
    /// for unshifted bit-reflected GHASH products, avoiding all NEON-to-GPR crossings.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> ReduceVector(
        Vector128<ulong> z0,
        Vector128<ulong> z1,
        Vector128<ulong> z2)
    {
        Vector128<byte> zero = Vector128<byte>.Zero;
        z0 = AdvSimd.Xor(z0, AdvSimd.ExtractVector128(zero, z1.AsByte(), 8).AsUInt64());
        z2 = AdvSimd.Xor(z2, AdvSimd.ExtractVector128(z1.AsByte(), zero, 8).AsUInt64());

        Vector128<ulong> c0 = AdvSimd.ShiftRightLogical(z0, 63);
        Vector128<ulong> c2 = AdvSimd.ShiftRightLogical(z2, 63);
        Vector128<ulong> u0 = AdvSimd.Or(
            AdvSimd.ShiftLeftLogical(z0, 1),
            AdvSimd.ExtractVector128(zero, c0.AsByte(), 8).AsUInt64());
        Vector128<ulong> u2 = AdvSimd.Or(
            AdvSimd.ShiftLeftLogical(z2, 1),
            AdvSimd.ExtractVector128(c0.AsByte(), c2.AsByte(), 8).AsUInt64());

        Vector64<ulong> poly = Vector64.Create(0xC200_0000_0000_0000UL);
        Vector128<ulong> p1 = Aes.PolynomialMultiplyWideningLower(u0.GetLower(), poly);
        Vector128<ulong> m = AdvSimd.Xor(AdvSimd.ExtractVector128(u0.AsByte(), u0.AsByte(), 8).AsUInt64(), p1);
        Vector128<ulong> p2 = Aes.PolynomialMultiplyWideningLower(m.GetLower(), poly);
        return AdvSimd.Xor(
            AdvSimd.Xor(u2, AdvSimd.ExtractVector128(m.AsByte(), m.AsByte(), 8).AsUInt64()),
            p2);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MulFirst(
        Vector128<ulong> x,
        Vector128<ulong> h,
        Vector64<ulong> hXor,
        out Vector128<ulong> z0,
        out Vector128<ulong> zMid,
        out Vector128<ulong> z2)
    {
        z0 = Aes.PolynomialMultiplyWideningLower(x.GetLower(), h.GetLower());
        z2 = Aes.PolynomialMultiplyWideningUpper(x, h);
        zMid = Aes.PolynomialMultiplyWideningLower(
            AdvSimd.Xor(x.GetLower(), x.GetUpper()),
            hXor);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MulAcc(
        Vector128<ulong> x,
        Vector128<ulong> h,
        Vector64<ulong> hXor,
        ref Vector128<ulong> z0,
        ref Vector128<ulong> zMid,
        ref Vector128<ulong> z2)
    {
        z0 = AdvSimd.Xor(z0, Aes.PolynomialMultiplyWideningLower(x.GetLower(), h.GetLower()));
        z2 = AdvSimd.Xor(z2, Aes.PolynomialMultiplyWideningUpper(x, h));
        zMid = AdvSimd.Xor(zMid, Aes.PolynomialMultiplyWideningLower(
            AdvSimd.Xor(x.GetLower(), x.GetUpper()),
            hXor));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Vector128<ulong> MulOne(Vector128<ulong> x, Vector128<ulong> y)
    {
        MulFirst(x, y, AdvSimd.Xor(y.GetLower(), y.GetUpper()), out var z0, out var zMid, out var z2);
        Vector128<ulong> z1 = AdvSimd.Xor(zMid, AdvSimd.Xor(z0, z2));
        return ReduceVector(z0, z1, z2);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> LoadReversedBlock(byte* pBlock, Vector128<byte> mask)
    {
        return AdvSimd.Arm64.VectorTableLookup(Vector128.Load(pBlock), mask).AsUInt64();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void GhashBlock(ref ulong yHi, ref ulong yLo, byte* pBlock, Vector128<ulong> h1)
    {
        Vector128<ulong> x = AdvSimd.Xor(Vector128.Create(yLo, yHi), LoadReversedBlock(pBlock, ByteReverseMask128));
        Vector128<ulong> y = MulOne(x, h1);
        yLo = y.GetElement(0);
        yHi = y.GetElement(1);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void GhashBlock(ref ulong yHi, ref ulong yLo, ReadOnlySpan<byte> block, Vector128<ulong> h1)
    {
        fixed (byte* pBlock = block)
        {
            GhashBlock(ref yHi, ref yLo, pBlock, h1);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> Ghash8BlocksToVector(
        Vector128<ulong> y,
        Vector128<byte> ct0,
        Vector128<byte> ct1,
        Vector128<byte> ct2,
        Vector128<byte> ct3,
        Vector128<byte> ct4,
        Vector128<byte> ct5,
        Vector128<byte> ct6,
        Vector128<byte> ct7,
        Vector128<byte> mask,
        Vector128<ulong> h1,
        Vector128<ulong> h2,
        Vector128<ulong> h3,
        Vector128<ulong> h4,
        Vector128<ulong> h5,
        Vector128<ulong> h6,
        Vector128<ulong> h7,
        Vector128<ulong> h8,
        Vector64<ulong> h1x,
        Vector64<ulong> h2x,
        Vector64<ulong> h3x,
        Vector64<ulong> h4x,
        Vector64<ulong> h5x,
        Vector64<ulong> h6x,
        Vector64<ulong> h7x,
        Vector64<ulong> h8x)
    {
        Vector128<ulong> x0 = AdvSimd.Xor(y, AdvSimd.Arm64.VectorTableLookup(ct0, mask).AsUInt64());
        Vector128<ulong> x1 = AdvSimd.Arm64.VectorTableLookup(ct1, mask).AsUInt64();
        Vector128<ulong> x2 = AdvSimd.Arm64.VectorTableLookup(ct2, mask).AsUInt64();
        Vector128<ulong> x3 = AdvSimd.Arm64.VectorTableLookup(ct3, mask).AsUInt64();
        Vector128<ulong> x4 = AdvSimd.Arm64.VectorTableLookup(ct4, mask).AsUInt64();
        Vector128<ulong> x5 = AdvSimd.Arm64.VectorTableLookup(ct5, mask).AsUInt64();
        Vector128<ulong> x6 = AdvSimd.Arm64.VectorTableLookup(ct6, mask).AsUInt64();
        Vector128<ulong> x7 = AdvSimd.Arm64.VectorTableLookup(ct7, mask).AsUInt64();

        MulFirst(x0, h8, h8x, out var z0, out var zMid, out var z2);
        MulAcc(x1, h7, h7x, ref z0, ref zMid, ref z2);
        MulAcc(x2, h6, h6x, ref z0, ref zMid, ref z2);
        MulAcc(x3, h5, h5x, ref z0, ref zMid, ref z2);
        MulAcc(x4, h4, h4x, ref z0, ref zMid, ref z2);
        MulAcc(x5, h3, h3x, ref z0, ref zMid, ref z2);
        MulAcc(x6, h2, h2x, ref z0, ref zMid, ref z2);
        MulAcc(x7, h1, h1x, ref z0, ref zMid, ref z2);

        Vector128<ulong> z1 = AdvSimd.Xor(zMid, AdvSimd.Xor(z0, z2));
        return ReduceVector(z0, z1, z2);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Ghash8BlocksFromVectors(
        ref ulong yHi,
        ref ulong yLo,
        Vector128<byte> ct0,
        Vector128<byte> ct1,
        Vector128<byte> ct2,
        Vector128<byte> ct3,
        Vector128<byte> ct4,
        Vector128<byte> ct5,
        Vector128<byte> ct6,
        Vector128<byte> ct7,
        Vector128<ulong> h1,
        Vector128<ulong> h2,
        Vector128<ulong> h3,
        Vector128<ulong> h4,
        Vector128<ulong> h5,
        Vector128<ulong> h6,
        Vector128<ulong> h7,
        Vector128<ulong> h8)
    {
        Vector128<ulong> y = Ghash8BlocksToVector(
            Vector128.Create(yLo, yHi),
            ct0, ct1, ct2, ct3, ct4, ct5, ct6, ct7,
            ByteReverseMask128,
            h1, h2, h3, h4, h5, h6, h7, h8,
            AdvSimd.Xor(h1.GetLower(), h1.GetUpper()),
            AdvSimd.Xor(h2.GetLower(), h2.GetUpper()),
            AdvSimd.Xor(h3.GetLower(), h3.GetUpper()),
            AdvSimd.Xor(h4.GetLower(), h4.GetUpper()),
            AdvSimd.Xor(h5.GetLower(), h5.GetUpper()),
            AdvSimd.Xor(h6.GetLower(), h6.GetUpper()),
            AdvSimd.Xor(h7.GetLower(), h7.GetUpper()),
            AdvSimd.Xor(h8.GetLower(), h8.GetUpper()));
        yLo = y.GetElement(0);
        yHi = y.GetElement(1);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void ProcessBlocks(
        ref ulong yHi,
        ref ulong yLo,
        ReadOnlySpan<byte> data,
        Vector128<ulong> h1,
        Vector128<ulong> h2,
        Vector128<ulong> h3,
        Vector128<ulong> h4,
        Vector128<ulong> h5,
        Vector128<ulong> h6,
        Vector128<ulong> h7,
        Vector128<ulong> h8)
    {
        fixed (byte* pData = data)
        {
            ProcessBlocksDirect(ref yHi, ref yLo, pData, data.Length, h1, h2, h3, h4, h5, h6, h7, h8);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void ProcessBlocksDirect(
        ref ulong yHi,
        ref ulong yLo,
        byte* pData,
        int length,
        Vector128<ulong> h1,
        Vector128<ulong> h2,
        Vector128<ulong> h3,
        Vector128<ulong> h4,
        Vector128<ulong> h5,
        Vector128<ulong> h6,
        Vector128<ulong> h7,
        Vector128<ulong> h8)
    {
        Vector128<byte> mask = ByteReverseMask128;
        Vector64<ulong> h1x = AdvSimd.Xor(h1.GetLower(), h1.GetUpper());
        Vector64<ulong> h2x = AdvSimd.Xor(h2.GetLower(), h2.GetUpper());
        Vector64<ulong> h3x = AdvSimd.Xor(h3.GetLower(), h3.GetUpper());
        Vector64<ulong> h4x = AdvSimd.Xor(h4.GetLower(), h4.GetUpper());
        Vector64<ulong> h5x = AdvSimd.Xor(h5.GetLower(), h5.GetUpper());
        Vector64<ulong> h6x = AdvSimd.Xor(h6.GetLower(), h6.GetUpper());
        Vector64<ulong> h7x = AdvSimd.Xor(h7.GetLower(), h7.GetUpper());
        Vector64<ulong> h8x = AdvSimd.Xor(h8.GetLower(), h8.GetUpper());

        Vector128<ulong> y = Vector128.Create(yLo, yHi);
        int offset = 0;

        while (offset + 128 <= length)
        {
            y = Ghash8BlocksToVector(
                y,
                Vector128.Load(pData + offset + 0),
                Vector128.Load(pData + offset + 16),
                Vector128.Load(pData + offset + 32),
                Vector128.Load(pData + offset + 48),
                Vector128.Load(pData + offset + 64),
                Vector128.Load(pData + offset + 80),
                Vector128.Load(pData + offset + 96),
                Vector128.Load(pData + offset + 112),
                mask,
                h1, h2, h3, h4, h5, h6, h7, h8,
                h1x, h2x, h3x, h4x, h5x, h6x, h7x, h8x);
            offset += 128;
        }

        if (offset + 64 <= length)
        {
            Vector128<ulong> x0 = AdvSimd.Xor(y, LoadReversedBlock(pData + offset + 0, mask));
            Vector128<ulong> x1 = LoadReversedBlock(pData + offset + 16, mask);
            Vector128<ulong> x2 = LoadReversedBlock(pData + offset + 32, mask);
            Vector128<ulong> x3 = LoadReversedBlock(pData + offset + 48, mask);

            MulFirst(x0, h4, h4x, out var z0, out var zMid, out var z2);
            MulAcc(x1, h3, h3x, ref z0, ref zMid, ref z2);
            MulAcc(x2, h2, h2x, ref z0, ref zMid, ref z2);
            MulAcc(x3, h1, h1x, ref z0, ref zMid, ref z2);
            y = ReduceVector(z0, AdvSimd.Xor(zMid, AdvSimd.Xor(z0, z2)), z2);
            offset += 64;
        }

        while (offset + 16 <= length)
        {
            Vector128<ulong> x = AdvSimd.Xor(y, LoadReversedBlock(pData + offset, mask));
            MulFirst(x, h1, h1x, out var z0, out var zMid, out var z2);
            y = ReduceVector(z0, AdvSimd.Xor(zMid, AdvSimd.Xor(z0, z2)), z2);
            offset += 16;
        }

        if (offset < length)
        {
            Span<byte> pad = stackalloc byte[16];
            try
            {
                new ReadOnlySpan<byte>(pData + offset, length - offset).CopyTo(pad);
                fixed (byte* pPad = pad)
                {
                    Vector128<ulong> x = AdvSimd.Xor(y, LoadReversedBlock(pPad, mask));
                    MulFirst(x, h1, h1x, out var z0, out var zMid, out var z2);
                    y = ReduceVector(z0, AdvSimd.Xor(zMid, AdvSimd.Xor(z0, z2)), z2);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pad);
            }
        }

        yLo = y.GetElement(0);
        yHi = y.GetElement(1);
    }

    /// <summary>
    /// Register-resident ARMv8 AES-256-CTR keystream generation and XOR with all 15 round keys preloaded in NEON registers.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void GctrCryptDirect(
        Vector128<byte>* rk,
        Span<byte> counter,
        byte* pSrc,
        byte* pDst,
        int length)
    {
        Vector128<uint> baseU32 = Vector128.Create((ReadOnlySpan<byte>)counter).AsUInt32();
        uint c0 = BinaryPrimitives.ReadUInt32BigEndian(counter.Slice(12, 4));

        // Preload all 15 AES-256 round keys into NEON registers (24 live NEON registers <= 32, zero spills).
        Vector128<byte> k0 = rk[0];
        Vector128<byte> k1 = rk[1];
        Vector128<byte> k2 = rk[2];
        Vector128<byte> k3 = rk[3];
        Vector128<byte> k4 = rk[4];
        Vector128<byte> k5 = rk[5];
        Vector128<byte> k6 = rk[6];
        Vector128<byte> k7 = rk[7];
        Vector128<byte> k8 = rk[8];
        Vector128<byte> k9 = rk[9];
        Vector128<byte> k10 = rk[10];
        Vector128<byte> k11 = rk[11];
        Vector128<byte> k12 = rk[12];
        Vector128<byte> k13 = rk[13];
        Vector128<byte> k14 = rk[14];

        int offset = 0;
        while (offset + 128 <= length)
        {
            Vector128<byte> b0 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 0)).AsByte();
            Vector128<byte> b1 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 1)).AsByte();
            Vector128<byte> b2 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 2)).AsByte();
            Vector128<byte> b3 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 3)).AsByte();
            Vector128<byte> b4 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 4)).AsByte();
            Vector128<byte> b5 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 5)).AsByte();
            Vector128<byte> b6 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 6)).AsByte();
            Vector128<byte> b7 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 7)).AsByte();

            Round8(k0, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k1, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k2, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k3, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k4, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k5, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k6, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k7, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k8, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k9, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k10, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k11, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);
            Round8(k12, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);

            b0 = AdvSimd.Xor(Aes.Encrypt(b0, k13), k14);
            b1 = AdvSimd.Xor(Aes.Encrypt(b1, k13), k14);
            b2 = AdvSimd.Xor(Aes.Encrypt(b2, k13), k14);
            b3 = AdvSimd.Xor(Aes.Encrypt(b3, k13), k14);
            b4 = AdvSimd.Xor(Aes.Encrypt(b4, k13), k14);
            b5 = AdvSimd.Xor(Aes.Encrypt(b5, k13), k14);
            b6 = AdvSimd.Xor(Aes.Encrypt(b6, k13), k14);
            b7 = AdvSimd.Xor(Aes.Encrypt(b7, k13), k14);

            AdvSimd.Xor(Vector128.Load(pSrc + offset + 0),   b0).Store(pDst + offset + 0);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 16),  b1).Store(pDst + offset + 16);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 32),  b2).Store(pDst + offset + 32);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 48),  b3).Store(pDst + offset + 48);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 64),  b4).Store(pDst + offset + 64);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 80),  b5).Store(pDst + offset + 80);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 96),  b6).Store(pDst + offset + 96);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 112), b7).Store(pDst + offset + 112);

            c0 += 8;
            offset += 128;
        }

        if (offset + 64 <= length)
        {
            Vector128<byte> b0 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 0)).AsByte();
            Vector128<byte> b1 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 1)).AsByte();
            Vector128<byte> b2 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 2)).AsByte();
            Vector128<byte> b3 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 3)).AsByte();

            Encrypt4Blocks(rk, ref b0, ref b1, ref b2, ref b3);

            AdvSimd.Xor(Vector128.Load(pSrc + offset + 0),  b0).Store(pDst + offset + 0);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 16), b1).Store(pDst + offset + 16);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 32), b2).Store(pDst + offset + 32);
            AdvSimd.Xor(Vector128.Load(pSrc + offset + 48), b3).Store(pDst + offset + 48);

            c0 += 4;
            offset += 64;
        }

        if (offset < length)
        {
            GctrTail(rk, baseU32, ref c0, pSrc + offset, pDst + offset, length - offset);
        }

        BinaryPrimitives.WriteUInt32BigEndian(counter.Slice(12, 4), c0);
    }

    /// <summary>
    /// Single-pass stitched ARMv8 AES-256-CTR + 8-way PMULL GHASH chunk encryption.
    /// Eliminates re-reading ciphertext from L1/L2/DRAM on both single-thread and parallel encrypt paths.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void EncryptChunkStitched(
        Vector128<byte>* rk,
        Span<byte> counter,
        byte* pPlain,
        byte* pCipher,
        int length,
        ref ulong yHi,
        ref ulong yLo,
        Vector128<ulong> h1,
        Vector128<ulong> h2,
        Vector128<ulong> h3,
        Vector128<ulong> h4,
        Vector128<ulong> h5,
        Vector128<ulong> h6,
        Vector128<ulong> h7,
        Vector128<ulong> h8)
    {
        Vector128<uint> baseU32 = Vector128.Create((ReadOnlySpan<byte>)counter).AsUInt32();
        uint c0 = BinaryPrimitives.ReadUInt32BigEndian(counter.Slice(12, 4));

        Vector128<byte> mask = ByteReverseMask128;
        Vector64<ulong> h1x = AdvSimd.Xor(h1.GetLower(), h1.GetUpper());
        Vector64<ulong> h2x = AdvSimd.Xor(h2.GetLower(), h2.GetUpper());
        Vector64<ulong> h3x = AdvSimd.Xor(h3.GetLower(), h3.GetUpper());
        Vector64<ulong> h4x = AdvSimd.Xor(h4.GetLower(), h4.GetUpper());
        Vector64<ulong> h5x = AdvSimd.Xor(h5.GetLower(), h5.GetUpper());
        Vector64<ulong> h6x = AdvSimd.Xor(h6.GetLower(), h6.GetUpper());
        Vector64<ulong> h7x = AdvSimd.Xor(h7.GetLower(), h7.GetUpper());
        Vector64<ulong> h8x = AdvSimd.Xor(h8.GetLower(), h8.GetUpper());

        Vector128<ulong> y = Vector128.Create(yLo, yHi);
        int offset = 0;

        while (offset + 128 <= length)
        {
            Vector128<byte> b0 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 0)).AsByte();
            Vector128<byte> b1 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 1)).AsByte();
            Vector128<byte> b2 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 2)).AsByte();
            Vector128<byte> b3 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 3)).AsByte();
            Vector128<byte> b4 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 4)).AsByte();
            Vector128<byte> b5 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 5)).AsByte();
            Vector128<byte> b6 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 6)).AsByte();
            Vector128<byte> b7 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 7)).AsByte();

            Encrypt8Blocks(rk, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);

            Vector128<byte> ct0 = AdvSimd.Xor(Vector128.Load(pPlain + offset + 0),   b0);
            Vector128<byte> ct1 = AdvSimd.Xor(Vector128.Load(pPlain + offset + 16),  b1);
            Vector128<byte> ct2 = AdvSimd.Xor(Vector128.Load(pPlain + offset + 32),  b2);
            Vector128<byte> ct3 = AdvSimd.Xor(Vector128.Load(pPlain + offset + 48),  b3);
            Vector128<byte> ct4 = AdvSimd.Xor(Vector128.Load(pPlain + offset + 64),  b4);
            Vector128<byte> ct5 = AdvSimd.Xor(Vector128.Load(pPlain + offset + 80),  b5);
            Vector128<byte> ct6 = AdvSimd.Xor(Vector128.Load(pPlain + offset + 96),  b6);
            Vector128<byte> ct7 = AdvSimd.Xor(Vector128.Load(pPlain + offset + 112), b7);

            ct0.Store(pCipher + offset + 0);
            ct1.Store(pCipher + offset + 16);
            ct2.Store(pCipher + offset + 32);
            ct3.Store(pCipher + offset + 48);
            ct4.Store(pCipher + offset + 64);
            ct5.Store(pCipher + offset + 80);
            ct6.Store(pCipher + offset + 96);
            ct7.Store(pCipher + offset + 112);

            y = Ghash8BlocksToVector(
                y, ct0, ct1, ct2, ct3, ct4, ct5, ct6, ct7, mask,
                h1, h2, h3, h4, h5, h6, h7, h8,
                h1x, h2x, h3x, h4x, h5x, h6x, h7x, h8x);

            c0 += 8;
            offset += 128;
        }

        yLo = y.GetElement(0);
        yHi = y.GetElement(1);

        if (offset < length)
        {
            GctrTail(rk, baseU32, ref c0, pPlain + offset, pCipher + offset, length - offset);
            ProcessBlocksDirect(ref yHi, ref yLo, pCipher + offset, length - offset, h1, h2, h3, h4, h5, h6, h7, h8);
        }

        BinaryPrimitives.WriteUInt32BigEndian(counter.Slice(12, 4), c0);
    }

    /// <summary>
    /// Single-pass stitched ARMv8 8-way PMULL GHASH + AES-256-CTR decryption into an isolated unmanaged scratch buffer.
    /// Caller's plaintext span is NEVER passed here and remains completely untouched prior to constant-time tag verification.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void DecryptChunkStitchedToScratch(
        Vector128<byte>* rk,
        Span<byte> counter,
        byte* pCipher,
        byte* pScratchPlain,
        int length,
        ref ulong yHi,
        ref ulong yLo,
        Vector128<ulong> h1,
        Vector128<ulong> h2,
        Vector128<ulong> h3,
        Vector128<ulong> h4,
        Vector128<ulong> h5,
        Vector128<ulong> h6,
        Vector128<ulong> h7,
        Vector128<ulong> h8)
    {
        Vector128<uint> baseU32 = Vector128.Create((ReadOnlySpan<byte>)counter).AsUInt32();
        uint c0 = BinaryPrimitives.ReadUInt32BigEndian(counter.Slice(12, 4));

        Vector128<byte> mask = ByteReverseMask128;
        Vector64<ulong> h1x = AdvSimd.Xor(h1.GetLower(), h1.GetUpper());
        Vector64<ulong> h2x = AdvSimd.Xor(h2.GetLower(), h2.GetUpper());
        Vector64<ulong> h3x = AdvSimd.Xor(h3.GetLower(), h3.GetUpper());
        Vector64<ulong> h4x = AdvSimd.Xor(h4.GetLower(), h4.GetUpper());
        Vector64<ulong> h5x = AdvSimd.Xor(h5.GetLower(), h5.GetUpper());
        Vector64<ulong> h6x = AdvSimd.Xor(h6.GetLower(), h6.GetUpper());
        Vector64<ulong> h7x = AdvSimd.Xor(h7.GetLower(), h7.GetUpper());
        Vector64<ulong> h8x = AdvSimd.Xor(h8.GetLower(), h8.GetUpper());

        Vector128<ulong> y = Vector128.Create(yLo, yHi);
        int offset = 0;

        while (offset + 128 <= length)
        {
            Vector128<byte> ct0 = Vector128.Load(pCipher + offset + 0);
            Vector128<byte> ct1 = Vector128.Load(pCipher + offset + 16);
            Vector128<byte> ct2 = Vector128.Load(pCipher + offset + 32);
            Vector128<byte> ct3 = Vector128.Load(pCipher + offset + 48);
            Vector128<byte> ct4 = Vector128.Load(pCipher + offset + 64);
            Vector128<byte> ct5 = Vector128.Load(pCipher + offset + 80);
            Vector128<byte> ct6 = Vector128.Load(pCipher + offset + 96);
            Vector128<byte> ct7 = Vector128.Load(pCipher + offset + 112);

            y = Ghash8BlocksToVector(
                y, ct0, ct1, ct2, ct3, ct4, ct5, ct6, ct7, mask,
                h1, h2, h3, h4, h5, h6, h7, h8,
                h1x, h2x, h3x, h4x, h5x, h6x, h7x, h8x);

            Vector128<byte> b0 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 0)).AsByte();
            Vector128<byte> b1 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 1)).AsByte();
            Vector128<byte> b2 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 2)).AsByte();
            Vector128<byte> b3 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 3)).AsByte();
            Vector128<byte> b4 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 4)).AsByte();
            Vector128<byte> b5 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 5)).AsByte();
            Vector128<byte> b6 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 6)).AsByte();
            Vector128<byte> b7 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 7)).AsByte();

            Encrypt8Blocks(rk, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);

            AdvSimd.Xor(ct0, b0).Store(pScratchPlain + offset + 0);
            AdvSimd.Xor(ct1, b1).Store(pScratchPlain + offset + 16);
            AdvSimd.Xor(ct2, b2).Store(pScratchPlain + offset + 32);
            AdvSimd.Xor(ct3, b3).Store(pScratchPlain + offset + 48);
            AdvSimd.Xor(ct4, b4).Store(pScratchPlain + offset + 64);
            AdvSimd.Xor(ct5, b5).Store(pScratchPlain + offset + 80);
            AdvSimd.Xor(ct6, b6).Store(pScratchPlain + offset + 96);
            AdvSimd.Xor(ct7, b7).Store(pScratchPlain + offset + 112);

            c0 += 8;
            offset += 128;
        }

        yLo = y.GetElement(0);
        yHi = y.GetElement(1);

        if (offset < length)
        {
            ProcessBlocksDirect(ref yHi, ref yLo, pCipher + offset, length - offset, h1, h2, h3, h4, h5, h6, h7, h8);
            GctrTail(rk, baseU32, ref c0, pCipher + offset, pScratchPlain + offset, length - offset);
        }

        BinaryPrimitives.WriteUInt32BigEndian(counter.Slice(12, 4), c0);
    }

    private static void GctrTail(
        Vector128<byte>* rk,
        Vector128<uint> baseU32,
        ref uint c0,
        byte* pSrc,
        byte* pDst,
        int length)
    {
        Span<byte> keystream = stackalloc byte[16];
        try
        {
            int offset = 0;
            while (offset < length)
            {
                Vector128<byte> ctrBlk = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0++)).AsByte();
                Vector128<byte> enc = EncryptBlock(rk, ctrBlk);
                int rem = length - offset;
                if (rem >= 16)
                {
                    AdvSimd.Xor(Vector128.Load(pSrc + offset), enc).Store(pDst + offset);
                    offset += 16;
                }
                else
                {
                    enc.CopyTo(keystream);
                    for (int k = 0; k < rem; k++)
                    {
                        pDst[offset + k] = (byte)(pSrc[offset + k] ^ keystream[k]);
                    }
                    offset += rem;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keystream);
        }
    }
}
