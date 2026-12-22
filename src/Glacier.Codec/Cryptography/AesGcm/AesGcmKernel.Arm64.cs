namespace Glacier.Codec.Cryptography.AesGcm;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;

/// <summary>
/// ARM64 hardware accelerated AES-256 block encryption (8-way/4-way round-interleaved AESE+AESMC)
/// and GF(2^128) carryless multiplication GHASH using ARMv8 Cryptographic PMULL extensions.
/// </summary>
internal static unsafe class AesGcmKernelArm64
{
    private static readonly Vector128<byte> ByteReverseMask128 = Vector128.Create(
        (byte)15, (byte)14, (byte)13, (byte)12, (byte)11, (byte)10, (byte)9, (byte)8,
        (byte)7,  (byte)6,  (byte)5,  (byte)4,  (byte)3,  (byte)2,  (byte)1, (byte)0);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Vector128<byte> EncryptBlock(Vector128<byte>* rk, Vector128<byte> block)
    {
        Vector128<byte> state = block;

        // Rounds 0 through 12 (AESE + AESMC)
        for (int r = 0; r < 13; r++)
        {
            state = Aes.Encrypt(state, rk[r]);
            state = Aes.MixColumns(state);
        }

        // Round 13 (AESE only; no MixColumns before final round)
        state = Aes.Encrypt(state, rk[13]);

        // Round 14 (Final round key XOR)
        return Vector128.Xor(state, rk[14]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Encrypt4Blocks(
        Vector128<byte>* rk,
        ref Vector128<byte> b0,
        ref Vector128<byte> b1,
        ref Vector128<byte> b2,
        ref Vector128<byte> b3)
    {
        for (int r = 0; r < 13; r++)
        {
            Vector128<byte> k = rk[r];
            b0 = Aes.MixColumns(Aes.Encrypt(b0, k));
            b1 = Aes.MixColumns(Aes.Encrypt(b1, k));
            b2 = Aes.MixColumns(Aes.Encrypt(b2, k));
            b3 = Aes.MixColumns(Aes.Encrypt(b3, k));
        }

        Vector128<byte> k13 = rk[13];
        Vector128<byte> k14 = rk[14];
        b0 = Vector128.Xor(Aes.Encrypt(b0, k13), k14);
        b1 = Vector128.Xor(Aes.Encrypt(b1, k13), k14);
        b2 = Vector128.Xor(Aes.Encrypt(b2, k13), k14);
        b3 = Vector128.Xor(Aes.Encrypt(b3, k13), k14);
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
        for (int r = 0; r < 13; r++)
        {
            Vector128<byte> k = rk[r];
            b0 = Aes.MixColumns(Aes.Encrypt(b0, k));
            b1 = Aes.MixColumns(Aes.Encrypt(b1, k));
            b2 = Aes.MixColumns(Aes.Encrypt(b2, k));
            b3 = Aes.MixColumns(Aes.Encrypt(b3, k));
            b4 = Aes.MixColumns(Aes.Encrypt(b4, k));
            b5 = Aes.MixColumns(Aes.Encrypt(b5, k));
            b6 = Aes.MixColumns(Aes.Encrypt(b6, k));
            b7 = Aes.MixColumns(Aes.Encrypt(b7, k));
        }

        Vector128<byte> k13 = rk[13];
        Vector128<byte> k14 = rk[14];
        b0 = Vector128.Xor(Aes.Encrypt(b0, k13), k14);
        b1 = Vector128.Xor(Aes.Encrypt(b1, k13), k14);
        b2 = Vector128.Xor(Aes.Encrypt(b2, k13), k14);
        b3 = Vector128.Xor(Aes.Encrypt(b3, k13), k14);
        b4 = Vector128.Xor(Aes.Encrypt(b4, k13), k14);
        b5 = Vector128.Xor(Aes.Encrypt(b5, k13), k14);
        b6 = Vector128.Xor(Aes.Encrypt(b6, k13), k14);
        b7 = Vector128.Xor(Aes.Encrypt(b7, k13), k14);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Reduce(
        Vector128<ulong> z0,
        Vector128<ulong> z1,
        Vector128<ulong> z2,
        out ulong rHi,
        out ulong rLo)
    {
        // Matches AesGcmKernelPclmul.Reduce exactly (ShiftLeft/Right 8 bytes on little-endian).
        z0 = Vector128.Xor(z0, Vector128.Create(0UL, z1.GetElement(0)));
        z2 = Vector128.Xor(z2, Vector128.Create(z1.GetElement(1), 0UL));

        ulong t3 = z0.GetElement(0);
        ulong t2 = z0.GetElement(1);
        ulong t1 = z2.GetElement(0);
        ulong t0 = z2.GetElement(1);

        t1 ^= t3 ^ (t3 >> 1) ^ (t3 >> 2) ^ (t3 >> 7);
        t2 ^= (t3 << 63) ^ (t3 << 62) ^ (t3 << 57);

        ulong w0 = (t0 << 1) | (t1 >> 63);
        ulong w1 = (t1 << 1) | (t2 >> 63);
        ulong w2 = (t2 << 1);

        w0 ^= w2 ^ (w2 >> 1) ^ (w2 >> 2) ^ (w2 >> 7);
        w1 ^= (t2 << 63) ^ (t2 << 58);

        rHi = w0;
        rLo = w1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MulExt(
        Vector128<ulong> x,
        Vector128<ulong> y,
        ref Vector128<ulong> acc0,
        ref Vector128<ulong> acc1,
        ref Vector128<ulong> acc2)
    {
        Vector128<ulong> p00 = Aes.PolynomialMultiplyWideningLower(x.GetLower(), y.GetLower());
        Vector128<ulong> p11 = Aes.PolynomialMultiplyWideningUpper(x, y);
        Vector128<ulong> pMid = Aes.PolynomialMultiplyWideningLower(
            AdvSimd.Xor(x.GetLower(), x.GetUpper()),
            AdvSimd.Xor(y.GetLower(), y.GetUpper()));

        acc0 = AdvSimd.Xor(acc0, p00);
        acc2 = AdvSimd.Xor(acc2, p11);
        acc1 = AdvSimd.Xor(acc1, AdvSimd.Xor(AdvSimd.Xor(pMid, p00), p11));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Vector128<ulong> MulOne(Vector128<ulong> x, Vector128<ulong> y)
    {
        Vector128<ulong> z0 = Vector128<ulong>.Zero;
        Vector128<ulong> z1 = Vector128<ulong>.Zero;
        Vector128<ulong> z2 = Vector128<ulong>.Zero;
        MulExt(x, y, ref z0, ref z1, ref z2);
        Reduce(z0, z1, z2, out ulong rHi, out ulong rLo);
        return Vector128.Create(rLo, rHi);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> LoadReversedBlock(byte* pBlock)
    {
        return AdvSimd.Arm64.VectorTableLookup(Vector128.Load(pBlock), ByteReverseMask128).AsUInt64();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void GhashBlock(ref ulong yHi, ref ulong yLo, byte* pBlock, Vector128<ulong> h1)
    {
        Vector128<ulong> x = AdvSimd.Xor(Vector128.Create(yLo, yHi), LoadReversedBlock(pBlock));
        Vector128<ulong> z0 = Vector128<ulong>.Zero;
        Vector128<ulong> z1 = Vector128<ulong>.Zero;
        Vector128<ulong> z2 = Vector128<ulong>.Zero;
        MulExt(x, h1, ref z0, ref z1, ref z2);
        Reduce(z0, z1, z2, out yHi, out yLo);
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
    public static void Ghash4Blocks(
        ref ulong yHi,
        ref ulong yLo,
        byte* pBlocks,
        Vector128<ulong> h1,
        Vector128<ulong> h2,
        Vector128<ulong> h3,
        Vector128<ulong> h4)
    {
        Vector128<ulong> x0 = AdvSimd.Xor(Vector128.Create(yLo, yHi), LoadReversedBlock(pBlocks + 0));
        Vector128<ulong> x1 = LoadReversedBlock(pBlocks + 16);
        Vector128<ulong> x2 = LoadReversedBlock(pBlocks + 32);
        Vector128<ulong> x3 = LoadReversedBlock(pBlocks + 48);

        Vector128<ulong> z0 = Vector128<ulong>.Zero;
        Vector128<ulong> z1 = Vector128<ulong>.Zero;
        Vector128<ulong> z2 = Vector128<ulong>.Zero;

        MulExt(x0, h4, ref z0, ref z1, ref z2);
        MulExt(x1, h3, ref z0, ref z1, ref z2);
        MulExt(x2, h2, ref z0, ref z1, ref z2);
        MulExt(x3, h1, ref z0, ref z1, ref z2);

        Reduce(z0, z1, z2, out yHi, out yLo);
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
        Vector128<byte> mask = ByteReverseMask128;
        Vector128<ulong> x0 = AdvSimd.Xor(Vector128.Create(yLo, yHi), AdvSimd.Arm64.VectorTableLookup(ct0, mask).AsUInt64());
        Vector128<ulong> x1 = AdvSimd.Arm64.VectorTableLookup(ct1, mask).AsUInt64();
        Vector128<ulong> x2 = AdvSimd.Arm64.VectorTableLookup(ct2, mask).AsUInt64();
        Vector128<ulong> x3 = AdvSimd.Arm64.VectorTableLookup(ct3, mask).AsUInt64();
        Vector128<ulong> x4 = AdvSimd.Arm64.VectorTableLookup(ct4, mask).AsUInt64();
        Vector128<ulong> x5 = AdvSimd.Arm64.VectorTableLookup(ct5, mask).AsUInt64();
        Vector128<ulong> x6 = AdvSimd.Arm64.VectorTableLookup(ct6, mask).AsUInt64();
        Vector128<ulong> x7 = AdvSimd.Arm64.VectorTableLookup(ct7, mask).AsUInt64();

        Vector128<ulong> z0 = Vector128<ulong>.Zero;
        Vector128<ulong> z1 = Vector128<ulong>.Zero;
        Vector128<ulong> z2 = Vector128<ulong>.Zero;

        MulExt(x0, h8, ref z0, ref z1, ref z2);
        MulExt(x1, h7, ref z0, ref z1, ref z2);
        MulExt(x2, h6, ref z0, ref z1, ref z2);
        MulExt(x3, h5, ref z0, ref z1, ref z2);
        MulExt(x4, h4, ref z0, ref z1, ref z2);
        MulExt(x5, h3, ref z0, ref z1, ref z2);
        MulExt(x6, h2, ref z0, ref z1, ref z2);
        MulExt(x7, h1, ref z0, ref z1, ref z2);

        Reduce(z0, z1, z2, out yHi, out yLo);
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
        int offset = 0;
        int length = data.Length;

        fixed (byte* pData = data)
        {
            while (offset + 128 <= length)
            {
                Ghash8BlocksFromVectors(
                    ref yHi, ref yLo,
                    Vector128.Load(pData + offset + 0),
                    Vector128.Load(pData + offset + 16),
                    Vector128.Load(pData + offset + 32),
                    Vector128.Load(pData + offset + 48),
                    Vector128.Load(pData + offset + 64),
                    Vector128.Load(pData + offset + 80),
                    Vector128.Load(pData + offset + 96),
                    Vector128.Load(pData + offset + 112),
                    h1, h2, h3, h4, h5, h6, h7, h8);
                offset += 128;
            }

            while (offset + 64 <= length)
            {
                Ghash4Blocks(ref yHi, ref yLo, pData + offset, h1, h2, h3, h4);
                offset += 64;
            }

            while (offset + 16 <= length)
            {
                GhashBlock(ref yHi, ref yLo, pData + offset, h1);
                offset += 16;
            }
        }

        if (offset < length)
        {
            Span<byte> pad = stackalloc byte[16];
            data.Slice(offset).CopyTo(pad);
            fixed (byte* pPad = pad)
            {
                GhashBlock(ref yHi, ref yLo, pPad, h1);
            }
        }
    }
}
