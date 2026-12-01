namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Hardware;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;
using X86Aes = System.Runtime.Intrinsics.X86.Aes;

/// <summary>
/// Constant-time AES-128 ECB block cipher for FrodoKEM-AES matrix A expansion.
/// Dispatches across x86-64 AES-NI (4-way/8-way pipelined), ARM64 Crypto, and a bitsliced scalar fallback.
/// </summary>
internal static unsafe class FrodoAes128
{
    public const int KeyBytes = 16;
    public const int RoundKeysBytes = 11 * 16; // 176 bytes

    private static ReadOnlySpan<byte> Rcon => [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

    /// <summary>
    /// Expands a 16-byte AES-128 key into 11 128-bit round keys (176 bytes) using constant-time bitsliced SubWord.
    /// </summary>
    public static void ExpandKey(ReadOnlySpan<byte> key, Span<byte> roundKeys)
    {
        if (key.Length != KeyBytes)
            throw new ArgumentException("Key must be 16 bytes for AES-128.", nameof(key));
        if (roundKeys.Length < RoundKeysBytes)
            throw new ArgumentException("Round keys destination must be at least 176 bytes.", nameof(roundKeys));

        key.CopyTo(roundKeys.Slice(0, KeyBytes));

        for (int i = 4; i < 44; i++)
        {
            int prevOffset = (i - 1) * 4;
            byte b0 = roundKeys[prevOffset + 0];
            byte b1 = roundKeys[prevOffset + 1];
            byte b2 = roundKeys[prevOffset + 2];
            byte b3 = roundKeys[prevOffset + 3];

            if ((i & 3) == 0)
            {
                AesGcmKernelScalar.SubWordBitsliced(b1, b2, b3, b0, out byte t0, out byte t1, out byte t2, out byte t3);
                t0 ^= Rcon[i >> 2];

                int backOffset = (i - 4) * 4;
                int curOffset = i * 4;
                roundKeys[curOffset + 0] = (byte)(roundKeys[backOffset + 0] ^ t0);
                roundKeys[curOffset + 1] = (byte)(roundKeys[backOffset + 1] ^ t1);
                roundKeys[curOffset + 2] = (byte)(roundKeys[backOffset + 2] ^ t2);
                roundKeys[curOffset + 3] = (byte)(roundKeys[backOffset + 3] ^ t3);
            }
            else
            {
                int backOffset = (i - 4) * 4;
                int curOffset = i * 4;
                roundKeys[curOffset + 0] = (byte)(roundKeys[backOffset + 0] ^ b0);
                roundKeys[curOffset + 1] = (byte)(roundKeys[backOffset + 1] ^ b1);
                roundKeys[curOffset + 2] = (byte)(roundKeys[backOffset + 2] ^ b2);
                roundKeys[curOffset + 3] = (byte)(roundKeys[backOffset + 3] ^ b3);
            }
        }
    }

    /// <summary>
    /// Encrypts <paramref name="input"/> (a multiple of 16 bytes) in ECB mode into <paramref name="output"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void EncryptBlocks(ReadOnlySpan<byte> roundKeys, ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (roundKeys.Length < RoundKeysBytes)
            throw new ArgumentException("Round keys buffer too small.", nameof(roundKeys));
        if ((input.Length & 15) != 0)
            throw new ArgumentException("Input length must be a multiple of 16 bytes.", nameof(input));
        if (output.Length < input.Length)
            throw new ArgumentException("Output buffer too small.", nameof(output));

        int blockCount = input.Length >> 4;
        if (blockCount == 0) return;

        fixed (byte* rkPtr = roundKeys)
        fixed (byte* inPtr = input)
        fixed (byte* outPtr = output)
        {
            if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAesNi)
            {
                EncryptBlocksAesNi((Vector128<byte>*)rkPtr, inPtr, outPtr, blockCount);
                return;
            }

            if (CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes)
            {
                EncryptBlocksArm64((Vector128<byte>*)rkPtr, inPtr, outPtr, blockCount);
                return;
            }
        }

        for (int b = 0; b < blockCount; b++)
        {
            int off = b << 4;
            EncryptBlockScalar(roundKeys, input.Slice(off, 16), output.Slice(off, 16));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void EncryptBlocksAesNi(Vector128<byte>* rk, byte* src, byte* dst, int blockCount)
    {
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

        int i = 0;
        while (i + 8 <= blockCount)
        {
            Vector128<byte>* s = (Vector128<byte>*)(src + (i << 4));
            Vector128<byte>* d = (Vector128<byte>*)(dst + (i << 4));

            Vector128<byte> b0 = Vector128.Xor(s[0], k0);
            Vector128<byte> b1 = Vector128.Xor(s[1], k0);
            Vector128<byte> b2 = Vector128.Xor(s[2], k0);
            Vector128<byte> b3 = Vector128.Xor(s[3], k0);
            Vector128<byte> b4 = Vector128.Xor(s[4], k0);
            Vector128<byte> b5 = Vector128.Xor(s[5], k0);
            Vector128<byte> b6 = Vector128.Xor(s[6], k0);
            Vector128<byte> b7 = Vector128.Xor(s[7], k0);

            b0 = X86Aes.Encrypt(b0, k1); b1 = X86Aes.Encrypt(b1, k1); b2 = X86Aes.Encrypt(b2, k1); b3 = X86Aes.Encrypt(b3, k1);
            b4 = X86Aes.Encrypt(b4, k1); b5 = X86Aes.Encrypt(b5, k1); b6 = X86Aes.Encrypt(b6, k1); b7 = X86Aes.Encrypt(b7, k1);

            b0 = X86Aes.Encrypt(b0, k2); b1 = X86Aes.Encrypt(b1, k2); b2 = X86Aes.Encrypt(b2, k2); b3 = X86Aes.Encrypt(b3, k2);
            b4 = X86Aes.Encrypt(b4, k2); b5 = X86Aes.Encrypt(b5, k2); b6 = X86Aes.Encrypt(b6, k2); b7 = X86Aes.Encrypt(b7, k2);

            b0 = X86Aes.Encrypt(b0, k3); b1 = X86Aes.Encrypt(b1, k3); b2 = X86Aes.Encrypt(b2, k3); b3 = X86Aes.Encrypt(b3, k3);
            b4 = X86Aes.Encrypt(b4, k3); b5 = X86Aes.Encrypt(b5, k3); b6 = X86Aes.Encrypt(b6, k3); b7 = X86Aes.Encrypt(b7, k3);

            b0 = X86Aes.Encrypt(b0, k4); b1 = X86Aes.Encrypt(b1, k4); b2 = X86Aes.Encrypt(b2, k4); b3 = X86Aes.Encrypt(b3, k4);
            b4 = X86Aes.Encrypt(b4, k4); b5 = X86Aes.Encrypt(b5, k4); b6 = X86Aes.Encrypt(b6, k4); b7 = X86Aes.Encrypt(b7, k4);

            b0 = X86Aes.Encrypt(b0, k5); b1 = X86Aes.Encrypt(b1, k5); b2 = X86Aes.Encrypt(b2, k5); b3 = X86Aes.Encrypt(b3, k5);
            b4 = X86Aes.Encrypt(b4, k5); b5 = X86Aes.Encrypt(b5, k5); b6 = X86Aes.Encrypt(b6, k5); b7 = X86Aes.Encrypt(b7, k5);

            b0 = X86Aes.Encrypt(b0, k6); b1 = X86Aes.Encrypt(b1, k6); b2 = X86Aes.Encrypt(b2, k6); b3 = X86Aes.Encrypt(b3, k6);
            b4 = X86Aes.Encrypt(b4, k6); b5 = X86Aes.Encrypt(b5, k6); b6 = X86Aes.Encrypt(b6, k6); b7 = X86Aes.Encrypt(b7, k6);

            b0 = X86Aes.Encrypt(b0, k7); b1 = X86Aes.Encrypt(b1, k7); b2 = X86Aes.Encrypt(b2, k7); b3 = X86Aes.Encrypt(b3, k7);
            b4 = X86Aes.Encrypt(b4, k7); b5 = X86Aes.Encrypt(b5, k7); b6 = X86Aes.Encrypt(b6, k7); b7 = X86Aes.Encrypt(b7, k7);

            b0 = X86Aes.Encrypt(b0, k8); b1 = X86Aes.Encrypt(b1, k8); b2 = X86Aes.Encrypt(b2, k8); b3 = X86Aes.Encrypt(b3, k8);
            b4 = X86Aes.Encrypt(b4, k8); b5 = X86Aes.Encrypt(b5, k8); b6 = X86Aes.Encrypt(b6, k8); b7 = X86Aes.Encrypt(b7, k8);

            b0 = X86Aes.Encrypt(b0, k9); b1 = X86Aes.Encrypt(b1, k9); b2 = X86Aes.Encrypt(b2, k9); b3 = X86Aes.Encrypt(b3, k9);
            b4 = X86Aes.Encrypt(b4, k9); b5 = X86Aes.Encrypt(b5, k9); b6 = X86Aes.Encrypt(b6, k9); b7 = X86Aes.Encrypt(b7, k9);

            d[0] = X86Aes.EncryptLast(b0, k10); d[1] = X86Aes.EncryptLast(b1, k10);
            d[2] = X86Aes.EncryptLast(b2, k10); d[3] = X86Aes.EncryptLast(b3, k10);
            d[4] = X86Aes.EncryptLast(b4, k10); d[5] = X86Aes.EncryptLast(b5, k10);
            d[6] = X86Aes.EncryptLast(b6, k10); d[7] = X86Aes.EncryptLast(b7, k10);

            i += 8;
        }

        while (i < blockCount)
        {
            Vector128<byte> s = Vector128.Xor(((Vector128<byte>*)src)[i], k0);
            s = X86Aes.Encrypt(s, k1);
            s = X86Aes.Encrypt(s, k2);
            s = X86Aes.Encrypt(s, k3);
            s = X86Aes.Encrypt(s, k4);
            s = X86Aes.Encrypt(s, k5);
            s = X86Aes.Encrypt(s, k6);
            s = X86Aes.Encrypt(s, k7);
            s = X86Aes.Encrypt(s, k8);
            s = X86Aes.Encrypt(s, k9);
            ((Vector128<byte>*)dst)[i] = X86Aes.EncryptLast(s, k10);
            i++;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void EncryptBlocksArm64(Vector128<byte>* rk, byte* src, byte* dst, int blockCount)
    {
        for (int i = 0; i < blockCount; i++)
        {
            Vector128<byte> s = ((Vector128<byte>*)src)[i];
            for (int r = 0; r < 9; r++)
            {
                s = ArmAes.Encrypt(s, rk[r]);
                s = ArmAes.MixColumns(s);
            }
            s = ArmAes.Encrypt(s, rk[9]);
            ((Vector128<byte>*)dst)[i] = Vector128.Xor(s, rk[10]);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void EncryptBlockScalar(ReadOnlySpan<byte> roundKeys, ReadOnlySpan<byte> block, Span<byte> destination)
    {
        Span<byte> state = stackalloc byte[16];
        for (int k = 0; k < 16; k++)
        {
            state[k] = (byte)(block[k] ^ roundKeys[k]);
        }

        for (int round = 1; round <= 9; round++)
        {
            AesGcmKernelScalar.SubBytes16(state);

            byte r00 = state[0]; byte r10 = state[4]; byte r20 = state[8]; byte r30 = state[12];
            byte r01 = state[5]; byte r11 = state[9]; byte r21 = state[13]; byte r31 = state[1];
            byte r02 = state[10]; byte r12 = state[14]; byte r22 = state[2]; byte r32 = state[6];
            byte r03 = state[15]; byte r13 = state[3]; byte r23 = state[7]; byte r33 = state[11];

            int rkOffset = round * 16;
            byte u0 = (byte)(r00 ^ r01 ^ r02 ^ r03);
            state[0] = (byte)(r00 ^ u0 ^ AesGcmKernelScalar.Xtime((byte)(r00 ^ r01)) ^ roundKeys[rkOffset + 0]);
            state[1] = (byte)(r01 ^ u0 ^ AesGcmKernelScalar.Xtime((byte)(r01 ^ r02)) ^ roundKeys[rkOffset + 1]);
            state[2] = (byte)(r02 ^ u0 ^ AesGcmKernelScalar.Xtime((byte)(r02 ^ r03)) ^ roundKeys[rkOffset + 2]);
            state[3] = (byte)(r03 ^ u0 ^ AesGcmKernelScalar.Xtime((byte)(r03 ^ r00)) ^ roundKeys[rkOffset + 3]);

            byte u1 = (byte)(r10 ^ r11 ^ r12 ^ r13);
            state[4] = (byte)(r10 ^ u1 ^ AesGcmKernelScalar.Xtime((byte)(r10 ^ r11)) ^ roundKeys[rkOffset + 4]);
            state[5] = (byte)(r11 ^ u1 ^ AesGcmKernelScalar.Xtime((byte)(r11 ^ r12)) ^ roundKeys[rkOffset + 5]);
            state[6] = (byte)(r12 ^ u1 ^ AesGcmKernelScalar.Xtime((byte)(r12 ^ r13)) ^ roundKeys[rkOffset + 6]);
            state[7] = (byte)(r13 ^ u1 ^ AesGcmKernelScalar.Xtime((byte)(r13 ^ r10)) ^ roundKeys[rkOffset + 7]);

            byte u2 = (byte)(r20 ^ r21 ^ r22 ^ r23);
            state[8] = (byte)(r20 ^ u2 ^ AesGcmKernelScalar.Xtime((byte)(r20 ^ r21)) ^ roundKeys[rkOffset + 8]);
            state[9] = (byte)(r21 ^ u2 ^ AesGcmKernelScalar.Xtime((byte)(r21 ^ r22)) ^ roundKeys[rkOffset + 9]);
            state[10] = (byte)(r22 ^ u2 ^ AesGcmKernelScalar.Xtime((byte)(r22 ^ r23)) ^ roundKeys[rkOffset + 10]);
            state[11] = (byte)(r23 ^ u2 ^ AesGcmKernelScalar.Xtime((byte)(r23 ^ r20)) ^ roundKeys[rkOffset + 11]);

            byte u3 = (byte)(r30 ^ r31 ^ r32 ^ r33);
            state[12] = (byte)(r30 ^ u3 ^ AesGcmKernelScalar.Xtime((byte)(r30 ^ r31)) ^ roundKeys[rkOffset + 12]);
            state[13] = (byte)(r31 ^ u3 ^ AesGcmKernelScalar.Xtime((byte)(r31 ^ r32)) ^ roundKeys[rkOffset + 13]);
            state[14] = (byte)(r32 ^ u3 ^ AesGcmKernelScalar.Xtime((byte)(r32 ^ r33)) ^ roundKeys[rkOffset + 14]);
            state[15] = (byte)(r33 ^ u3 ^ AesGcmKernelScalar.Xtime((byte)(r33 ^ r30)) ^ roundKeys[rkOffset + 15]);
        }

        AesGcmKernelScalar.SubBytes16(state);
        {
            const int rkOffset = 10 * 16;
            destination[0] = (byte)(state[0] ^ roundKeys[rkOffset + 0]);
            destination[1] = (byte)(state[5] ^ roundKeys[rkOffset + 1]);
            destination[2] = (byte)(state[10] ^ roundKeys[rkOffset + 2]);
            destination[3] = (byte)(state[15] ^ roundKeys[rkOffset + 3]);

            destination[4] = (byte)(state[4] ^ roundKeys[rkOffset + 4]);
            destination[5] = (byte)(state[9] ^ roundKeys[rkOffset + 5]);
            destination[6] = (byte)(state[14] ^ roundKeys[rkOffset + 6]);
            destination[7] = (byte)(state[3] ^ roundKeys[rkOffset + 7]);

            destination[8] = (byte)(state[8] ^ roundKeys[rkOffset + 8]);
            destination[9] = (byte)(state[13] ^ roundKeys[rkOffset + 9]);
            destination[10] = (byte)(state[2] ^ roundKeys[rkOffset + 10]);
            destination[11] = (byte)(state[7] ^ roundKeys[rkOffset + 11]);

            destination[12] = (byte)(state[12] ^ roundKeys[rkOffset + 12]);
            destination[13] = (byte)(state[1] ^ roundKeys[rkOffset + 13]);
            destination[14] = (byte)(state[6] ^ roundKeys[rkOffset + 14]);
            destination[15] = (byte)(state[11] ^ roundKeys[rkOffset + 15]);
        }

        CryptographicOperations.ZeroMemory(state);
    }
}
