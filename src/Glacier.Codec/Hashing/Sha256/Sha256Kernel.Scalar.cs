namespace Glacier.Codec.Hashing.Sha256;

using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

/// <summary>
/// Portable pure C# unrolled 64-round SHA-256 compression kernel conforming to NIST FIPS 180-4.
/// </summary>
internal static class Sha256KernelScalar
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint ReadBe32(ref byte baseRef, int byteOffset)
    {
        uint v = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref baseRef, byteOffset));
        return BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(v) : v;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint NextW(uint w0, uint w1, uint w9, uint w14)
    {
        uint s0 = BitOperations.RotateRight(w1, 7) ^ BitOperations.RotateRight(w1, 18) ^ (w1 >> 3);
        uint s1 = BitOperations.RotateRight(w14, 17) ^ BitOperations.RotateRight(w14, 19) ^ (w14 >> 10);
        return w0 + s0 + w9 + s1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Round(
        uint a, uint b, uint c, ref uint d,
        uint e, uint f, uint g, ref uint h,
        uint w, uint k)
    {
        uint sigma1 = BitOperations.RotateRight(e, 6) ^ BitOperations.RotateRight(e, 11) ^ BitOperations.RotateRight(e, 25);
        uint ch = g ^ (e & (f ^ g));
        uint t1 = h + sigma1 + ch + k + w;
        uint sigma0 = BitOperations.RotateRight(a, 2) ^ BitOperations.RotateRight(a, 13) ^ BitOperations.RotateRight(a, 22);
        uint maj = (a & b) ^ (c & (a ^ b));
        d += t1;
        h = t1 + sigma0 + maj;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void CompressBlocks(ref Sha256State state, ReadOnlySpan<byte> blocks)
    {
        int blockCount = blocks.Length / 64;
        if (blockCount <= 0)
        {
            return;
        }

        ref byte blocksRef = ref MemoryMarshal.GetReference(blocks);
        uint w0 = 0, w1 = 0, w2 = 0, w3 = 0, w4 = 0, w5 = 0, w6 = 0, w7 = 0;
        uint w8 = 0, w9 = 0, w10 = 0, w11 = 0, w12 = 0, w13 = 0, w14 = 0, w15 = 0;

        for (int blk = 0; blk < blockCount; blk++)
        {
            ref byte block = ref Unsafe.Add(ref blocksRef, blk * 64);

            w0  = ReadBe32(ref block, 0);  w1  = ReadBe32(ref block, 4);
            w2  = ReadBe32(ref block, 8);  w3  = ReadBe32(ref block, 12);
            w4  = ReadBe32(ref block, 16); w5  = ReadBe32(ref block, 20);
            w6  = ReadBe32(ref block, 24); w7  = ReadBe32(ref block, 28);
            w8  = ReadBe32(ref block, 32); w9  = ReadBe32(ref block, 36);
            w10 = ReadBe32(ref block, 40); w11 = ReadBe32(ref block, 44);
            w12 = ReadBe32(ref block, 48); w13 = ReadBe32(ref block, 52);
            w14 = ReadBe32(ref block, 56); w15 = ReadBe32(ref block, 60);

            uint a = state.H0;
            uint b = state.H1;
            uint c = state.H2;
            uint d = state.H3;
            uint e = state.H4;
            uint f = state.H5;
            uint g = state.H6;
            uint h = state.H7;

            // Rounds 0..15
            Round(a, b, c, ref d, e, f, g, ref h, w0,  0x428a2f98u);
            Round(h, a, b, ref c, d, e, f, ref g, w1,  0x71374491u);
            Round(g, h, a, ref b, c, d, e, ref f, w2,  0xb5c0fbcfu);
            Round(f, g, h, ref a, b, c, d, ref e, w3,  0xe9b5dba5u);
            Round(e, f, g, ref h, a, b, c, ref d, w4,  0x3956c25bu);
            Round(d, e, f, ref g, h, a, b, ref c, w5,  0x59f111f1u);
            Round(c, d, e, ref f, g, h, a, ref b, w6,  0x923f82a4u);
            Round(b, c, d, ref e, f, g, h, ref a, w7,  0xab1c5ed5u);
            Round(a, b, c, ref d, e, f, g, ref h, w8,  0xd807aa98u);
            Round(h, a, b, ref c, d, e, f, ref g, w9,  0x12835b01u);
            Round(g, h, a, ref b, c, d, e, ref f, w10, 0x243185beu);
            Round(f, g, h, ref a, b, c, d, ref e, w11, 0x550c7dc3u);
            Round(e, f, g, ref h, a, b, c, ref d, w12, 0x72be5d74u);
            Round(d, e, f, ref g, h, a, b, ref c, w13, 0x80deb1feu);
            Round(c, d, e, ref f, g, h, a, ref b, w14, 0x9bdc06a7u);
            Round(b, c, d, ref e, f, g, h, ref a, w15, 0xc19bf174u);

            // Rounds 16..31
            w0  = NextW(w0,  w1,  w9,  w14); Round(a, b, c, ref d, e, f, g, ref h, w0,  0xe49b69c1u);
            w1  = NextW(w1,  w2,  w10, w15); Round(h, a, b, ref c, d, e, f, ref g, w1,  0xefbe4786u);
            w2  = NextW(w2,  w3,  w11, w0);  Round(g, h, a, ref b, c, d, e, ref f, w2,  0x0fc19dc6u);
            w3  = NextW(w3,  w4,  w12, w1);  Round(f, g, h, ref a, b, c, d, ref e, w3,  0x240ca1ccu);
            w4  = NextW(w4,  w5,  w13, w2);  Round(e, f, g, ref h, a, b, c, ref d, w4,  0x2de92c6fu);
            w5  = NextW(w5,  w6,  w14, w3);  Round(d, e, f, ref g, h, a, b, ref c, w5,  0x4a7484aau);
            w6  = NextW(w6,  w7,  w15, w4);  Round(c, d, e, ref f, g, h, a, ref b, w6,  0x5cb0a9dcu);
            w7  = NextW(w7,  w8,  w0,  w5);  Round(b, c, d, ref e, f, g, h, ref a, w7,  0x76f988dau);
            w8  = NextW(w8,  w9,  w1,  w6);  Round(a, b, c, ref d, e, f, g, ref h, w8,  0x983e5152u);
            w9  = NextW(w9,  w10, w2,  w7);  Round(h, a, b, ref c, d, e, f, ref g, w9,  0xa831c66du);
            w10 = NextW(w10, w11, w3,  w8);  Round(g, h, a, ref b, c, d, e, ref f, w10, 0xb00327c8u);
            w11 = NextW(w11, w12, w4,  w9);  Round(f, g, h, ref a, b, c, d, ref e, w11, 0xbf597fc7u);
            w12 = NextW(w12, w13, w5,  w10); Round(e, f, g, ref h, a, b, c, ref d, w12, 0xc6e00bf3u);
            w13 = NextW(w13, w14, w6,  w11); Round(d, e, f, ref g, h, a, b, ref c, w13, 0xd5a79147u);
            w14 = NextW(w14, w15, w7,  w12); Round(c, d, e, ref f, g, h, a, ref b, w14, 0x06ca6351u);
            w15 = NextW(w15, w0,  w8,  w13); Round(b, c, d, ref e, f, g, h, ref a, w15, 0x14292967u);

            // Rounds 32..47
            w0  = NextW(w0,  w1,  w9,  w14); Round(a, b, c, ref d, e, f, g, ref h, w0,  0x27b70a85u);
            w1  = NextW(w1,  w2,  w10, w15); Round(h, a, b, ref c, d, e, f, ref g, w1,  0x2e1b2138u);
            w2  = NextW(w2,  w3,  w11, w0);  Round(g, h, a, ref b, c, d, e, ref f, w2,  0x4d2c6dfcu);
            w3  = NextW(w3,  w4,  w12, w1);  Round(f, g, h, ref a, b, c, d, ref e, w3,  0x53380d13u);
            w4  = NextW(w4,  w5,  w13, w2);  Round(e, f, g, ref h, a, b, c, ref d, w4,  0x650a7354u);
            w5  = NextW(w5,  w6,  w14, w3);  Round(d, e, f, ref g, h, a, b, ref c, w5,  0x766a0abbu);
            w6  = NextW(w6,  w7,  w15, w4);  Round(c, d, e, ref f, g, h, a, ref b, w6,  0x81c2c92eu);
            w7  = NextW(w7,  w8,  w0,  w5);  Round(b, c, d, ref e, f, g, h, ref a, w7,  0x92722c85u);
            w8  = NextW(w8,  w9,  w1,  w6);  Round(a, b, c, ref d, e, f, g, ref h, w8,  0xa2bfe8a1u);
            w9  = NextW(w9,  w10, w2,  w7);  Round(h, a, b, ref c, d, e, f, ref g, w9,  0xa81a664bu);
            w10 = NextW(w10, w11, w3,  w8);  Round(g, h, a, ref b, c, d, e, ref f, w10, 0xc24b8b70u);
            w11 = NextW(w11, w12, w4,  w9);  Round(f, g, h, ref a, b, c, d, ref e, w11, 0xc76c51a3u);
            w12 = NextW(w12, w13, w5,  w10); Round(e, f, g, ref h, a, b, c, ref d, w12, 0xd192e819u);
            w13 = NextW(w13, w14, w6,  w11); Round(d, e, f, ref g, h, a, b, ref c, w13, 0xd6990624u);
            w14 = NextW(w14, w15, w7,  w12); Round(c, d, e, ref f, g, h, a, ref b, w14, 0xf40e3585u);
            w15 = NextW(w15, w0,  w8,  w13); Round(b, c, d, ref e, f, g, h, ref a, w15, 0x106aa070u);

            // Rounds 48..63
            w0  = NextW(w0,  w1,  w9,  w14); Round(a, b, c, ref d, e, f, g, ref h, w0,  0x19a4c116u);
            w1  = NextW(w1,  w2,  w10, w15); Round(h, a, b, ref c, d, e, f, ref g, w1,  0x1e376c08u);
            w2  = NextW(w2,  w3,  w11, w0);  Round(g, h, a, ref b, c, d, e, ref f, w2,  0x2748774cu);
            w3  = NextW(w3,  w4,  w12, w1);  Round(f, g, h, ref a, b, c, d, ref e, w3,  0x34b0bcb5u);
            w4  = NextW(w4,  w5,  w13, w2);  Round(e, f, g, ref h, a, b, c, ref d, w4,  0x391c0cb3u);
            w5  = NextW(w5,  w6,  w14, w3);  Round(d, e, f, ref g, h, a, b, ref c, w5,  0x4ed8aa4au);
            w6  = NextW(w6,  w7,  w15, w4);  Round(c, d, e, ref f, g, h, a, ref b, w6,  0x5b9cca4fu);
            w7  = NextW(w7,  w8,  w0,  w5);  Round(b, c, d, ref e, f, g, h, ref a, w7,  0x682e6ff3u);
            w8  = NextW(w8,  w9,  w1,  w6);  Round(a, b, c, ref d, e, f, g, ref h, w8,  0x748f82eeu);
            w9  = NextW(w9,  w10, w2,  w7);  Round(h, a, b, ref c, d, e, f, ref g, w9,  0x78a5636fu);
            w10 = NextW(w10, w11, w3,  w8);  Round(g, h, a, ref b, c, d, e, ref f, w10, 0x84c87814u);
            w11 = NextW(w11, w12, w4,  w9);  Round(f, g, h, ref a, b, c, d, ref e, w11, 0x8cc70208u);
            w12 = NextW(w12, w13, w5,  w10); Round(e, f, g, ref h, a, b, c, ref d, w12, 0x90befffau);
            w13 = NextW(w13, w14, w6,  w11); Round(d, e, f, ref g, h, a, b, ref c, w13, 0xa4506cebu);
            w14 = NextW(w14, w15, w7,  w12); Round(c, d, e, ref f, g, h, a, ref b, w14, 0xbef9a3f7u);
            w15 = NextW(w15, w0,  w8,  w13); Round(b, c, d, ref e, f, g, h, ref a, w15, 0xc67178f2u);

            state.H0 += a;
            state.H1 += b;
            state.H2 += c;
            state.H3 += d;
            state.H4 += e;
            state.H5 += f;
            state.H6 += g;
            state.H7 += h;
        }

        w0 = w1 = w2 = w3 = w4 = w5 = w6 = w7 = 0;
        w8 = w9 = w10 = w11 = w12 = w13 = w14 = w15 = 0;
    }
}
