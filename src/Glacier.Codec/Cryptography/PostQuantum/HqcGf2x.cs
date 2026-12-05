namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Glacier.Codec.Hardware;
using Glacier.Codec.Memory;

/// <summary>
/// Polynomial multiplication in F_2[X]/(X^n - 1) using Karatsuba decomposition
/// over PCLMULQDQ hardware carryless multiplication (with constant-time 4-bit windowed scalar fallback)
/// and <see cref="UnmanagedSlabPool"/> scratch buffers.
/// </summary>
internal static unsafe class HqcGf2x
{
    public static void VectMul(Span<ulong> o, ReadOnlySpan<ulong> v1, ReadOnlySpan<ulong> v2, HqcParameters p)
    {
        int n64 = p.VecNSize64;
        int totalUlongs = (n64 << 3) + (n64 << 1); // stack (8 * n64) + oKarat (2 * n64)
        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(totalUlongs * sizeof(ulong));
        Span<ulong> buf = MemoryMarshal.Cast<byte, ulong>(lease.Span.Slice(0, totalUlongs * sizeof(ulong)));
        buf.Clear();

        Span<ulong> oKarat = buf.Slice(0, n64 << 1);
        Span<ulong> stack = buf.Slice(n64 << 1, n64 << 3);

        fixed (ulong* oKaratPtr = oKarat)
        fixed (ulong* stackPtr = stack)
        fixed (ulong* aPtr = v1)
        fixed (ulong* bPtr = v2)
        {
            Karatsuba(oKaratPtr, aPtr, bPtr, n64, stackPtr);
        }

        Reduce(o, oKarat, p.N, n64, p.RedMask);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void BaseMul(ulong* c, ulong a, ulong b)
    {
        if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasPclmulqdq)
        {
            Vector128<ulong> prod = Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(a), Vector128.CreateScalar(b), 0x00);
            c[0] = prod.GetElement(0);
            c[1] = prod.GetElement(1);
            return;
        }

        BaseMulScalar(c, a, b);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void BaseMulScalar(ulong* c, ulong a, ulong b)
    {
        ulong* u = stackalloc ulong[16];
        u[0] = 0;
        u[1] = b & ((1UL << 60) - 1);
        u[2] = u[1] << 1;
        u[3] = u[2] ^ u[1];
        u[4] = u[2] << 1;
        u[5] = u[4] ^ u[1];
        u[6] = u[3] << 1;
        u[7] = u[6] ^ u[1];
        u[8] = u[4] << 1;
        u[9] = u[8] ^ u[1];
        u[10] = u[5] << 1;
        u[11] = u[10] ^ u[1];
        u[12] = u[6] << 1;
        u[13] = u[12] ^ u[1];
        u[14] = u[7] << 1;
        u[15] = u[14] ^ u[1];

        ulong g = 0;
        ulong tmp1 = a & 0x0FUL;
        for (int i = 0; i < 16; i++)
        {
            ulong tmp2 = unchecked(tmp1 - (ulong)i);
            ulong eqMask = unchecked(0UL - (1UL - ((tmp2 | unchecked(0UL - tmp2)) >> 63)));
            g ^= u[i] & eqMask;
        }

        ulong l = g;
        ulong h = 0;

        for (int i = 4; i < 64; i += 4)
        {
            g = 0;
            tmp1 = (a >> i) & 0x0FUL;
            for (int j = 0; j < 16; j++)
            {
                ulong tmp2 = unchecked(tmp1 - (ulong)j);
                ulong eqMask = unchecked(0UL - (1UL - ((tmp2 | unchecked(0UL - tmp2)) >> 63)));
                g ^= u[j] & eqMask;
            }
            l ^= g << i;
            h ^= g >> (64 - i);
        }

        ulong m0 = unchecked(0UL - ((b >> 60) & 1UL));
        ulong m1 = unchecked(0UL - ((b >> 61) & 1UL));
        ulong m2 = unchecked(0UL - ((b >> 62) & 1UL));
        ulong m3 = unchecked(0UL - ((b >> 63) & 1UL));

        l ^= (a << 60) & m0;
        h ^= (a >> 4) & m0;
        l ^= (a << 61) & m1;
        h ^= (a >> 3) & m1;
        l ^= (a << 62) & m2;
        h ^= (a >> 2) & m2;
        l ^= (a << 63) & m3;
        h ^= (a >> 1) & m3;

        c[0] = l;
        c[1] = h;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void Karatsuba(ulong* o, ulong* a, ulong* b, int size, ulong* stack)
    {
        if (size == 2 && CpuCapabilities.IsX86_64 && CpuCapabilities.HasPclmulqdqV256)
        {
            Vector256<ulong> va = Vector256.Create(a[0], a[1], a[0], a[1]);
            Vector256<ulong> vb = Vector256.Create(b[0], b[1], b[1], b[0]);
            Vector256<ulong> p00_01 = Pclmulqdq.V256.CarrylessMultiply(va, vb, 0x00);
            Vector256<ulong> p11_10 = Pclmulqdq.V256.CarrylessMultiply(va, vb, 0x11);
            ulong a0b0Lo = p00_01.GetElement(0);
            ulong a0b0Hi = p00_01.GetElement(1);
            ulong a0b1Lo = p00_01.GetElement(2);
            ulong a0b1Hi = p00_01.GetElement(3);
            ulong a1b1Lo = p11_10.GetElement(0);
            ulong a1b1Hi = p11_10.GetElement(1);
            ulong a1b0Lo = p11_10.GetElement(2);
            ulong a1b0Hi = p11_10.GetElement(3);
            o[0] = a0b0Lo;
            o[1] = a0b0Hi ^ a0b1Lo ^ a1b0Lo;
            o[2] = a1b1Lo ^ a0b1Hi ^ a1b0Hi;
            o[3] = a1b1Hi;
            return;
        }
        if (size == 1)
        {
            BaseMul(o, a[0], b[0]);
            return;
        }

        int sizeH = size / 2;
        int sizeL = (size + 1) / 2;

        ulong* alh = stack;
        ulong* blh = alh + sizeL;
        ulong* tmp1 = blh + sizeL;
        ulong* tmp2 = o + 2 * sizeL;

        stack += 4 * sizeL;

        ulong* ah = a + sizeL;
        ulong* bh = b + sizeL;

        Karatsuba(o, a, b, sizeL, stack);
        Karatsuba(tmp2, ah, bh, sizeH, stack);

        XorSlice(alh, a, ah, sizeH);
        XorSlice(blh, b, bh, sizeH);
        if (sizeH < sizeL)
        {
            alh[sizeH] = a[sizeH];
            blh[sizeH] = b[sizeH];
        }

        Karatsuba(tmp1, alh, blh, sizeL, stack);

        XorInPlace(tmp1, o, 2 * sizeL);
        XorInPlace(tmp1, tmp2, 2 * sizeH);
        XorInPlace(o + sizeL, tmp1, 2 * sizeL);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorSlice(ulong* dst, ulong* a, ulong* b, int count)
    {
        int i = 0;
        if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512F && CpuCapabilities.HasVector512)
        {
            for (; i + 8 <= count; i += 8)
            {
                (Vector512.Load(a + i) ^ Vector512.Load(b + i)).Store(dst + i);
            }
        }
        else if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && CpuCapabilities.HasVector256)
        {
            for (; i + 4 <= count; i += 4)
            {
                (Vector256.Load(a + i) ^ Vector256.Load(b + i)).Store(dst + i);
            }
        }
        for (; i < count; i++)
        {
            dst[i] = a[i] ^ b[i];
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorInPlace(ulong* dst, ulong* src, int count)
    {
        int i = 0;
        if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512F && CpuCapabilities.HasVector512)
        {
            for (; i + 8 <= count; i += 8)
            {
                (Vector512.Load(dst + i) ^ Vector512.Load(src + i)).Store(dst + i);
            }
        }
        else if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && CpuCapabilities.HasVector256)
        {
            for (; i + 4 <= count; i += 4)
            {
                (Vector256.Load(dst + i) ^ Vector256.Load(src + i)).Store(dst + i);
            }
        }
        for (; i < count; i++)
        {
            dst[i] ^= src[i];
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Reduce(Span<ulong> o, ReadOnlySpan<ulong> a, int n, int vecNSize64, ulong redMask)
    {
        int shift = n & 0x3F;
        int invShift = 64 - shift;
        for (int i = 0; i < vecNSize64; i++)
        {
            ulong r = a[i + vecNSize64 - 1] >> shift;
            ulong carry = a[i + vecNSize64] << invShift;
            o[i] = a[i] ^ r ^ carry;
        }

        o[vecNSize64 - 1] &= redMask;
    }
}
