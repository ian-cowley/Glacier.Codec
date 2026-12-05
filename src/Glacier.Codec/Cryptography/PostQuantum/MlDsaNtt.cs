namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Glacier.Codec.Hardware;

/// <summary>
/// AVX-512 and AVX2 SIMD kernels for FIPS 204 ML-DSA polynomial NTT, INTT,
/// pointwise multiplication, and matrix-vector dot products modulo Q = 8,380,417.
/// </summary>
internal static unsafe class MlDsaNtt
{
    public const int N = 256;
    public const int Q = 8_380_417;
    public const int QInv = 58_728_449;   // Q * QInv ≡ 1 (mod 2^32)
    public const int R2ModQ = 2_365_951;  // (2^32)^2 mod Q
    public const int Inv256Mont = 16_382; // 256^-1 * 2^32 mod+- Q

    private static readonly Vector256<int> s_v256Q = Vector256.Create(Q);
    private static readonly Vector256<int> s_v256QInv = Vector256.Create(QInv);
    private static readonly Vector256<int> s_v256R2 = Vector256.Create(R2ModQ);
    private static readonly Vector256<int> s_v256Half = Vector256.Create(1 << 22);

    private static readonly Vector512<int> s_v512Q = Vector512.Create(Q);
    private static readonly Vector512<int> s_v512QInv = Vector512.Create(QInv);
    private static readonly Vector512<int> s_v512R2 = Vector512.Create(R2ModQ);
    private static readonly Vector512<int> s_v512Half = Vector512.Create(1 << 22);
    private static readonly Vector512<int> s_v512OddMask = Vector512.Create(
        0, -1, 0, -1, 0, -1, 0, -1, 0, -1, 0, -1, 0, -1, 0, -1);

    public static bool IsAvx512Supported
        => CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512F && CpuCapabilities.HasVector512;

    public static bool IsAvx2Supported
        => CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && CpuCapabilities.HasVector256;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> MontReduce256(Vector256<long> prodEven, Vector256<long> prodOdd)
    {
        Vector256<int> tEven = Avx2.MultiplyLow(prodEven.AsInt32(), s_v256QInv);
        Vector256<int> tOdd = Avx2.MultiplyLow(prodOdd.AsInt32(), s_v256QInv);
        Vector256<long> diffEven = Avx2.Subtract(prodEven, Avx2.Multiply(tEven, s_v256Q));
        Vector256<long> diffOdd = Avx2.Subtract(prodOdd, Avx2.Multiply(tOdd, s_v256Q));
        Vector256<int> resEven = Avx2.ShiftRightLogical(diffEven.AsUInt64(), 32).AsInt32();
        return Avx2.Blend(resEven, diffOdd.AsInt32(), 0xAA);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> MontMul256(Vector256<int> a, Vector256<int> b)
    {
        Vector256<long> prodEven = Avx2.Multiply(a, b);
        Vector256<int> aOdd = Avx2.ShiftRightLogical(a.AsUInt64(), 32).AsInt32();
        Vector256<int> bOdd = Avx2.ShiftRightLogical(b.AsUInt64(), 32).AsInt32();
        Vector256<long> prodOdd = Avx2.Multiply(aOdd, bOdd);
        return MontReduce256(prodEven, prodOdd);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> BarrettReduce256(Vector256<int> v)
    {
        Vector256<int> t = Avx2.ShiftRightArithmetic(Avx2.Add(v, s_v256Half), 23);
        return Avx2.Subtract(v, Avx2.MultiplyLow(t, s_v256Q));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> Canonicalize256(Vector256<int> v)
    {
        v = BarrettReduce256(v);
        v = Avx2.Add(v, Avx2.And(Avx2.ShiftRightArithmetic(v, 31), s_v256Q));
        Vector256<int> d = Avx2.Subtract(v, s_v256Q);
        return Avx2.Add(d, Avx2.And(Avx2.ShiftRightArithmetic(d, 31), s_v256Q));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector512<int> MontReduce512(Vector512<long> prodEven, Vector512<long> prodOdd)
    {
        Vector512<int> tEven = Avx512F.MultiplyLow(prodEven.AsInt32(), s_v512QInv);
        Vector512<int> tOdd = Avx512F.MultiplyLow(prodOdd.AsInt32(), s_v512QInv);
        Vector512<long> diffEven = Avx512F.Subtract(prodEven, Avx512F.Multiply(tEven, s_v512Q));
        Vector512<long> diffOdd = Avx512F.Subtract(prodOdd, Avx512F.Multiply(tOdd, s_v512Q));
        Vector512<int> resEven = Avx512F.ShiftRightLogical(diffEven.AsUInt64(), 32).AsInt32();
        return Vector512.ConditionalSelect(s_v512OddMask, diffOdd.AsInt32(), resEven);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector512<int> MontMul512(Vector512<int> a, Vector512<int> b)
    {
        Vector512<long> prodEven = Avx512F.Multiply(a, b);
        Vector512<int> aOdd = Avx512F.ShiftRightLogical(a.AsUInt64(), 32).AsInt32();
        Vector512<int> bOdd = Avx512F.ShiftRightLogical(b.AsUInt64(), 32).AsInt32();
        Vector512<long> prodOdd = Avx512F.Multiply(aOdd, bOdd);
        return MontReduce512(prodEven, prodOdd);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector512<int> BarrettReduce512(Vector512<int> v)
    {
        Vector512<int> t = Avx512F.ShiftRightArithmetic(Avx512F.Add(v, s_v512Half), 23);
        return Avx512F.Subtract(v, Avx512F.MultiplyLow(t, s_v512Q));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector512<int> Canonicalize512(Vector512<int> v)
    {
        v = BarrettReduce512(v);
        v = Avx512F.Add(v, Avx512F.And(Avx512F.ShiftRightArithmetic(v, 31), s_v512Q));
        Vector512<int> d = Avx512F.Subtract(v, s_v512Q);
        return Avx512F.Add(d, Avx512F.And(Avx512F.ShiftRightArithmetic(d, 31), s_v512Q));
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void ForwardNttAvx512(Span<int> w, ReadOnlySpan<int> zetasMont)
    {
        fixed (int* pw = w, pz = zetasMont)
        {
            for (int i = 0; i < N; i += 16)
            {
                Canonicalize512(Vector512.Load(pw + i)).Store(pw + i);
            }

            int m = 0;
            for (int len = 128; len >= 16; len >>= 1)
            {
                for (int start = 0; start < N; start += len << 1)
                {
                    Vector512<int> vZeta = Vector512.Create(pz[++m]);
                    for (int j = start; j < start + len; j += 16)
                    {
                        Vector512<int> a = Vector512.Load(pw + j);
                        Vector512<int> b = Vector512.Load(pw + j + len);
                        Vector512<int> t = MontMul512(vZeta, b);
                        Avx512F.Subtract(a, t).Store(pw + j + len);
                        Avx512F.Add(a, t).Store(pw + j);
                    }
                }
            }

            ForwardNttSmallAvx2(pw, pz, m);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void ForwardNttAvx2(Span<int> w, ReadOnlySpan<int> zetasMont)
    {
        fixed (int* pw = w, pz = zetasMont)
        {
            for (int i = 0; i < N; i += 8)
            {
                Avx2.Store(pw + i, Canonicalize256(Vector256.Load(pw + i)));
            }

            int m = 0;
            for (int len = 128; len >= 16; len >>= 1)
            {
                for (int start = 0; start < N; start += len << 1)
                {
                    Vector256<int> vZeta = Vector256.Create(pz[++m]);
                    for (int j = start; j < start + len; j += 8)
                    {
                        Vector256<int> a = Vector256.Load(pw + j);
                        Vector256<int> b = Vector256.Load(pw + j + len);
                        Vector256<int> t = MontMul256(vZeta, b);
                        Avx2.Store(pw + j + len, Avx2.Subtract(a, t));
                        Avx2.Store(pw + j, Avx2.Add(a, t));
                    }
                }
            }

            ForwardNttSmallAvx2(pw, pz, m);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ForwardNttSmallAvx2(int* pw, int* pz, int m)
    {
        // len = 8
        for (int start = 0; start < N; start += 16)
        {
            Vector256<int> vZeta = Vector256.Create(pz[++m]);
            Vector256<int> a = Vector256.Load(pw + start);
            Vector256<int> b = Vector256.Load(pw + start + 8);
            Vector256<int> t = MontMul256(vZeta, b);
            Avx2.Store(pw + start + 8, BarrettReduce256(Avx2.Subtract(a, t)));
            Avx2.Store(pw + start, BarrettReduce256(Avx2.Add(a, t)));
        }

        // len = 4
        for (int start = 0; start < N; start += 16)
        {
            Vector256<int> v0 = Vector256.Load(pw + start);
            Vector256<int> v1 = Vector256.Load(pw + start + 8);
            Vector256<int> a = Avx2.Permute2x128(v0, v1, 0x20);
            Vector256<int> b = Avx2.Permute2x128(v0, v1, 0x31);

            int z0 = pz[++m];
            int z1 = pz[++m];
            Vector256<int> vZeta = Vector256.Create(z0, z0, z0, z0, z1, z1, z1, z1);
            Vector256<int> t = MontMul256(vZeta, b);
            Vector256<int> outL = BarrettReduce256(Avx2.Add(a, t));
            Vector256<int> outR = BarrettReduce256(Avx2.Subtract(a, t));

            Avx2.Store(pw + start, Avx2.Permute2x128(outL, outR, 0x20));
            Avx2.Store(pw + start + 8, Avx2.Permute2x128(outL, outR, 0x31));
        }

        // len = 2
        for (int start = 0; start < N; start += 16)
        {
            Vector256<int> v0 = Vector256.Load(pw + start);
            Vector256<int> v1 = Vector256.Load(pw + start + 8);
            Vector256<int> a = Avx2.UnpackLow(v0.AsInt64(), v1.AsInt64()).AsInt32();
            Vector256<int> b = Avx2.UnpackHigh(v0.AsInt64(), v1.AsInt64()).AsInt32();

            int z0 = pz[++m];
            int z1 = pz[++m];
            int z2 = pz[++m];
            int z3 = pz[++m];
            Vector256<int> vZeta = Vector256.Create(z0, z0, z2, z2, z1, z1, z3, z3);
            Vector256<int> t = MontMul256(vZeta, b);
            Vector256<int> outL = BarrettReduce256(Avx2.Add(a, t));
            Vector256<int> outR = BarrettReduce256(Avx2.Subtract(a, t));

            Avx2.Store(pw + start, Avx2.UnpackLow(outL.AsInt64(), outR.AsInt64()).AsInt32());
            Avx2.Store(pw + start + 8, Avx2.UnpackHigh(outL.AsInt64(), outR.AsInt64()).AsInt32());
        }

        // len = 1
        for (int start = 0; start < N; start += 16)
        {
            Vector256<int> s0 = Avx2.Shuffle(Vector256.Load(pw + start), 0xD8);
            Vector256<int> s1 = Avx2.Shuffle(Vector256.Load(pw + start + 8), 0xD8);
            Vector256<int> a = Avx2.UnpackLow(s0.AsInt64(), s1.AsInt64()).AsInt32();
            Vector256<int> b = Avx2.UnpackHigh(s0.AsInt64(), s1.AsInt64()).AsInt32();

            int z0 = pz[++m]; int z1 = pz[++m]; int z2 = pz[++m]; int z3 = pz[++m];
            int z4 = pz[++m]; int z5 = pz[++m]; int z6 = pz[++m]; int z7 = pz[++m];
            Vector256<int> vZeta = Vector256.Create(z0, z1, z4, z5, z2, z3, z6, z7);
            Vector256<int> t = MontMul256(vZeta, b);
            Vector256<int> outL = Canonicalize256(Avx2.Add(a, t));
            Vector256<int> outR = Canonicalize256(Avx2.Subtract(a, t));

            Vector256<int> u0 = Avx2.UnpackLow(outL.AsInt64(), outR.AsInt64()).AsInt32();
            Vector256<int> u1 = Avx2.UnpackHigh(outL.AsInt64(), outR.AsInt64()).AsInt32();
            Avx2.Store(pw + start, Avx2.Shuffle(u0, 0xD8));
            Avx2.Store(pw + start + 8, Avx2.Shuffle(u1, 0xD8));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void InverseNttAvx512(Span<int> w, ReadOnlySpan<int> zetasMont)
    {
        fixed (int* pw = w, pz = zetasMont)
        {
            int m = InverseNttSmallAvx2(pw, pz, N);

            for (int len = 16; len <= 128; len <<= 1)
            {
                for (int start = 0; start < N; start += len << 1)
                {
                    Vector512<int> vZeta = Vector512.Create(pz[--m]);
                    for (int j = start; j < start + len; j += 16)
                    {
                        Vector512<int> a = Vector512.Load(pw + j);
                        Vector512<int> b = Vector512.Load(pw + j + len);
                        BarrettReduce512(Avx512F.Add(a, b)).Store(pw + j);
                        MontMul512(vZeta, Avx512F.Subtract(b, a)).Store(pw + j + len);
                    }
                }
            }

            Vector512<int> vInv256 = Vector512.Create(Inv256Mont);
            for (int i = 0; i < N; i += 16)
            {
                Canonicalize512(MontMul512(Vector512.Load(pw + i), vInv256)).Store(pw + i);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void InverseNttAvx2(Span<int> w, ReadOnlySpan<int> zetasMont)
    {
        fixed (int* pw = w, pz = zetasMont)
        {
            int m = InverseNttSmallAvx2(pw, pz, N);

            for (int len = 16; len <= 128; len <<= 1)
            {
                for (int start = 0; start < N; start += len << 1)
                {
                    Vector256<int> vZeta = Vector256.Create(pz[--m]);
                    for (int j = start; j < start + len; j += 8)
                    {
                        Vector256<int> a = Vector256.Load(pw + j);
                        Vector256<int> b = Vector256.Load(pw + j + len);
                        Avx2.Store(pw + j, BarrettReduce256(Avx2.Add(a, b)));
                        Avx2.Store(pw + j + len, MontMul256(vZeta, Avx2.Subtract(b, a)));
                    }
                }
            }

            Vector256<int> vInv256 = Vector256.Create(Inv256Mont);
            for (int i = 0; i < N; i += 8)
            {
                Avx2.Store(pw + i, Canonicalize256(MontMul256(Vector256.Load(pw + i), vInv256)));
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int InverseNttSmallAvx2(int* pw, int* pz, int m)
    {
        // len = 1
        for (int start = 0; start < N; start += 16)
        {
            Vector256<int> s0 = Avx2.Shuffle(Vector256.Load(pw + start), 0xD8);
            Vector256<int> s1 = Avx2.Shuffle(Vector256.Load(pw + start + 8), 0xD8);
            Vector256<int> a = Avx2.UnpackLow(s0.AsInt64(), s1.AsInt64()).AsInt32();
            Vector256<int> b = Avx2.UnpackHigh(s0.AsInt64(), s1.AsInt64()).AsInt32();

            int z0 = pz[--m]; int z1 = pz[--m]; int z2 = pz[--m]; int z3 = pz[--m];
            int z4 = pz[--m]; int z5 = pz[--m]; int z6 = pz[--m]; int z7 = pz[--m];
            Vector256<int> vZeta = Vector256.Create(z0, z1, z4, z5, z2, z3, z6, z7);

            Vector256<int> outL = BarrettReduce256(Avx2.Add(a, b));
            Vector256<int> outR = MontMul256(vZeta, Avx2.Subtract(b, a));

            Vector256<int> u0 = Avx2.UnpackLow(outL.AsInt64(), outR.AsInt64()).AsInt32();
            Vector256<int> u1 = Avx2.UnpackHigh(outL.AsInt64(), outR.AsInt64()).AsInt32();
            Avx2.Store(pw + start, Avx2.Shuffle(u0, 0xD8));
            Avx2.Store(pw + start + 8, Avx2.Shuffle(u1, 0xD8));
        }

        // len = 2
        for (int start = 0; start < N; start += 16)
        {
            Vector256<int> v0 = Vector256.Load(pw + start);
            Vector256<int> v1 = Vector256.Load(pw + start + 8);
            Vector256<int> a = Avx2.UnpackLow(v0.AsInt64(), v1.AsInt64()).AsInt32();
            Vector256<int> b = Avx2.UnpackHigh(v0.AsInt64(), v1.AsInt64()).AsInt32();

            int z0 = pz[--m]; int z1 = pz[--m]; int z2 = pz[--m]; int z3 = pz[--m];
            Vector256<int> vZeta = Vector256.Create(z0, z0, z2, z2, z1, z1, z3, z3);

            Vector256<int> outL = BarrettReduce256(Avx2.Add(a, b));
            Vector256<int> outR = MontMul256(vZeta, Avx2.Subtract(b, a));

            Avx2.Store(pw + start, Avx2.UnpackLow(outL.AsInt64(), outR.AsInt64()).AsInt32());
            Avx2.Store(pw + start + 8, Avx2.UnpackHigh(outL.AsInt64(), outR.AsInt64()).AsInt32());
        }

        // len = 4
        for (int start = 0; start < N; start += 16)
        {
            Vector256<int> v0 = Vector256.Load(pw + start);
            Vector256<int> v1 = Vector256.Load(pw + start + 8);
            Vector256<int> a = Avx2.Permute2x128(v0, v1, 0x20);
            Vector256<int> b = Avx2.Permute2x128(v0, v1, 0x31);

            int z0 = pz[--m]; int z1 = pz[--m];
            Vector256<int> vZeta = Vector256.Create(z0, z0, z0, z0, z1, z1, z1, z1);

            Vector256<int> outL = BarrettReduce256(Avx2.Add(a, b));
            Vector256<int> outR = MontMul256(vZeta, Avx2.Subtract(b, a));

            Avx2.Store(pw + start, Avx2.Permute2x128(outL, outR, 0x20));
            Avx2.Store(pw + start + 8, Avx2.Permute2x128(outL, outR, 0x31));
        }

        // len = 8
        for (int start = 0; start < N; start += 16)
        {
            Vector256<int> vZeta = Vector256.Create(pz[--m]);
            Vector256<int> a = Vector256.Load(pw + start);
            Vector256<int> b = Vector256.Load(pw + start + 8);
            Avx2.Store(pw + start, BarrettReduce256(Avx2.Add(a, b)));
            Avx2.Store(pw + start + 8, MontMul256(vZeta, Avx2.Subtract(b, a)));
        }

        return m;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void PolyPointwiseMulAvx512(ReadOnlySpan<int> a, ReadOnlySpan<int> b, Span<int> dest)
    {
        fixed (int* pa = a, pb = b, pd = dest)
        {
            for (int i = 0; i < N; i += 16)
            {
                Vector512<int> t = MontMul512(Vector512.Load(pa + i), Vector512.Load(pb + i));
                Canonicalize512(MontMul512(t, s_v512R2)).Store(pd + i);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void PolyPointwiseMulAvx2(ReadOnlySpan<int> a, ReadOnlySpan<int> b, Span<int> dest)
    {
        fixed (int* pa = a, pb = b, pd = dest)
        {
            for (int i = 0; i < N; i += 8)
            {
                Vector256<int> t = MontMul256(Vector256.Load(pa + i), Vector256.Load(pb + i));
                Avx2.Store(pd + i, Canonicalize256(MontMul256(t, s_v256R2)));
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void MatrixVectorMulNttAvx512(ReadOnlySpan<int> aHat, ReadOnlySpan<int> vHat, Span<int> wOut, int k, int l)
    {
        fixed (int* pa = aHat, pv = vHat, pw = wOut)
        {
            for (int i = 0; i < k; i++)
            {
                int* dst = pw + i * N;
                for (int c = 0; c < N; c += 16)
                {
                    Vector512<long> accEven = Vector512<long>.Zero;
                    Vector512<long> accOdd = Vector512<long>.Zero;
                    for (int j = 0; j < l; j++)
                    {
                        Vector512<int> va = Vector512.Load(pa + ((i * l + j) * N) + c);
                        Vector512<int> vv = Vector512.Load(pv + (j * N) + c);
                        accEven = Avx512F.Add(accEven, Avx512F.Multiply(va, vv));
                        Vector512<int> vaOdd = Avx512F.ShiftRightLogical(va.AsUInt64(), 32).AsInt32();
                        Vector512<int> vvOdd = Avx512F.ShiftRightLogical(vv.AsUInt64(), 32).AsInt32();
                        accOdd = Avx512F.Add(accOdd, Avx512F.Multiply(vaOdd, vvOdd));
                    }

                    Vector512<int> red = MontReduce512(accEven, accOdd);
                    Canonicalize512(MontMul512(red, s_v512R2)).Store(dst + c);
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void MatrixVectorMulNttAvx2(ReadOnlySpan<int> aHat, ReadOnlySpan<int> vHat, Span<int> wOut, int k, int l)
    {
        fixed (int* pa = aHat, pv = vHat, pw = wOut)
        {
            for (int i = 0; i < k; i++)
            {
                int* dst = pw + i * N;
                for (int c = 0; c < N; c += 8)
                {
                    Vector256<long> accEven = Vector256<long>.Zero;
                    Vector256<long> accOdd = Vector256<long>.Zero;
                    for (int j = 0; j < l; j++)
                    {
                        Vector256<int> va = Vector256.Load(pa + ((i * l + j) * N) + c);
                        Vector256<int> vv = Vector256.Load(pv + (j * N) + c);
                        accEven = Avx2.Add(accEven, Avx2.Multiply(va, vv));
                        Vector256<int> vaOdd = Avx2.ShiftRightLogical(va.AsUInt64(), 32).AsInt32();
                        Vector256<int> vvOdd = Avx2.ShiftRightLogical(vv.AsUInt64(), 32).AsInt32();
                        accOdd = Avx2.Add(accOdd, Avx2.Multiply(vaOdd, vvOdd));
                    }

                    Vector256<int> red = MontReduce256(accEven, accOdd);
                    Avx2.Store(dst + c, Canonicalize256(MontMul256(red, s_v256R2)));
                }
            }
        }
    }
}
