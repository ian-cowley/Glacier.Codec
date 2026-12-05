namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using Glacier.Codec.Hardware;
using Glacier.Codec.Memory;

/// <summary>
/// Common engine base class and factory for code-based HQC Round-4 (2024-02-23 / PQClean) KEMs
/// (Hamming Quasi-Cyclic: HQC-128, HQC-192, and HQC-256).
/// Uses constant-time Reed-Muller / Reed-Solomon decoding, PCLMULQDQ / Karatsuba F_2[X]/(X^n - 1) arithmetic,
/// Fujisaki-Okamoto implicit rejection, and <see cref="UnmanagedSlabPool"/> scratch for zero steady-state GC allocation.
/// </summary>
public abstract class HqcEngine : IKeyEncapsulationMechanism, IDisposable
{
    private const byte SeedExpanderDomain = 2;
    private const byte GFctDomain = 3;
    private const byte KFctDomain = 4;

    private static readonly Lazy<Hqc128> s_hqc128 = new(() => new Hqc128());
    private static readonly Lazy<Hqc192> s_hqc192 = new(() => new Hqc192());
    private static readonly Lazy<Hqc256> s_hqc256 = new(() => new Hqc256());

    /// <summary>Singleton instance of HQC-128 (NIST Security Level 1).</summary>
    public static Hqc128 Hqc128 => s_hqc128.Value;

    /// <summary>Singleton instance of HQC-192 (NIST Security Level 3).</summary>
    public static Hqc192 Hqc192 => s_hqc192.Value;

    /// <summary>Singleton instance of HQC-256 (NIST Security Level 5).</summary>
    public static Hqc256 Hqc256 => s_hqc256.Value;

    internal HqcParameters Params { get; }

    public abstract KemAlgorithm Algorithm { get; }
    public abstract string AlgorithmName { get; }
    public int PublicKeySizeInBytes => Params.PublicKeyBytes;
    public int SecretKeySizeInBytes => Params.SecretKeyBytes;
    public int CiphertextSizeInBytes => Params.CiphertextBytes;
    public int SharedSecretSizeInBytes => HqcParameters.SharedSecretBytes;

    private protected HqcEngine(HqcParameters parameters)
    {
        Params = parameters;
    }

    /// <summary>Generates a <see cref="KemKeyPair"/> backed by <see cref="SecureMemory"/>.</summary>
    public KemKeyPair CreateKeyPair() => KemFactory.CreateKeyPair(this);

    public abstract void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey);
    public abstract void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret);
    public abstract void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret);

    protected void KeyGenInternal(
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> sigma,
        ReadOnlySpan<byte> pkSeed,
        Span<byte> publicKey,
        Span<byte> secretKey)
    {
        HqcParameters p = Params;
        int n64 = p.VecNSize64;

        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(4 * n64 * sizeof(ulong));
        Span<ulong> buf = MemoryMarshal.Cast<byte, ulong>(lease.Span.Slice(0, 4 * n64 * sizeof(ulong)));
        buf.Clear();

        Span<ulong> x = buf.Slice(0, n64);
        Span<ulong> y = buf.Slice(n64, n64);
        Span<ulong> h = buf.Slice(2 * n64, n64);
        Span<ulong> s = buf.Slice(3 * n64, n64);

        var skExpander = new SeedExpander(skSeed);
        var pkExpander = new SeedExpander(pkSeed);
        try
        {
            VectSetRandomFixedWeight(ref skExpander, x, p.Omega, p);
            VectSetRandomFixedWeight(ref skExpander, y, p.Omega, p);

            VectSetRandom(ref pkExpander, h, p);
        }
        finally
        {
            skExpander.Dispose();
            pkExpander.Dispose();
        }

        HqcGf2x.VectMul(s, y, h, p);
        VectAdd(s, x, s, n64);

        pkSeed.CopyTo(publicKey.Slice(0, HqcParameters.SeedBytes));
        Store8Arr(publicKey.Slice(HqcParameters.SeedBytes, p.VecNSizeBytes), s);

        skSeed.CopyTo(secretKey.Slice(0, HqcParameters.SeedBytes));
        sigma.CopyTo(secretKey.Slice(HqcParameters.SeedBytes, p.K));
        publicKey.Slice(0, p.PublicKeyBytes).CopyTo(secretKey.Slice(HqcParameters.SeedBytes + p.K, p.PublicKeyBytes));
    }

    protected void EncapsInternal(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> m,
        ReadOnlySpan<byte> salt,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        HqcParameters p = Params;
        int n64 = p.VecNSize64;
        int n1n2_64 = p.VecN1N2Size64;

        Span<byte> theta = stackalloc byte[HqcParameters.SharedSecretBytes];

        int tmpBytes = p.K + p.PublicKeyBytes + HqcParameters.SaltBytes;
        int mcBytes = p.K + p.VecNSizeBytes + p.VecN1N2SizeBytes;
        int u64Bytes = (n64 + n1n2_64) * sizeof(ulong);
        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(u64Bytes + mcBytes + tmpBytes);
        Span<ulong> uvBuf = MemoryMarshal.Cast<byte, ulong>(lease.Span.Slice(0, u64Bytes));
        uvBuf.Clear();
        Span<ulong> u = uvBuf.Slice(0, n64);
        Span<ulong> v = uvBuf.Slice(n64, n1n2_64);
        Span<byte> mc = lease.Span.Slice(u64Bytes, mcBytes);
        Span<byte> tmp = lease.Span.Slice(u64Bytes + mcBytes, tmpBytes);

        try
        {
            m.CopyTo(tmp.Slice(0, p.K));
            publicKey.CopyTo(tmp.Slice(p.K, p.PublicKeyBytes));
            salt.CopyTo(tmp.Slice(p.K + p.PublicKeyBytes, HqcParameters.SaltBytes));
            Shake256_512_Ds(theta, tmp, GFctDomain);

            PkeEncrypt(u, v, m, theta.Slice(0, HqcParameters.SeedBytes), publicKey, p);

            m.CopyTo(mc.Slice(0, p.K));
            Store8Arr(mc.Slice(p.K, p.VecNSizeBytes), u);
            Store8Arr(mc.Slice(p.K + p.VecNSizeBytes, p.VecN1N2SizeBytes), v);
            Shake256_512_Ds(sharedSecret.Slice(0, HqcParameters.SharedSecretBytes), mc, KFctDomain);

            Store8Arr(ciphertext.Slice(0, p.VecNSizeBytes), u);
            Store8Arr(ciphertext.Slice(p.VecNSizeBytes, p.VecN1N2SizeBytes), v);
            salt.CopyTo(ciphertext.Slice(p.VecNSizeBytes + p.VecN1N2SizeBytes, HqcParameters.SaltBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(theta);
        }
    }

    protected void DecapsInternal(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        HqcParameters p = Params;
        int n64 = p.VecNSize64;
        int n1n2_64 = p.VecN1N2Size64;

        ReadOnlySpan<byte> pk = secretKey.Slice(HqcParameters.SeedBytes + p.K, p.PublicKeyBytes);
        Span<byte> sigma = stackalloc byte[p.K];
        Span<byte> theta = stackalloc byte[HqcParameters.SharedSecretBytes];

        int mcBytes = p.K + p.VecNSizeBytes + p.VecN1N2SizeBytes;
        int tmpBytes = p.K + p.PublicKeyBytes + HqcParameters.SaltBytes;
        int uv2Bytes = p.VecNSizeBytes + p.VecN1N2SizeBytes;
        int uvAll64Bytes = 2 * (n64 + n1n2_64) * sizeof(ulong);
        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(uvAll64Bytes + mcBytes + tmpBytes + uv2Bytes);
        Span<ulong> uvAll = MemoryMarshal.Cast<byte, ulong>(lease.Span.Slice(0, uvAll64Bytes));
        uvAll.Clear();
        Span<ulong> u = uvAll.Slice(0, n64);
        Span<ulong> v = uvAll.Slice(n64, n1n2_64);
        Span<ulong> u2 = uvAll.Slice(n64 + n1n2_64, n64);
        Span<ulong> v2 = uvAll.Slice(2 * n64 + n1n2_64, n1n2_64);
        Span<byte> mc = lease.Span.Slice(uvAll64Bytes, mcBytes);
        Span<byte> tmp = lease.Span.Slice(uvAll64Bytes + mcBytes, tmpBytes);
        Span<byte> u2Bytes = lease.Span.Slice(uvAll64Bytes + mcBytes + tmpBytes, p.VecNSizeBytes);
        Span<byte> v2Bytes = lease.Span.Slice(uvAll64Bytes + mcBytes + tmpBytes + p.VecNSizeBytes, p.VecN1N2SizeBytes);

        try
        {
            ReadOnlySpan<byte> rawUBytes = ciphertext.Slice(0, p.VecNSizeBytes);
            ReadOnlySpan<byte> rawVBytes = ciphertext.Slice(p.VecNSizeBytes, p.VecN1N2SizeBytes);
            Load8Arr(u, rawUBytes);
            u[n64 - 1] &= p.RedMask;
            Load8Arr(v, rawVBytes);
            ReadOnlySpan<byte> salt = ciphertext.Slice(p.VecNSizeBytes + p.VecN1N2SizeBytes, HqcParameters.SaltBytes);

            Span<byte> m = tmp.Slice(0, p.K);
            PkeDecrypt(m, sigma, u, v, secretKey, p);

            pk.CopyTo(tmp.Slice(p.K, p.PublicKeyBytes));
            salt.CopyTo(tmp.Slice(p.K + p.PublicKeyBytes, HqcParameters.SaltBytes));
            Shake256_512_Ds(theta, tmp, GFctDomain);

            PkeEncrypt(u2, v2, m, theta.Slice(0, HqcParameters.SeedBytes), pk, p);

            // Compare canonical raw ciphertext bytes (preserving rejection of non-zero padding bits >= N)
            Span<byte> uBytes = mc.Slice(p.K, p.VecNSizeBytes);
            Span<byte> vBytes = mc.Slice(p.K + p.VecNSizeBytes, p.VecN1N2SizeBytes);
            rawUBytes.CopyTo(uBytes);
            rawVBytes.CopyTo(vBytes);
            Store8Arr(u2Bytes, u2);
            Store8Arr(v2Bytes, v2);

            byte diff = 0;
            diff |= VectCompareConstantTime(uBytes, u2Bytes);
            diff |= VectCompareConstantTime(vBytes, v2Bytes);

            // mask = 0xFF if equal (diff == 0), 0x00 if unequal
            byte equalMask = unchecked((byte)(diff - 1));
            for (int i = 0; i < p.K; i++)
            {
                mc[i] = (byte)((m[i] & equalMask) | (sigma[i] & ~equalMask));
            }

            Shake256_512_Ds(sharedSecret.Slice(0, HqcParameters.SharedSecretBytes), mc, KFctDomain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sigma);
            CryptographicOperations.ZeroMemory(theta);
        }
    }

    private static void PkeEncrypt(
        Span<ulong> u,
        Span<ulong> v,
        ReadOnlySpan<byte> m,
        ReadOnlySpan<byte> thetaSeed,
        ReadOnlySpan<byte> publicKey,
        HqcParameters p)
    {
        int n64 = p.VecNSize64;
        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(7 * n64 * sizeof(ulong));
        Span<ulong> buf = MemoryMarshal.Cast<byte, ulong>(lease.Span.Slice(0, 7 * n64 * sizeof(ulong)));
        buf.Clear();

        Span<ulong> h = buf.Slice(0, n64);
        Span<ulong> s = buf.Slice(n64, n64);
        Span<ulong> r1 = buf.Slice(2 * n64, n64);
        Span<ulong> r2 = buf.Slice(3 * n64, n64);
        Span<ulong> e = buf.Slice(4 * n64, n64);
        Span<ulong> tmp1 = buf.Slice(5 * n64, n64);
        Span<ulong> tmp2 = buf.Slice(6 * n64, n64);

        var vecExpander = new SeedExpander(thetaSeed);
        var pkExpander = new SeedExpander(publicKey.Slice(0, HqcParameters.SeedBytes));
        try
        {
            VectSetRandom(ref pkExpander, h, p);
            Load8Arr(s, publicKey.Slice(HqcParameters.SeedBytes, p.VecNSizeBytes));
            s[n64 - 1] &= p.RedMask;

            VectSetRandomFixedWeight(ref vecExpander, r1, p.OmegaR, p);
            VectSetRandomFixedWeight(ref vecExpander, r2, p.OmegaR, p);
            VectSetRandomFixedWeight(ref vecExpander, e, p.OmegaE, p);
        }
        finally
        {
            pkExpander.Dispose();
            vecExpander.Dispose();
        }

        HqcGf2x.VectMul(u, r2, h, p);
        VectAdd(u, r1, u, n64);

        HqcCoding.CodeEncode(v, m, p);
        VectResize(tmp1, p.N, v, p.N1N2);

        HqcGf2x.VectMul(tmp2, r2, s, p);
        VectAdd(tmp2, e, tmp2, n64);
        VectAdd(tmp2, tmp1, tmp2, n64);
        VectResize(v, p.N1N2, tmp2, p.N);
    }

    private static void PkeDecrypt(
        Span<byte> m,
        Span<byte> sigma,
        ReadOnlySpan<ulong> u,
        ReadOnlySpan<ulong> v,
        ReadOnlySpan<byte> secretKey,
        HqcParameters p)
    {
        int n64 = p.VecNSize64;
        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(4 * n64 * sizeof(ulong));
        Span<ulong> buf = MemoryMarshal.Cast<byte, ulong>(lease.Span.Slice(0, 4 * n64 * sizeof(ulong)));
        buf.Clear();

        Span<ulong> x = buf.Slice(0, n64);
        Span<ulong> y = buf.Slice(n64, n64);
        Span<ulong> tmp1 = buf.Slice(2 * n64, n64);
        Span<ulong> tmp2 = buf.Slice(3 * n64, n64);

        secretKey.Slice(HqcParameters.SeedBytes, p.K).CopyTo(sigma);
        var skExpander = new SeedExpander(secretKey.Slice(0, HqcParameters.SeedBytes));
        try
        {
            VectSetRandomFixedWeight(ref skExpander, x, p.Omega, p);
            VectSetRandomFixedWeight(ref skExpander, y, p.Omega, p);
        }
        finally
        {
            skExpander.Dispose();
        }

        VectResize(tmp1, p.N, v, p.N1N2);
        HqcGf2x.VectMul(tmp2, y, u, p);
        VectAdd(tmp2, tmp1, tmp2, n64);

        HqcCoding.CodeDecode(m, tmp2, p);
    }

    private static void Shake256_512_Ds(Span<byte> output, ReadOnlySpan<byte> input, byte domain)
    {
        Span<byte> dom = stackalloc byte[1];
        dom[0] = domain;
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(input);
        sponge.Absorb(dom);
        sponge.Pad(0x1F);
        sponge.Squeeze(output.Slice(0, 64));
    }

    private struct SeedExpander : IDisposable
    {
        private KeccakSponge _sponge;

        public SeedExpander(ReadOnlySpan<byte> seed)
        {
            _sponge = new KeccakSponge(rateInBytes: 136);
            Span<byte> dom = stackalloc byte[1];
            dom[0] = SeedExpanderDomain;
            _sponge.Absorb(seed);
            _sponge.Absorb(dom);
            _sponge.Pad(0x1F);
        }

        public void Squeeze(Span<byte> output)
        {
            int remainder = output.Length & 7;
            int alignedLen = output.Length - remainder;
            if (alignedLen > 0)
            {
                _sponge.Squeeze(output.Slice(0, alignedLen));
            }
            if (remainder != 0)
            {
                Span<byte> tmp = stackalloc byte[8];
                _sponge.Squeeze(tmp);
                tmp.Slice(0, remainder).CopyTo(output.Slice(alignedLen, remainder));
                CryptographicOperations.ZeroMemory(tmp);
            }
        }

        public void Dispose() => _sponge.Dispose();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint CompareU32(uint v1, uint v2)
    {
        uint diff1 = unchecked(v1 - v2);
        uint diff2 = unchecked(v2 - v1);
        return 1u ^ ((diff1 | diff2) >> 31);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong SingleBitMask(uint pos)
    {
        ulong r = 1UL;
        ulong m0 = unchecked(0UL - (pos & 1u));
        r = (r & ~m0) | ((r << 1) & m0);
        ulong m1 = unchecked(0UL - ((pos >> 1) & 1u));
        r = (r & ~m1) | ((r << 2) & m1);
        ulong m2 = unchecked(0UL - ((pos >> 2) & 1u));
        r = (r & ~m2) | ((r << 4) & m2);
        ulong m3 = unchecked(0UL - ((pos >> 3) & 1u));
        r = (r & ~m3) | ((r << 8) & m3);
        ulong m4 = unchecked(0UL - ((pos >> 4) & 1u));
        r = (r & ~m4) | ((r << 16) & m4);
        ulong m5 = unchecked(0UL - ((pos >> 5) & 1u));
        r = (r & ~m5) | ((r << 32) & m5);
        return r;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint CondSub(uint r, uint n)
    {
        r = unchecked(r - n);
        uint mask = unchecked((uint)(-(int)(r >> 31)));
        return r + (n & mask);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint ReduceMod(uint a, int i, HqcParameters p)
    {
        uint q = (uint)(((ulong)a * p.MVal[i]) >> 32);
        uint n = (uint)(p.N - i);
        uint r = unchecked(a - q * n);
        return CondSub(r, n);
    }

    private static unsafe void VectSetRandomFixedWeight(ref SeedExpander ctx, Span<ulong> v, int weight, HqcParameters p)
    {
        Span<byte> randBytes = stackalloc byte[4 * p.OmegaR];
        Span<uint> support = stackalloc uint[p.OmegaR];
        Span<uint> indexTab = stackalloc uint[p.OmegaR];
        Span<ulong> bitTab = stackalloc ulong[p.OmegaR];

        try
        {
            ctx.Squeeze(randBytes.Slice(0, 4 * weight));

            for (int i = 0; i < weight; i++)
            {
                uint raw = (uint)(randBytes[4 * i] |
                                  (randBytes[4 * i + 1] << 8) |
                                  (randBytes[4 * i + 2] << 16) |
                                  (randBytes[4 * i + 3] << 24));
                support[i] = (uint)i + ReduceMod(raw, i, p);
            }

            for (int i = weight - 2; i >= 0; i--)
            {
                uint found = 0;
                for (int j = i + 1; j < weight; j++)
                {
                    found |= CompareU32(support[j], support[i]);
                }

                uint mask32 = unchecked(0u - found);
                support[i] = (mask32 & (uint)i) ^ (~mask32 & support[i]);
            }

            for (int i = 0; i < weight; i++)
            {
                indexTab[i] = support[i] >> 6;
                uint pos = support[i] & 0x3Fu;
                bitTab[i] = SingleBitMask(pos);
            }

            int vec64 = p.VecNSize64;
            int iWord = 0;
            fixed (ulong* pv = v)
            fixed (uint* pIdx = indexTab)
            fixed (ulong* pBit = bitTab)
            {
                if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512F && CpuCapabilities.HasVector512)
                {
                    Vector512<ulong> step8 = Vector512.Create(8UL);
                    Vector512<ulong> vIdx = Vector512.Create(0UL, 1UL, 2UL, 3UL, 4UL, 5UL, 6UL, 7UL);
                    for (; iWord + 8 <= vec64; iWord += 8)
                    {
                        Vector512<ulong> acc = Vector512<ulong>.Zero;
                        for (int j = 0; j < weight; j++)
                        {
                            Vector512<ulong> eq = Vector512.Equals(vIdx, Vector512.Create((ulong)pIdx[j]));
                            acc |= eq & Vector512.Create(pBit[j]);
                        }
                        (Vector512.Load(pv + iWord) | acc).Store(pv + iWord);
                        vIdx += step8;
                    }
                }
                else if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && CpuCapabilities.HasVector256)
                {
                    Vector256<ulong> step4 = Vector256.Create(4UL);
                    Vector256<ulong> vIdx = Vector256.Create(0UL, 1UL, 2UL, 3UL);
                    for (; iWord + 4 <= vec64; iWord += 4)
                    {
                        Vector256<ulong> acc = Vector256<ulong>.Zero;
                        for (int j = 0; j < weight; j++)
                        {
                            Vector256<ulong> eq = Vector256.Equals(vIdx, Vector256.Create((ulong)pIdx[j]));
                            acc |= eq & Vector256.Create(pBit[j]);
                        }
                        (Vector256.Load(pv + iWord) | acc).Store(pv + iWord);
                        vIdx += step4;
                    }
                }

                for (; iWord < vec64; iWord++)
                {
                    ulong val = 0;
                    for (int j = 0; j < weight; j++)
                    {
                        uint diff = unchecked((uint)iWord - pIdx[j]);
                        uint eq = 1u ^ ((diff | unchecked(0u - diff)) >> 31);
                        ulong mask64 = unchecked(0UL - eq);
                        val |= pBit[j] & mask64;
                    }
                    pv[iWord] |= val;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randBytes);
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(support));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(indexTab));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(bitTab));
        }
    }

    private static void VectSetRandom(ref SeedExpander ctx, Span<ulong> v, HqcParameters p)
    {
        Span<byte> randBytes = stackalloc byte[p.VecNSizeBytes];
        ctx.Squeeze(randBytes);
        Load8Arr(v, randBytes);
        v[p.VecNSize64 - 1] &= p.RedMask;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void VectAdd(Span<ulong> o, ReadOnlySpan<ulong> v1, ReadOnlySpan<ulong> v2, int size64)
    {
        for (int i = 0; i < size64; i++)
        {
            o[i] = v1[i] ^ v2[i];
        }
    }

    private static void VectResize(Span<ulong> o, int sizeOutBits, ReadOnlySpan<ulong> v, int sizeInBits)
    {
        int outWords = (sizeOutBits + 63) / 64;
        int inWords = (sizeInBits + 63) / 64;
        if (sizeInBits < sizeOutBits)
        {
            v.Slice(0, inWords).CopyTo(o);
            o.Slice(inWords, outWords - inWords).Clear();
        }
        else
        {
            v.Slice(0, outWords).CopyTo(o);
            int rem = sizeOutBits & 63;
            if (rem != 0)
            {
                o[outWords - 1] &= (1UL << rem) - 1UL;
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static byte VectCompareConstantTime(ReadOnlySpan<byte> v1, ReadOnlySpan<byte> v2)
    {
        int r = 0;
        for (int i = 0; i < v1.Length; i++)
        {
            r |= v1[i] ^ v2[i];
        }
        return (byte)((((uint)(r - 1)) >> 31) ^ 1u);
    }

    internal static void Load8Arr(Span<ulong> out64, ReadOnlySpan<byte> in8)
    {
        int inLen = in8.Length;
        int outLen = out64.Length;
        int indexIn = 0;
        int indexOut = 0;

        while (indexOut < outLen && indexIn + 8 <= inLen)
        {
            ulong ret = in8[indexIn + 7];
            for (int i = 6; i >= 0; i--)
            {
                ret = (ret << 8) | in8[indexIn + i];
            }
            out64[indexOut++] = ret;
            indexIn += 8;
        }

        if (indexIn >= inLen || indexOut >= outLen)
        {
            return;
        }

        ulong tail = in8[inLen - 1];
        for (int i = (inLen - indexIn) - 2; i >= 0; i--)
        {
            tail = (tail << 8) | in8[indexIn + i];
        }
        out64[indexOut] = tail;
    }

    internal static void Store8Arr(Span<byte> out8, ReadOnlySpan<ulong> in64)
    {
        int outLen = out8.Length;
        int inLen = in64.Length;
        int indexIn = 0;
        for (int indexOut = 0; indexOut < outLen && indexIn < inLen;)
        {
            out8[indexOut] = (byte)((in64[indexIn] >> ((indexOut & 7) * 8)) & 0xFFUL);
            indexOut++;
            if ((indexOut & 7) == 0)
            {
                indexIn++;
            }
        }
    }

    public void Dispose() { }
}
