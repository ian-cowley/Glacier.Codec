namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Glacier.Codec.Memory;

/// <summary>
/// Parameterized pure C# implementation of NIST FIPS 204 Module-Lattice-Based Digital Signature
/// Algorithm (ML-DSA-65 and ML-DSA-87), Native AOT &amp; trimming compatible with zero heap retention of secrets.
/// </summary>
public class MlDsaEngine : ISignatureAlgorithm
{
    internal const int N = 256;
    internal const int Q = 8_380_417;
    private const int D = 13;
    private const int Zeta = 1_753;
    private const int Inv256ModQ = 8_347_681; // 256^-1 mod 8380417
    private const int Gamma1 = 1 << 19;       // 524,288 (for ML-DSA-65 and ML-DSA-87)
    private const int Gamma2 = (Q - 1) / 32;  // 261,888
    private const int T1BytesPerPoly = 320;   // 10 bits/coeff
    private const int T0BytesPerPoly = 416;   // 13 bits/coeff
    private const int ZBytesPerPoly = 640;    // 20 bits/coeff
    private const int W1BytesPerPoly = 128;   // 4 bits/coeff
    private const int MaxRejectionAttempts = 1_000;

    private static readonly int[] s_zetas = PrecomputeZetas();
    private static readonly int[] s_zetasMont = PrecomputeZetasMont(s_zetas);

    public static MlDsaEngine MlDsa65 { get; } = new(
        SignatureAlgorithm.MlDsa65, "ML-DSA-65",
        k: 6, l: 5, eta: 4, tau: 49, beta: 196, omega: 55, cTildeBytes: 48);

    public static MlDsaEngine MlDsa87 { get; } = new(
        SignatureAlgorithm.MlDsa87, "ML-DSA-87",
        k: 8, l: 7, eta: 2, tau: 60, beta: 120, omega: 75, cTildeBytes: 64);

    private readonly int _k;
    private readonly int _l;
    private readonly int _eta;
    private readonly int _tau;
    private readonly int _beta;
    private readonly int _omega;
    private readonly int _cTildeBytes;
    private readonly int _sBytesPerPoly;

    public SignatureAlgorithm Algorithm { get; }
    public string AlgorithmName { get; }
    public int PublicKeySizeInBytes { get; }
    public int SecretKeySizeInBytes { get; }
    public int SignatureSizeInBytes { get; }

    internal MlDsaEngine(
        SignatureAlgorithm algorithm,
        string algorithmName,
        int k,
        int l,
        int eta,
        int tau,
        int beta,
        int omega,
        int cTildeBytes)
    {
        Algorithm = algorithm;
        AlgorithmName = algorithmName;
        _k = k;
        _l = l;
        _eta = eta;
        _tau = tau;
        _beta = beta;
        _omega = omega;
        _cTildeBytes = cTildeBytes;
        _sBytesPerPoly = eta == 4 ? 128 : 96; // 4 bits/coeff for eta=4, 3 bits/coeff for eta=2

        PublicKeySizeInBytes = 32 + (_k * T1BytesPerPoly);
        SecretKeySizeInBytes = 32 + 32 + 64 + ((_l + _k) * _sBytesPerPoly) + (_k * T0BytesPerPoly);
        SignatureSizeInBytes = _cTildeBytes + (_l * ZBytesPerPoly) + _omega + _k;
    }

    public void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length < PublicKeySizeInBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeySizeInBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeySizeInBytes} bytes.", nameof(secretKey));

        Span<byte> xi = stackalloc byte[32];
        RandomNumberGenerator.Fill(xi);
        try
        {
            KeyGenInternal(xi, publicKey, secretKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(xi);
        }
    }

    internal void KeyGenInternal(ReadOnlySpan<byte> xi32, Span<byte> publicKey, Span<byte> secretKey)
    {
        if (xi32.Length != 32)
            throw new ArgumentException("Seed xi must be 32 bytes.", nameof(xi32));

        Span<byte> seedIn = stackalloc byte[34];
        Span<byte> expanded = stackalloc byte[128];
        Span<byte> tr = stackalloc byte[64];

        int polyKL = _k * _l * N;
        int polyL = _l * N;
        int polyK = _k * N;
        int totalInts = polyKL + (2 * polyL) + (4 * polyK);
        using SlabLease scratch = UnmanagedSlabPool.Shared.Rent(totalInts * sizeof(int));
        Span<int> all = MemoryMarshal.Cast<byte, int>(scratch.Span.Slice(0, totalInts * sizeof(int)));
        Span<int> aHat = all.Slice(0, polyKL);
        Span<int> s1 = all.Slice(polyKL, polyL);
        Span<int> s2 = all.Slice(polyKL + polyL, polyK);
        Span<int> s1Hat = all.Slice(polyKL + polyL + polyK, polyL);
        Span<int> t = all.Slice(polyKL + (2 * polyL) + polyK, polyK);
        Span<int> t1 = all.Slice(polyKL + (2 * polyL) + (2 * polyK), polyK);
        Span<int> t0 = all.Slice(polyKL + (2 * polyL) + (3 * polyK), polyK);

        try
        {
            xi32.CopyTo(seedIn.Slice(0, 32));
            seedIn[32] = (byte)_k;
            seedIn[33] = (byte)_l;
            KeccakSponge.Shake256(seedIn, expanded);

            ReadOnlySpan<byte> rho = expanded.Slice(0, 32);
            ReadOnlySpan<byte> rhoPrime = expanded.Slice(32, 64);
            ReadOnlySpan<byte> kKey = expanded.Slice(96, 32);

            ExpandA(rho, aHat);
            ExpandS(rhoPrime, s1, s2);

            s1.CopyTo(s1Hat);
            for (int i = 0; i < _l; i++)
            {
                PolyNtt(s1Hat.Slice(i * N, N));
            }

            MatrixVectorMulNtt(aHat, s1Hat, t);
            for (int i = 0; i < _k; i++)
            {
                Span<int> tPoly = t.Slice(i * N, N);
                PolyInvNtt(tPoly);
                ReadOnlySpan<int> s2Poly = s2.Slice(i * N, N);
                Span<int> t1Poly = t1.Slice(i * N, N);
                Span<int> t0Poly = t0.Slice(i * N, N);
                for (int c = 0; c < N; c++)
                {
                    int val = ModQ(tPoly[c] + s2Poly[c]);
                    Power2Round(val, out int hi, out int lo);
                    t1Poly[c] = hi;
                    t0Poly[c] = lo;
                }
            }

            // Encode pk = rho || SimpleBitPack10(t1)
            Span<byte> pk = publicKey.Slice(0, PublicKeySizeInBytes);
            rho.CopyTo(pk.Slice(0, 32));
            for (int i = 0; i < _k; i++)
            {
                SimplePack10(t1.Slice(i * N, N), pk.Slice(32 + (i * T1BytesPerPoly), T1BytesPerPoly));
            }

            KeccakSponge.Shake256(pk, tr);

            // Encode sk = rho || K || tr || BitPack(s1, eta) || BitPack(s2, eta) || BitPack(t0, d)
            Span<byte> sk = secretKey.Slice(0, SecretKeySizeInBytes);
            int off = 0;
            rho.CopyTo(sk.Slice(off, 32)); off += 32;
            kKey.CopyTo(sk.Slice(off, 32)); off += 32;
            tr.CopyTo(sk.Slice(off, 64)); off += 64;

            for (int i = 0; i < _l; i++)
            {
                PackEta(s1.Slice(i * N, N), _eta, sk.Slice(off, _sBytesPerPoly));
                off += _sBytesPerPoly;
            }
            for (int i = 0; i < _k; i++)
            {
                PackEta(s2.Slice(i * N, N), _eta, sk.Slice(off, _sBytesPerPoly));
                off += _sBytesPerPoly;
            }
            for (int i = 0; i < _k; i++)
            {
                PackT0(t0.Slice(i * N, N), sk.Slice(off, T0BytesPerPoly));
                off += T0BytesPerPoly;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seedIn);
            CryptographicOperations.ZeroMemory(expanded);
            CryptographicOperations.ZeroMemory(tr);
            all.Clear();
        }
    }

    public void Sign(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
            throw new ArgumentException("Signature context must be at most 255 bytes.", nameof(context));

        Span<byte> rnd = stackalloc byte[32];
        RandomNumberGenerator.Fill(rnd);
        try
        {
            SignWithContextAndRandom(secretKey, message, context, rnd, signature);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rnd);
        }
    }

    public void SignDeterministic(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
            throw new ArgumentException("Signature context must be at most 255 bytes.", nameof(context));

        Span<byte> rnd = stackalloc byte[32];
        rnd.Clear();
        SignWithContextAndRandom(secretKey, message, context, rnd, signature);
    }

    private void SignWithContextAndRandom(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> rnd32,
        Span<byte> signature)
    {
        if (secretKey.Length != SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key must be {SecretKeySizeInBytes} bytes.", nameof(secretKey));
        if (signature.Length < SignatureSizeInBytes)
            throw new ArgumentException($"Signature buffer must be at least {SignatureSizeInBytes} bytes.", nameof(signature));
        if (signature.Overlaps(secretKey) || signature.Overlaps(message) || signature.Overlaps(context))
            throw new ArgumentException("Signature destination must not overlap input spans.", nameof(signature));

        Span<byte> mu = stackalloc byte[64];
        ReadOnlySpan<byte> tr = secretKey.Slice(64, 64);

        try
        {
            ComputeMuWithContext(tr, context, message, mu);
            SignFromMu(secretKey, mu, rnd32, signature);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mu);
        }
    }

    internal void SignInternal(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> formattedMessagePrime,
        ReadOnlySpan<byte> rnd32,
        Span<byte> signature)
    {
        if (secretKey.Length != SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key must be {SecretKeySizeInBytes} bytes.", nameof(secretKey));
        if (rnd32.Length != 32)
            throw new ArgumentException("Randomness rnd must be 32 bytes.", nameof(rnd32));
        if (signature.Length < SignatureSizeInBytes)
            throw new ArgumentException($"Signature buffer must be at least {SignatureSizeInBytes} bytes.", nameof(signature));

        Span<byte> mu = stackalloc byte[64];
        try
        {
            using var sponge = new KeccakSponge(rateInBytes: 136);
            sponge.Absorb(secretKey.Slice(64, 64)); // tr
            sponge.Absorb(formattedMessagePrime);
            sponge.Pad(0x1F);
            sponge.Squeeze(mu);

            SignFromMu(secretKey, mu, rnd32, signature);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mu);
        }
    }

    private void SignFromMu(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> mu64,
        ReadOnlySpan<byte> rnd32,
        Span<byte> signature)
    {
        ReadOnlySpan<byte> rho = secretKey.Slice(0, 32);
        ReadOnlySpan<byte> kKey = secretKey.Slice(32, 32);

        int polyKL = _k * _l * N;
        int polyL = _l * N;
        int polyK = _k * N;
        int totalInts = polyKL + (4 * polyL) + (6 * polyK) + (5 * N);
        int w1PackedBytes = _k * W1BytesPerPoly;
        int intBytes = totalInts * sizeof(int);
        using SlabLease scratch = UnmanagedSlabPool.Shared.Rent(intBytes + w1PackedBytes);
        Span<int> all = MemoryMarshal.Cast<byte, int>(scratch.Span.Slice(0, intBytes));
        Span<byte> w1Packed = scratch.Span.Slice(intBytes, w1PackedBytes);

        int cursor = 0;
        Span<int> s1 = all.Slice(cursor, polyL); cursor += polyL;
        Span<int> s2 = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> t0 = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> aHat = all.Slice(cursor, polyKL); cursor += polyKL;
        Span<int> y = all.Slice(cursor, polyL); cursor += polyL;
        Span<int> yHat = all.Slice(cursor, polyL); cursor += polyL;
        Span<int> w = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> w1 = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> z = all.Slice(cursor, polyL); cursor += polyL;
        Span<int> r0 = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> h = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> c = all.Slice(cursor, N); cursor += N;
        Span<int> cHat = all.Slice(cursor, N); cursor += N;
        Span<int> cs1Poly = all.Slice(cursor, N); cursor += N;
        Span<int> cs2Poly = all.Slice(cursor, N); cursor += N;
        Span<int> ct0Poly = all.Slice(cursor, N);

        Span<byte> rhoPrimePrime = stackalloc byte[64];
        Span<byte> rhoPPSeed = stackalloc byte[32 + 32 + 64];
        Span<byte> cTilde = stackalloc byte[_cTildeBytes];

        try
        {
            int off = 128;
            for (int i = 0; i < _l; i++)
            {
                if (!TryUnpackEta(secretKey.Slice(off, _sBytesPerPoly), _eta, s1.Slice(i * N, N)))
                    throw new CryptographicException("Invalid or corrupted ML-DSA secret key (s1 out of bounds).");
                off += _sBytesPerPoly;
            }
            for (int i = 0; i < _k; i++)
            {
                if (!TryUnpackEta(secretKey.Slice(off, _sBytesPerPoly), _eta, s2.Slice(i * N, N)))
                    throw new CryptographicException("Invalid or corrupted ML-DSA secret key (s2 out of bounds).");
                off += _sBytesPerPoly;
            }
            for (int i = 0; i < _k; i++)
            {
                UnpackT0(secretKey.Slice(off, T0BytesPerPoly), t0.Slice(i * N, N));
                off += T0BytesPerPoly;
            }

            for (int i = 0; i < _l; i++) PolyNtt(s1.Slice(i * N, N));
            for (int i = 0; i < _k; i++)
            {
                PolyNtt(s2.Slice(i * N, N));
                PolyNtt(t0.Slice(i * N, N));
            }

            ExpandA(rho, aHat);

            kKey.CopyTo(rhoPPSeed.Slice(0, 32));
            rnd32.CopyTo(rhoPPSeed.Slice(32, 32));
            mu64.CopyTo(rhoPPSeed.Slice(64, 64));
            KeccakSponge.Shake256(rhoPPSeed, rhoPrimePrime);

            int kappa = 0;
            for (int attempt = 0; attempt < MaxRejectionAttempts; attempt++, kappa += _l)
            {
                ExpandMask(rhoPrimePrime, kappa, y);
                y.CopyTo(yHat);
                for (int i = 0; i < _l; i++) PolyNtt(yHat.Slice(i * N, N));

                MatrixVectorMulNtt(aHat, yHat, w);
                for (int i = 0; i < _k; i++)
                {
                    Span<int> wPoly = w.Slice(i * N, N);
                    PolyInvNtt(wPoly);
                    Span<int> w1Poly = w1.Slice(i * N, N);
                    for (int j = 0; j < N; j++)
                    {
                        Decompose(wPoly[j], out int hi, out _);
                        w1Poly[j] = hi;
                    }
                    SimplePack4(w1Poly, w1Packed.Slice(i * W1BytesPerPoly, W1BytesPerPoly));
                }

                using (var cSponge = new KeccakSponge(rateInBytes: 136))
                {
                    cSponge.Absorb(mu64);
                    cSponge.Absorb(w1Packed);
                    cSponge.Pad(0x1F);
                    cSponge.Squeeze(cTilde);
                }

                SampleInBall(cTilde, c);
                c.CopyTo(cHat);
                PolyNtt(cHat);

                int rejectMask = 0;
                int zLimit = Gamma1 - _beta;
                for (int i = 0; i < _l; i++)
                {
                    PolyPointwiseMul(cHat, s1.Slice(i * N, N), cs1Poly);
                    PolyInvNtt(cs1Poly);
                    Span<int> zPoly = z.Slice(i * N, N);
                    ReadOnlySpan<int> yPoly = y.Slice(i * N, N);
                    for (int j = 0; j < N; j++)
                    {
                        int cs1Val = CenterModQ(cs1Poly[j]);
                        int yVal = CenterModQ(yPoly[j]);
                        int zSigned = yVal + cs1Val;
                        rejectMask |= (zLimit - 1 - AbsConstantTime(zSigned)) >> 31;
                        zPoly[j] = zSigned;
                    }
                }

                int r0Limit = Gamma2 - _beta;
                int hintCount = 0;
                for (int i = 0; i < _k; i++)
                {
                    PolyPointwiseMul(cHat, s2.Slice(i * N, N), cs2Poly);
                    PolyInvNtt(cs2Poly);
                    ReadOnlySpan<int> wPoly = w.Slice(i * N, N);
                    Span<int> r0Poly = r0.Slice(i * N, N);
                    for (int j = 0; j < N; j++)
                    {
                        int wMinusCs2 = ModQ(wPoly[j] - cs2Poly[j]);
                        Decompose(wMinusCs2, out _, out int r0Signed);
                        rejectMask |= (r0Limit - 1 - AbsConstantTime(r0Signed)) >> 31;
                        r0Poly[j] = wMinusCs2;
                    }

                    PolyPointwiseMul(cHat, t0.Slice(i * N, N), ct0Poly);
                    PolyInvNtt(ct0Poly);
                    Span<int> hPoly = h.Slice(i * N, N);
                    for (int j = 0; j < N; j++)
                    {
                        int ct0Signed = CenterModQ(ct0Poly[j]);
                        rejectMask |= (Gamma2 - 1 - AbsConstantTime(ct0Signed)) >> 31;

                        int negCt0 = ModQ(-ct0Signed);
                        int wMinusCs2PlusCt0 = ModQ(r0Poly[j] + ct0Signed);
                        int bit = MakeHint(negCt0, wMinusCs2PlusCt0);
                        hPoly[j] = bit;
                        hintCount += bit;
                    }
                }
                rejectMask |= (_omega - hintCount) >> 31;
                if (rejectMask != 0) continue;

                // Encode signature = cTilde || BitPackZ(z) || HintBitPack(h)
                Span<byte> sig = signature.Slice(0, SignatureSizeInBytes);
                cTilde.CopyTo(sig.Slice(0, _cTildeBytes));
                int sOff = _cTildeBytes;
                for (int i = 0; i < _l; i++)
                {
                    PackZ(z.Slice(i * N, N), sig.Slice(sOff, ZBytesPerPoly));
                    sOff += ZBytesPerPoly;
                }
                PackHints(h, sig.Slice(sOff, _omega + _k));
                return;
            }

            throw new CryptographicException("ML-DSA signing exceeded deterministic rejection sampling ceiling (corrupt secret key).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rhoPrimePrime);
            CryptographicOperations.ZeroMemory(rhoPPSeed);
            CryptographicOperations.ZeroMemory(cTilde);
            all.Clear();
            w1Packed.Clear();
        }
    }

    public bool Verify(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
            throw new ArgumentException("Signature context must be at most 255 bytes.", nameof(context));
        if (publicKey.Length != PublicKeySizeInBytes || signature.Length != SignatureSizeInBytes)
            return false;

        Span<byte> tr = stackalloc byte[64];
        Span<byte> mu = stackalloc byte[64];
        KeccakSponge.Shake256(publicKey, tr);
        ComputeMuWithContext(tr, context, message, mu);
        return VerifyFromMu(publicKey, mu, signature);
    }

    internal bool VerifyInternal(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> formattedMessagePrime,
        ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != PublicKeySizeInBytes || signature.Length != SignatureSizeInBytes)
            return false;

        Span<byte> tr = stackalloc byte[64];
        Span<byte> mu = stackalloc byte[64];
        KeccakSponge.Shake256(publicKey, tr);

        using (var sponge = new KeccakSponge(rateInBytes: 136))
        {
            sponge.Absorb(tr);
            sponge.Absorb(formattedMessagePrime);
            sponge.Pad(0x1F);
            sponge.Squeeze(mu);
        }

        return VerifyFromMu(publicKey, mu, signature);
    }

    private bool VerifyFromMu(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> mu64, ReadOnlySpan<byte> signature)
    {
        ReadOnlySpan<byte> rho = publicKey.Slice(0, 32);
        ReadOnlySpan<byte> cTilde = signature.Slice(0, _cTildeBytes);

        int polyKL = _k * _l * N;
        int polyL = _l * N;
        int polyK = _k * N;
        int totalInts = polyKL + polyL + (3 * polyK) + (3 * N);
        using SlabLease scratch = UnmanagedSlabPool.Shared.Rent(totalInts * sizeof(int));
        Span<int> all = MemoryMarshal.Cast<byte, int>(scratch.Span.Slice(0, totalInts * sizeof(int)));

        int cursor = 0;
        Span<int> aHat = all.Slice(cursor, polyKL); cursor += polyKL;
        Span<int> z = all.Slice(cursor, polyL); cursor += polyL;
        Span<int> h = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> t1 = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> wApprox = all.Slice(cursor, polyK); cursor += polyK;
        Span<int> cHat = all.Slice(cursor, N); cursor += N;
        Span<int> ct1Poly = all.Slice(cursor, N); cursor += N;
        Span<int> w1Poly = all.Slice(cursor, N);

        int zOff = _cTildeBytes;
        int zBound = Gamma1 - _beta;
        for (int i = 0; i < _l; i++)
        {
            if (!TryUnpackZ(signature.Slice(zOff, ZBytesPerPoly), zBound, z.Slice(i * N, N)))
            {
                return false;
            }
            zOff += ZBytesPerPoly;
        }

        if (!TryUnpackHints(signature.Slice(zOff, _omega + _k), h))
        {
            return false;
        }

        for (int i = 0; i < _k; i++)
        {
            Span<int> t1Poly = t1.Slice(i * N, N);
            SimpleUnpack10(publicKey.Slice(32 + (i * T1BytesPerPoly), T1BytesPerPoly), t1Poly);
            for (int j = 0; j < N; j++)
            {
                t1Poly[j] = ModQ((long)t1Poly[j] << D);
            }
            PolyNtt(t1Poly);
        }

        ExpandA(rho, aHat);

        for (int i = 0; i < _l; i++)
        {
            Span<int> zPoly = z.Slice(i * N, N);
            for (int j = 0; j < N; j++)
            {
                zPoly[j] = ModQ(zPoly[j]);
            }
            PolyNtt(zPoly);
        }

        SampleInBall(cTilde, cHat);
        PolyNtt(cHat);

        MatrixVectorMulNtt(aHat, z, wApprox);

        Span<byte> w1Packed = stackalloc byte[_k * W1BytesPerPoly];

        for (int i = 0; i < _k; i++)
        {
            PolyPointwiseMul(cHat, t1.Slice(i * N, N), ct1Poly);
            Span<int> wPoly = wApprox.Slice(i * N, N);
            for (int j = 0; j < N; j++)
            {
                wPoly[j] = ModQ(wPoly[j] - ct1Poly[j]);
            }
            PolyInvNtt(wPoly);

            ReadOnlySpan<int> hPoly = h.Slice(i * N, N);
            for (int j = 0; j < N; j++)
            {
                w1Poly[j] = UseHint(hPoly[j], wPoly[j]);
            }
            SimplePack4(w1Poly, w1Packed.Slice(i * W1BytesPerPoly, W1BytesPerPoly));
        }

        Span<byte> cTildePrime = stackalloc byte[_cTildeBytes];
        using (var sponge = new KeccakSponge(rateInBytes: 136))
        {
            sponge.Absorb(mu64);
            sponge.Absorb(w1Packed);
            sponge.Pad(0x1F);
            sponge.Squeeze(cTildePrime);
        }

        return CryptographicOperations.FixedTimeEquals(cTilde, cTildePrime);
    }

    private static void ComputeMuWithContext(
        ReadOnlySpan<byte> tr64,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> message,
        Span<byte> muDest64)
    {
        Span<byte> prefix = [0x00, (byte)context.Length];
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(tr64);
        sponge.Absorb(prefix);
        sponge.Absorb(context);
        sponge.Absorb(message);
        sponge.Pad(0x1F);
        sponge.Squeeze(muDest64);
    }

    private void ExpandA(ReadOnlySpan<byte> rho32, Span<int> aHat)
    {
        int total = _k * _l;
        Span<byte> jCoords = stackalloc byte[total];
        Span<byte> iCoords = stackalloc byte[total];
        int idx = 0;
        for (int i = 0; i < _k; i++)
        {
            for (int j = 0; j < _l; j++)
            {
                jCoords[idx] = (byte)j;
                iCoords[idx] = (byte)i;
                idx++;
            }
        }
        KeccakBatched.ExpandABatchMlDsa(rho32, jCoords, iCoords, aHat, total);
    }

    private void ExpandS(ReadOnlySpan<byte> rhoPrime64, Span<int> s1, Span<int> s2)
    {
        const int batchBlockBytes = 3 * 136; // 408 bytes covers >=99.99% of eta=2 and eta=4 polynomials
        int total = _l + _k;
        Span<byte> seed = stackalloc byte[66];
        Span<byte> block = stackalloc byte[136];
        using SlabLease batchLease = UnmanagedSlabPool.Shared.Rent(total * batchBlockBytes);
        Span<byte> batchOut = batchLease.Span.Slice(0, total * batchBlockBytes);
        rhoPrime64.CopyTo(seed.Slice(0, 64));

        try
        {
            KeccakBatched.Shake256Seed66Batch(rhoPrime64, 0, total, batchBlockBytes, batchOut);

            for (int r = 0; r < total; r++)
            {
                Span<int> dst = r < _l
                    ? s1.Slice(r * N, N)
                    : s2.Slice((r - _l) * N, N);

                ReadOnlySpan<byte> laneBytes = batchOut.Slice(r * batchBlockBytes, batchBlockBytes);
                int count = 0;
                for (int p = 0; p < batchBlockBytes && count < N; p++)
                {
                    int z0 = laneBytes[p] & 0x0F;
                    int z1 = laneBytes[p] >> 4;
                    if (TryMapBoundedS(z0, _eta, out int c0))
                        dst[count++] = c0;
                    if (count < N && TryMapBoundedS(z1, _eta, out int c1))
                        dst[count++] = c1;
                }

                if (count < N)
                {
                    // Extremely rare tail: re-squeeze via scalar sponge to avoid skipping ahead of 408 bytes
                    BinaryPrimitives.WriteUInt16LittleEndian(seed.Slice(64, 2), (ushort)r);
                    using var sponge = new KeccakSponge(rateInBytes: 136);
                    sponge.Absorb(seed);
                    sponge.Pad(0x1F);

                    count = 0;
                    while (count < N)
                    {
                        sponge.Squeeze(block);
                        for (int p = 0; p < 136 && count < N; p++)
                        {
                            int z0 = block[p] & 0x0F;
                            int z1 = block[p] >> 4;
                            if (TryMapBoundedS(z0, _eta, out int c0))
                                dst[count++] = c0;
                            if (count < N && TryMapBoundedS(z1, _eta, out int c1))
                                dst[count++] = c1;
                        }
                    }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static bool TryMapBoundedS(int z, int eta, out int coeff)
    {
        if (eta == 2)
        {
            if (z < 15)
            {
                // Branchless z % 5 for 0 <= z < 15: q = floor(z * 205 / 1024)
                int q5 = (z * 205) >> 10;
                coeff = 2 - (z - 5 * q5);
                return true;
            }
        }
        else // eta == 4
        {
            if (z < 9)
            {
                coeff = 4 - z;
                return true;
            }
        }

        coeff = 0;
        return false;
    }

    private void ExpandMask(ReadOnlySpan<byte> rhoPrimePrime64, int kappa, Span<int> y)
    {
        Span<byte> vBatch = stackalloc byte[_l * ZBytesPerPoly];
        try
        {
            KeccakBatched.Shake256Seed66Batch(rhoPrimePrime64, kappa, _l, ZBytesPerPoly, vBatch);
            for (int r = 0; r < _l; r++)
            {
                UnpackGamma1(vBatch.Slice(r * ZBytesPerPoly, ZBytesPerPoly), y.Slice(r * N, N));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vBatch);
        }
    }

    private void SampleInBall(ReadOnlySpan<byte> rho, Span<int> c)
    {
        c.Clear();
        Span<byte> block = stackalloc byte[136];
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(rho);
        sponge.Pad(0x1F);

        sponge.Squeeze(block);
        ulong signs = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(0, 8));
        int pos = 8;

        for (int i = N - _tau; i < N; i++)
        {
            int j;
            while (true)
            {
                if (pos >= 136)
                {
                    sponge.Squeeze(block);
                    pos = 0;
                }
                j = block[pos++];
                if (j <= i)
                {
                    break;
                }
            }

            c[i] = c[j];
            int sBit = (int)(signs & 1UL);
            c[j] = sBit == 1 ? Q - 1 : 1; // 1 - 2*s mod q
            signs >>= 1;
        }
    }

    private void MatrixVectorMulNtt(ReadOnlySpan<int> aHat, ReadOnlySpan<int> vHat, Span<int> wOut)
    {
        if (MlDsaNtt.IsAvx512Supported)
        {
            MlDsaNtt.MatrixVectorMulNttAvx512(aHat, vHat, wOut, _k, _l);
            return;
        }
        if (MlDsaNtt.IsAvx2Supported)
        {
            MlDsaNtt.MatrixVectorMulNttAvx2(aHat, vHat, wOut, _k, _l);
            return;
        }

        for (int i = 0; i < _k; i++)
        {
            Span<int> acc = wOut.Slice(i * N, N);
            acc.Clear();
            for (int j = 0; j < _l; j++)
            {
                ReadOnlySpan<int> aPoly = aHat.Slice(((i * _l) + j) * N, N);
                ReadOnlySpan<int> vPoly = vHat.Slice(j * N, N);
                for (int c = 0; c < N; c++)
                {
                    long prod = (long)aPoly[c] * vPoly[c];
                    acc[c] = ModQ(acc[c] + prod);
                }
            }
        }
    }

    private static void PolyPointwiseMul(ReadOnlySpan<int> a, ReadOnlySpan<int> b, Span<int> dest)
    {
        if (MlDsaNtt.IsAvx512Supported)
        {
            MlDsaNtt.PolyPointwiseMulAvx512(a, b, dest);
            return;
        }
        if (MlDsaNtt.IsAvx2Supported)
        {
            MlDsaNtt.PolyPointwiseMulAvx2(a, b, dest);
            return;
        }

        for (int i = 0; i < N; i++)
        {
            dest[i] = ModQ((long)a[i] * b[i]);
        }
    }

    internal static void PolyNtt(Span<int> w)
    {
        if (MlDsaNtt.IsAvx512Supported)
        {
            MlDsaNtt.ForwardNttAvx512(w, s_zetasMont);
            return;
        }
        if (MlDsaNtt.IsAvx2Supported)
        {
            MlDsaNtt.ForwardNttAvx2(w, s_zetasMont);
            return;
        }

        // Convert any negative centered reps into [0, Q-1]
        for (int i = 0; i < N; i++)
        {
            w[i] = ModQ(w[i]);
        }

        int m = 0;
        for (int len = 128; len >= 1; len >>= 1)
        {
            for (int start = 0; start < N; start += len << 1)
            {
                m++;
                int z = s_zetas[m];
                for (int j = start; j < start + len; j++)
                {
                    int t = ModQ((long)z * w[j + len]);
                    w[j + len] = ModQ(w[j] - t);
                    w[j] = ModQ(w[j] + t);
                }
            }
        }
    }

    internal static void PolyInvNtt(Span<int> w)
    {
        if (MlDsaNtt.IsAvx512Supported)
        {
            MlDsaNtt.InverseNttAvx512(w, s_zetasMont);
            return;
        }
        if (MlDsaNtt.IsAvx2Supported)
        {
            MlDsaNtt.InverseNttAvx2(w, s_zetasMont);
            return;
        }

        int m = N;
        for (int len = 1; len < N; len <<= 1)
        {
            for (int start = 0; start < N; start += len << 1)
            {
                m--;
                int z = Q - s_zetas[m];
                if (z == Q) z = 0;
                for (int j = start; j < start + len; j++)
                {
                    int t = w[j];
                    int u = w[j + len];
                    w[j] = ModQ(t + u);
                    w[j + len] = ModQ((long)z * (t - u));
                }
            }
        }

        for (int j = 0; j < N; j++)
        {
            w[j] = ModQ((long)w[j] * Inv256ModQ);
        }
    }

    private static int[] PrecomputeZetas()
    {
        int[] zetas = new int[256];
        for (int k = 0; k < 256; k++)
        {
            int exp = BitReverse8(k);
            zetas[k] = ModPow(Zeta, exp, Q);
        }
        return zetas;
    }

    private static int[] PrecomputeZetasMont(int[] zetas)
    {
        int[] zetasMont = new int[256];
        int halfQ = Q >> 1;
        for (int k = 0; k < 256; k++)
        {
            long v = ((long)zetas[k] << 32) % Q;
            if (v > halfQ) v -= Q;
            zetasMont[k] = (int)v;
        }
        return zetasMont;
    }

    private static int BitReverse8(int x)
    {
        int r = 0;
        for (int i = 0; i < 8; i++)
        {
            r = (r << 1) | (x & 1);
            x >>= 1;
        }
        return r;
    }

    private static int ModPow(int b, int exp, int mod)
    {
        long result = 1;
        long cur = b % mod;
        while (exp > 0)
        {
            if ((exp & 1) != 0) result = (result * cur) % mod;
            cur = (cur * cur) % mod;
            exp >>= 1;
        }
        return (int)result;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int AbsConstantTime(int x)
    {
        int m = x >> 31;
        return (x ^ m) - m;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int ModQ(long x)
    {
        // Branchless signed Barrett reduction for q = 8,380,417: floor(2^85 / q) = 4,616,193,469,569,370,305
        const long barrettM = 4_616_193_469_569_370_305L;
        long q = Math.BigMul(x, barrettM, out _) >> 21;
        int r = (int)(x - q * Q);
        r += (r >> 31) & Q;
        int t = r - Q;
        return t + ((t >> 31) & Q);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int CenterModQ(int r)
    {
        int v = ModQ(r);
        int mask = ((Q - 1) / 2 - v) >> 31;
        return v - (mask & Q);
    }

    private static void Power2Round(int r, out int r1, out int r0)
    {
        int rPlus = ModQ(r);
        const int twoPowD = 1 << D;
        const int half = 1 << (D - 1);
        int rem = rPlus & (twoPowD - 1);
        int mask = (half - rem) >> 31;
        r0 = rem - (mask & twoPowD);
        r1 = (rPlus - r0) >> D;
    }

    private static void Decompose(int r, out int r1, out int r0)
    {
        // Branchless FIPS 204 Decompose for Gamma2 = (Q - 1) / 32 = 261,888
        int a = ModQ(r);
        int a1 = (a + 127) >> 7;
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
        int a0 = a - a1 * (2 * Gamma2);
        a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
        r1 = a1;
        r0 = a0;
    }

    private static int MakeHint(int z, int r)
    {
        Decompose(r, out int r1, out _);
        Decompose(ModQ(r + z), out int v1, out _);
        int diff = r1 ^ v1;
        return (int)((uint)(diff | -diff) >> 31);
    }

    private static int UseHint(int hBit, int r)
    {
        Decompose(r, out int r1, out int r0);
        if (hBit == 0) return r1;

        const int m = (Q - 1) / (2 * Gamma2); // 16
        if (r0 > 0) return (r1 + 1) % m;
        return (r1 - 1 + m) % m;
    }

    private static void SimplePack10(ReadOnlySpan<int> w, Span<byte> bytes)
    {
        for (int i = 0; i < N / 4; i++)
        {
            int c0 = w[4 * i];
            int c1 = w[4 * i + 1];
            int c2 = w[4 * i + 2];
            int c3 = w[4 * i + 3];
            int bOff = 5 * i;
            bytes[bOff] = (byte)c0;
            bytes[bOff + 1] = (byte)((c0 >> 8) | (c1 << 2));
            bytes[bOff + 2] = (byte)((c1 >> 6) | (c2 << 4));
            bytes[bOff + 3] = (byte)((c2 >> 4) | (c3 << 6));
            bytes[bOff + 4] = (byte)(c3 >> 2);
        }
    }

    private static void SimpleUnpack10(ReadOnlySpan<byte> bytes, Span<int> w)
    {
        for (int i = 0; i < N / 4; i++)
        {
            int bOff = 5 * i;
            byte b0 = bytes[bOff];
            byte b1 = bytes[bOff + 1];
            byte b2 = bytes[bOff + 2];
            byte b3 = bytes[bOff + 3];
            byte b4 = bytes[bOff + 4];
            w[4 * i] = b0 | ((b1 & 0x03) << 8);
            w[4 * i + 1] = (b1 >> 2) | ((b2 & 0x0F) << 6);
            w[4 * i + 2] = (b2 >> 4) | ((b3 & 0x3F) << 4);
            w[4 * i + 3] = (b3 >> 6) | (b4 << 2);
        }
    }

    private static void SimplePack4(ReadOnlySpan<int> w, Span<byte> bytes)
    {
        for (int i = 0; i < N / 2; i++)
        {
            bytes[i] = (byte)((w[2 * i] & 0x0F) | ((w[2 * i + 1] & 0x0F) << 4));
        }
    }

    private static void PackEta(ReadOnlySpan<int> w, int eta, Span<byte> bytes)
    {
        if (eta == 4)
        {
            for (int i = 0; i < N / 2; i++)
            {
                int t0 = eta - w[2 * i];
                int t1 = eta - w[2 * i + 1];
                bytes[i] = (byte)(t0 | (t1 << 4));
            }
            return;
        }

        // eta == 2: 8 coefficients (3 bits each) -> 3 bytes
        for (int i = 0; i < N / 8; i++)
        {
            int bOff = 3 * i;
            int t0 = eta - w[8 * i];
            int t1 = eta - w[8 * i + 1];
            int t2 = eta - w[8 * i + 2];
            int t3 = eta - w[8 * i + 3];
            int t4 = eta - w[8 * i + 4];
            int t5 = eta - w[8 * i + 5];
            int t6 = eta - w[8 * i + 6];
            int t7 = eta - w[8 * i + 7];
            bytes[bOff] = (byte)(t0 | (t1 << 3) | (t2 << 6));
            bytes[bOff + 1] = (byte)((t2 >> 2) | (t3 << 1) | (t4 << 4) | (t5 << 7));
            bytes[bOff + 2] = (byte)((t5 >> 1) | (t6 << 2) | (t7 << 5));
        }
    }

    private static bool TryUnpackEta(ReadOnlySpan<byte> bytes, int eta, Span<int> w)
    {
        int maxVal = 2 * eta;
        if (eta == 4)
        {
            for (int i = 0; i < N / 2; i++)
            {
                int t0 = bytes[i] & 0x0F;
                int t1 = bytes[i] >> 4;
                if (t0 > maxVal || t1 > maxVal) return false;
                w[2 * i] = eta - t0;
                w[2 * i + 1] = eta - t1;
            }
            return true;
        }

        for (int i = 0; i < N / 8; i++)
        {
            int bOff = 3 * i;
            byte b0 = bytes[bOff];
            byte b1 = bytes[bOff + 1];
            byte b2 = bytes[bOff + 2];
            int t0 = b0 & 0x07;
            int t1 = (b0 >> 3) & 0x07;
            int t2 = ((b0 >> 6) | (b1 << 2)) & 0x07;
            int t3 = (b1 >> 1) & 0x07;
            int t4 = (b1 >> 4) & 0x07;
            int t5 = ((b1 >> 7) | (b2 << 1)) & 0x07;
            int t6 = (b2 >> 2) & 0x07;
            int t7 = (b2 >> 5) & 0x07;
            if (t0 > maxVal || t1 > maxVal || t2 > maxVal || t3 > maxVal ||
                t4 > maxVal || t5 > maxVal || t6 > maxVal || t7 > maxVal)
            {
                return false;
            }
            w[8 * i] = eta - t0;
            w[8 * i + 1] = eta - t1;
            w[8 * i + 2] = eta - t2;
            w[8 * i + 3] = eta - t3;
            w[8 * i + 4] = eta - t4;
            w[8 * i + 5] = eta - t5;
            w[8 * i + 6] = eta - t6;
            w[8 * i + 7] = eta - t7;
        }
        return true;
    }

    private static void PackT0(ReadOnlySpan<int> t0, Span<byte> bytes)
    {
        const int half = 1 << (D - 1); // 4096
        for (int i = 0; i < N / 8; i++)
        {
            int bOff = 13 * i;
            uint u0 = (uint)(half - t0[8 * i]);
            uint u1 = (uint)(half - t0[8 * i + 1]);
            uint u2 = (uint)(half - t0[8 * i + 2]);
            uint u3 = (uint)(half - t0[8 * i + 3]);
            uint u4 = (uint)(half - t0[8 * i + 4]);
            uint u5 = (uint)(half - t0[8 * i + 5]);
            uint u6 = (uint)(half - t0[8 * i + 6]);
            uint u7 = (uint)(half - t0[8 * i + 7]);

            bytes[bOff] = (byte)u0;
            bytes[bOff + 1] = (byte)((u0 >> 8) | (u1 << 5));
            bytes[bOff + 2] = (byte)(u1 >> 3);
            bytes[bOff + 3] = (byte)((u1 >> 11) | (u2 << 2));
            bytes[bOff + 4] = (byte)((u2 >> 6) | (u3 << 7));
            bytes[bOff + 5] = (byte)(u3 >> 1);
            bytes[bOff + 6] = (byte)((u3 >> 9) | (u4 << 4));
            bytes[bOff + 7] = (byte)(u4 >> 4);
            bytes[bOff + 8] = (byte)((u4 >> 12) | (u5 << 1));
            bytes[bOff + 9] = (byte)((u5 >> 7) | (u6 << 6));
            bytes[bOff + 10] = (byte)(u6 >> 2);
            bytes[bOff + 11] = (byte)((u6 >> 10) | (u7 << 3));
            bytes[bOff + 12] = (byte)(u7 >> 5);
        }
    }

    private static void UnpackT0(ReadOnlySpan<byte> bytes, Span<int> t0)
    {
        const int half = 1 << (D - 1); // 4096
        for (int i = 0; i < N / 8; i++)
        {
            int bOff = 13 * i;
            byte b0 = bytes[bOff], b1 = bytes[bOff + 1], b2 = bytes[bOff + 2], b3 = bytes[bOff + 3];
            byte b4 = bytes[bOff + 4], b5 = bytes[bOff + 5], b6 = bytes[bOff + 6], b7 = bytes[bOff + 7];
            byte b8 = bytes[bOff + 8], b9 = bytes[bOff + 9], b10 = bytes[bOff + 10], b11 = bytes[bOff + 11], b12 = bytes[bOff + 12];

            int u0 = b0 | ((b1 & 0x1F) << 8);
            int u1 = (b1 >> 5) | (b2 << 3) | ((b3 & 0x03) << 11);
            int u2 = (b3 >> 2) | ((b4 & 0x7F) << 6);
            int u3 = (b4 >> 7) | (b5 << 1) | ((b6 & 0x0F) << 9);
            int u4 = (b6 >> 4) | (b7 << 4) | ((b8 & 0x01) << 12);
            int u5 = (b8 >> 1) | ((b9 & 0x3F) << 7);
            int u6 = (b9 >> 6) | (b10 << 2) | ((b11 & 0x07) << 10);
            int u7 = (b11 >> 3) | (b12 << 5);

            t0[8 * i] = half - u0;
            t0[8 * i + 1] = half - u1;
            t0[8 * i + 2] = half - u2;
            t0[8 * i + 3] = half - u3;
            t0[8 * i + 4] = half - u4;
            t0[8 * i + 5] = half - u5;
            t0[8 * i + 6] = half - u6;
            t0[8 * i + 7] = half - u7;
        }
    }

    private static void PackZ(ReadOnlySpan<int> z, Span<byte> bytes)
    {
        for (int i = 0; i < N / 2; i++)
        {
            uint u0 = (uint)(Gamma1 - z[2 * i]);
            uint u1 = (uint)(Gamma1 - z[2 * i + 1]);
            int bOff = 5 * i;
            bytes[bOff] = (byte)u0;
            bytes[bOff + 1] = (byte)(u0 >> 8);
            bytes[bOff + 2] = (byte)((u0 >> 16) | (u1 << 4));
            bytes[bOff + 3] = (byte)(u1 >> 4);
            bytes[bOff + 4] = (byte)(u1 >> 12);
        }
    }

    private static void UnpackGamma1(ReadOnlySpan<byte> bytes, Span<int> y)
    {
        for (int i = 0; i < N / 2; i++)
        {
            int bOff = 5 * i;
            int u0 = bytes[bOff] | (bytes[bOff + 1] << 8) | ((bytes[bOff + 2] & 0x0F) << 16);
            int u1 = (bytes[bOff + 2] >> 4) | (bytes[bOff + 3] << 4) | (bytes[bOff + 4] << 12);
            y[2 * i] = Gamma1 - u0;
            y[2 * i + 1] = Gamma1 - u1;
        }
    }

    private static bool TryUnpackZ(ReadOnlySpan<byte> bytes, int strictBound, Span<int> z)
    {
        for (int i = 0; i < N / 2; i++)
        {
            int bOff = 5 * i;
            int u0 = bytes[bOff] | (bytes[bOff + 1] << 8) | ((bytes[bOff + 2] & 0x0F) << 16);
            int u1 = (bytes[bOff + 2] >> 4) | (bytes[bOff + 3] << 4) | (bytes[bOff + 4] << 12);
            int z0 = Gamma1 - u0;
            int z1 = Gamma1 - u1;
            if (Math.Abs(z0) >= strictBound || Math.Abs(z1) >= strictBound)
            {
                return false;
            }
            z[2 * i] = z0;
            z[2 * i + 1] = z1;
        }
        return true;
    }

    private void PackHints(ReadOnlySpan<int> h, Span<byte> dest)
    {
        dest.Clear();
        int idx = 0;
        for (int i = 0; i < _k; i++)
        {
            ReadOnlySpan<int> hPoly = h.Slice(i * N, N);
            for (int j = 0; j < N; j++)
            {
                if (hPoly[j] != 0)
                {
                    dest[idx++] = (byte)j;
                }
            }
            dest[_omega + i] = (byte)idx;
        }
    }

    private bool TryUnpackHints(ReadOnlySpan<byte> src, Span<int> h)
    {
        h.Clear();
        int idx = 0;
        for (int i = 0; i < _k; i++)
        {
            int limit = src[_omega + i];
            if (limit < idx || limit > _omega)
            {
                return false;
            }

            int first = idx;
            Span<int> hPoly = h.Slice(i * N, N);
            while (idx < limit)
            {
                byte pos = src[idx];
                if (idx > first && src[idx - 1] >= pos)
                {
                    return false;
                }
                hPoly[pos] = 1;
                idx++;
            }
        }

        while (idx < _omega)
        {
            if (src[idx] != 0)
            {
                return false;
            }
            idx++;
        }

        return true;
    }
}
