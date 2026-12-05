namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Glacier.Codec.Memory;

/// <summary>
/// Common engine base class and factory for FIPS 203 ML-KEM post-quantum key encapsulation mechanisms.
/// Conforms to NIST FIPS 203 standard for Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).
/// </summary>
public abstract class MlKemEngine : IKeyEncapsulationMechanism, IDisposable
{
    private static readonly Lazy<MlKem768> s_mlKem768 = new(() => new MlKem768());
    private static readonly Lazy<MlKem1024> s_mlKem1024 = new(() => new MlKem1024());

    /// <summary>Singleton instance of FIPS 203 ML-KEM-768 (Rank k=3, NIST Level 3).</summary>
    public static MlKem768 MlKem768 => s_mlKem768.Value;

    /// <summary>Singleton instance of FIPS 203 ML-KEM-1024 (Rank k=4, NIST Level 5).</summary>
    public static MlKem1024 MlKem1024 => s_mlKem1024.Value;

    public int RankK { get; }
    public int Du { get; }
    public int Dv { get; }

    public abstract KemAlgorithm Algorithm { get; }
    public abstract string AlgorithmName { get; }
    public abstract int PublicKeySizeInBytes { get; }
    public abstract int SecretKeySizeInBytes { get; }
    public abstract int CiphertextSizeInBytes { get; }
    public int SharedSecretSizeInBytes => 32;

    protected MlKemEngine(int rankK, int du, int dv)
    {
        RankK = rankK;
        Du = du;
        Dv = dv;
    }

    public abstract void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey);
    public abstract void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret);
    public abstract void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret);

    /// <summary>Generates a managed key pair container with secure memory for the secret key.</summary>
    public MlKemKeyPair CreateKeyPair()
    {
        var sk = new SecureMemory(SecretKeySizeInBytes);
        try
        {
            byte[] pk = new byte[PublicKeySizeInBytes];
            GenerateKeyPair(pk, sk.Span);
            return new MlKemKeyPair(this, pk, sk);
        }
        catch
        {
            sk.Dispose();
            throw;
        }
    }

    /// <summary>
    /// FIPS 203 Section 7.2 Encapsulation Key Validation: checks exact byte length and ensures all
    /// encoded 12-bit polynomial coefficients lie strictly in [0, 3328].
    /// </summary>
    protected void ValidateEncapsulationKey(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeySizeInBytes)
        {
            throw new ArgumentException($"Encapsulation key must be {PublicKeySizeInBytes} bytes.", nameof(publicKey));
        }

        bool valid = true;
        for (int i = 0; i < RankK; i++)
        {
            valid &= Polyvec.ValidateModulus12(publicKey.Slice(384 * i, 384));
        }

        if (!valid)
        {
            throw new CryptographicException("FIPS 203 §7.2 encapsulation key validation failed: polynomial coefficient >= 3329.");
        }
    }

    /// <summary>
    /// FIPS 203 Section 7.3 Decapsulation Key &amp; Ciphertext Input Validation: checks exact byte lengths,
    /// embedded encapsulation key modulus bounds, and H(ek) == h integrity.
    /// </summary>
    protected void ValidateDecapsulationInputs(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext)
    {
        if (secretKey.Length != SecretKeySizeInBytes)
        {
            throw new ArgumentException($"Decapsulation key must be {SecretKeySizeInBytes} bytes.", nameof(secretKey));
        }
        if (ciphertext.Length != CiphertextSizeInBytes)
        {
            throw new ArgumentException($"Ciphertext must be {CiphertextSizeInBytes} bytes.", nameof(ciphertext));
        }

        int k = RankK;
        int ekLen = PublicKeySizeInBytes;
        ReadOnlySpan<byte> ekPke = secretKey.Slice(384 * k, ekLen);
        ReadOnlySpan<byte> hStored = secretKey.Slice(384 * k + ekLen, 32);

        bool ekValid = true;
        for (int i = 0; i < k; i++)
        {
            ekValid &= Polyvec.ValidateModulus12(ekPke.Slice(384 * i, 384));
        }

        Span<byte> hComputed = stackalloc byte[32];
        KeccakSponge.Sha3_256(ekPke, hComputed);
        bool hashValid = CryptographicOperations.FixedTimeEquals(hComputed, hStored);
        CryptographicOperations.ZeroMemory(hComputed);

        if (!ekValid || !hashValid)
        {
            throw new CryptographicException("FIPS 203 §7.3 decapsulation key validation failed.");
        }
    }

    /// <summary>
    /// FIPS 203 Algorithm 16 (ML-KEM.KeyGen_internal): Deterministic key pair generation from seeds (d, z).
    /// </summary>
    internal unsafe void KeyGenInternal(
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> z,
        Span<byte> publicKey,
        Span<byte> secretKey)
    {
        int k = RankK;
        int ekLen = PublicKeySizeInBytes;
        int skLen = SecretKeySizeInBytes;

        // 1. (rho, sigma) = G(d || k) (64 bytes)
        Span<byte> dkSeed = stackalloc byte[33];
        Span<byte> gDigest = stackalloc byte[64];
        short* aHat = stackalloc short[k * k * 256];
        short* sHat = stackalloc short[k * 256];
        short* eHat = stackalloc short[k * 256];
        Span<byte> prfBatch = stackalloc byte[2 * k * 128];
        Span<byte> jCoords = stackalloc byte[k * k];
        Span<byte> iCoords = stackalloc byte[k * k];
        short* tHat = stackalloc short[k * 256];
        short* prod = stackalloc short[256];
        Span<byte> h = stackalloc byte[32];

        try
        {
            d.Slice(0, 32).CopyTo(dkSeed.Slice(0, 32));
            dkSeed[32] = (byte)k;

            KeccakSponge.Sha3_512(dkSeed, gDigest);
            ReadOnlySpan<byte> rho = gDigest.Slice(0, 32);
            ReadOnlySpan<byte> sigma = gDigest.Slice(32, 32);

            // 2. Generate matrix A_hat[i, j] = SampleNTT(rho || j || i) in SIMD-batched Keccak lanes
            int matIdx = 0;
            for (byte i = 0; i < k; i++)
            {
                for (byte j = 0; j < k; j++)
                {
                    jCoords[matIdx] = j;
                    iCoords[matIdx] = i;
                    matIdx++;
                }
            }
            KeccakBatched.SampleNTTBatch(rho, jCoords, iCoords, aHat, k * k);

            // 3. Sample secret vector s and error vector e
            KeccakBatched.Prf2Batch(sigma, 0, 2 * k, prfBatch);
            for (int i = 0; i < k; i++)
            {
                Span<short> sElem = new(sHat + i * 256, 256);
                KeccakSponge.SamplePolyCBD_2(prfBatch.Slice(i * 128, 128), sElem);
                NttTransform.ForwardNtt(sElem);
            }

            for (int i = 0; i < k; i++)
            {
                Span<short> eElem = new(eHat + i * 256, 256);
                KeccakSponge.SamplePolyCBD_2(prfBatch.Slice((k + i) * 128, 128), eElem);
                NttTransform.ForwardNtt(eElem);
            }

            // 4. Compute t_hat = A_hat o s_hat + e_hat
            Span<short> prodSpan = new(prod, 256);

            for (int i = 0; i < k; i++)
            {
                Span<short> tElem = new(tHat + i * 256, 256);
                Span<short> eElem = new(eHat + i * 256, 256);
                eElem.CopyTo(tElem);

                for (int j = 0; j < k; j++)
                {
                    ReadOnlySpan<short> aElem = new(aHat + (i * k + j) * 256, 256);
                    ReadOnlySpan<short> sElem = new(sHat + j * 256, 256);
                    NttTransform.MultiplyNTTs(aElem, sElem, prodSpan);
                    NttTransform.PolyAdd(tElem, prodSpan, tElem);
                }
            }

            // 5. Encode public key: ek = ByteEncode_12(t_hat) || rho
            for (int i = 0; i < k; i++)
            {
                ReadOnlySpan<short> tElem = new(tHat + i * 256, 256);
                Polyvec.ByteEncode12(tElem, publicKey.Slice(384 * i, 384));
            }
            rho.CopyTo(publicKey.Slice(384 * k, 32));

            // 6. Encode secret key: dk = ByteEncode_12(s_hat) || ek || H(ek) || z
            for (int i = 0; i < k; i++)
            {
                ReadOnlySpan<short> sElem = new(sHat + i * 256, 256);
                Polyvec.ByteEncode12(sElem, secretKey.Slice(384 * i, 384));
            }
            publicKey.Slice(0, ekLen).CopyTo(secretKey.Slice(384 * k, ekLen));

            KeccakSponge.Sha3_256(publicKey.Slice(0, ekLen), h);
            h.CopyTo(secretKey.Slice(384 * k + ekLen, 32));

            z.Slice(0, 32).CopyTo(secretKey.Slice(384 * k + ekLen + 32, 32));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(aHat, k * k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(sHat, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(eHat, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(tHat, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(prod, 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(dkSeed);
            CryptographicOperations.ZeroMemory(gDigest);
            CryptographicOperations.ZeroMemory(prfBatch);
            CryptographicOperations.ZeroMemory(h);
        }
    }

    /// <summary>
    /// FIPS 203 Algorithm 17 (ML-KEM.Encaps_internal): Deterministic encapsulation from message m.
    /// </summary>
    internal unsafe void EncapsInternal(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> m,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        int k = RankK;
        int ekLen = PublicKeySizeInBytes;

        // 1. h = H(ek)
        Span<byte> h = stackalloc byte[32];
        Span<byte> mh = stackalloc byte[64];
        Span<byte> kr = stackalloc byte[64];
        try
        {
            KeccakSponge.Sha3_256(publicKey.Slice(0, ekLen), h);

            // 2. (K, r) = G(m || h) (64 bytes)
            m.Slice(0, 32).CopyTo(mh.Slice(0, 32));
            h.CopyTo(mh.Slice(32, 32));

            KeccakSponge.Sha3_512(mh, kr);
            kr.Slice(0, 32).CopyTo(sharedSecret.Slice(0, 32));
            ReadOnlySpan<byte> r = kr.Slice(32, 32);

            // 3. K-PKE.Encrypt(ek, m, r)
            EncryptPke(publicKey, m, r, ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(h);
            CryptographicOperations.ZeroMemory(mh);
            CryptographicOperations.ZeroMemory(kr);
        }
    }

    /// <summary>
    /// FIPS 203 Algorithm 18 (ML-KEM.Decaps_internal): Decapsulates ciphertext with constant-time implicit rejection.
    /// In accordance with FIPS 203 Section 7.2, decapsulation does NOT return a boolean error flag;
    /// malformed ciphertexts silently yield a deterministic pseudo-random reject key to prevent CCA2 oracle attacks.
    /// </summary>
    internal unsafe void DecapsInternal(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        int k = RankK;
        int ekLen = PublicKeySizeInBytes;
        int ctLen = CiphertextSizeInBytes;

        ReadOnlySpan<byte> dkPke = secretKey.Slice(0, 384 * k);
        ReadOnlySpan<byte> ekPke = secretKey.Slice(384 * k, ekLen);
        ReadOnlySpan<byte> h = secretKey.Slice(384 * k + ekLen, 32);
        ReadOnlySpan<byte> z = secretKey.Slice(384 * k + ekLen + 32, 32);

        // 1. m' = K-PKE.Decrypt(dk_PKE, c)
        Span<byte> mPrime = stackalloc byte[32];
        Span<byte> mh = stackalloc byte[64];
        Span<byte> krPrime = stackalloc byte[64];
        Span<byte> kReject = stackalloc byte[32];
        Span<byte> cPrime = stackalloc byte[ctLen];

        try
        {
            DecryptPke(dkPke, ciphertext, mPrime);

            // 2. (K', r') = G(m' || h)
            mPrime.CopyTo(mh.Slice(0, 32));
            h.CopyTo(mh.Slice(32, 32));

            KeccakSponge.Sha3_512(mh, krPrime);
            ReadOnlySpan<byte> kPrime = krPrime.Slice(0, 32);
            ReadOnlySpan<byte> rPrime = krPrime.Slice(32, 32);

            // 3. K_reject = J(z || c) = SHAKE-256(z || c, 32)
            using (var shakeReject = new KeccakSponge(rateInBytes: 136))
            {
                shakeReject.Absorb(z);
                shakeReject.Absorb(ciphertext.Slice(0, ctLen));
                shakeReject.Pad(0x1F);
                shakeReject.Squeeze(kReject);
            }

            // 4. c' = K-PKE.Encrypt(ek_PKE, m', r')
            EncryptPke(ekPke, mPrime, rPrime, cPrime);

            // 5. Constant-time arithmetic implicit rejection mask (zero conditional branches)
            bool match = CryptographicOperations.FixedTimeEquals(ciphertext.Slice(0, ctLen), cPrime);
            int matchBit = Unsafe.As<bool, byte>(ref match) & 1;
            byte mask = (byte)(-matchBit);

            for (int i = 0; i < 32; i++)
            {
                sharedSecret[i] = (byte)((kPrime[i] & mask) | (kReject[i] & ~mask));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mPrime);
            CryptographicOperations.ZeroMemory(mh);
            CryptographicOperations.ZeroMemory(krPrime);
            CryptographicOperations.ZeroMemory(kReject);
            CryptographicOperations.ZeroMemory(cPrime);
        }
    }

    /// <summary>
    /// FIPS 203 Algorithm 14 (K-PKE.Encrypt): Encrypts message m under public key ek with randomness r.
    /// </summary>
    private unsafe void EncryptPke(
        ReadOnlySpan<byte> ek,
        ReadOnlySpan<byte> m,
        ReadOnlySpan<byte> r,
        Span<byte> ciphertext)
    {
        int k = RankK;

        short* tHat = stackalloc short[k * 256];
        short* aHat = stackalloc short[k * k * 256];
        short* yHat = stackalloc short[k * 256];
        short* e1 = stackalloc short[k * 256];
        short* e2 = stackalloc short[256];
        Span<byte> prfBatch = stackalloc byte[(2 * k + 1) * 128];
        Span<byte> jCoords = stackalloc byte[k * k];
        Span<byte> iCoords = stackalloc byte[k * k];
        short* u = stackalloc short[k * 256];
        short* prod = stackalloc short[256];
        short* mu = stackalloc short[256];
        short* v = stackalloc short[256];

        try
        {
            // 1. Decode t_hat and extract rho
            for (int i = 0; i < k; i++)
            {
                Span<short> tElem = new(tHat + i * 256, 256);
                Polyvec.ByteDecode12(ek.Slice(384 * i, 384), tElem);
            }
            ReadOnlySpan<byte> rho = ek.Slice(384 * k, 32);

            // 2. Sample matrix A_hat[i, j] = SampleNTT(rho || j || i) in SIMD-batched Keccak lanes
            int matIdx = 0;
            for (byte i = 0; i < k; i++)
            {
                for (byte j = 0; j < k; j++)
                {
                    jCoords[matIdx] = j;
                    iCoords[matIdx] = i;
                    matIdx++;
                }
            }
            KeccakBatched.SampleNTTBatch(rho, jCoords, iCoords, aHat, k * k);

            // 3. Sample vector y, vector e1, and scalar e2
            Span<short> e2Span = new(e2, 256);

            KeccakBatched.Prf2Batch(r, 0, 2 * k + 1, prfBatch);
            for (int i = 0; i < k; i++)
            {
                Span<short> yElem = new(yHat + i * 256, 256);
                KeccakSponge.SamplePolyCBD_2(prfBatch.Slice(i * 128, 128), yElem);
                NttTransform.ForwardNtt(yElem);
            }

            for (int i = 0; i < k; i++)
            {
                Span<short> e1Elem = new(e1 + i * 256, 256);
                KeccakSponge.SamplePolyCBD_2(prfBatch.Slice((k + i) * 128, 128), e1Elem);
            }

            KeccakSponge.SamplePolyCBD_2(prfBatch.Slice(2 * k * 128, 128), e2Span);

            // 4. Compute u = INTT(A_hat^T o y_hat) + e1
            Span<short> prodSpan = new(prod, 256);

            for (int i = 0; i < k; i++)
            {
                Span<short> uElem = new(u + i * 256, 256);
                uElem.Clear();

                for (int j = 0; j < k; j++)
                {
                    ReadOnlySpan<short> aElem = new(aHat + (j * k + i) * 256, 256);
                    ReadOnlySpan<short> yElem = new(yHat + j * 256, 256);
                    NttTransform.MultiplyNTTs(aElem, yElem, prodSpan);
                    NttTransform.PolyAdd(uElem, prodSpan, uElem);
                }

                NttTransform.InverseNtt(uElem);
                ReadOnlySpan<short> e1Elem = new(e1 + i * 256, 256);
                NttTransform.PolyAdd(uElem, e1Elem, uElem);
            }

            // 5. Compute mu = Decompress_1(ByteDecode_1(m))
            Span<short> muSpan = new(mu, 256);
            Polyvec.DecodeAndDecompress1(m, muSpan);

            // 6. Compute v = INTT(t_hat^T o y_hat) + e2 + mu
            Span<short> vSpan = new(v, 256);
            vSpan.Clear();

            for (int i = 0; i < k; i++)
            {
                ReadOnlySpan<short> tElem = new(tHat + i * 256, 256);
                ReadOnlySpan<short> yElem = new(yHat + i * 256, 256);
                NttTransform.MultiplyNTTs(tElem, yElem, prodSpan);
                NttTransform.PolyAdd(vSpan, prodSpan, vSpan);
            }

            NttTransform.InverseNtt(vSpan);
            NttTransform.PolyAdd(vSpan, e2Span, vSpan);
            NttTransform.PolyAdd(vSpan, muSpan, vSpan);

            // 7. Compress and encode ciphertext: c1 || c2
            if (k == 3)
            {
                for (int i = 0; i < 3; i++)
                {
                    ReadOnlySpan<short> uElem = new(u + i * 256, 256);
                    Polyvec.CompressAndEncode10(uElem, ciphertext.Slice(320 * i, 320));
                }
                Polyvec.CompressAndEncode4(vSpan, ciphertext.Slice(960, 128));
            }
            else
            {
                for (int i = 0; i < 4; i++)
                {
                    ReadOnlySpan<short> uElem = new(u + i * 256, 256);
                    Polyvec.CompressAndEncode11(uElem, ciphertext.Slice(352 * i, 352));
                }
                Polyvec.CompressAndEncode5(vSpan, ciphertext.Slice(1408, 160));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(tHat, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(aHat, k * k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(yHat, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(e1, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(e2, 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(u, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(prod, 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(v, 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(mu, 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(prfBatch);
        }
    }

    /// <summary>
    /// FIPS 203 Algorithm 15 (K-PKE.Decrypt): Decrypts ciphertext c to recover message m'.
    /// </summary>
    private unsafe void DecryptPke(
        ReadOnlySpan<byte> dkPke,
        ReadOnlySpan<byte> c,
        Span<byte> mPrime)
    {
        int k = RankK;

        short* uPrime = stackalloc short[k * 256];
        short* vPrime = stackalloc short[256];
        short* sHat = stackalloc short[k * 256];
        short* term = stackalloc short[256];
        short* prod = stackalloc short[256];
        short* w = stackalloc short[256];

        try
        {
            // 1. Decompress and decode u' from c1
            if (k == 3)
            {
                for (int i = 0; i < 3; i++)
                {
                    Span<short> uElem = new(uPrime + i * 256, 256);
                    Polyvec.DecodeAndDecompress10(c.Slice(320 * i, 320), uElem);
                }
            }
            else
            {
                for (int i = 0; i < 4; i++)
                {
                    Span<short> uElem = new(uPrime + i * 256, 256);
                    Polyvec.DecodeAndDecompress11(c.Slice(352 * i, 352), uElem);
                }
            }

            // 2. Decompress and decode v' from c2
            Span<short> vPrimeSpan = new(vPrime, 256);
            if (k == 3)
            {
                Polyvec.DecodeAndDecompress4(c.Slice(960, 128), vPrimeSpan);
            }
            else
            {
                Polyvec.DecodeAndDecompress5(c.Slice(1408, 160), vPrimeSpan);
            }

            // 3. Decode s_hat = ByteDecode_12(dk_PKE)
            for (int i = 0; i < k; i++)
            {
                Span<short> sElem = new(sHat + i * 256, 256);
                Polyvec.ByteDecode12(dkPke.Slice(384 * i, 384), sElem);
            }

            // 4. Compute NTT(u')
            for (int i = 0; i < k; i++)
            {
                Span<short> uElem = new(uPrime + i * 256, 256);
                NttTransform.ForwardNtt(uElem);
            }

            // 5. Compute w = v' - INTT(s_hat^T o NTT(u'))
            Span<short> termSpan = new(term, 256);
            termSpan.Clear();

            Span<short> prodSpan = new(prod, 256);

            for (int i = 0; i < k; i++)
            {
                ReadOnlySpan<short> sElem = new(sHat + i * 256, 256);
                ReadOnlySpan<short> uElem = new(uPrime + i * 256, 256);
                NttTransform.MultiplyNTTs(sElem, uElem, prodSpan);
                NttTransform.PolyAdd(termSpan, prodSpan, termSpan);
            }

            NttTransform.InverseNtt(termSpan);

            Span<short> wSpan = new(w, 256);
            NttTransform.PolySub(vPrimeSpan, termSpan, wSpan);

            // 6. m' = ByteEncode_1(Compress_1(w))
            Polyvec.CompressAndEncode1(wSpan, mPrime);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(uPrime, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(vPrime, 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(sHat, k * 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(term, 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(prod, 256 * sizeof(short)));
            CryptographicOperations.ZeroMemory(new Span<byte>(w, 256 * sizeof(short)));
        }
    }

    public virtual void Dispose() { }
}
