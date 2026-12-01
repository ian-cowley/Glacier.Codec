namespace Glacier.Codec.Tests;

using System;
using System.Security.Cryptography;
using Glacier.Codec.Cryptography.PostQuantum;
using Xunit;

public sealed class HqcTests
{
    [Fact]
    public void Gf256_MulSquareInverse_SatisfiesFieldAxioms()
    {
        for (ushort a = 1; a < 256; a++)
        {
            ushort inv = HqcGf256.Inverse(a);
            Assert.Equal((ushort)1, HqcGf256.Mul(a, inv));
            Assert.Equal(HqcGf256.Mul(a, a), HqcGf256.Square(a));
        }

        Assert.Equal((ushort)0, HqcGf256.Mul(0, 123));
        Assert.Equal((ushort)0, HqcGf256.Mul(123, 0));
        Assert.Equal((ushort)0, HqcGf256.Inverse(0));
    }

    [Theory]
    [InlineData(4, 15)]
    [InlineData(5, 29)]
    public void Gf256_AdditiveFft_MatchesBruteForceEvaluationAcrossAll256Elements(int paramFft, int degree)
    {
        int len = 1 << paramFft;
        ushort[] f = new ushort[len];
        var rng = new Random(0x4851_4300 + degree);
        f[0] = 1; // ELP invariant sigma(0) = 1
        for (int i = 1; i <= degree; i++)
        {
            f[i] = (ushort)rng.Next(0, 256);
        }

        ushort[] w = new ushort[256];
        HqcGf256.Fft(w, f, degree + 1, paramFft);

        byte[] fftRoots = new byte[256];
        HqcGf256.FftRetrieveErrorPoly(fftRoots, w);

        // Verify FftRetrieveErrorPoly marks 1 iff f(x) == 0 over non-zero GF(2^8) elements
        for (int x = 1; x < 256; x++)
        {
            ushort eval = 0;
            for (int i = degree; i >= 0; i--)
            {
                eval = (ushort)(HqcGf256.Mul(eval, (ushort)x) ^ f[i]);
            }

            int pos = HqcGf256.GfLog[x];
            int expectedIndex = pos == 0 ? 0 : 255 - pos;
            Assert.Equal(eval == 0 ? (byte)1 : (byte)0, fftRoots[expectedIndex]);
        }
    }

    [Fact]
    public void ConcatenatedRMRS_EncodesAndDecodes_WithinCorrectingCapacity()
    {
        HqcParameters[] all = [HqcParameters.Hqc128, HqcParameters.Hqc192, HqcParameters.Hqc256];
        var rng = new Random(unchecked((int)0xC0DE_2026));

        foreach (HqcParameters p in all)
        {
            byte[] m = new byte[p.K];
            rng.NextBytes(m);

            ulong[] cdw = new ulong[p.VecN1N2Size64];
            HqcCoding.CodeEncode(cdw, m, p);

            // Inject 1 bit error per RM block across Delta blocks (guaranteed within Delta RS capacity)
            for (int blk = 0; blk < p.Delta; blk++)
            {
                int wordIdx = 2 * blk * p.Multiplicity;
                cdw[wordIdx] ^= 0x00FF_FFFFUL; // corrupt first RM codeword heavily so byte blk differs
            }

            byte[] decoded = new byte[p.K];
            HqcCoding.CodeDecode(decoded, cdw, p);
            Assert.Equal(m, decoded);
        }
    }

    [Fact]
    public unsafe void Gf2x_BaseMulHardwareVsScalarParity_And_RingAxioms()
    {
        var rng = new Random(0x6F2E_1234);
        ulong* cHw = stackalloc ulong[2];
        ulong* cSc = stackalloc ulong[2];

        for (int i = 0; i < 128; i++)
        {
            ulong a = ((ulong)rng.NextInt64());
            ulong b = ((ulong)rng.NextInt64());
            HqcGf2x.BaseMul(cHw, a, b);
            HqcGf2x.BaseMulScalar(cSc, a, b);
            Assert.Equal(cSc[0], cHw[0]);
            Assert.Equal(cSc[1], cHw[1]);
        }

        // Verify commutativity and distributivity mod X^n - 1 for HQC-128
        HqcParameters p = HqcParameters.Hqc128;
        ulong[] x = new ulong[p.VecNSize64];
        ulong[] y = new ulong[p.VecNSize64];
        ulong[] z = new ulong[p.VecNSize64];
        ulong[] xy = new ulong[p.VecNSize64];
        ulong[] yx = new ulong[p.VecNSize64];
        ulong[] yPlusZ = new ulong[p.VecNSize64];
        ulong[] xTimesYZ = new ulong[p.VecNSize64];
        ulong[] xz = new ulong[p.VecNSize64];
        ulong[] xyPlusXz = new ulong[p.VecNSize64];

        for (int i = 0; i < p.VecNSize64; i++)
        {
            x[i] = (ulong)rng.NextInt64();
            y[i] = (ulong)rng.NextInt64();
            z[i] = (ulong)rng.NextInt64();
        }
        x[^1] &= p.RedMask;
        y[^1] &= p.RedMask;
        z[^1] &= p.RedMask;

        for (int i = 0; i < p.VecNSize64; i++) yPlusZ[i] = y[i] ^ z[i];

        HqcGf2x.VectMul(xy, x, y, p);
        HqcGf2x.VectMul(yx, y, x, p);
        Assert.Equal(xy, yx);

        HqcGf2x.VectMul(xTimesYZ, x, yPlusZ, p);
        HqcGf2x.VectMul(xz, x, z, p);
        for (int i = 0; i < p.VecNSize64; i++) xyPlusXz[i] = xy[i] ^ xz[i];
        Assert.Equal(xyPlusXz, xTimesYZ);
    }

    [Theory]
    [InlineData(KemAlgorithm.Hqc128, 2249, 2305, 4433, 64)]
    [InlineData(KemAlgorithm.Hqc192, 4522, 4586, 8978, 64)]
    [InlineData(KemAlgorithm.Hqc256, 7245, 7317, 14421, 64)]
    public void Hqc_ExactSizes_Roundtrip_ZeroSteadyAlloc_And_ImplicitReject(
        KemAlgorithm alg,
        int expectedPk,
        int expectedSk,
        int expectedCt,
        int expectedSs)
    {
        IKeyEncapsulationMechanism kem = KemFactory.Create(alg);
        Assert.Equal(alg, kem.Algorithm);
        Assert.Equal(expectedPk, kem.PublicKeySizeInBytes);
        Assert.Equal(expectedSk, kem.SecretKeySizeInBytes);
        Assert.Equal(expectedCt, kem.CiphertextSizeInBytes);
        Assert.Equal(expectedSs, kem.SharedSecretSizeInBytes);

        using KemKeyPair kp = KemFactory.CreateKeyPair(alg);
        byte[] ct = new byte[kem.CiphertextSizeInBytes];
        byte[] ssEnc = new byte[kem.SharedSecretSizeInBytes];
        byte[] ssDec = new byte[kem.SharedSecretSizeInBytes];

        kp.Encapsulate(ct, ssEnc);
        kp.Decapsulate(ct, ssDec);
        Assert.Equal(ssEnc, ssDec);

        long before = GC.GetAllocatedBytesForCurrentThread();
        kp.Encapsulate(ct, ssEnc);
        kp.Decapsulate(ct, ssDec);
        long after = GC.GetAllocatedBytesForCurrentThread();
        Assert.Equal(0, after - before);
        Assert.Equal(ssEnc, ssDec);

        // Tamper u, v, and salt separately
        int[] offsets = [0, kem.CiphertextSizeInBytes - 40, kem.CiphertextSizeInBytes - 1];
        foreach (int offset in offsets)
        {
            byte[] badCt = (byte[])ct.Clone();
            badCt[offset] ^= 0x01;

            byte[] ssBad1 = new byte[kem.SharedSecretSizeInBytes];
            byte[] ssBad2 = new byte[kem.SharedSecretSizeInBytes];
            kp.Decapsulate(badCt, ssBad1);
            kp.Decapsulate(badCt, ssBad2);

            Assert.NotEqual(ssEnc, ssBad1);
            Assert.Equal(ssBad1, ssBad2);
        }
    }

    [Fact]
    public void Hqc128_DeterministicGenerationAndEncapsulation_Reproducible()
    {
        Hqc128 kem = HqcEngine.Hqc128;
        byte[] skSeed = new byte[40];
        byte[] sigma = new byte[16];
        byte[] pkSeed = new byte[40];
        byte[] m = new byte[16];
        byte[] salt = new byte[16];
        for (int i = 0; i < 40; i++) { skSeed[i] = (byte)(i + 1); pkSeed[i] = (byte)(i + 80); }
        for (int i = 0; i < 16; i++) { sigma[i] = (byte)(i + 10); m[i] = (byte)(i + 30); salt[i] = (byte)(i + 50); }

        byte[] pk1 = new byte[Hqc128.PublicKeyBytes];
        byte[] sk1 = new byte[Hqc128.SecretKeyBytes];
        byte[] pk2 = new byte[Hqc128.PublicKeyBytes];
        byte[] sk2 = new byte[Hqc128.SecretKeyBytes];

        kem.GenerateKeyPairDerand(skSeed, sigma, pkSeed, pk1, sk1);
        kem.GenerateKeyPairDerand(skSeed, sigma, pkSeed, pk2, sk2);
        Assert.Equal(pk1, pk2);
        Assert.Equal(sk1, sk2);

        byte[] ct1 = new byte[Hqc128.CiphertextBytes];
        byte[] ss1 = new byte[Hqc128.SharedSecretBytes];
        byte[] ct2 = new byte[Hqc128.CiphertextBytes];
        byte[] ss2 = new byte[Hqc128.SharedSecretBytes];

        kem.EncapsulateDerand(pk1, m, salt, ct1, ss1);
        kem.EncapsulateDerand(pk2, m, salt, ct2, ss2);
        Assert.Equal(ct1, ct2);
        Assert.Equal(ss1, ss2);

        byte[] ssDec = new byte[Hqc128.SharedSecretBytes];
        kem.Decapsulate(sk1, ct1, ssDec);
        Assert.Equal(ss1, ssDec);
    }

    [Fact]
    public void MlKem1024Hqc256_DualAssumptionHybrid_RoundtripAndTamper()
    {
        HybridKem hybrid = HybridKem.MlKem1024Hqc256;
        Assert.Equal(KemAlgorithm.MlKem1024Hqc256, hybrid.Algorithm);
        Assert.Equal("ML-KEM-1024+HQC-256", hybrid.AlgorithmName);

        using KemKeyPair kp = hybrid.CreateKeyPair();
        byte[] ct = new byte[hybrid.CiphertextSizeInBytes];
        byte[] ssEnc = new byte[hybrid.SharedSecretSizeInBytes];
        byte[] ssDec = new byte[hybrid.SharedSecretSizeInBytes];

        kp.Encapsulate(ct, ssEnc);
        kp.Decapsulate(ct, ssDec);
        Assert.Equal(ssEnc, ssDec);

        // Tamper ML-KEM half
        byte[] badM = (byte[])ct.Clone();
        badM[0] ^= 0x01;
        byte[] ssBadM = new byte[32];
        kp.Decapsulate(badM, ssBadM);
        Assert.NotEqual(ssEnc, ssBadM);

        // Tamper HQC-256 half
        byte[] badH = (byte[])ct.Clone();
        badH[MlKem1024.CiphertextBytes + 10] ^= 0x01;
        byte[] ssBadH = new byte[32];
        kp.Decapsulate(badH, ssBadH);
        Assert.NotEqual(ssEnc, ssBadH);
    }

    [Fact]
    public void Hqc_InvalidBufferSizes_ThrowArgumentException()
    {
        Hqc128 kem = HqcEngine.Hqc128;
        byte[] small = new byte[10];
        byte[] validPk = new byte[Hqc128.PublicKeyBytes];
        byte[] validSk = new byte[Hqc128.SecretKeyBytes];
        byte[] validCt = new byte[Hqc128.CiphertextBytes];
        byte[] validSs = new byte[Hqc128.SharedSecretBytes];

        Assert.Throws<ArgumentException>(() => kem.GenerateKeyPair(small, validSk));
        Assert.Throws<ArgumentException>(() => kem.GenerateKeyPair(validPk, small));
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(small, validCt, validSs));
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(validPk, small, validSs));
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(validPk, validCt, small));
        Assert.Throws<ArgumentException>(() => kem.Decapsulate(small, validCt, validSs));
        Assert.Throws<ArgumentException>(() => kem.Decapsulate(validSk, small, validSs));
        Assert.Throws<ArgumentException>(() => kem.Decapsulate(validSk, validCt, small));
    }
}
