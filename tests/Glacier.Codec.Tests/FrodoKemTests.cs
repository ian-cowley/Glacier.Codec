namespace Glacier.Codec.Tests;

using System;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.PostQuantum;
using Xunit;

public sealed class FrodoKemTests
{
    [Fact]
    public void FrodoAes128_MatchesFips197OfficialVector_HardwareAndScalarParity()
    {
        // FIPS 197 Appendix B / C.1 AES-128 test vector
        byte[] key = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
        byte[] pt = Convert.FromHexString("3243f6a8885a308d313198a2e0370734");
        byte[] expectedCt = Convert.FromHexString("3925841d02dc09fbdc118597196a0b32");

        byte[] rk = new byte[FrodoAes128.RoundKeysBytes];
        FrodoAes128.ExpandKey(key, rk);

        byte[] hwCt = new byte[16];
        byte[] scalarCt = new byte[16];

        FrodoAes128.EncryptBlocks(rk, pt, hwCt);
        FrodoAes128.EncryptBlockScalar(rk, pt, scalarCt);

        Assert.Equal(expectedCt, hwCt);
        Assert.Equal(expectedCt, scalarCt);

        // Multi-block batch parity (9 blocks = 8-block pipeline + 1 tail)
        byte[] batchIn = new byte[9 * 16];
        byte[] batchOut = new byte[9 * 16];
        RandomNumberGenerator.Fill(batchIn);
        FrodoAes128.EncryptBlocks(rk, batchIn, batchOut);

        byte[] singleOut = new byte[16];
        for (int b = 0; b < 9; b++)
        {
            FrodoAes128.EncryptBlockScalar(rk, batchIn.AsSpan(b * 16, 16), singleOut);
            Assert.Equal(singleOut, batchOut.AsSpan(b * 16, 16).ToArray());
        }
    }

    [Fact]
    public void FrodoKem976Aes_ExactSizes_Roundtrip_And_ZeroSteadyAlloc()
    {
        FrodoKem976Aes kem = FrodoKemEngine.FrodoKem976Aes;
        Assert.Equal(KemAlgorithm.FrodoKem976Aes, kem.Algorithm);
        Assert.Equal("FrodoKEM-976-AES", kem.AlgorithmName);
        Assert.Equal(15632, kem.PublicKeySizeInBytes);
        Assert.Equal(31296, kem.SecretKeySizeInBytes);
        Assert.Equal(15792, kem.CiphertextSizeInBytes);
        Assert.Equal(24, kem.SharedSecretSizeInBytes);

        using KemKeyPair kp = kem.CreateKeyPair();
        byte[] ct = new byte[kem.CiphertextSizeInBytes];
        byte[] ssEnc = new byte[kem.SharedSecretSizeInBytes];
        byte[] ssDec = new byte[kem.SharedSecretSizeInBytes];

        // Warmup JIT and UnmanagedSlabPool
        kp.Encapsulate(ct, ssEnc);
        kp.Decapsulate(ct, ssDec);
        Assert.Equal(ssEnc, ssDec);

        long before = GC.GetAllocatedBytesForCurrentThread();
        kp.Encapsulate(ct, ssEnc);
        kp.Decapsulate(ct, ssDec);
        long after = GC.GetAllocatedBytesForCurrentThread();

        Assert.Equal(0, after - before);
        Assert.Equal(ssEnc, ssDec);
    }

    [Fact]
    public void FrodoKem1344Aes_ExactSizes_Roundtrip_And_ZeroSteadyAlloc()
    {
        FrodoKem1344Aes kem = FrodoKemEngine.FrodoKem1344Aes;
        Assert.Equal(KemAlgorithm.FrodoKem1344Aes, kem.Algorithm);
        Assert.Equal("FrodoKEM-1344-AES", kem.AlgorithmName);
        Assert.Equal(21520, kem.PublicKeySizeInBytes);
        Assert.Equal(43088, kem.SecretKeySizeInBytes);
        Assert.Equal(21696, kem.CiphertextSizeInBytes);
        Assert.Equal(32, kem.SharedSecretSizeInBytes);

        using KemKeyPair kp = kem.CreateKeyPair();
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
    }

    [Theory]
    [InlineData(KemAlgorithm.FrodoKem976Aes)]
    [InlineData(KemAlgorithm.FrodoKem1344Aes)]
    public void FrodoKem_TamperedCiphertext_ImplicitlyRejectsDeterministically(KemAlgorithm alg)
    {
        IKeyEncapsulationMechanism kem = KemFactory.Create(alg);
        byte[] pk = new byte[kem.PublicKeySizeInBytes];
        byte[] sk = new byte[kem.SecretKeySizeInBytes];
        kem.GenerateKeyPair(pk, sk);

        byte[] ct = new byte[kem.CiphertextSizeInBytes];
        byte[] ssValid = new byte[kem.SharedSecretSizeInBytes];
        kem.Encapsulate(pk, ct, ssValid);

        // Tamper c1, c2, and salt regions separately
        int[] offsets = [0, kem.CiphertextSizeInBytes - 100, kem.CiphertextSizeInBytes - 1];
        foreach (int offset in offsets)
        {
            byte[] badCt = (byte[])ct.Clone();
            badCt[offset] ^= 0x01;

            byte[] ssBad1 = new byte[kem.SharedSecretSizeInBytes];
            byte[] ssBad2 = new byte[kem.SharedSecretSizeInBytes];
            kem.Decapsulate(sk, badCt, ssBad1);
            kem.Decapsulate(sk, badCt, ssBad2);

            Assert.NotEqual(ssValid, ssBad1);
            Assert.Equal(ssBad1, ssBad2);
        }
    }

    [Fact]
    public void FrodoKem_DeterministicGenerationAndEncapsulation_Reproducible()
    {
        FrodoKem1344Aes kem = FrodoKemEngine.FrodoKem1344Aes;
        byte[] rand = new byte[FrodoKem1344Aes.SharedSecretBytes + kem.BytesSeedSE + 16];
        byte[] muSalt = new byte[kem.BytesMu + kem.BytesSalt];
        for (int i = 0; i < rand.Length; i++) rand[i] = (byte)(i * 7 + 3);
        for (int i = 0; i < muSalt.Length; i++) muSalt[i] = (byte)(i * 11 + 5);

        byte[] pk1 = new byte[kem.PublicKeySizeInBytes];
        byte[] sk1 = new byte[kem.SecretKeySizeInBytes];
        byte[] pk2 = new byte[kem.PublicKeySizeInBytes];
        byte[] sk2 = new byte[kem.SecretKeySizeInBytes];

        kem.GenerateKeyPairDerand(rand, pk1, sk1);
        kem.GenerateKeyPairDerand(rand, pk2, sk2);
        Assert.Equal(pk1, pk2);
        Assert.Equal(sk1, sk2);

        byte[] ct1 = new byte[kem.CiphertextSizeInBytes];
        byte[] ss1 = new byte[kem.SharedSecretSizeInBytes];
        byte[] ct2 = new byte[kem.CiphertextSizeInBytes];
        byte[] ss2 = new byte[kem.SharedSecretSizeInBytes];

        kem.EncapsulateDerand(pk1, muSalt, ct1, ss1);
        kem.EncapsulateDerand(pk2, muSalt, ct2, ss2);
        Assert.Equal(ct1, ct2);
        Assert.Equal(ss1, ss2);

        byte[] ssDec = new byte[kem.SharedSecretSizeInBytes];
        kem.Decapsulate(sk1, ct1, ssDec);
        Assert.Equal(ss1, ssDec);
    }

    [Theory]
    [InlineData(3, 24)]
    [InlineData(4, 32)]
    public void FrodoKem_PackUnpackBigEndian_And_KeyEncodeDecode_Roundtrip(int extractedBits, int muBytes)
    {
        ushort[] mat = new ushort[64];
        byte[] packed = new byte[128];
        ushort[] unpacked = new ushort[64];

        for (int i = 0; i < mat.Length; i++) mat[i] = (ushort)(0x1200 + i);
        FrodoKemEngine.PackUInt16BigEndian(packed, mat);
        Assert.Equal(0x12, packed[0]);
        Assert.Equal(0x00, packed[1]);
        FrodoKemEngine.UnpackUInt16BigEndian(unpacked, packed);
        Assert.Equal(mat, unpacked);

        byte[] mu = new byte[muBytes];
        RandomNumberGenerator.Fill(mu);
        ushort[] encoded = new ushort[64];
        byte[] decoded = new byte[muBytes];
        FrodoKemEngine.KeyEncode(encoded, mu, extractedBits);

        // Add small LWE noise well below +/- 2^(16 - extractedBits - 1)
        for (int i = 0; i < encoded.Length; i++)
        {
            encoded[i] = (ushort)(encoded[i] + ((i & 1) == 0 ? 150 : -150));
        }

        FrodoKemEngine.KeyDecode(decoded, encoded, extractedBits);
        Assert.Equal(mu, decoded);
    }

    [Fact]
    public void MlKem1024FrodoKem1344_DualLatticeHybrid_RoundtripAndTamper()
    {
        HybridKem hybrid = HybridKem.MlKem1024FrodoKem1344;
        Assert.Equal(KemAlgorithm.MlKem1024FrodoKem1344, hybrid.Algorithm);
        Assert.Equal("ML-KEM-1024+FrodoKEM-1344-AES", hybrid.AlgorithmName);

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

        // Tamper FrodoKEM half
        byte[] badF = (byte[])ct.Clone();
        badF[MlKem1024.CiphertextBytes + 10] ^= 0x01;
        byte[] ssBadF = new byte[32];
        kp.Decapsulate(badF, ssBadF);
        Assert.NotEqual(ssEnc, ssBadF);
    }

    [Fact]
    public void FrodoKem_InvalidBufferSizes_ThrowArgumentException()
    {
        FrodoKem976Aes kem = FrodoKemEngine.FrodoKem976Aes;
        byte[] small = new byte[10];
        byte[] validPk = new byte[kem.PublicKeySizeInBytes];
        byte[] validCt = new byte[kem.CiphertextSizeInBytes];
        byte[] validSs = new byte[kem.SharedSecretSizeInBytes];

        Assert.Throws<ArgumentException>(() => kem.GenerateKeyPair(small, new byte[kem.SecretKeySizeInBytes]));
        Assert.Throws<ArgumentException>(() => kem.GenerateKeyPair(validPk, small));
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(small, validCt, validSs));
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(validPk, small, validSs));
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(validPk, validCt, small));
        Assert.Throws<ArgumentException>(() => kem.Decapsulate(small, validCt, validSs));
        Assert.Throws<ArgumentException>(() => kem.Decapsulate(new byte[kem.SecretKeySizeInBytes], small, validSs));
        Assert.Throws<ArgumentException>(() => kem.Decapsulate(new byte[kem.SecretKeySizeInBytes], validCt, small));
    }
}
