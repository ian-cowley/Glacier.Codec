namespace Glacier.Codec.Tests;

using System;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.PostQuantum;
using Xunit;

public sealed class HybridKemTests
{
    [Fact]
    public void MlKem1024X25519_ExactSizes_And_Roundtrip_Succeeds()
    {
        HybridKem kem = HybridKem.MlKem1024X25519;
        Assert.Equal(KemAlgorithm.MlKem1024X25519, kem.Algorithm);
        Assert.Equal("ML-KEM-1024+X25519", kem.AlgorithmName);
        Assert.Equal(1600, kem.PublicKeySizeInBytes);
        Assert.Equal(3232, kem.SecretKeySizeInBytes);
        Assert.Equal(1600, kem.CiphertextSizeInBytes);
        Assert.Equal(32, kem.SharedSecretSizeInBytes);

        using KemKeyPair kp = kem.CreateKeyPair();
        byte[] ct = new byte[kem.CiphertextSizeInBytes];
        byte[] ssEnc = new byte[kem.SharedSecretSizeInBytes];
        byte[] ssDec = new byte[kem.SharedSecretSizeInBytes];

        kp.Encapsulate(ct, ssEnc);
        kp.Decapsulate(ct, ssDec);
        Assert.Equal(ssEnc, ssDec);
    }

    [Fact]
    public void CombinerFormula_MatchesExplicitSha3_256Transcript()
    {
        HybridKem kem = HybridKem.MlKem1024X25519;

        byte[] pk = new byte[kem.PublicKeySizeInBytes];
        byte[] sk = new byte[kem.SecretKeySizeInBytes];
        kem.GenerateKeyPair(pk, sk);

        byte[] pkM = pk[..MlKem1024.PublicKeyBytes];
        byte[] pkX = pk[MlKem1024.PublicKeyBytes..];
        byte[] skM = sk[..MlKem1024.SecretKeyBytes];
        byte[] skX = sk.AsSpan(MlKem1024.SecretKeyBytes, 32).ToArray();
        byte[] pkHash = sk[(MlKem1024.SecretKeyBytes + 32)..];

        byte[] expectedPkHash = new byte[32];
        KeccakSponge.Sha3_256(pk, expectedPkHash);
        Assert.Equal(expectedPkHash, pkHash);

        byte[] m = new byte[32];
        byte[] ekX = new byte[32];
        for (int i = 0; i < 32; i++) { m[i] = (byte)(i + 10); ekX[i] = (byte)(0x40 + i); }

        byte[] ct = new byte[kem.CiphertextSizeInBytes];
        byte[] ssM = new byte[32];
        byte[] ssX = new byte[32];

        MlKemEngine.MlKem1024.EncapsulateDerand(pkM, m, ct.AsSpan(0, MlKem1024.CiphertextBytes), ssM);
        X25519Kem.Instance.EncapsulateDerand(pkX, ekX, ct.AsSpan(MlKem1024.CiphertextBytes, 32), ssX);

        byte[] ssDec = new byte[32];
        kem.Decapsulate(sk, ct, ssDec);

        byte[] label = kem.DomainLabel.ToArray();
        byte[] transcript = new byte[32 + 32 + ct.Length + 32 + label.Length];
        int pos = 0;
        ssM.CopyTo(transcript, pos); pos += 32;
        ssX.CopyTo(transcript, pos); pos += 32;
        ct.CopyTo(transcript, pos); pos += ct.Length;
        expectedPkHash.CopyTo(transcript, pos); pos += 32;
        label.CopyTo(transcript, pos);

        byte[] expectedSs = new byte[32];
        KeccakSponge.Sha3_256(transcript, expectedSs);
        Assert.Equal(expectedSs, ssDec);
    }

    [Fact]
    public void TamperedCiphertextHalves_And_TamperedPkHash_ImplicitlyReject()
    {
        HybridKem kem = HybridKem.MlKem1024X25519;
        using KemKeyPair kp = kem.CreateKeyPair();

        byte[] ct = new byte[kem.CiphertextSizeInBytes];
        byte[] ssValid = new byte[32];
        kp.Encapsulate(ct, ssValid);

        // Tamper ML-KEM-1024 half
        byte[] badCt1 = (byte[])ct.Clone();
        badCt1[0] ^= 0x01;
        byte[] ssBad1 = new byte[32];
        kp.Decapsulate(badCt1, ssBad1);
        Assert.NotEqual(ssValid, ssBad1);

        byte[] ssBad1Repeat = new byte[32];
        kp.Decapsulate(badCt1, ssBad1Repeat);
        Assert.Equal(ssBad1, ssBad1Repeat);

        // Tamper X25519 half
        byte[] badCt2 = (byte[])ct.Clone();
        badCt2[MlKem1024.CiphertextBytes] ^= 0x01;
        byte[] ssBad2 = new byte[32];
        kp.Decapsulate(badCt2, ssBad2);
        Assert.NotEqual(ssValid, ssBad2);

        // Tamper pkHash stored in secret key
        byte[] badSk = kp.SecretKey.ToArray();
        badSk[^1] ^= 0x80;
        byte[] ssBadPkHash = new byte[32];
        kem.Decapsulate(badSk, ct, ssBadPkHash);
        Assert.NotEqual(ssValid, ssBadPkHash);
    }

    [Fact]
    public void NonCanonicalPrimaryPublicKey_ThrowsCryptographicException()
    {
        HybridKem kem = HybridKem.MlKem1024X25519;
        byte[] pk = new byte[kem.PublicKeySizeInBytes];
        byte[] sk = new byte[kem.SecretKeySizeInBytes];
        kem.GenerateKeyPair(pk, sk);

        pk[0] = 0xFF;
        pk[1] |= 0x0F;

        byte[] ct = new byte[kem.CiphertextSizeInBytes];
        byte[] ss = new byte[32];
        Assert.Throws<CryptographicException>(() => kem.Encapsulate(pk, ct, ss));
    }

    [Fact]
    public void DomainSeparation_DistinctLabels_ProduceDistinctSharedSecrets()
    {
        var kemA = new HybridKem(MlKemEngine.MlKem1024, X25519Kem.Instance, "Domain-A"u8);
        var kemB = new HybridKem(MlKemEngine.MlKem1024, X25519Kem.Instance, "Domain-B"u8);

        byte[] pk = new byte[kemA.PublicKeySizeInBytes];
        byte[] sk = new byte[kemA.SecretKeySizeInBytes];
        kemA.GenerateKeyPair(pk, sk);

        byte[] ct = new byte[kemA.CiphertextSizeInBytes];
        byte[] ssA = new byte[32];
        byte[] ssB = new byte[32];

        kemA.Encapsulate(pk, ct, ssA);
        kemB.Decapsulate(sk, ct, ssB);

        Assert.NotEqual(ssA, ssB);
    }

    [Fact]
    public void CustomHybridComposition_And_ZeroSteadyStateAllocation()
    {
        HybridKem dualLattice = KemFactory.Combine(MlKemEngine.MlKem768, MlKemEngine.MlKem1024);
        Assert.Equal(KemAlgorithm.CustomHybrid, dualLattice.Algorithm);
        Assert.Equal("ML-KEM-768+ML-KEM-1024", dualLattice.AlgorithmName);

        byte[] pk = new byte[dualLattice.PublicKeySizeInBytes];
        byte[] sk = new byte[dualLattice.SecretKeySizeInBytes];
        byte[] ct = new byte[dualLattice.CiphertextSizeInBytes];
        byte[] ssEnc = new byte[dualLattice.SharedSecretSizeInBytes];
        byte[] ssDec = new byte[dualLattice.SharedSecretSizeInBytes];

        dualLattice.GenerateKeyPair(pk, sk);

        // Warmup JIT
        for (int i = 0; i < 4; i++)
        {
            dualLattice.Encapsulate(pk, ct, ssEnc);
            dualLattice.Decapsulate(sk, ct, ssDec);
        }

        long before = GC.GetAllocatedBytesForCurrentThread();
        dualLattice.Encapsulate(pk, ct, ssEnc);
        dualLattice.Decapsulate(sk, ct, ssDec);
        long after = GC.GetAllocatedBytesForCurrentThread();

        Assert.Equal(0, after - before);
        Assert.Equal(ssEnc, ssDec);
    }

    [Fact]
    public void MlKem1024X25519_WithCommittingAead_EndToEndSucceeds()
    {
        using KemKeyPair recipient = HybridKem.MlKem1024X25519.CreateKeyPair();
        byte[] kemCt = new byte[recipient.CiphertextSizeInBytes];
        byte[] senderSecret = new byte[recipient.SharedSecretSizeInBytes];
        HybridKem.MlKem1024X25519.Encapsulate(recipient.PublicKey, kemCt, senderSecret);

        byte[] nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);
        byte[] aad = Encoding.UTF8.GetBytes("Glacier.Level5.HybridEnvelope");
        byte[] payload = Encoding.UTF8.GetBytes("NIST Level 5 ML-KEM-1024 + X25519 + CMT-4 AES-GCM-SIV");

        byte[] ct = new byte[payload.Length];
        byte[] tag = new byte[CommittingAead.TagSize];
        CommittingAead.Encrypt(senderSecret, nonce, payload, ct, tag, aad, CommittingAeadAlgorithm.Aes256GcmSiv);

        byte[] recipientSecret = new byte[recipient.SharedSecretSizeInBytes];
        recipient.Decapsulate(kemCt, recipientSecret);
        Assert.Equal(senderSecret, recipientSecret);

        byte[] plain = new byte[payload.Length];
        Assert.True(CommittingAead.Decrypt(recipientSecret, nonce, ct, tag, plain, aad, CommittingAeadAlgorithm.Aes256GcmSiv));
        Assert.Equal(payload, plain);
    }
}
