namespace Glacier.Codec.Tests;

using System;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.PostQuantum;
using Xunit;

public sealed class KemAgilityTests
{
    [Fact]
    public void SupportedAlgorithms_AllEnumsResolvedAndRoundtrip()
    {
        Assert.False(KemFactory.SupportedAlgorithms.IsEmpty);

        foreach (KemAlgorithm alg in KemFactory.SupportedAlgorithms)
        {
            Assert.NotEqual(KemAlgorithm.CustomHybrid, alg);
            Assert.True(KemFactory.TryCreate(alg, out IKeyEncapsulationMechanism? kem));
            Assert.NotNull(kem);
            Assert.Equal(alg, kem.Algorithm);
            Assert.False(string.IsNullOrWhiteSpace(kem.AlgorithmName));

            Assert.True(KemFactory.TryCreateByName(kem.AlgorithmName, out IKeyEncapsulationMechanism? byName));
            Assert.Same(kem, byName);

            Assert.True(KemFactory.TryCreateByName($"  {kem.AlgorithmName.ToLowerInvariant()} ", out IKeyEncapsulationMechanism? byLower));
            Assert.Same(kem, byLower);

            using KemKeyPair kp = KemFactory.CreateKeyPair(alg);
            Assert.Equal(alg, kp.Algorithm);
            Assert.Equal(kem.AlgorithmName, kp.AlgorithmName);
            Assert.Equal(kem.PublicKeySizeInBytes, kp.PublicKey.Length);
            Assert.Equal(kem.SecretKeySizeInBytes, kp.SecretKey.Length);

            byte[] ct = new byte[kp.CiphertextSizeInBytes];
            byte[] ssEnc = new byte[kp.SharedSecretSizeInBytes];
            byte[] ssDec = new byte[kp.SharedSecretSizeInBytes];

            kp.Encapsulate(ct, ssEnc);
            kp.Decapsulate(ct, ssDec);

            Assert.Equal(ssEnc, ssDec);
        }
    }

    [Fact]
    public void BuiltInEnumValues_AreAllImplementedOrCustomHybrid()
    {
        foreach (KemAlgorithm alg in Enum.GetValues<KemAlgorithm>())
        {
            if (alg == KemAlgorithm.CustomHybrid)
            {
                Assert.False(KemFactory.TryCreate(alg, out _));
                Assert.Throws<ArgumentOutOfRangeException>(() => KemFactory.Create(alg));
            }
            else
            {
                IKeyEncapsulationMechanism kem = KemFactory.Create(alg);
                Assert.Equal(alg, kem.Algorithm);
            }
        }
    }

    [Fact]
    public void UnknownAlgorithmOrName_HandledSafely()
    {
        Assert.False(KemFactory.TryCreate((KemAlgorithm)200, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => KemFactory.Create((KemAlgorithm)200));
        Assert.False(KemFactory.TryCreateByName(null, out _));
        Assert.False(KemFactory.TryCreateByName("", out _));
        Assert.False(KemFactory.TryCreateByName("RSA-2048", out _));
    }

    [Fact]
    public void KemKeyPair_Dispose_ZeroizesSecretKey()
    {
        KemKeyPair kp = KemFactory.CreateKeyPair(KemAlgorithm.MlKem768);
        Assert.Contains(kp.SecretKey.ToArray(), static b => b != 0);
        kp.Dispose();
        Assert.Throws<ObjectDisposedException>(() => _ = kp.SecretKey.Length);
    }

    [Fact]
    public void CryptoAgileWireEnvelope_SwapsAlgorithmsWithoutCallerChanges()
    {
        ReadOnlySpan<byte> plaintext = "Glacier crypto-agile envelope payload"u8;

        foreach (KemAlgorithm alg in KemFactory.SupportedAlgorithms)
        {
            using KemKeyPair recipient = KemFactory.CreateKeyPair(alg);
            byte[] envelope = SealEnvelope(alg, recipient.PublicKey, plaintext);
            byte[] opened = OpenEnvelope(recipient, envelope);
            Assert.Equal(plaintext.ToArray(), opened);
        }
    }

    private static byte[] SealEnvelope(KemAlgorithm alg, ReadOnlySpan<byte> recipientPk, ReadOnlySpan<byte> plaintext)
    {
        IKeyEncapsulationMechanism kem = KemFactory.Create(alg);
        byte[] kemCt = new byte[kem.CiphertextSizeInBytes];
        byte[] sharedSecret = new byte[kem.SharedSecretSizeInBytes];
        kem.Encapsulate(recipientPk, kemCt, sharedSecret);

        Span<byte> key32 = stackalloc byte[32];
        Glacier.Codec.Hashing.Blake3.Blake3Hasher.Hash(sharedSecret, key32);

        byte[] nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);
        byte[] aeadCt = new byte[plaintext.Length];
        byte[] tag = new byte[CommittingAead.TagSize];
        byte[] header = [(byte)alg];

        CommittingAead.Encrypt(key32, nonce, plaintext, aeadCt, tag, header, CommittingAeadAlgorithm.Aes256GcmSiv);
        CryptographicOperations.ZeroMemory(sharedSecret);
        CryptographicOperations.ZeroMemory(key32);

        byte[] packet = new byte[1 + kemCt.Length + 12 + CommittingAead.TagSize + aeadCt.Length];
        int offset = 0;
        packet[offset++] = (byte)alg;
        kemCt.CopyTo(packet, offset); offset += kemCt.Length;
        nonce.CopyTo(packet, offset); offset += 12;
        tag.CopyTo(packet, offset); offset += CommittingAead.TagSize;
        aeadCt.CopyTo(packet, offset);
        return packet;
    }

    private static byte[] OpenEnvelope(in KemKeyPair recipient, ReadOnlySpan<byte> packet)
    {
        var wireAlg = (KemAlgorithm)packet[0];
        IKeyEncapsulationMechanism kem = KemFactory.Create(wireAlg);
        Assert.Equal(recipient.Algorithm, wireAlg);

        int offset = 1;
        ReadOnlySpan<byte> kemCt = packet.Slice(offset, kem.CiphertextSizeInBytes); offset += kem.CiphertextSizeInBytes;
        ReadOnlySpan<byte> nonce = packet.Slice(offset, 12); offset += 12;
        ReadOnlySpan<byte> tag = packet.Slice(offset, CommittingAead.TagSize); offset += CommittingAead.TagSize;
        ReadOnlySpan<byte> aeadCt = packet[offset..];

        byte[] sharedSecret = new byte[kem.SharedSecretSizeInBytes];
        recipient.Decapsulate(kemCt, sharedSecret);

        Span<byte> key32 = stackalloc byte[32];
        Glacier.Codec.Hashing.Blake3.Blake3Hasher.Hash(sharedSecret, key32);

        byte[] plaintext = new byte[aeadCt.Length];
        bool ok = CommittingAead.Decrypt(key32, nonce, aeadCt, tag, plaintext, packet[..1], CommittingAeadAlgorithm.Aes256GcmSiv);
        CryptographicOperations.ZeroMemory(sharedSecret);
        CryptographicOperations.ZeroMemory(key32);
        Assert.True(ok);
        return plaintext;
    }
}
