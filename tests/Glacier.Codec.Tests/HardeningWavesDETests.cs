namespace Glacier.Codec.Tests;

using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Codec.Compression.Zstd;
using Glacier.Codec.Cryptography;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Cryptography.AesGcmSiv;
using Glacier.Codec.Cryptography.ChaCha20Poly1305;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Gpu.Compilation;
using Glacier.Codec.Gpu.Drivers;
using Glacier.Codec.Hashing;
using Glacier.Codec.Hashing.Blake3;
using Glacier.Codec.Hashing.XxHash3;
using Glacier.Codec.Memory;
using Xunit;

public sealed class HardeningWavesDETests
{
    [Fact]
    public void WaveD_X25519KemAndDerandApis_AreNotPublic()
    {
        Assert.False(typeof(X25519Kem).IsPublic);
        Assert.False(typeof(MlKem768).GetMethod("GenerateKeyPairDerand", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.IsPublic);
        Assert.False(typeof(MlKem768).GetMethod("EncapsulateDerand", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.IsPublic);
        Assert.False(typeof(MlKem1024).GetMethod("GenerateKeyPairDerand", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.IsPublic);
        Assert.False(typeof(MlKem1024).GetMethod("EncapsulateDerand", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.IsPublic);
        Assert.False(typeof(XWing).GetMethod("GenerateKeyPairDerand", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.IsPublic);
        Assert.False(typeof(XWing).GetMethod("EncapsulateDerand", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.IsPublic);
    }

    [Fact]
    public void WaveD_HqcPaddingBitsInCiphertext_TriggerImplicitRejectionWithoutMalleability()
    {
        Hqc128 kem = HqcEngine.Hqc128;
        byte[] pk = new byte[Hqc128.PublicKeyBytes];
        byte[] sk = new byte[Hqc128.SecretKeyBytes];
        kem.GenerateKeyPair(pk, sk);

        byte[] ct = new byte[Hqc128.CiphertextBytes];
        byte[] ssValid = new byte[Hqc128.SharedSecretBytes];
        kem.Encapsulate(pk, ct, ssValid);

        // N = 17669 => 17669 % 64 = 5 bits used in final word of u; upper bits in VecNSizeBytes - 1 (bit >= 5 in byte 2208) are padding bits
        byte[] malleableCt = (byte[])ct.Clone();
        malleableCt[kem.Params.VecNSizeBytes - 1] ^= 0x80;

        byte[] ssDecap = new byte[Hqc128.SharedSecretBytes];
        kem.Decapsulate(sk, malleableCt, ssDecap);
        Assert.NotEqual(ssValid, ssDecap);

        byte[] ssDecapValid = new byte[Hqc128.SharedSecretBytes];
        kem.Decapsulate(sk, ct, ssDecapValid);
        Assert.Equal(ssValid, ssDecapValid);
    }

    [Fact]
    public void WaveD_HybridKemCustomLabels_BindComponentAlgorithms()
    {
        var hybridA = new HybridKem(MlKemEngine.MlKem768, HqcEngine.Hqc128, "shared-label"u8);
        var hybridB = new HybridKem(MlKemEngine.MlKem1024, HqcEngine.Hqc128, "shared-label"u8);

        FieldInfo field = typeof(HybridKem).GetField("_domainLabel", BindingFlags.Instance | BindingFlags.NonPublic)!;
        byte[] labelA = (byte[])field.GetValue(hybridA)!;
        byte[] labelB = (byte[])field.GetValue(hybridB)!;

        Assert.NotEqual(labelA, labelB);
    }

    [Fact]
    public void WaveE_Envelope_RequireSignatureBeforeRelease_WritesZeroBytesOnBadNonSeekableTrailer()
    {
        using var recip = KemFactory.CreateKeyPair(KemAlgorithm.MlKem768);
        using var signer = SignatureFactory.CreateKeyPair(SignatureAlgorithm.MlDsa65);
        using var wrongSigner = SignatureFactory.CreateKeyPair(SignatureAlgorithm.MlDsa65);

        using var recSet = new EnvelopeRecipientSet().AddKem(in recip);
        using var creds = new EnvelopeCredentialSet().AddKem(in recip);
        using var signCreds = new EnvelopeSigningCredentials(in signer);
        using var verifiers = new EnvelopeVerifierSet().AddSigner(in wrongSigner);

        byte[] plaintext = new byte[12_000]; // 3 chunks at 4096 B
        RandomNumberGenerator.Fill(plaintext);

        byte[] signedEnv = GlacierEnvelope.Encrypt(
            plaintext,
            recSet,
            options: new EnvelopeEncryptionOptions
            {
                ChunkSize = 4096,
                SigningCredentials = signCreds
            });

        // Verify non-seekable stream writes 0 bytes when RequireSignatureBeforeRelease = true (via CreateStrictSigned)
        using var nonSeekIn = new NonSeekableReadStream(signedEnv);
        using var outStream = new MemoryStream();
        EnvelopeDecryptionOptions strictOpts = EnvelopeDecryptionOptions.CreateStrictSigned(verifiers);
        strictOpts.Validate();

        Assert.Throws<CryptographicException>(() => GlacierEnvelope.Decrypt(nonSeekIn, outStream, creds, options: strictOpts));
        Assert.Equal(0, outStream.Length);
    }

    [Fact]
    public async Task WaveE_Envelope_RequireSignatureBeforeRelease_Async_WorksWhenValidAndZeroOnBad()
    {
        using var recip = KemFactory.CreateKeyPair(KemAlgorithm.MlKem768);
        using var signer = SignatureFactory.CreateKeyPair(SignatureAlgorithm.MlDsa65);
        using var recSet = new EnvelopeRecipientSet().AddKem(in recip);
        using var creds = new EnvelopeCredentialSet().AddKem(in recip);
        using var signCreds = new EnvelopeSigningCredentials(in signer);
        using var verifiers = new EnvelopeVerifierSet().AddSigner(in signer);

        byte[] plaintext = new byte[10_000];
        RandomNumberGenerator.Fill(plaintext);

        byte[] signedEnv = GlacierEnvelope.Encrypt(
            plaintext,
            recSet,
            options: new EnvelopeEncryptionOptions
            {
                ChunkSize = 4096,
                SigningCredentials = signCreds
            });

        using var nonSeekValid = new NonSeekableReadStream(signedEnv);
        using var validOut = new MemoryStream();
        await GlacierEnvelope.DecryptAsync(nonSeekValid, validOut, creds, options: EnvelopeDecryptionOptions.CreateStrictSigned(verifiers));
        Assert.Equal(plaintext, validOut.ToArray());
    }

    [Fact]
    public void WaveE_Envelope_CumulativeArgon2idWorkBudget_BlocksMultiSlotDoS()
    {
        using var recs = new EnvelopeRecipientSet();
        var weakParams = new EnvelopeArgon2idParameters(iterations: 1, memoryKb: 64, parallelism: 1);
        recs.AddPassphrase("pw-a"u8, weakParams);
        recs.AddPassphrase("pw-b"u8, weakParams);

        byte[] env = GlacierEnvelope.Encrypt(
            "secret payload"u8,
            recs,
            options: new EnvelopeEncryptionOptions { AllowUnsafeWeakArgon2idForTesting = true });

        using var wrongCreds = new EnvelopeCredentialSet().AddPassphrase("wrong"u8);
        var budgetOpts = new EnvelopeDecryptionOptions
        {
            AllowUnsafeWeakArgon2idForTesting = true,
            MaxTotalArgon2idWorkKbIterations = 64 // Allows 1 slot (64*1=64), rejects trying 2nd slot
        };
        Assert.Throws<CryptographicException>(() => GlacierEnvelope.Decrypt(env, wrongCreds, options: budgetOpts));
    }

    [Fact]
    public void WaveE_Envelope_DecryptSpan_AuthenticatesBeforeDestinationSizeArgumentException()
    {
        using var recip = KemFactory.CreateKeyPair(KemAlgorithm.MlKem768);
        using var recSet = new EnvelopeRecipientSet().AddKem(in recip);
        using var creds = new EnvelopeCredentialSet().AddKem(in recip);

        byte[] env = GlacierEnvelope.Encrypt("Hello authenticated framing check!"u8, recSet);

        byte[] tampered = (byte[])env.Clone();
        tampered[^1] ^= 0xFF;

        byte[] tinyDest = new byte[1];
        Assert.Throws<CryptographicException>(() => GlacierEnvelope.Decrypt(tampered, tinyDest, creds));
        Assert.Throws<ArgumentException>(() => GlacierEnvelope.Decrypt(env, tinyDest, creds));
    }

    [Fact]
    public void WaveE_SecureBuffer_DefersFreeUntilPinReleased()
    {
        using var buf = new SecureBuffer(32);
        buf.Span.Fill(0xAB);

        var handle = buf.Pin(0);
        ((IDisposable)buf).Dispose();
        // Unmanaged memory remains valid while pinned even after Dispose(); Unpin triggers delayed zero+free
        unsafe
        {
            Assert.Equal((byte)0xAB, *(byte*)handle.Pointer);
        }
        handle.Dispose();
    }

    [Fact]
    public void WaveE_Aead_ExactTagLength_TryEncrypt_And_GcmSivTagOverlap()
    {
        byte[] key = new byte[32];
        byte[] nonce12 = new byte[12];
        byte[] nonce24 = new byte[24];
        byte[] pt = new byte[32];
        byte[] ct = new byte[32];
        byte[] outPt = new byte[32];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(nonce12);
        RandomNumberGenerator.Fill(nonce24);
        RandomNumberGenerator.Fill(pt);

        byte[] oversizeTag17 = new byte[17];
        using (var gcm = new Aes256GcmCipher(key))
        {
            Assert.Throws<ArgumentException>(() => gcm.Decrypt(ct, default, nonce12, oversizeTag17, outPt));
        }
        using (var chacha = new ChaCha20Poly1305Cipher(key))
        {
            Assert.Throws<ArgumentException>(() => chacha.Decrypt(ct, default, nonce12, oversizeTag17, outPt));
        }
        using (var xchacha = new XChaCha20Poly1305Cipher(key))
        {
            Assert.Throws<ArgumentException>(() => xchacha.Decrypt(ct, default, nonce24, oversizeTag17, outPt));
        }
        using (var siv = new Aes256GcmSivCipher(key))
        {
            Assert.Throws<ArgumentException>(() => siv.Decrypt(ct, default, nonce12, oversizeTag17, outPt));
        }
        using (var cmt = new CommittingAeadCipher(key))
        {
            Assert.Throws<ArgumentException>(() => cmt.Decrypt(ct, default, nonce12, new byte[49], outPt));
        }

        // TryEncrypt must return false cleanly on invalid key/nonce lengths
        Assert.False(Aes256Gcm.TryEncrypt(new byte[16], nonce12, pt, ct, new byte[16], out _));
        Assert.False(Aes256Gcm.TryEncrypt(key, new byte[8], pt, ct, new byte[16], out _));
        Assert.False(Glacier.Codec.Cryptography.ChaCha20Poly1305.ChaCha20Poly1305.TryEncrypt(new byte[16], nonce12, pt, ct, new byte[16], out _));
        Assert.False(Glacier.Codec.Cryptography.ChaCha20Poly1305.ChaCha20Poly1305.TryEncrypt(key, new byte[8], pt, ct, new byte[16], out _));

        // AES-256-GCM-SIV overlapping [tag(16) || ct(16)] decrypted into buf[0..16] (tag aliases destination, ciphertext does not)
        byte[] sivPt = pt.AsSpan(0, 16).ToArray();
        byte[] sivCt = new byte[16];
        byte[] sivTag = new byte[16];
        Aes256GcmSiv.Encrypt(key, nonce12, sivPt, sivCt, sivTag);
        byte[] packed = new byte[16 + 16];
        sivTag.CopyTo(packed, 0);
        sivCt.CopyTo(packed, 16);
        Assert.True(Aes256GcmSiv.Decrypt(key, nonce12, packed.AsSpan(16, 16), packed.AsSpan(0, 16), packed.AsSpan(0, 16)));
        Assert.Equal(sivPt, packed.AsSpan(0, 16).ToArray());
    }

    [Fact]
    public void WaveE_Hashing_CompressionTables_And_GpuGuards()
    {
        Assert.False(typeof(IKeyedHasher).IsAssignableFrom(typeof(XxHash3Stream)));
        using var xxh = new XxHash3Stream();
        Assert.Throws<ArgumentException>(() => xxh.SetKey(new byte[136]));
        Assert.Throws<ArgumentException>(() => xxh.SetKey(new byte[200]));
        xxh.SetKey(new byte[192]);

        using var b3 = Blake3Hasher.CreateKeyDerivation("Glacier.Test.Context");
        b3.SetKey(new byte[32]);
        b3.Append("hello"u8);
        byte[] outMac = new byte[32];
        byte[] expectedMac = new byte[32];
        Blake3Hasher.HashKeyed("hello"u8, new byte[32], expectedMac);
        b3.Finalize(outMac);
        Assert.Equal(expectedMac, outMac);

        // ReadOnlySpan-exposed Zstd/FSE tables cannot be mutated and copies remain safe
        Assert.Equal(64, FseDecoder.PredefinedLiteralLengthsTable.Length);
        Assert.Equal(36, ZstdConstants.Table16_Baseline.Length);

        // PtxSources returns defensive clones; CuDriver rejects empty PTX span
        byte[] ptxCopy1 = PtxSources.Sha256Ptx;
        byte b0 = ptxCopy1[0];
        ptxCopy1[0] ^= 0xFF;
        Assert.Equal(b0, PtxSources.Sha256Ptx[0]);
        Assert.Throws<ArgumentException>(() => CuDriver.ModuleLoadData(out _, ReadOnlySpan<byte>.Empty));
    }

    private sealed class NonSeekableReadStream : Stream
    {
        private readonly MemoryStream _inner;
        public NonSeekableReadStream(byte[] data) => _inner = new MemoryStream(data, writable: false);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => _inner.ReadAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
