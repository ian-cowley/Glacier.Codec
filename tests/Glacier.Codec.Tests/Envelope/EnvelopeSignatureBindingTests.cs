namespace Glacier.Codec.Tests.Envelope;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.PostQuantum;
using Xunit;

public sealed class EnvelopeSignatureBindingTests
{
    private static readonly EnvelopeArgon2idParameters s_fastTestArgon2id = new(iterations: 1, memoryKb: 64, parallelism: 1);

    private static EnvelopeEncryptionOptions FastTestEncryptOptions(
        EnvelopeSigningCredentials? signingCredentials = null,
        CommittingAeadAlgorithm aead = CommittingAeadAlgorithm.Aes256GcmSiv,
        int chunkSize = EnvelopeConstants.MinChunkSize)
        => new()
        {
            AeadAlgorithm = aead,
            ChunkSize = chunkSize,
            AllowUnsafeWeakArgon2idForTesting = true,
            SigningCredentials = signingCredentials
        };

    private static EnvelopeDecryptionOptions FastTestDecryptOptions(EnvelopeVerifierSet? expectedSigners = null)
        => new()
        {
            AllowUnsafeWeakArgon2idForTesting = true,
            ExpectedSigners = expectedSigners
        };

    [Fact]
    public void SeekableStream_SecondPassSwap_IsRejected()
    {
        BuildOriginalAndSwappedSingleChunkEnvelopes(
            out byte[] original,
            out byte[] forged,
            out byte[] aad,
            out byte[] originalPlaintext,
            out EnvelopeVerifierSet verifiers,
            out EnvelopeCredentialSet creds);

        using (verifiers)
        using (creds)
        {
            EnvelopeDecryptionOptions decOpts = FastTestDecryptOptions(verifiers);

            using (var goodStream = new MemoryStream(original, writable: false))
            using (var goodOut = new MemoryStream())
            {
                GlacierEnvelope.Decrypt(goodStream, goodOut, creds, aad, decOpts);
                Assert.Equal(originalPlaintext, goodOut.ToArray());
            }

            using var swappedStream = new DoubleFetchSwapStream(original, forged);
            using var badOut = new MemoryStream();
            Assert.Throws<CryptographicException>(() =>
                GlacierEnvelope.Decrypt(swappedStream, badOut, creds, aad, decOpts));
        }
    }

    [Fact]
    public async Task SeekableStream_SecondPassSwap_Async_IsRejected()
    {
        BuildOriginalAndSwappedSingleChunkEnvelopes(
            out byte[] original,
            out byte[] forged,
            out byte[] aad,
            out byte[] originalPlaintext,
            out EnvelopeVerifierSet verifiers,
            out EnvelopeCredentialSet creds);

        using (verifiers)
        using (creds)
        {
            EnvelopeDecryptionOptions decOpts = FastTestDecryptOptions(verifiers);

            using (var goodStream = new MemoryStream(original, writable: false))
            using (var goodOut = new MemoryStream())
            {
                await GlacierEnvelope.DecryptAsync(goodStream, goodOut, creds, aad, decOpts);
                Assert.Equal(originalPlaintext, goodOut.ToArray());
            }

            using var swappedStream = new DoubleFetchSwapStream(original, forged);
            using var badOut = new MemoryStream();
            await Assert.ThrowsAsync<CryptographicException>(() =>
                GlacierEnvelope.DecryptAsync(swappedStream, badOut, creds, aad, decOpts));
        }
    }

    [Fact]
    public void VerifySignature_HeaderTamper_IsRejected()
    {
        using SignatureKeyPair sigKp = GlacierEnvelope.CreateSigningKeyPair(SignatureAlgorithm.MlDsa65);
        using var signingCreds = new EnvelopeSigningCredentials(in sigKp);
        using var verifiers = new EnvelopeVerifierSet().AddSigner(in sigKp);
        using var recipients = new EnvelopeRecipientSet().AddPassphrase("header-tamper-pass", s_fastTestArgon2id);

        byte[] plaintext = new byte[1200];
        RandomNumberGenerator.Fill(plaintext);

        byte[] sealedBytes = GlacierEnvelope.Encrypt(
            plaintext,
            recipients,
            associatedData: default,
            FastTestEncryptOptions(signingCreds));

        Assert.True(GlacierEnvelope.VerifySignature(sealedBytes, verifiers));

        // 1. Flip AEAD algorithm byte in FixedHeader[8] (Aes256GcmSiv <-> Aes256Gcm, both 12-byte nonces).
        byte[] aeadFlipped = (byte[])sealedBytes.Clone();
        aeadFlipped[8] = (byte)(aeadFlipped[8] == (byte)CommittingAeadAlgorithm.Aes256GcmSiv
            ? CommittingAeadAlgorithm.Aes256Gcm
            : CommittingAeadAlgorithm.Aes256GcmSiv);
        Assert.False(GlacierEnvelope.VerifySignature(aeadFlipped, verifiers));

        // 2. Clear the SignatureCoversHeader bit (FixedHeader[6..8], little-endian).
        byte[] flagCleared = (byte[])sealedBytes.Clone();
        ushort rawFlags = BinaryPrimitives.ReadUInt16LittleEndian(flagCleared.AsSpan(6, 2));
        BinaryPrimitives.WriteUInt16LittleEndian(
            flagCleared.AsSpan(6, 2),
            (ushort)(rawFlags & ~(ushort)EnvelopeFlags.SignatureCoversHeader));
        Assert.False(GlacierEnvelope.VerifySignature(flagCleared, verifiers));
    }

    [Fact]
    public void LegacyV1Fixture_StillDecryptsAndVerifies()
    {
        string fixturesDir = Path.Combine(AppContext.BaseDirectory, "Envelope", "Fixtures");
        byte[] envelopeBytes = File.ReadAllBytes(Path.Combine(fixturesDir, "v1_signed_passphrase.gpqc"));
        byte[] signerPubKey = File.ReadAllBytes(Path.Combine(fixturesDir, "v1_signed_passphrase.signer.pub"));

        EnvelopeHeaderInfo info = GlacierEnvelope.InspectHeader(envelopeBytes);
        Assert.True(info.HasSignatureTrailer);
        Assert.False(info.Flags.HasFlag(EnvelopeFlags.SignatureCoversHeader));
        Assert.Equal(4096, info.ChunkSize);

        Assert.True(GlacierEnvelope.VerifySignature(envelopeBytes, SignatureAlgorithm.MlDsa65, signerPubKey));

        using var verifiers = new EnvelopeVerifierSet().AddSigner(SignatureAlgorithm.MlDsa65, signerPubKey);
        using var creds = new EnvelopeCredentialSet().AddPassphrase("glacier-v1-fixture");

        byte[] decrypted = GlacierEnvelope.Decrypt(
            envelopeBytes,
            creds,
            associatedData: default,
            FastTestDecryptOptions(verifiers));

        byte[] expectedPlaintext = new byte[10000];
        for (int i = 0; i < expectedPlaintext.Length; i++)
        {
            expectedPlaintext[i] = (byte)(i * 31 + 7);
        }

        Assert.Equal(expectedPlaintext, decrypted);
    }

    [Fact]
    public void NewEnvelopes_SetSignatureCoversHeader_AndParsedHeaderBytesMatchWirePrefix()
    {
        using SignatureKeyPair sigKp = GlacierEnvelope.CreateSigningKeyPair(SignatureAlgorithm.MlDsa65);
        using var signingCreds = new EnvelopeSigningCredentials(in sigKp);
        using var recipients = new EnvelopeRecipientSet().AddPassphrase("flag-check-pass", s_fastTestArgon2id);

        byte[] plaintext = Encoding.UTF8.GetBytes("header-flag-and-prefix-verification");
        byte[] signedEnvelope = GlacierEnvelope.Encrypt(
            plaintext,
            recipients,
            associatedData: default,
            FastTestEncryptOptions(signingCreds));
        byte[] unsignedEnvelope = GlacierEnvelope.Encrypt(
            plaintext,
            recipients,
            associatedData: default,
            FastTestEncryptOptions(signingCredentials: null));

        EnvelopeHeaderInfo signedInfo = GlacierEnvelope.InspectHeader(signedEnvelope);
        Assert.True(signedInfo.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer));
        Assert.True(signedInfo.Flags.HasFlag(EnvelopeFlags.SignatureCoversHeader));

        EnvelopeHeaderInfo unsignedInfo = GlacierEnvelope.InspectHeader(unsignedEnvelope);
        Assert.Equal(EnvelopeFlags.None, unsignedInfo.Flags);
        Assert.False(unsignedInfo.Flags.HasFlag(EnvelopeFlags.SignatureCoversHeader));

        // Verify ParsedHeader.FixedHeader + concatenated RawSlotBytes equals wire header bytes before HeaderMac
        EnvelopeHeaderCodec.ParsedHeader parsed = EnvelopeHeaderCodec.ParseHeader(
            signedEnvelope,
            FastTestDecryptOptions(),
            enforceRfc9106Floor: false);

        using var rebuilt = new MemoryStream();
        rebuilt.Write(parsed.FixedHeader);
        foreach (EnvelopeHeaderCodec.ParsedSlot slot in parsed.Slots)
        {
            rebuilt.Write(slot.RawSlotBytes);
        }

        int wireBodyLen = parsed.TotalHeaderBytes - EnvelopeConstants.HeaderMacSize;
        Assert.Equal(signedEnvelope.AsSpan(0, wireBodyLen).ToArray(), rebuilt.ToArray());
    }

    private static void BuildOriginalAndSwappedSingleChunkEnvelopes(
        out byte[] original,
        out byte[] forged,
        out byte[] aad,
        out byte[] originalPlaintext,
        out EnvelopeVerifierSet verifiers,
        out EnvelopeCredentialSet creds)
    {
        using SignatureKeyPair signerKp = GlacierEnvelope.CreateSigningKeyPair(SignatureAlgorithm.MlDsa65);
        using var signingCreds = new EnvelopeSigningCredentials(in signerKp);
        verifiers = new EnvelopeVerifierSet().AddSigner(in signerKp);

        const string Passphrase = "insider-swap-passphrase";
        using var recipients = new EnvelopeRecipientSet().AddPassphrase(Passphrase, s_fastTestArgon2id);
        creds = new EnvelopeCredentialSet().AddPassphrase(Passphrase);

        aad = Encoding.UTF8.GetBytes("seekable-swap-aad");
        originalPlaintext = new byte[3000];
        RandomNumberGenerator.Fill(originalPlaintext);

        original = GlacierEnvelope.Encrypt(
            originalPlaintext,
            recipients,
            aad,
            FastTestEncryptOptions(signingCreds, CommittingAeadAlgorithm.Aes256GcmSiv, EnvelopeConstants.MinChunkSize));

        // Insider possessing the DEK re-encrypts 3000 alternate bytes as chunk 0 (final), preserving length and header.
        EnvelopeDecryptionOptions decOpts = FastTestDecryptOptions();
        EnvelopeHeaderCodec.ParsedHeader header = EnvelopeHeaderCodec.ParseHeader(original, decOpts, enforceRfc9106Floor: false);

        byte[] callerAadDigest = new byte[32];
        byte[] headerAadDigest = new byte[32];
        byte[] dek = new byte[EnvelopeConstants.DekSize];
        byte[] payloadKey = new byte[EnvelopeConstants.DekSize];
        EnvelopeKeySchedule.ComputeCallerAadDigest(aad, callerAadDigest);
        EnvelopeHeaderCodec.UnwrapDekAndVerifyHeaderMac(header, creds, callerAadDigest, dek);
        EnvelopeKeySchedule.ComputeHeaderAadDigest(header.ImmutableHeaderParams, callerAadDigest, headerAadDigest);
        EnvelopeKeySchedule.DerivePayloadKey(dek, header.EnvelopeId, payloadKey);

        byte[] attackerPlaintext = new byte[3000];
        attackerPlaintext.AsSpan().Fill(0xA5);

        byte[] nonce = new byte[12];
        byte[] chunkAad = new byte[45];
        EnvelopeKeySchedule.BuildChunkNonce(header.AeadAlgorithm, header.EnvelopeId, 0, isFinal: true, nonce);
        EnvelopeKeySchedule.BuildChunkAad(headerAadDigest, 0, 0x01, (uint)attackerPlaintext.Length, chunkAad);

        byte[] newCt = new byte[attackerPlaintext.Length];
        byte[] newTag = new byte[EnvelopeConstants.AeadTagSize];
        using (var cipher = new CommittingAeadCipher(payloadKey, header.AeadAlgorithm))
        {
            cipher.Encrypt(attackerPlaintext, chunkAad, nonce, newCt, newTag);
        }

        int payloadOffset = header.TotalHeaderBytes;
        int chunkFrameLen = 5 + attackerPlaintext.Length + EnvelopeConstants.AeadTagSize;
        int trailerOffset = payloadOffset + chunkFrameLen;

        forged = new byte[original.Length];
        original.AsSpan(0, payloadOffset).CopyTo(forged.AsSpan(0, payloadOffset));
        original.AsSpan(payloadOffset, 5).CopyTo(forged.AsSpan(payloadOffset, 5));
        newCt.CopyTo(forged.AsSpan(payloadOffset + 5));
        newTag.CopyTo(forged.AsSpan(payloadOffset + 5 + newCt.Length));
        original.AsSpan(trailerOffset).CopyTo(forged.AsSpan(trailerOffset));
    }

    private sealed class DoubleFetchSwapStream : Stream
    {
        private readonly byte[] _pass1;
        private readonly byte[] _pass2;
        private long _position;
        private bool _swapped;

        public DoubleFetchSwapStream(byte[] pass1, byte[] pass2)
        {
            _pass1 = pass1;
            _pass2 = pass2;
        }

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => (_swapped ? _pass2 : _pass1).Length;

        public override long Position
        {
            get => _position;
            set
            {
                if (value < 0)
                    throw new ArgumentOutOfRangeException(nameof(value));
                if (value < _position)
                    _swapped = true;
                _position = value;
            }
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            byte[] active = _swapped ? _pass2 : _pass1;
            if (_position >= active.Length)
                return 0;

            int toCopy = (int)Math.Min(buffer.Length, active.Length - _position);
            active.AsSpan((int)_position, toCopy).CopyTo(buffer);
            _position += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(Read(buffer.Span));

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => Task.FromResult(Read(buffer, offset, count));

        public override long Seek(long offset, SeekOrigin origin)
        {
            long target = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => Length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
            Position = target;
            return _position;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
