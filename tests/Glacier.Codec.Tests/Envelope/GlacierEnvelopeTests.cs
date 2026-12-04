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

public sealed class GlacierEnvelopeTests
{
    private static readonly EnvelopeArgon2idParameters s_fastTestArgon2id = new(iterations: 1, memoryKb: 64, parallelism: 1);

    private static EnvelopeEncryptionOptions FastTestEncryptOptions(
        CommittingAeadAlgorithm aead = CommittingAeadAlgorithm.Aes256GcmSiv,
        int chunkSize = EnvelopeConstants.MinChunkSize)
        => new()
        {
            AeadAlgorithm = aead,
            ChunkSize = chunkSize,
            AllowUnsafeWeakArgon2idForTesting = true
        };

    private static EnvelopeDecryptionOptions FastTestDecryptOptions()
        => new()
        {
            AllowUnsafeWeakArgon2idForTesting = true
        };

    [Fact]
    public void DefaultAlgorithms_MlKem1024Hqc256AndAes256GcmSiv_RoundtripSpanAndStream()
    {
        using KemKeyPair kp = GlacierEnvelope.CreateKeyPair();
        Assert.Equal(KemAlgorithm.MlKem1024Hqc256, kp.Algorithm);

        byte[] plaintext = Encoding.UTF8.GetBytes("GlacierEnvelope default CNSA 2.0 + HQC-256 + AES-256-GCM-SIV CMT-4 payload.");
        byte[] aad = Encoding.UTF8.GetBytes("doc-id=alpha-001");

        byte[] sealedBytes = GlacierEnvelope.Encrypt(plaintext, kp.Algorithm, kp.PublicKey, aad);
        EnvelopeHeaderInfo info = GlacierEnvelope.InspectHeader(sealedBytes);

        Assert.Equal(EnvelopeConstants.CurrentVersion, info.Version);
        Assert.Equal(EnvelopeFlags.None, info.Flags);
        Assert.Equal(CommittingAeadAlgorithm.Aes256GcmSiv, info.AeadAlgorithm);
        Assert.Equal(EnvelopeConstants.DefaultChunkSize, info.ChunkSize);
        Assert.Single(info.Recipients);
        Assert.Equal(EnvelopeRecipientType.PqcKem, info.Recipients[0].Type);
        Assert.Equal(KemAlgorithm.MlKem1024Hqc256, info.Recipients[0].KemAlgorithm);

        byte[] opened = GlacierEnvelope.Decrypt(sealedBytes, in kp, aad);
        Assert.Equal(plaintext, opened);

        using var msIn = new MemoryStream(plaintext);
        using var msSealed = new MemoryStream();
        GlacierEnvelope.Encrypt(msIn, msSealed, kp.Algorithm, kp.PublicKey, aad);

        msSealed.Position = 0;
        using var msOut = new MemoryStream();
        GlacierEnvelope.Decrypt(msSealed, msOut, in kp, aad);
        Assert.Equal(plaintext, msOut.ToArray());
    }

    [Fact]
    public void AllBuiltInKemAlgorithms_RoundtripSuccessfully()
    {
        byte[] plaintext = new byte[5123];
        RandomNumberGenerator.Fill(plaintext);
        EnvelopeEncryptionOptions encOpts = FastTestEncryptOptions(chunkSize: 4096);

        foreach (KemAlgorithm alg in KemFactory.SupportedAlgorithms)
        {
            using KemKeyPair kp = GlacierEnvelope.CreateKeyPair(alg);
            byte[] envelope = GlacierEnvelope.Encrypt(plaintext, alg, kp.PublicKey, associatedData: default, encOpts);
            byte[] decrypted = GlacierEnvelope.Decrypt(envelope, in kp);
            Assert.Equal(plaintext, decrypted);
        }
    }

    [Theory]
    [InlineData(CommittingAeadAlgorithm.Aes256GcmSiv)]
    [InlineData(CommittingAeadAlgorithm.Aes256Gcm)]
    [InlineData(CommittingAeadAlgorithm.XChaCha20Poly1305)]
    public void AllCommittingAeadAlgorithms_RoundtripBoundaries(CommittingAeadAlgorithm aead)
    {
        const int chunkSize = 4096;
        int[] lengths = [0, 1, chunkSize - 1, chunkSize, chunkSize + 1, (2 * chunkSize) - 1, 2 * chunkSize, (2 * chunkSize) + 17];

        using KemKeyPair kp = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        EnvelopeEncryptionOptions encOpts = FastTestEncryptOptions(aead, chunkSize);

        foreach (int len in lengths)
        {
            byte[] plaintext = new byte[len];
            RandomNumberGenerator.Fill(plaintext);

            using var recipients = new EnvelopeRecipientSet();
            recipients.AddKem(in kp);
            using var creds = new EnvelopeCredentialSet();
            creds.AddKem(in kp);

            long expectedLen = GlacierEnvelope.GetMaxEncryptedLength(len, recipients, encOpts);
            byte[] envelope = GlacierEnvelope.Encrypt(plaintext, recipients, associatedData: default, encOpts);
            Assert.Equal(expectedLen, envelope.Length);

            // Span Decrypt & TryDecrypt
            byte[] outSpan = new byte[len];
            Assert.True(GlacierEnvelope.TryDecrypt(envelope, outSpan, out int written, creds));
            Assert.Equal(len, written);
            Assert.Equal(plaintext, outSpan);

            // Stream Decrypt
            using var msEnv = new MemoryStream(envelope);
            using var msOut = new MemoryStream();
            GlacierEnvelope.Decrypt(msEnv, msOut, creds);
            Assert.Equal(plaintext, msOut.ToArray());
        }
    }

    [Fact]
    public async Task OneByteChunkedStream_SyncAndAsync_MatchExactSpanWireFormat()
    {
        const int chunkSize = 4096;
        int[] lengths = [0, 1, chunkSize - 1, chunkSize, chunkSize + 1, (2 * chunkSize) + 5];

        using KemKeyPair kp = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        EnvelopeEncryptionOptions encOpts = FastTestEncryptOptions(CommittingAeadAlgorithm.Aes256GcmSiv, chunkSize);

        foreach (int len in lengths)
        {
            byte[] plaintext = new byte[len];
            RandomNumberGenerator.Fill(plaintext);

            using var recipients = new EnvelopeRecipientSet();
            recipients.AddKem(in kp);
            using var creds = new EnvelopeCredentialSet();
            creds.AddKem(in kp);

            // Sync 1-byte stream encrypt + decrypt
            using var slowInSync = new OneByteReadStream(plaintext);
            using var syncSealed = new MemoryStream();
            GlacierEnvelope.Encrypt(slowInSync, syncSealed, recipients, associatedData: "meta"u8, encOpts);

            byte[] syncBytes = syncSealed.ToArray();
            Assert.Equal(GlacierEnvelope.GetMaxEncryptedLength(len, recipients, encOpts), syncBytes.Length);

            using var slowEnvSync = new OneByteReadStream(syncBytes);
            using var syncOut = new MemoryStream();
            GlacierEnvelope.Decrypt(slowEnvSync, syncOut, creds, associatedData: "meta"u8);
            Assert.Equal(plaintext, syncOut.ToArray());

            // Async 1-byte stream encrypt + decrypt
            using var slowInAsync = new OneByteReadStream(plaintext);
            using var asyncSealed = new MemoryStream();
            await GlacierEnvelope.EncryptAsync(slowInAsync, asyncSealed, recipients, associatedData: "meta"u8.ToArray(), encOpts);

            byte[] asyncBytes = asyncSealed.ToArray();
            Assert.Equal(syncBytes.Length, asyncBytes.Length);

            using var slowEnvAsync = new OneByteReadStream(asyncBytes);
            using var asyncOut = new MemoryStream();
            await GlacierEnvelope.DecryptAsync(slowEnvAsync, asyncOut, creds, associatedData: "meta"u8.ToArray());
            Assert.Equal(plaintext, asyncOut.ToArray());

            // Verify Span Decrypt opens stream-produced ciphertext and vice versa
            Assert.Equal(plaintext, GlacierEnvelope.Decrypt(asyncBytes, creds, "meta"u8));
        }
    }

    [Fact]
    public void MultiRecipientMixed_KemAndArgon2id_AllRecipientsDecryptIndependently()
    {
        using KemKeyPair kp1 = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem1024);
        using KemKeyPair kp2 = GlacierEnvelope.CreateKeyPair(KemAlgorithm.XWing);
        ReadOnlySpan<char> passChars = "glacier-pqc-passphrase-1!".AsSpan();
        ReadOnlySpan<byte> passUtf8 = "second-passphrase-utf8"u8;

        using var recipients = new EnvelopeRecipientSet();
        recipients.AddKem(in kp1);
        recipients.AddKem(in kp2);
        recipients.AddPassphrase(passChars, s_fastTestArgon2id);
        recipients.AddPassphrase(passUtf8, s_fastTestArgon2id);

        byte[] plaintext = Encoding.UTF8.GetBytes("Multi-recipient PQC + Argon2id payload");
        byte[] envelope = GlacierEnvelope.Encrypt(plaintext, recipients, associatedData: "tenant=7"u8, FastTestEncryptOptions());

        // Dispose caller KemKeyPair AFTER adding to EnvelopeCredentialSet to verify ownership copy
        using var creds1 = new EnvelopeCredentialSet();
        creds1.AddKem(in kp1);
        kp1.Dispose();
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(envelope, creds1, "tenant=7"u8, FastTestDecryptOptions()));

        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(envelope, in kp2, "tenant=7"u8, FastTestDecryptOptions()));
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(envelope, passChars, "tenant=7"u8, FastTestDecryptOptions()));
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(envelope, passUtf8, "tenant=7"u8, FastTestDecryptOptions()));
    }

    [Fact]
    public void Argon2id_ProductionFloorEnforcedByDefault_OnEncryptAndDecrypt()
    {
        byte[] plaintext = "Argon2id RFC 9106 policy enforcement"u8.ToArray();
        char[] passChars = "strong-production-passphrase".ToCharArray();

        // 1. Weak params rejected on Encrypt when AllowUnsafeWeakArgon2idForTesting == false
        using var weakRecipients = new EnvelopeRecipientSet();
        weakRecipients.AddPassphrase(passChars.AsSpan(), s_fastTestArgon2id);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            GlacierEnvelope.Encrypt(plaintext, weakRecipients, options: new EnvelopeEncryptionOptions()));

        // 2. Weak envelope rejected on Decrypt when AllowUnsafeWeakArgon2idForTesting == false
        byte[] weakEnvelope = GlacierEnvelope.Encrypt(
            plaintext,
            weakRecipients,
            options: FastTestEncryptOptions());

        Assert.Throws<CryptographicException>(() =>
            GlacierEnvelope.Decrypt(weakEnvelope, passChars.AsSpan(), options: new EnvelopeDecryptionOptions()));

        // Explicitly opting in succeeds
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(weakEnvelope, passChars.AsSpan(), options: FastTestDecryptOptions()));

        // 3. Default RFC 9106 §4.2 profile (t=3, 64 MiB, p=4) works with default production options
        byte[] prodEnvelope = GlacierEnvelope.Encrypt(plaintext, passChars.AsSpan());
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(prodEnvelope, passChars.AsSpan()));
    }

    [Fact]
    public void TryDecrypt_TagBeforeRelease_ZeroPlaintextLeakedOnFailureOrShortBuffer()
    {
        using KemKeyPair kp = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        byte[] plaintext = new byte[5000];
        RandomNumberGenerator.Fill(plaintext);

        byte[] envelope = GlacierEnvelope.Encrypt(plaintext, kp.Algorithm, kp.PublicKey, associatedData: "v1"u8, FastTestEncryptOptions());

        using var creds = new EnvelopeCredentialSet();
        creds.AddKem(in kp);

        // Short buffer: returns false, touches zero bytes
        byte[] shortDest = new byte[plaintext.Length - 1];
        Array.Fill(shortDest, (byte)0xAA);
        Assert.False(GlacierEnvelope.TryDecrypt(envelope, shortDest, out int written, creds, "v1"u8));
        Assert.Equal(0, written);
        Assert.All(shortDest, b => Assert.Equal(0xAA, b));

        // Corrupt final chunk tag: chunk 0 must NOT leak into destination
        byte[] tampered = envelope.ToArray();
        tampered[^1] ^= 0xFF;
        byte[] dest = new byte[plaintext.Length];
        Array.Fill(dest, (byte)0x55);
        Assert.False(GlacierEnvelope.TryDecrypt(tampered, dest, out written, creds, "v1"u8));
        Assert.Equal(0, written);
        Assert.All(dest, b => Assert.Equal(0x55, b));

        // Wrong AAD fails uniformly
        Assert.Throws<CryptographicException>(() => GlacierEnvelope.Decrypt(envelope, creds, "v2"u8));
    }

    [Fact]
    public async Task RewrapRecipients_Vs_RotateDataKey_SemanticsAndStreams()
    {
        using KemKeyPair alice = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        using KemKeyPair bob = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        using KemKeyPair carol = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem1024);

        byte[] plaintext = new byte[9000];
        RandomNumberGenerator.Fill(plaintext);
        EnvelopeEncryptionOptions encOpts = FastTestEncryptOptions(chunkSize: 4096);

        using var initialRecipients = new EnvelopeRecipientSet();
        initialRecipients.AddKem(in alice);
        byte[] v1Envelope = GlacierEnvelope.Encrypt(plaintext, initialRecipients, "doc"u8, encOpts);
        EnvelopeHeaderInfo v1Info = GlacierEnvelope.InspectHeader(v1Envelope);

        using var aliceCreds = new EnvelopeCredentialSet();
        aliceCreds.AddKem(in alice);
        using var bobCreds = new EnvelopeCredentialSet();
        bobCreds.AddKem(in bob);
        using var carolCreds = new EnvelopeCredentialSet();
        carolCreds.AddKem(in carol);

        // 1. RewrapRecipients: switches header access from Alice -> Bob, preserves EnvelopeId & DEK
        using var bobRecipients = new EnvelopeRecipientSet();
        bobRecipients.AddKem(in bob);
        byte[] rewrapped = GlacierEnvelope.RewrapRecipients(v1Envelope, aliceCreds, bobRecipients, "doc"u8);
        EnvelopeHeaderInfo rewrappedInfo = GlacierEnvelope.InspectHeader(rewrapped);

        Assert.Equal(v1Info.EnvelopeId.ToArray(), rewrappedInfo.EnvelopeId.ToArray());
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(rewrapped, bobCreds, "doc"u8));
        Assert.Throws<CryptographicException>(() => GlacierEnvelope.Decrypt(rewrapped, aliceCreds, "doc"u8));
        // Old v1Envelope snapshot still decrypts with Alice (honest boundary)
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(v1Envelope, aliceCreds, "doc"u8));

        // 2. RotateDataKey (Span + Stream + Async): generates fresh DEK & fresh EnvelopeId
        using var carolRecipients = new EnvelopeRecipientSet();
        carolRecipients.AddKem(in carol);
        byte[] rotated = GlacierEnvelope.RotateDataKey(rewrapped, bobCreds, carolRecipients, "doc"u8, encOpts);
        EnvelopeHeaderInfo rotatedInfo = GlacierEnvelope.InspectHeader(rotated);

        Assert.NotEqual(rewrappedInfo.EnvelopeId.ToArray(), rotatedInfo.EnvelopeId.ToArray());
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(rotated, carolCreds, "doc"u8));
        Assert.Throws<CryptographicException>(() => GlacierEnvelope.Decrypt(rotated, bobCreds, "doc"u8));

        // Stream Rewrap + Stream RotateDataKey (1-byte chunked)
        using var rewrapOut = new MemoryStream();
        GlacierEnvelope.RewrapRecipients(new OneByteReadStream(v1Envelope), rewrapOut, aliceCreds, bobRecipients, "doc"u8);
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(rewrapOut.ToArray(), bobCreds, "doc"u8));

        using var rotateOut = new MemoryStream();
        await GlacierEnvelope.RotateDataKeyAsync(new OneByteReadStream(rewrapOut.ToArray()), rotateOut, bobCreds, carolRecipients, "doc"u8.ToArray(), encOpts);
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(rotateOut.ToArray(), carolCreds, "doc"u8));

        // 3. Wrong credentials or corrupt chunk 0 must write 0 bytes to destination (sync & async)
        using var badSyncOut = new MemoryStream();
        Assert.Throws<CryptographicException>(() =>
            GlacierEnvelope.RotateDataKey(new MemoryStream(v1Envelope), badSyncOut, bobCreds, carolRecipients, "doc"u8, encOpts));
        Assert.Equal(0, badSyncOut.Length);

        using var badAsyncOut = new MemoryStream();
        await Assert.ThrowsAsync<CryptographicException>(() =>
            GlacierEnvelope.RotateDataKeyAsync(new MemoryStream(v1Envelope), badAsyncOut, bobCreds, carolRecipients, "doc"u8.ToArray(), encOpts));
        Assert.Equal(0, badAsyncOut.Length);
    }

    [Fact]
    public void HeaderFlagsNonZero_AndOverflowBounds_RejectedCleanly()
    {
        using KemKeyPair kp = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        byte[] envelope = GlacierEnvelope.Encrypt("test"u8, kp.Algorithm, kp.PublicKey);

        byte[] flagged = envelope.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(flagged.AsSpan(6, 2), (ushort)EnvelopeFlags.HasSignatureTrailer);
        Assert.Throws<CryptographicException>(() => GlacierEnvelope.InspectHeader(flagged));
        Assert.Throws<CryptographicException>(() => GlacierEnvelope.Decrypt(flagged, in kp));

        // Overflow safety on GetMaxEncryptedLength
        Assert.Throws<OverflowException>(() =>
            GlacierEnvelope.GetMaxEncryptedLength(long.MaxValue - 10, 128, EnvelopeConstants.MinChunkSize));

        // Overlap guard
        byte[] sameBuf = new byte[envelope.Length];
        envelope.CopyTo(sameBuf, 0);
        using var creds = new EnvelopeCredentialSet();
        creds.AddKem(in kp);
        Assert.Throws<ArgumentException>(() => GlacierEnvelope.Decrypt(sameBuf, sameBuf, creds));
    }

    private sealed class OneByteReadStream : Stream
    {
        private readonly byte[] _data;
        private int _pos;

        public OneByteReadStream(byte[] data) => _data = data;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count == 0 || _pos >= _data.Length)
                return 0;

            buffer[offset] = _data[_pos++];
            return 1;
        }

        public override int Read(Span<byte> buffer)
        {
            if (buffer.IsEmpty || _pos >= _data.Length)
                return 0;

            buffer[0] = _data[_pos++];
            return 1;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
