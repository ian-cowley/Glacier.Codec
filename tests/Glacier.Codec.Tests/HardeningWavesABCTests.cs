namespace Glacier.Codec.Tests;

using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Cryptography.AesGcmSiv;
using Glacier.Codec.Cryptography.ChaCha20Poly1305;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.Kdf;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Memory;
using Xunit;

public sealed class HardeningWavesABCTests
{
    private static readonly EnvelopeArgon2idParameters s_fastTestArgon2id = new(iterations: 1, memoryKb: 64, parallelism: 1);

    private static unsafe IntPtr GetPointer(in SlabLease lease) => (IntPtr)lease.Pointer;

    [Fact]
    public void SlabLease_CopiedAndDoubleDisposed_DoesNotAliasAcrossRentals()
    {
        using var pool = new UnmanagedSlabPool(maxSmallSlabs: 4, maxLargeSlabs: 2, maxHugeSlabs: 2);

        SlabLease original = pool.Rent(128);
        SlabLease copy = original;
        IntPtr pOriginal = GetPointer(in original);
        Assert.NotEqual(IntPtr.Zero, pOriginal);

        original.Dispose();

        // Reading or disposing a second copy after first return must throw on getters and no-op on Return
        bool spanThrew = false;
        try { _ = copy.Span.Length; } catch (ObjectDisposedException) { spanThrew = true; }
        Assert.True(spanThrew);

        bool ptrThrew = false;
        try { _ = GetPointer(in copy); } catch (ObjectDisposedException) { ptrThrew = true; }
        Assert.True(ptrThrew);
        copy.Dispose();

        // If double-return had pushed the buffer twice, two concurrent live rentals would alias the same pointer!
        using SlabLease rentA = pool.Rent(128);
        using SlabLease rentB = pool.Rent(128);
        Assert.NotEqual(GetPointer(in rentA), GetPointer(in rentB));
    }

    [Fact]
    public void UnmanagedSlabPool_SharedDispose_IsSafeNoOp()
    {
        UnmanagedSlabPool.Shared.Dispose();

        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(1024);
        lease.Span[0] = 0x5A;
        Assert.Equal((byte)0x5A, lease.Span[0]);
    }

    [Fact]
    public async Task SecureMemory_FinalizerStressDuringLargeEncrypt_DoesNotCorruptOutput()
    {
        const int PayloadBytes = 4 * 1024 * 1024;
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        byte[] plaintext = new byte[PayloadBytes];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(nonce);
        RandomNumberGenerator.Fill(plaintext);

        byte[] expectedCt = new byte[PayloadBytes];
        byte[] expectedTag = new byte[16];
        using (var bcl = new System.Security.Cryptography.AesGcm(key, 16))
        {
            bcl.Encrypt(nonce, plaintext, expectedCt, expectedTag);
        }

        byte[] actualCt = new byte[PayloadBytes];
        byte[] actualTag = new byte[16];

        using var stopGc = new CancellationTokenSource();
        Task gcTask = Task.Run(() =>
        {
            while (!stopGc.IsCancellationRequested)
            {
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
            }
        });

        try
        {
            for (int i = 0; i < 6; i++)
            {
                // Intentionally drop cipher reference so JIT could collect it mid-Encrypt without SecureMemoryLease
                new Aes256GcmCipher(key).Encrypt(plaintext, ReadOnlySpan<byte>.Empty, nonce, actualCt, actualTag);
                Assert.Equal(expectedTag, actualTag);
                Assert.Equal(expectedCt, actualCt);

                new ChaCha20Poly1305Cipher(key).Encrypt(plaintext, ReadOnlySpan<byte>.Empty, nonce, actualCt, actualTag);
            }
        }
        finally
        {
            stopGc.Cancel();
            await gcTask;
        }

        byte[] chaExpectedCt = new byte[PayloadBytes];
        byte[] chaExpectedTag = new byte[16];
        using (var bclCha = new System.Security.Cryptography.ChaCha20Poly1305(key))
        {
            bclCha.Encrypt(nonce, plaintext, chaExpectedCt, chaExpectedTag);
        }

        Assert.Equal(chaExpectedTag, actualTag);
        Assert.Equal(chaExpectedCt, actualCt);
    }

    [Fact]
    public void SecureMemory_ConcurrentDisposeDuringActiveLease_DefersFreeSafely()
    {
        byte[] key = new byte[32];
        RandomNumberGenerator.Fill(key);

        using var sm = new SecureMemory(key);
        using (SecureMemoryLease lease = sm.AcquireLease())
        {
            sm.Dispose();
            Assert.True(lease.ReadOnlySpan.SequenceEqual(key));
        }

        Assert.Throws<ObjectDisposedException>(() => _ = sm.Span.Length);
    }

    [Fact]
    public void Aead_PartialOverlapBuffers_ThrowsArgumentException()
    {
        byte[] key = new byte[32];
        byte[] nonce12 = new byte[12];
        byte[] nonce24 = new byte[24];
        byte[] tag16 = new byte[16];
        byte[] tag48 = new byte[48];
        RandomNumberGenerator.Fill(key);

        byte[] buf = new byte[128];

        using (var gcm = new Aes256GcmCipher(key))
        {
            Assert.Throws<ArgumentException>(() => gcm.Encrypt(buf.AsSpan(0, 64), default, nonce12, buf.AsSpan(16, 64), tag16));
            Assert.Throws<ArgumentException>(() => gcm.Decrypt(buf.AsSpan(16, 64), default, nonce12, tag16, buf.AsSpan(0, 64)));
        }

        using (var siv = new Aes256GcmSivCipher(key))
        {
            Assert.Throws<ArgumentException>(() => siv.Encrypt(buf.AsSpan(0, 64), default, nonce12, buf.AsSpan(16, 64), tag16));
            Assert.Throws<ArgumentException>(() => siv.Decrypt(buf.AsSpan(16, 64), default, nonce12, tag16, buf.AsSpan(0, 64)));
        }

        using (var cha = new ChaCha20Poly1305Cipher(key))
        {
            Assert.Throws<ArgumentException>(() => cha.Encrypt(buf.AsSpan(0, 64), default, nonce12, buf.AsSpan(16, 64), tag16));
            Assert.Throws<ArgumentException>(() => cha.Decrypt(buf.AsSpan(16, 64), default, nonce12, tag16, buf.AsSpan(0, 64)));
        }

        using (var xcha = new XChaCha20Poly1305Cipher(key))
        {
            Assert.Throws<ArgumentException>(() => xcha.Encrypt(buf.AsSpan(0, 64), default, nonce24, buf.AsSpan(16, 64), tag16));
            Assert.Throws<ArgumentException>(() => xcha.Decrypt(buf.AsSpan(16, 64), default, nonce24, tag16, buf.AsSpan(0, 64)));
        }

        using (var cmt = new CommittingAeadCipher(key, CommittingAeadAlgorithm.Aes256GcmSiv))
        {
            Assert.Throws<ArgumentException>(() => cmt.Encrypt(buf.AsSpan(0, 64), default, nonce12, buf.AsSpan(16, 64), tag48));
            Assert.Throws<ArgumentException>(() => cmt.Decrypt(buf.AsSpan(16, 64), default, nonce12, tag48, buf.AsSpan(0, 64)));
        }

        Assert.Throws<ArgumentException>(() => ChaCha20Cipher.Crypt(key, nonce12, 0, buf.AsSpan(0, 64), buf.AsSpan(16, 64)));
    }

    [Fact]
    public void ChaCha20Cipher_CounterWrap_ThrowsArgumentOutOfRangeException()
    {
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        byte[] src65 = new byte[65];
        byte[] dst65 = new byte[65];

        // Exactly 1 block at uint.MaxValue is valid
        ChaCha20Cipher.Crypt(key, nonce, uint.MaxValue, src65.AsSpan(0, 64), dst65.AsSpan(0, 64));

        // 65 bytes requires 2 blocks (uint.MaxValue and wrapped 0), so must throw
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            ChaCha20Cipher.Crypt(key, nonce, uint.MaxValue, src65, dst65));
    }

    [Fact]
    public void Argon2id_RejectsShortSalt_AndExcessiveParallelism()
    {
        byte[] password = "pw"u8.ToArray();
        byte[] output = new byte[32];

        Assert.Throws<ArgumentException>(() => Argon2id.DeriveKey(password, ReadOnlySpan<byte>.Empty, output, 1, 64, 1));
        Assert.Throws<ArgumentException>(() => Argon2id.DeriveKey(password, new byte[7], output, 1, 64, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2id(1, 64, 0x0100_0000));
        Assert.Throws<ArgumentOutOfRangeException>(() => Argon2id.DeriveKey(password, new byte[16], output, 1, 64, 0x0100_0000));
    }

    [Fact]
    public void Envelope_EmptyPassphrase_ThrowsArgumentException()
    {
        using var recipients = new EnvelopeRecipientSet();
        Assert.Throws<ArgumentException>(() => recipients.AddPassphrase(ReadOnlySpan<char>.Empty, s_fastTestArgon2id));
        Assert.Throws<ArgumentException>(() => recipients.AddPassphrase(ReadOnlySpan<byte>.Empty, s_fastTestArgon2id));

        using var creds = new EnvelopeCredentialSet();
        Assert.Throws<ArgumentException>(() => creds.AddPassphrase(ReadOnlySpan<char>.Empty));
        Assert.Throws<ArgumentException>(() => creds.AddPassphrase(ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public async Task Envelope_RotateDataKey_SigningUnsignedWithoutOptIn_ThrowsInvalidOperationException()
    {
        using KemKeyPair bobKp = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        using SignatureKeyPair sigKp = GlacierEnvelope.CreateSigningKeyPair(SignatureAlgorithm.MlDsa65);
        using var bobRecip = new EnvelopeRecipientSet().AddKem(in bobKp);
        using var bobCreds = new EnvelopeCredentialSet().AddKem(in bobKp);
        using var signingCreds = new EnvelopeSigningCredentials(in sigKp);
        using var verifiers = new EnvelopeVerifierSet().AddSigner(in sigKp);

        byte[] plaintext = "rotate-oracle-guard-payload"u8.ToArray();
        byte[] unsignedEnv = GlacierEnvelope.Encrypt(plaintext, bobRecip);

        var encOptsDefault = new EnvelopeEncryptionOptions
        {
            SigningCredentials = signingCreds,
            AllowUnsafeWeakArgon2idForTesting = true
        };

        // 1. Span, sync stream, and async stream must all refuse blind signing when ExpectedSigners == null
        Assert.Throws<InvalidOperationException>(() =>
            GlacierEnvelope.RotateDataKey(unsignedEnv, bobCreds, bobRecip, default, encOptsDefault));

        using (var src = new MemoryStream(unsignedEnv))
        using (var dst = new MemoryStream())
        {
            Assert.Throws<InvalidOperationException>(() =>
                GlacierEnvelope.RotateDataKey(src, dst, bobCreds, bobRecip, default, encOptsDefault));
        }

        using (var srcAsync = new MemoryStream(unsignedEnv))
        using (var dstAsync = new MemoryStream())
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                GlacierEnvelope.RotateDataKeyAsync(srcAsync, dstAsync, bobCreds, bobRecip, default, encOptsDefault));
        }

        // 2. Succeeds cleanly when AllowResignUnauthenticatedSource = true
        var encOptsOptIn = new EnvelopeEncryptionOptions
        {
            SigningCredentials = signingCreds,
            AllowResignUnauthenticatedSource = true,
            AllowUnsafeWeakArgon2idForTesting = true
        };

        byte[] signedRotated = GlacierEnvelope.RotateDataKey(unsignedEnv, bobCreds, bobRecip, default, encOptsOptIn);
        Assert.True(GlacierEnvelope.VerifySignature(signedRotated, verifiers));

        var decOpts = new EnvelopeDecryptionOptions { ExpectedSigners = verifiers };
        Assert.Equal(plaintext, GlacierEnvelope.Decrypt(signedRotated, bobCreds, default, decOpts));
    }
}
