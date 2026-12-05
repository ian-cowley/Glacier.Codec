namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Hashing.Blake3;
using Glacier.Codec.Memory;

/// <summary>
/// High-throughput, streaming, multi-recipient post-quantum authenticated envelope (.gpqc v1).
/// Combines crypto-agile PQC KEMs (default: <see cref="KemAlgorithm.MlKem1024Hqc256"/>) and RFC 9106 Argon2id
/// passphrase slots with BLAKE3 CMT-1 key-committing AEADs (<see cref="CommittingAeadAlgorithm.Aes256GcmSiv"/> default),
/// plus optional FIPS 204/205 post-quantum sender signature trailers (<c>"GSIG"</c>).
/// </summary>
public static class GlacierEnvelope
{
    /// <summary>
    /// Generates a new <see cref="KemKeyPair"/> backed by <see cref="SecureMemory"/> for the specified
    /// <paramref name="algorithm"/> (defaults to <see cref="EnvelopeConstants.DefaultKemAlgorithm"/>).
    /// </summary>
    public static KemKeyPair CreateKeyPair(KemAlgorithm algorithm = EnvelopeConstants.DefaultKemAlgorithm)
        => KemFactory.CreateKeyPair(algorithm);

    /// <summary>
    /// Generates a new <see cref="SignatureKeyPair"/> backed by <see cref="SecureMemory"/> for the specified
    /// <paramref name="algorithm"/> (defaults to <see cref="EnvelopeConstants.DefaultSignatureAlgorithm"/>).
    /// </summary>
    public static SignatureKeyPair CreateSigningKeyPair(SignatureAlgorithm algorithm = EnvelopeConstants.DefaultSignatureAlgorithm)
        => SignatureFactory.CreateKeyPair(algorithm);

    /// <summary>
    /// Computes the exact serialized header length in bytes for <paramref name="recipients"/>.
    /// </summary>
    public static int GetHeaderByteLength(EnvelopeRecipientSet recipients)
        => EnvelopeHeaderCodec.ComputeHeaderByteLength(recipients);

    /// <summary>
    /// Computes the exact encrypted envelope length in bytes for <paramref name="plaintextLength"/>, <paramref name="recipients"/>, and <paramref name="options"/>.
    /// </summary>
    public static long GetMaxEncryptedLength(
        long plaintextLength,
        EnvelopeRecipientSet recipients,
        EnvelopeEncryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        EnvelopeEncryptionOptions opts = options ?? new EnvelopeEncryptionOptions();
        opts.Validate();
        int headerLen = EnvelopeHeaderCodec.ComputeHeaderByteLength(recipients);
        return GetMaxEncryptedLength(plaintextLength, headerLen, opts.ChunkSize, opts.SigningCredentials?.Algorithm);
    }

    /// <summary>
    /// Computes the exact encrypted envelope length in bytes for an unsigned envelope using <see cref="Math.DivRem(long, long)"/> and checked arithmetic.
    /// </summary>
    public static long GetMaxEncryptedLength(long plaintextLength, int headerByteLength, int chunkSize)
        => GetMaxEncryptedLength(plaintextLength, headerByteLength, chunkSize, signatureAlgorithm: null);

    /// <summary>
    /// Computes the exact encrypted envelope length in bytes (including any <c>"GSIG"</c> trailer when <paramref name="signatureAlgorithm"/> is specified).
    /// </summary>
    public static long GetMaxEncryptedLength(
        long plaintextLength,
        int headerByteLength,
        int chunkSize,
        SignatureAlgorithm? signatureAlgorithm)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        if (headerByteLength < EnvelopeConstants.FixedHeaderSize + EnvelopeConstants.HeaderMacSize ||
            headerByteLength > EnvelopeConstants.MaxHeaderBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(headerByteLength), headerByteLength, "Header byte length is out of specification bounds.");
        }

        if (chunkSize < EnvelopeConstants.MinChunkSize || chunkSize > EnvelopeConstants.MaxChunkSize)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkSize), chunkSize, "ChunkSize is out of specification bounds.");
        }

        long trailerBytes = 0;
        if (signatureAlgorithm is SignatureAlgorithm sigAlg)
        {
            if (sigAlg == SignatureAlgorithm.CustomHybrid || !SignatureFactory.TryCreate(sigAlg, out ISignatureAlgorithm? sigEngine))
            {
                throw new ArgumentOutOfRangeException(nameof(signatureAlgorithm), sigAlg, $"Unsupported or custom signature algorithm: {sigAlg}.");
            }

            if (sigEngine.SignatureSizeInBytes > EnvelopeConstants.MaxSignatureBytes)
            {
                throw new ArgumentOutOfRangeException(nameof(signatureAlgorithm), sigAlg, $"Signature size exceeds envelope limit ({EnvelopeConstants.MaxSignatureBytes} B).");
            }

            trailerBytes = checked((long)EnvelopeConstants.SignatureTrailerFixedSize + sigEngine.SignatureSizeInBytes);
        }

        if (plaintextLength == 0)
        {
            return checked((long)headerByteLength + EnvelopeConstants.ChunkFrameOverhead + trailerBytes);
        }

        long quot = Math.DivRem(plaintextLength, chunkSize, out long rem);
        long chunkCount = checked(quot + (rem > 0 ? 1L : 0L));
        long frameBytes = checked(plaintextLength + checked(chunkCount * (long)EnvelopeConstants.ChunkFrameOverhead));
        return checked((long)headerByteLength + frameBytes + trailerBytes);
    }

    #region InspectHeader

    /// <summary>
    /// Parses and structurally validates a GlacierEnvelope header without decrypting or authenticating it.
    /// <para><b>Security Notice:</b> Returned metadata is <b>unauthenticated</b> until <see cref="Decrypt(ReadOnlySpan{byte}, Span{byte}, EnvelopeCredentialSet, ReadOnlySpan{byte}, EnvelopeDecryptionOptions?)"/> verifies <c>HeaderMac</c> and payload tags.</para>
    /// </summary>
    public static EnvelopeHeaderInfo InspectHeader(ReadOnlySpan<byte> envelope, EnvelopeDecryptionOptions? options = null)
    {
        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        EnvelopeHeaderCodec.ParsedHeader parsed = EnvelopeHeaderCodec.ParseHeader(envelope, opts, enforceRfc9106Floor: false);
        return parsed.ToHeaderInfo();
    }

    /// <summary>
    /// Reads and structurally validates a GlacierEnvelope header from <paramref name="envelope"/> without decrypting or authenticating it.
    /// <para><b>Security Notice:</b> Returned metadata is <b>unauthenticated</b> until decryption verifies <c>HeaderMac</c> and payload tags.</para>
    /// </summary>
    public static EnvelopeHeaderInfo InspectHeader(Stream envelope, EnvelopeDecryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!envelope.CanRead)
            throw new ArgumentException("Envelope stream must be readable.", nameof(envelope));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        EnvelopeHeaderCodec.ParsedHeader parsed = EnvelopeHeaderCodec.ReadHeader(envelope, opts, enforceRfc9106Floor: false);
        return parsed.ToHeaderInfo();
    }

    #endregion

    #region Signature Verification (Without DEK)

    /// <summary>
    /// Verifies an embedded post-quantum <c>"GSIG"</c> signature trailer without requiring any DEK or recipient credential.
    /// Returns <c>true</c> only when <see cref="EnvelopeFlags.HasSignatureTrailer"/> is set, a signer in
    /// <paramref name="expectedSigners"/> matches and passes verification, and exact EOF holds.
    /// Returns <c>false</c> on unsigned envelopes or signature/signer mismatch.
    /// Throws <see cref="CryptographicException"/> on unknown header flags, malformed chunks, truncated/corrupt trailers, or trailing bytes.
    /// </summary>
    public static bool VerifySignature(
        ReadOnlySpan<byte> envelope,
        EnvelopeVerifierSet expectedSigners,
        EnvelopeDecryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(expectedSigners);
        expectedSigners.ThrowIfDisposed();

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        EnvelopeHeaderCodec.ParsedHeader header = EnvelopeHeaderCodec.ParseHeader(envelope, opts, enforceRfc9106Floor: false);
        if (!header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer))
        {
            return false;
        }

        ReadOnlySpan<byte> payload = envelope.Slice(header.TotalHeaderBytes);
        if (!TryPreScanChunks(payload, header.ChunkSize, hasSignatureTrailer: true, out _, out int trailerOffset))
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        return EnvelopeTrailerCodec.VerifySpanSignature(payload, trailerOffset, header, expectedSigners);
    }

    /// <summary>
    /// Convenience overload verifying an embedded <c>"GSIG"</c> signature trailer against a single sender public key without any DEK.
    /// </summary>
    public static bool VerifySignature(
        ReadOnlySpan<byte> envelope,
        SignatureAlgorithm algorithm,
        ReadOnlySpan<byte> signerPublicKey,
        EnvelopeDecryptionOptions? options = null)
    {
        using var verifiers = new EnvelopeVerifierSet();
        verifiers.AddSigner(algorithm, signerPublicKey);
        return VerifySignature(envelope, verifiers, options);
    }

    /// <summary>
    /// Streams-verifies an embedded post-quantum <c>"GSIG"</c> signature trailer without requiring any DEK or recipient credential.
    /// </summary>
    public static bool VerifySignature(
        Stream envelope,
        EnvelopeVerifierSet expectedSigners,
        EnvelopeDecryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!envelope.CanRead)
            throw new ArgumentException("Envelope stream must be readable.", nameof(envelope));
        ArgumentNullException.ThrowIfNull(expectedSigners);
        expectedSigners.ThrowIfDisposed();

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        EnvelopeHeaderCodec.ParsedHeader header = EnvelopeHeaderCodec.ReadHeader(envelope, opts, enforceRfc9106Floor: false);
        if (!header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer))
        {
            return false;
        }

        return EnvelopeTrailerCodec.VerifyStreamSignatureAfterHeaderSync(envelope, header, expectedSigners);
    }

    /// <summary>
    /// Asynchronously streams-verifies an embedded post-quantum <c>"GSIG"</c> signature trailer without requiring any DEK or recipient credential.
    /// </summary>
    public static Task<bool> VerifySignatureAsync(
        Stream envelope,
        EnvelopeVerifierSet expectedSigners,
        EnvelopeDecryptionOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!envelope.CanRead)
            throw new ArgumentException("Envelope stream must be readable.", nameof(envelope));
        ArgumentNullException.ThrowIfNull(expectedSigners);
        expectedSigners.ThrowIfDisposed();

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        opts.Validate();
        return VerifySignatureAsyncCore(envelope, expectedSigners, opts, cancellationToken);
    }

    private static async Task<bool> VerifySignatureAsyncCore(
        Stream envelope,
        EnvelopeVerifierSet expectedSigners,
        EnvelopeDecryptionOptions opts,
        CancellationToken cancellationToken)
    {
        EnvelopeHeaderCodec.ParsedHeader header = await EnvelopeHeaderCodec.ReadHeaderAsync(
            envelope,
            opts,
            enforceRfc9106Floor: false,
            cancellationToken).ConfigureAwait(false);
        if (!header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer))
        {
            return false;
        }

        return await EnvelopeTrailerCodec.VerifyStreamSignatureAfterHeaderAsync(envelope, header, expectedSigners, cancellationToken).ConfigureAwait(false);
    }

    #endregion

    #region Span / Byte[] Encryption

    /// <summary>Encrypts <paramref name="plaintext"/> into a newly allocated <c>.gpqc</c> envelope.</summary>
    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        EnvelopeRecipientSet recipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        long totalLenL = GetMaxEncryptedLength(plaintext.Length, recipients, options);
        if (totalLenL > Array.MaxLength)
        {
            throw new ArgumentOutOfRangeException(nameof(plaintext), "Encrypted envelope exceeds maximum single byte[] length. Use Stream overloads.");
        }

        byte[] output = new byte[(int)totalLenL];
        int written = Encrypt(plaintext, output, recipients, associatedData, options);
        return written == output.Length ? output : output.AsSpan(0, written).ToArray();
    }

    /// <summary>Encrypts <paramref name="plaintext"/> into <paramref name="destination"/>.</summary>
    public static int Encrypt(
        ReadOnlySpan<byte> plaintext,
        Span<byte> destination,
        EnvelopeRecipientSet recipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        if (plaintext.Overlaps(destination))
            throw new ArgumentException("Plaintext and destination buffers must not overlap.", nameof(destination));

        EnvelopeEncryptionOptions opts = options ?? new EnvelopeEncryptionOptions();
        opts.Validate();

        long requiredLen = GetMaxEncryptedLength(plaintext.Length, recipients, opts);
        if (destination.Length < requiredLen)
        {
            throw new ArgumentException($"Destination buffer too small ({destination.Length} B < {requiredLen} B).", nameof(destination));
        }

        return EncryptSpanCore(plaintext, destination, recipients, associatedData, opts);
    }

    /// <summary>Attempts to encrypt <paramref name="plaintext"/> into <paramref name="destination"/>.</summary>
    public static bool TryEncrypt(
        ReadOnlySpan<byte> plaintext,
        Span<byte> destination,
        out int bytesWritten,
        EnvelopeRecipientSet recipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        if (plaintext.Overlaps(destination))
            throw new ArgumentException("Plaintext and destination buffers must not overlap.", nameof(destination));

        EnvelopeEncryptionOptions opts = options ?? new EnvelopeEncryptionOptions();
        opts.Validate();

        long requiredLen = GetMaxEncryptedLength(plaintext.Length, recipients, opts);
        if (destination.Length < requiredLen)
        {
            bytesWritten = 0;
            return false;
        }

        bytesWritten = EncryptSpanCore(plaintext, destination, recipients, associatedData, opts);
        return true;
    }

    /// <summary>Convenience overload: encrypts <paramref name="plaintext"/> to a single PQC KEM public key.</summary>
    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        KemAlgorithm algorithm,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        using var recipients = new EnvelopeRecipientSet();
        recipients.AddKem(algorithm, recipientPublicKey);
        return Encrypt(plaintext, recipients, associatedData, options);
    }

    /// <summary>Convenience overload: encrypts <paramref name="plaintext"/> to a single Argon2id passphrase (<see cref="ReadOnlySpan{Char}"/>).</summary>
    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<char> passphrase,
        EnvelopeArgon2idParameters? argon2idParameters = null,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        using var recipients = new EnvelopeRecipientSet();
        recipients.AddPassphrase(passphrase, argon2idParameters);
        return Encrypt(plaintext, recipients, associatedData, options);
    }

    /// <summary>Convenience overload: encrypts <paramref name="plaintext"/> to a single Argon2id UTF-8 passphrase.</summary>
    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> passphraseUtf8,
        EnvelopeArgon2idParameters? argon2idParameters = null,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        using var recipients = new EnvelopeRecipientSet();
        recipients.AddPassphrase(passphraseUtf8, argon2idParameters);
        return Encrypt(plaintext, recipients, associatedData, options);
    }

    private static int EncryptSpanCore(
        ReadOnlySpan<byte> plaintext,
        Span<byte> destination,
        EnvelopeRecipientSet recipients,
        ReadOnlySpan<byte> associatedData,
        EnvelopeEncryptionOptions opts)
    {
        Span<byte> dek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> envelopeId = stackalloc byte[EnvelopeConstants.EnvelopeIdSize];
        Span<byte> callerAadDigest = stackalloc byte[32];
        Span<byte> immutable34 = stackalloc byte[EnvelopeConstants.ImmutableHeaderParamsSize];
        Span<byte> headerAadDigest = stackalloc byte[32];
        Span<byte> payloadKey = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> chunkAad = stackalloc byte[45];
        Span<byte> nonceBuf = stackalloc byte[24];
        Span<byte> signatureTranscript = stackalloc byte[32];
        Blake3Hasher? chunkHasher = null;

        try
        {
            RandomNumberGenerator.Fill(dek);
            RandomNumberGenerator.Fill(envelopeId);
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData, callerAadDigest);

            int headerLen = EnvelopeHeaderCodec.BuildHeader(
                recipients,
                opts,
                dek,
                envelopeId,
                callerAadDigest,
                destination);

            if (opts.SigningCredentials is not null)
            {
                chunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasherForWriter(destination.Slice(0, headerLen));
            }

            EnvelopeKeySchedule.ExtractImmutableHeaderParams(
                destination.Slice(0, EnvelopeConstants.FixedHeaderSize),
                immutable34);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(immutable34, callerAadDigest, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dek, envelopeId, payloadKey);

            using var cipher = new CommittingAeadCipher(payloadKey, opts.AeadAlgorithm);
            Span<byte> nonce = nonceBuf.Slice(0, cipher.NonceSizeInBytes);

            int outOffset = headerLen;
            int inOffset = 0;
            ulong chunkIndex = 0;

            if (plaintext.IsEmpty)
            {
                WriteEncryptedChunkToSpan(
                    cipher,
                    ReadOnlySpan<byte>.Empty,
                    chunkIndex: 0,
                    isFinal: true,
                    envelopeId,
                    headerAadDigest,
                    nonce,
                    chunkAad,
                    chunkHasher,
                    destination.Slice(outOffset),
                    out int chunkWritten);
                outOffset += chunkWritten;
            }
            else
            {
                while (inOffset < plaintext.Length)
                {
                    int remaining = plaintext.Length - inOffset;
                    int take = Math.Min(opts.ChunkSize, remaining);
                    bool isFinal = (inOffset + take) == plaintext.Length;

                    WriteEncryptedChunkToSpan(
                        cipher,
                        plaintext.Slice(inOffset, take),
                        chunkIndex,
                        isFinal,
                        envelopeId,
                        headerAadDigest,
                        nonce,
                        chunkAad,
                        chunkHasher,
                        destination.Slice(outOffset),
                        out int chunkWritten);

                    inOffset += take;
                    outOffset += chunkWritten;
                    chunkIndex = checked(chunkIndex + 1);
                }
            }

            if (opts.SigningCredentials is not null && chunkHasher is not null)
            {
                ReadOnlySpan<byte> headerMac = destination.Slice(headerLen - EnvelopeConstants.HeaderMacSize, EnvelopeConstants.HeaderMacSize);
                EnvelopeTrailerCodec.FinalizeSignatureTranscript(chunkHasher, headerMac, signatureTranscript);
                outOffset += EnvelopeTrailerCodec.BuildTrailer(
                    opts.SigningCredentials,
                    envelopeId,
                    signatureTranscript,
                    destination.Slice(outOffset));
            }

            return outOffset;
        }
        finally
        {
            chunkHasher?.Dispose();
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(payloadKey);
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(chunkAad);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    private static void WriteEncryptedChunkToSpan(
        CommittingAeadCipher cipher,
        ReadOnlySpan<byte> plainChunk,
        ulong chunkIndex,
        bool isFinal,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> headerAadDigest32,
        Span<byte> nonce,
        Span<byte> chunkAad45,
        Blake3Hasher? chunkHasher,
        Span<byte> dest,
        out int bytesWritten)
    {
        byte flags = isFinal ? (byte)0x01 : (byte)0x00;
        uint len = (uint)plainChunk.Length;

        dest[0] = flags;
        BinaryPrimitives.WriteUInt32LittleEndian(dest.Slice(1, 4), len);

        EnvelopeKeySchedule.BuildChunkNonce(cipher.Algorithm, envelopeId16, chunkIndex, isFinal, nonce);
        EnvelopeKeySchedule.BuildChunkAad(headerAadDigest32, chunkIndex, flags, len, chunkAad45);

        Span<byte> ctDest = dest.Slice(5, plainChunk.Length);
        Span<byte> tagDest = dest.Slice(5 + plainChunk.Length, EnvelopeConstants.AeadTagSize);

        cipher.Encrypt(plainChunk, chunkAad45, nonce, ctDest, tagDest);
        if (chunkHasher is not null)
        {
            EnvelopeTrailerCodec.AppendChunkToTranscript(chunkHasher, chunkIndex, flags, len, nonce, ctDest, tagDest);
        }

        bytesWritten = EnvelopeConstants.ChunkFrameOverhead + plainChunk.Length;
    }

    #endregion

    #region Span / Byte[] Decryption

    /// <summary>Authenticates and decrypts a <c>.gpqc</c> envelope into a newly allocated <c>byte[]</c>.</summary>
    public static byte[] Decrypt(
        ReadOnlySpan<byte> envelope,
        EnvelopeCredentialSet credentials,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        (EnvelopeHeaderCodec.ParsedHeader header, long totalPlaintextLong, int trailerOffset) = PrepareSpanDecryption(envelope, opts);

        DecryptSpanWithHeader(envelope, header, totalPlaintextLong, trailerOffset, Span<byte>.Empty, credentials, associatedData, opts, throwOnFailure: true, allocateOutput: true, out byte[]? allocatedOutput, out _);
        return allocatedOutput!;
    }

    /// <summary>
    /// Authenticates and decrypts <paramref name="envelope"/> into <paramref name="destination"/>.
    /// Zero plaintext bytes are written to <paramref name="destination"/> unless the entire envelope (including any <c>"GSIG"</c> signature trailer) authenticates.
    /// </summary>
    public static int Decrypt(
        ReadOnlySpan<byte> envelope,
        Span<byte> destination,
        EnvelopeCredentialSet credentials,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));
        if (envelope.Overlaps(destination))
            throw new ArgumentException("Envelope and destination buffers must not overlap.", nameof(destination));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        (EnvelopeHeaderCodec.ParsedHeader header, long totalPlaintextLong, int trailerOffset) = PrepareSpanDecryption(envelope, opts);

        DecryptSpanWithHeader(envelope, header, totalPlaintextLong, trailerOffset, destination, credentials, associatedData, opts, throwOnFailure: true, allocateOutput: false, out _, out int written);
        return written;
    }

    /// <summary>
    /// Attempts to authenticate and decrypt <paramref name="envelope"/> into <paramref name="destination"/>.
    /// Returns <c>false</c> (with <paramref name="bytesWritten"/> = 0 and zero bytes touched in <paramref name="destination"/>)
    /// if authentication fails OR <paramref name="destination"/> is smaller than the authenticated plaintext.
    /// </summary>
    public static bool TryDecrypt(
        ReadOnlySpan<byte> envelope,
        Span<byte> destination,
        out int bytesWritten,
        EnvelopeCredentialSet credentials,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));
        if (envelope.Overlaps(destination))
            throw new ArgumentException("Envelope and destination buffers must not overlap.", nameof(destination));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        opts.Validate();

        try
        {
            (EnvelopeHeaderCodec.ParsedHeader header, long totalPlaintextLong, int trailerOffset) = PrepareSpanDecryption(envelope, opts);
            return DecryptSpanWithHeader(envelope, header, totalPlaintextLong, trailerOffset, destination, credentials, associatedData, opts, throwOnFailure: false, allocateOutput: false, out _, out bytesWritten);
        }
        catch (CryptographicException)
        {
            bytesWritten = 0;
            return false;
        }
    }

    /// <summary>Convenience overload: decrypts <paramref name="envelope"/> using a <see cref="KemKeyPair"/>.</summary>
    public static byte[] Decrypt(
        ReadOnlySpan<byte> envelope,
        in KemKeyPair keyPair,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        using var creds = new EnvelopeCredentialSet();
        creds.AddKem(in keyPair);
        return Decrypt(envelope, creds, associatedData, options);
    }

    /// <summary>Convenience overload: decrypts <paramref name="envelope"/> using a character span passphrase.</summary>
    public static byte[] Decrypt(
        ReadOnlySpan<byte> envelope,
        ReadOnlySpan<char> passphrase,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        using var creds = new EnvelopeCredentialSet();
        creds.AddPassphrase(passphrase);
        return Decrypt(envelope, creds, associatedData, options);
    }

    /// <summary>Convenience overload: decrypts <paramref name="envelope"/> using a UTF-8 passphrase span.</summary>
    public static byte[] Decrypt(
        ReadOnlySpan<byte> envelope,
        ReadOnlySpan<byte> passphraseUtf8,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        using var creds = new EnvelopeCredentialSet();
        creds.AddPassphrase(passphraseUtf8);
        return Decrypt(envelope, creds, associatedData, options);
    }

    private static (EnvelopeHeaderCodec.ParsedHeader Header, long TotalPlaintext, int TrailerOffset) PrepareSpanDecryption(
        ReadOnlySpan<byte> envelope,
        EnvelopeDecryptionOptions opts,
        bool validateSignaturePolicy = true)
    {
        EnvelopeHeaderCodec.ParsedHeader header = EnvelopeHeaderCodec.ParseHeader(
            envelope,
            opts,
            enforceRfc9106Floor: !opts.AllowUnsafeWeakArgon2idForTesting);

        if (validateSignaturePolicy)
        {
            EnvelopeTrailerCodec.ValidateSignaturePolicyOnHeader(header.Flags, opts);
        }

        ReadOnlySpan<byte> payload = envelope.Slice(header.TotalHeaderBytes);
        bool hasSig = header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer);
        if (!TryPreScanChunks(payload, header.ChunkSize, hasSig, out long totalPlaintext, out int trailerOffset))
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        return (header, totalPlaintext, trailerOffset);
    }

    private static bool TryPreScanChunks(
        ReadOnlySpan<byte> payload,
        int chunkSize,
        bool hasSignatureTrailer,
        out long totalPlaintextLength,
        out int trailerOffset)
    {
        totalPlaintextLength = 0;
        trailerOffset = 0;
        if (payload.Length < EnvelopeConstants.ChunkFrameOverhead)
        {
            return false;
        }

        int offset = 0;
        while (offset < payload.Length)
        {
            if (payload.Length - offset < EnvelopeConstants.ChunkFrameOverhead)
            {
                return false;
            }

            byte flags = payload[offset];
            uint lenU = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(offset + 1, 4));
            offset += 5;

            if (flags == 0x00)
            {
                if (lenU != (uint)chunkSize)
                    return false;
            }
            else if (flags == 0x01)
            {
                if (lenU > (uint)chunkSize)
                    return false;
            }
            else
            {
                return false;
            }

            ulong frameRemaining = (ulong)lenU + EnvelopeConstants.AeadTagSize;
            if ((ulong)(payload.Length - offset) < frameRemaining)
            {
                return false;
            }

            offset += (int)frameRemaining;
            totalPlaintextLength = checked(totalPlaintextLength + lenU);

            if (flags == 0x01)
            {
                if (!hasSignatureTrailer)
                {
                    return offset == payload.Length;
                }

                trailerOffset = offset;
                return EnvelopeTrailerCodec.TryValidateTrailerStructureSpan(payload.Slice(offset), out _, out _, out _);
            }
        }

        return false;
    }

    private static bool DecryptSpanWithHeader(
        ReadOnlySpan<byte> envelope,
        EnvelopeHeaderCodec.ParsedHeader header,
        long totalPlaintextLong,
        int trailerOffset,
        Span<byte> destination,
        EnvelopeCredentialSet credentials,
        ReadOnlySpan<byte> associatedData,
        EnvelopeDecryptionOptions opts,
        bool throwOnFailure,
        bool allocateOutput,
        out byte[]? allocatedOutput,
        out int bytesWritten)
    {
        allocatedOutput = null;
        if (totalPlaintextLong > Array.MaxLength)
        {
            if (throwOnFailure)
                throw EnvelopeConstants.CreateAuthException();
            bytesWritten = 0;
            return false;
        }

        Span<byte> callerAadDigest = stackalloc byte[32];
        Span<byte> headerAadDigest = stackalloc byte[32];
        Span<byte> dek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> payloadKey = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> chunkAad = stackalloc byte[45];
        Span<byte> nonceBuf = stackalloc byte[24];
        Span<byte> signatureTranscript = stackalloc byte[32];

        SlabLease slabLease = default;
        SecureMemory? largeStaging = null;
        Blake3Hasher? chunkHasher = null;
        int totalPlaintext = (int)totalPlaintextLong;
        bool hasSig = header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer);

        try
        {
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData, callerAadDigest);
            EnvelopeHeaderCodec.UnwrapDekAndVerifyHeaderMac(header, credentials, callerAadDigest, dek, opts.MaxTotalArgon2idWorkKbIterations);

            EnvelopeKeySchedule.ComputeHeaderAadDigest(header.ImmutableHeaderParams, callerAadDigest, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dek, header.EnvelopeId, payloadKey);

            if (hasSig && opts.ExpectedSigners is not null)
            {
                chunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasher(header);
            }

            Span<byte> staging = Span<byte>.Empty;
            if (totalPlaintext > 0)
            {
                if (totalPlaintext <= UnmanagedSlabPool.HugeSlabSize)
                {
                    slabLease = UnmanagedSlabPool.Shared.Rent(totalPlaintext);
                    staging = slabLease.Span.Slice(0, totalPlaintext);
                }
                else
                {
                    largeStaging = new SecureMemory(totalPlaintext);
                    staging = largeStaging.Span;
                }
            }

            using var cipher = new CommittingAeadCipher(payloadKey, header.AeadAlgorithm);
            Span<byte> nonce = nonceBuf.Slice(0, cipher.NonceSizeInBytes);

            ReadOnlySpan<byte> payload = envelope.Slice(header.TotalHeaderBytes);
            int pOffset = 0;
            int outOffset = 0;
            ulong chunkIndex = 0;

            while (pOffset < payload.Length)
            {
                byte flags = payload[pOffset];
                bool isFinal = flags == 0x01;
                uint lenU = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(pOffset + 1, 4));
                int len = (int)lenU;
                pOffset += 5;

                ReadOnlySpan<byte> ct = payload.Slice(pOffset, len);
                pOffset += len;
                ReadOnlySpan<byte> tag = payload.Slice(pOffset, EnvelopeConstants.AeadTagSize);
                pOffset += EnvelopeConstants.AeadTagSize;

                EnvelopeKeySchedule.BuildChunkNonce(cipher.Algorithm, header.EnvelopeId, chunkIndex, isFinal, nonce);
                EnvelopeKeySchedule.BuildChunkAad(headerAadDigest, chunkIndex, flags, lenU, chunkAad);

                Span<byte> ptDest = len == 0 ? Span<byte>.Empty : staging.Slice(outOffset, len);
                if (!cipher.Decrypt(ct, chunkAad, nonce, tag, ptDest))
                {
                    if (throwOnFailure)
                        throw EnvelopeConstants.CreateAuthException();
                    bytesWritten = 0;
                    return false;
                }

                if (chunkHasher is not null)
                {
                    EnvelopeTrailerCodec.AppendChunkToTranscript(chunkHasher, chunkIndex, flags, lenU, nonce, ct, tag);
                }

                outOffset += len;
                chunkIndex = checked(chunkIndex + 1);

                if (isFinal)
                    break;
            }

            if (hasSig)
            {
                ReadOnlySpan<byte> trailerSlice = payload.Slice(trailerOffset);
                if (chunkHasher is not null)
                {
                    EnvelopeTrailerCodec.FinalizeSignatureTranscript(chunkHasher, header.HeaderMac, signatureTranscript);
                }

                if (!EnvelopeTrailerCodec.VerifyParsedTrailerSpan(trailerSlice, header.EnvelopeId, signatureTranscript, opts.ExpectedSigners))
                {
                    if (throwOnFailure)
                        throw EnvelopeConstants.CreateAuthException();
                    bytesWritten = 0;
                    return false;
                }
            }

            // Tag-and-Signature-Before-Release: check size / allocate destination ONLY after 100% authentication + signature verification succeeds
            if (allocateOutput)
            {
                byte[] result = totalPlaintext == 0 ? Array.Empty<byte>() : new byte[totalPlaintext];
                if (totalPlaintext > 0)
                {
                    staging.CopyTo(result);
                }

                allocatedOutput = result;
            }
            else
            {
                if (destination.Length < totalPlaintext)
                {
                    if (throwOnFailure)
                        throw new ArgumentException($"Destination buffer too small ({destination.Length} B < {totalPlaintext} B).", nameof(destination));
                    bytesWritten = 0;
                    return false;
                }

                if (totalPlaintext > 0)
                {
                    staging.CopyTo(destination);
                }
            }

            bytesWritten = totalPlaintext;
            return true;
        }
        catch (CryptographicException) when (!throwOnFailure)
        {
            bytesWritten = 0;
            return false;
        }
        finally
        {
            chunkHasher?.Dispose();
            slabLease.Dispose();
            largeStaging?.Dispose();
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(payloadKey);
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(chunkAad);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    #endregion

    #region Stream Encryption (Sync & Async)

    /// <summary>Streams-encrypts <paramref name="plaintext"/> to <paramref name="destination"/>.</summary>
    public static void Encrypt(
        Stream plaintext,
        Stream destination,
        EnvelopeRecipientSet recipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        ValidateStreamPair(plaintext, destination);
        ArgumentNullException.ThrowIfNull(recipients);
        EnvelopeEncryptionOptions opts = options ?? new EnvelopeEncryptionOptions();
        opts.Validate();

        Span<byte> dek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> envelopeId = stackalloc byte[EnvelopeConstants.EnvelopeIdSize];
        Span<byte> callerAadDigest = stackalloc byte[32];

        try
        {
            RandomNumberGenerator.Fill(dek);
            RandomNumberGenerator.Fill(envelopeId);
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData, callerAadDigest);

            EncryptStreamWithDek(plaintext, destination, recipients, opts, dek, envelopeId, callerAadDigest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    /// <summary>Convenience overload: streams-encrypts <paramref name="plaintext"/> to a single PQC KEM public key.</summary>
    public static void Encrypt(
        Stream plaintext,
        Stream destination,
        KemAlgorithm algorithm,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        using var recipients = new EnvelopeRecipientSet();
        recipients.AddKem(algorithm, recipientPublicKey);
        Encrypt(plaintext, destination, recipients, associatedData, options);
    }

    /// <summary>Convenience overload: streams-encrypts <paramref name="plaintext"/> to a character span passphrase.</summary>
    public static void Encrypt(
        Stream plaintext,
        Stream destination,
        ReadOnlySpan<char> passphrase,
        EnvelopeArgon2idParameters? argon2idParameters = null,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        using var recipients = new EnvelopeRecipientSet();
        recipients.AddPassphrase(passphrase, argon2idParameters);
        Encrypt(plaintext, destination, recipients, associatedData, options);
    }

    /// <summary>Convenience overload: streams-encrypts <paramref name="plaintext"/> to a UTF-8 passphrase span.</summary>
    public static void Encrypt(
        Stream plaintext,
        Stream destination,
        ReadOnlySpan<byte> passphraseUtf8,
        EnvelopeArgon2idParameters? argon2idParameters = null,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null)
    {
        using var recipients = new EnvelopeRecipientSet();
        recipients.AddPassphrase(passphraseUtf8, argon2idParameters);
        Encrypt(plaintext, destination, recipients, associatedData, options);
    }

    /// <summary>Asynchronously streams-encrypts <paramref name="plaintext"/> to <paramref name="destination"/> using unmanaged staging buffers.</summary>
    public static Task EncryptAsync(
        Stream plaintext,
        Stream destination,
        EnvelopeRecipientSet recipients,
        ReadOnlyMemory<byte> associatedData = default,
        EnvelopeEncryptionOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ValidateStreamPair(plaintext, destination);
        ArgumentNullException.ThrowIfNull(recipients);
        EnvelopeEncryptionOptions opts = options ?? new EnvelopeEncryptionOptions();
        opts.Validate();

        return EncryptAsyncCore(plaintext, destination, recipients, associatedData, opts, cancellationToken);
    }

    private static void EncryptStreamWithDek(
        Stream plaintext,
        Stream destination,
        EnvelopeRecipientSet recipients,
        EnvelopeEncryptionOptions opts,
        ReadOnlySpan<byte> dek32,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> callerAadDigest32)
    {
        int headerLen = EnvelopeHeaderCodec.ComputeHeaderByteLength(recipients);
        byte[] headerBuf = new byte[headerLen];
        Span<byte> immutable34 = stackalloc byte[EnvelopeConstants.ImmutableHeaderParamsSize];
        Span<byte> headerAadDigest = stackalloc byte[32];
        Span<byte> payloadKey = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> chunkHdr = stackalloc byte[5];
        Span<byte> tag = stackalloc byte[EnvelopeConstants.AeadTagSize];
        Span<byte> chunkAad = stackalloc byte[45];
        Span<byte> nonceBuf = stackalloc byte[24];
        Span<byte> lookahead = stackalloc byte[1];
        Span<byte> signatureTranscript = stackalloc byte[32];

        SlabLease ptLease = UnmanagedSlabPool.Shared.Rent(opts.ChunkSize);
        SlabLease ctLease = UnmanagedSlabPool.Shared.Rent(opts.ChunkSize);
        Blake3Hasher? chunkHasher = null;

        try
        {
            EnvelopeHeaderCodec.BuildHeader(recipients, opts, dek32, envelopeId16, callerAadDigest32, headerBuf);
            destination.Write(headerBuf);

            ReadOnlySpan<byte> headerMac = headerBuf.AsSpan(headerLen - EnvelopeConstants.HeaderMacSize, EnvelopeConstants.HeaderMacSize);
            if (opts.SigningCredentials is not null)
            {
                chunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasherForWriter(headerBuf);
            }

            EnvelopeKeySchedule.ExtractImmutableHeaderParams(headerBuf.AsSpan(0, EnvelopeConstants.FixedHeaderSize), immutable34);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(immutable34, callerAadDigest32, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dek32, envelopeId16, payloadKey);

            using var cipher = new CommittingAeadCipher(payloadKey, opts.AeadAlgorithm);
            Span<byte> nonce = nonceBuf.Slice(0, cipher.NonceSizeInBytes);
            Span<byte> ptBuf = ptLease.Span.Slice(0, opts.ChunkSize);
            Span<byte> ctBuf = ctLease.Span.Slice(0, opts.ChunkSize);

            ulong chunkIndex = 0;
            bool hasCarry = false;

            while (true)
            {
                int bytesRead;
                if (hasCarry)
                {
                    ptBuf[0] = lookahead[0];
                    hasCarry = false;
                    int more = plaintext.ReadAtLeast(ptBuf.Slice(1), opts.ChunkSize - 1, throwOnEndOfStream: false);
                    bytesRead = 1 + more;
                }
                else
                {
                    bytesRead = plaintext.ReadAtLeast(ptBuf, opts.ChunkSize, throwOnEndOfStream: false);
                }

                bool isFinal;
                if (bytesRead == opts.ChunkSize)
                {
                    int probe = plaintext.ReadAtLeast(lookahead, 1, throwOnEndOfStream: false);
                    if (probe == 0)
                    {
                        isFinal = true;
                    }
                    else
                    {
                        isFinal = false;
                        hasCarry = true;
                    }
                }
                else
                {
                    isFinal = true;
                }

                byte flags = isFinal ? (byte)0x01 : (byte)0x00;
                chunkHdr[0] = flags;
                BinaryPrimitives.WriteUInt32LittleEndian(chunkHdr.Slice(1, 4), (uint)bytesRead);

                EnvelopeKeySchedule.BuildChunkNonce(cipher.Algorithm, envelopeId16, chunkIndex, isFinal, nonce);
                EnvelopeKeySchedule.BuildChunkAad(headerAadDigest, chunkIndex, flags, (uint)bytesRead, chunkAad);

                ReadOnlySpan<byte> ptSlice = bytesRead == 0 ? ReadOnlySpan<byte>.Empty : ptBuf.Slice(0, bytesRead);
                Span<byte> ctSlice = bytesRead == 0 ? Span<byte>.Empty : ctBuf.Slice(0, bytesRead);

                cipher.Encrypt(ptSlice, chunkAad, nonce, ctSlice, tag);

                if (chunkHasher is not null)
                {
                    EnvelopeTrailerCodec.AppendChunkToTranscript(chunkHasher, chunkIndex, flags, (uint)bytesRead, nonce, ctSlice, tag);
                }

                destination.Write(chunkHdr);
                if (bytesRead > 0)
                    destination.Write(ctSlice);
                destination.Write(tag);

                if (isFinal)
                    break;

                chunkIndex = checked(chunkIndex + 1);
            }

            if (opts.SigningCredentials is not null && chunkHasher is not null)
            {
                EnvelopeTrailerCodec.FinalizeSignatureTranscript(chunkHasher, headerMac, signatureTranscript);
                byte[] trailerBuf = new byte[EnvelopeTrailerCodec.GetTrailerByteLength(opts.SigningCredentials)];
                int writtenTrailer = EnvelopeTrailerCodec.BuildTrailer(opts.SigningCredentials, envelopeId16, signatureTranscript, trailerBuf);
                destination.Write(trailerBuf.AsSpan(0, writtenTrailer));
            }
        }
        finally
        {
            chunkHasher?.Dispose();
            ptLease.Dispose();
            ctLease.Dispose();
            CryptographicOperations.ZeroMemory(payloadKey);
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(chunkAad);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(lookahead);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    private static async Task EncryptAsyncCore(
        Stream plaintext,
        Stream destination,
        EnvelopeRecipientSet recipients,
        ReadOnlyMemory<byte> associatedData,
        EnvelopeEncryptionOptions opts,
        CancellationToken cancellationToken)
    {
        using var dekMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var payloadKeyMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var ptBuffer = new SecureBuffer(opts.ChunkSize);
        using var ctBuffer = new SecureBuffer(opts.ChunkSize);
        using var lookaheadBuffer = new SecureBuffer(1);

        byte[] envelopeId = new byte[EnvelopeConstants.EnvelopeIdSize];
        byte[] callerAadDigest = new byte[32];
        byte[] headerAadDigest = new byte[32];
        byte[] chunkHdr = new byte[5];
        byte[] tag = new byte[EnvelopeConstants.AeadTagSize];

        int headerLen = EnvelopeHeaderCodec.ComputeHeaderByteLength(recipients);
        byte[] headerBuf = new byte[headerLen];
        byte[] signatureTranscript = new byte[32];
        Blake3Hasher? chunkHasher = null;

        try
        {
            RandomNumberGenerator.Fill(dekMem.Span);
            RandomNumberGenerator.Fill(envelopeId);
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData.Span, callerAadDigest);

            EnvelopeHeaderCodec.BuildHeader(recipients, opts, dekMem.ReadOnlySpan, envelopeId, callerAadDigest, headerBuf);

            if (opts.SigningCredentials is not null)
            {
                chunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasherForWriter(headerBuf);
            }

            byte[] immutable34 = new byte[EnvelopeConstants.ImmutableHeaderParamsSize];
            EnvelopeKeySchedule.ExtractImmutableHeaderParams(headerBuf.AsSpan(0, EnvelopeConstants.FixedHeaderSize), immutable34);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(immutable34, callerAadDigest, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dekMem.ReadOnlySpan, envelopeId, payloadKeyMem.Span);

            await destination.WriteAsync(headerBuf, cancellationToken).ConfigureAwait(false);

            using var cipher = new CommittingAeadCipher(payloadKeyMem.ReadOnlySpan, opts.AeadAlgorithm);
            int nonceLen = cipher.NonceSizeInBytes;

            ulong chunkIndex = 0;
            bool hasCarry = false;

            while (true)
            {
                int bytesRead;
                if (hasCarry)
                {
                    ptBuffer.Span[0] = lookaheadBuffer.Span[0];
                    hasCarry = false;
                    int more = await plaintext.ReadAtLeastAsync(ptBuffer.Memory.Slice(1), opts.ChunkSize - 1, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
                    bytesRead = 1 + more;
                }
                else
                {
                    bytesRead = await plaintext.ReadAtLeastAsync(ptBuffer.Memory, opts.ChunkSize, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
                }

                bool isFinal;
                if (bytesRead == opts.ChunkSize)
                {
                    int probe = await plaintext.ReadAtLeastAsync(lookaheadBuffer.Memory, 1, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
                    if (probe == 0)
                    {
                        isFinal = true;
                    }
                    else
                    {
                        isFinal = false;
                        hasCarry = true;
                    }
                }
                else
                {
                    isFinal = true;
                }

                EncryptAsyncChunkSync(
                    cipher,
                    ptBuffer.Span,
                    ctBuffer.Span,
                    bytesRead,
                    chunkIndex,
                    isFinal,
                    nonceLen,
                    envelopeId,
                    headerAadDigest,
                    chunkHdr,
                    tag,
                    chunkHasher);

                await destination.WriteAsync(chunkHdr, cancellationToken).ConfigureAwait(false);
                if (bytesRead > 0)
                    await destination.WriteAsync(ctBuffer.Memory.Slice(0, bytesRead), cancellationToken).ConfigureAwait(false);
                await destination.WriteAsync(tag, cancellationToken).ConfigureAwait(false);

                if (isFinal)
                    break;

                chunkIndex = checked(chunkIndex + 1);
            }

            if (opts.SigningCredentials is not null && chunkHasher is not null)
            {
                EnvelopeTrailerCodec.FinalizeSignatureTranscript(
                    chunkHasher,
                    headerBuf.AsSpan(headerLen - EnvelopeConstants.HeaderMacSize, EnvelopeConstants.HeaderMacSize),
                    signatureTranscript);
                byte[] trailerBuf = new byte[EnvelopeTrailerCodec.GetTrailerByteLength(opts.SigningCredentials)];
                int writtenTrailer = EnvelopeTrailerCodec.BuildTrailer(opts.SigningCredentials, envelopeId, signatureTranscript, trailerBuf);
                await destination.WriteAsync(trailerBuf.AsMemory(0, writtenTrailer), cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            chunkHasher?.Dispose();
            CryptographicOperations.ZeroMemory(callerAadDigest);
            CryptographicOperations.ZeroMemory(headerAadDigest);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    private static void EncryptAsyncChunkSync(
        CommittingAeadCipher cipher,
        Span<byte> ptBuf,
        Span<byte> ctBuf,
        int bytesRead,
        ulong chunkIndex,
        bool isFinal,
        int nonceLen,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> headerAadDigest32,
        Span<byte> chunkHdr5,
        Span<byte> tag48,
        Blake3Hasher? chunkHasher = null)
    {
        Span<byte> nonce = stackalloc byte[nonceLen];
        Span<byte> chunkAad = stackalloc byte[45];
        try
        {
            byte flags = isFinal ? (byte)0x01 : (byte)0x00;
            chunkHdr5[0] = flags;
            BinaryPrimitives.WriteUInt32LittleEndian(chunkHdr5.Slice(1, 4), (uint)bytesRead);

            EnvelopeKeySchedule.BuildChunkNonce(cipher.Algorithm, envelopeId16, chunkIndex, isFinal, nonce);
            EnvelopeKeySchedule.BuildChunkAad(headerAadDigest32, chunkIndex, flags, (uint)bytesRead, chunkAad);

            ReadOnlySpan<byte> ptSlice = bytesRead == 0 ? ReadOnlySpan<byte>.Empty : ptBuf.Slice(0, bytesRead);
            Span<byte> ctSlice = bytesRead == 0 ? Span<byte>.Empty : ctBuf.Slice(0, bytesRead);
            cipher.Encrypt(ptSlice, chunkAad, nonce, ctSlice, tag48);

            if (chunkHasher is not null)
            {
                EnvelopeTrailerCodec.AppendChunkToTranscript(chunkHasher, chunkIndex, flags, (uint)bytesRead, nonce, ctSlice, tag48);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(chunkAad);
        }
    }

    #endregion

    #region Stream Decryption (Sync & Async)

    /// <summary>Streams-authenticates and decrypts <paramref name="envelope"/> to <paramref name="destination"/>.</summary>
    public static void Decrypt(
        Stream envelope,
        Stream destination,
        EnvelopeCredentialSet credentials,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        ValidateStreamPair(envelope, destination);
        ArgumentNullException.ThrowIfNull(credentials);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        EnvelopeHeaderCodec.ParsedHeader header = EnvelopeHeaderCodec.ReadHeader(
            envelope,
            opts,
            enforceRfc9106Floor: !opts.AllowUnsafeWeakArgon2idForTesting);

        EnvelopeTrailerCodec.ValidateSignaturePolicyOnHeader(header.Flags, opts);

        if (header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer) && envelope.CanSeek)
        {
            long afterHeaderPos = envelope.Position;
            if (!EnvelopeTrailerCodec.VerifyStreamSignatureAfterHeaderSync(envelope, header, opts.ExpectedSigners))
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            envelope.Position = afterHeaderPos;
        }

        DecryptStreamWithHeader(envelope, destination, header, credentials, associatedData, opts);
    }

    /// <summary>Convenience overload: streams-decrypts <paramref name="envelope"/> using a <see cref="KemKeyPair"/>.</summary>
    public static void Decrypt(
        Stream envelope,
        Stream destination,
        in KemKeyPair keyPair,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        using var creds = new EnvelopeCredentialSet();
        creds.AddKem(in keyPair);
        Decrypt(envelope, destination, creds, associatedData, options);
    }

    /// <summary>Convenience overload: streams-decrypts <paramref name="envelope"/> using a character span passphrase.</summary>
    public static void Decrypt(
        Stream envelope,
        Stream destination,
        ReadOnlySpan<char> passphrase,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        using var creds = new EnvelopeCredentialSet();
        creds.AddPassphrase(passphrase);
        Decrypt(envelope, destination, creds, associatedData, options);
    }

    /// <summary>Convenience overload: streams-decrypts <paramref name="envelope"/> using a UTF-8 passphrase span.</summary>
    public static void Decrypt(
        Stream envelope,
        Stream destination,
        ReadOnlySpan<byte> passphraseUtf8,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        using var creds = new EnvelopeCredentialSet();
        creds.AddPassphrase(passphraseUtf8);
        Decrypt(envelope, destination, creds, associatedData, options);
    }

    /// <summary>Asynchronously streams-authenticates and decrypts <paramref name="envelope"/> to <paramref name="destination"/>.</summary>
    public static Task DecryptAsync(
        Stream envelope,
        Stream destination,
        EnvelopeCredentialSet credentials,
        ReadOnlyMemory<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ValidateStreamPair(envelope, destination);
        ArgumentNullException.ThrowIfNull(credentials);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        opts.Validate();
        return DecryptAsyncCore(envelope, destination, credentials, associatedData, opts, cancellationToken);
    }

    private static void DecryptStreamWithHeader(
        Stream envelope,
        Stream destination,
        EnvelopeHeaderCodec.ParsedHeader header,
        EnvelopeCredentialSet credentials,
        ReadOnlySpan<byte> associatedData,
        EnvelopeDecryptionOptions opts)
    {
        Span<byte> callerAadDigest = stackalloc byte[32];
        Span<byte> headerAadDigest = stackalloc byte[32];
        Span<byte> dek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> payloadKey = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> chunkHdr = stackalloc byte[5];
        Span<byte> tag = stackalloc byte[EnvelopeConstants.AeadTagSize];
        Span<byte> chunkAad = stackalloc byte[45];
        Span<byte> nonceBuf = stackalloc byte[24];
        Span<byte> eofProbe = stackalloc byte[1];
        Span<byte> signatureTranscript = stackalloc byte[32];

        SlabLease ctLease = default;
        SlabLease ptLease = default;
        Blake3Hasher? chunkHasher = null;
        bool hasSig = header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer);
        bool bufferForSig = opts.RequireSignatureBeforeRelease && (hasSig || opts.RequireSignature || opts.ExpectedSigners is not null);
        VerifiedPlaintextSpool? spooledPlaintext = bufferForSig ? new VerifiedPlaintextSpool(header.ChunkSize, isAsync: false) : null;

        try
        {
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData, callerAadDigest);
            EnvelopeHeaderCodec.UnwrapDekAndVerifyHeaderMac(header, credentials, callerAadDigest, dek, opts.MaxTotalArgon2idWorkKbIterations);

            EnvelopeKeySchedule.ComputeHeaderAadDigest(header.ImmutableHeaderParams, callerAadDigest, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dek, header.EnvelopeId, payloadKey);

            // Always hash chunks and re-verify the signature during the decrypting pass even on
            // seekable streams that passed the pre-check: this defeats malicious seekable streams
            // that return different bytes on the second read. Non-final chunks may still be written
            // before final failure (same guarantee as non-seekable streams); callers must discard
            // output if CryptographicException is thrown.
            if (hasSig && opts.ExpectedSigners is not null)
            {
                chunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasher(header);
            }

            ctLease = UnmanagedSlabPool.Shared.Rent(header.ChunkSize);
            ptLease = UnmanagedSlabPool.Shared.Rent(header.ChunkSize);
            Span<byte> ctBuf = ctLease.Span.Slice(0, header.ChunkSize);
            Span<byte> ptBuf = ptLease.Span.Slice(0, header.ChunkSize);

            using var cipher = new CommittingAeadCipher(payloadKey, header.AeadAlgorithm);
            Span<byte> nonce = nonceBuf.Slice(0, cipher.NonceSizeInBytes);

            ulong chunkIndex = 0;
            while (true)
            {
                EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(envelope, chunkHdr);
                byte flags = chunkHdr[0];
                if (flags != 0x00 && flags != 0x01)
                    throw EnvelopeConstants.CreateAuthException();

                bool isFinal = flags == 0x01;
                uint lenU = BinaryPrimitives.ReadUInt32LittleEndian(chunkHdr.Slice(1, 4));
                if ((!isFinal && lenU != (uint)header.ChunkSize) || (isFinal && lenU > (uint)header.ChunkSize))
                    throw EnvelopeConstants.CreateAuthException();

                int len = (int)lenU;
                Span<byte> ctSlice = len == 0 ? Span<byte>.Empty : ctBuf.Slice(0, len);
                Span<byte> ptSlice = len == 0 ? Span<byte>.Empty : ptBuf.Slice(0, len);

                if (len > 0)
                    EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(envelope, ctSlice);
                EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(envelope, tag);

                EnvelopeKeySchedule.BuildChunkNonce(cipher.Algorithm, header.EnvelopeId, chunkIndex, isFinal, nonce);
                EnvelopeKeySchedule.BuildChunkAad(headerAadDigest, chunkIndex, flags, lenU, chunkAad);

                if (!cipher.Decrypt(ctSlice, chunkAad, nonce, tag, ptSlice))
                    throw EnvelopeConstants.CreateAuthException();

                if (chunkHasher is not null)
                {
                    EnvelopeTrailerCodec.AppendChunkToTranscript(chunkHasher, chunkIndex, flags, lenU, nonce, ctSlice, tag);
                }

                if (isFinal)
                {
                    if (!hasSig)
                    {
                        if (envelope.Read(eofProbe) != 0)
                            throw EnvelopeConstants.CreateAuthException();
                    }
                    else
                    {
                        if (chunkHasher is not null)
                        {
                            EnvelopeTrailerCodec.FinalizeSignatureTranscript(chunkHasher, header.HeaderMac, signatureTranscript);
                        }

                        EnvelopeVerifierSet? verifiers = opts.ExpectedSigners;
                        if (!EnvelopeTrailerCodec.ReadAndVerifyTrailerSync(envelope, header.EnvelopeId, signatureTranscript, verifiers))
                        {
                            throw EnvelopeConstants.CreateAuthException();
                        }
                    }
                }

                // Tag-and-Signature-Before-Release: write plaintext to destination (or staging buffer when RequireSignatureBeforeRelease)
                if (len > 0)
                {
                    if (spooledPlaintext is not null)
                    {
                        spooledPlaintext.Write(ptSlice);
                    }
                    else
                    {
                        destination.Write(ptSlice);
                    }
                }

                if (isFinal)
                {
                    if (spooledPlaintext is not null && spooledPlaintext.Length > 0)
                    {
                        spooledPlaintext.FlushTo(destination);
                    }
                    break;
                }

                chunkIndex = checked(chunkIndex + 1);
            }
        }
        finally
        {
            spooledPlaintext?.Dispose();
            chunkHasher?.Dispose();
            ctLease.Dispose();
            ptLease.Dispose();
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(payloadKey);
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(chunkAad);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    private static async Task DecryptAsyncCore(
        Stream envelope,
        Stream destination,
        EnvelopeCredentialSet credentials,
        ReadOnlyMemory<byte> associatedData,
        EnvelopeDecryptionOptions opts,
        CancellationToken cancellationToken)
    {
        EnvelopeHeaderCodec.ParsedHeader header = await EnvelopeHeaderCodec.ReadHeaderAsync(
            envelope,
            opts,
            enforceRfc9106Floor: !opts.AllowUnsafeWeakArgon2idForTesting,
            cancellationToken).ConfigureAwait(false);

        EnvelopeTrailerCodec.ValidateSignaturePolicyOnHeader(header.Flags, opts);

        bool hasSig = header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer);
        if (hasSig && envelope.CanSeek)
        {
            long afterHeaderPos = envelope.Position;
            if (!await EnvelopeTrailerCodec.VerifyStreamSignatureAfterHeaderAsync(envelope, header, opts.ExpectedSigners, cancellationToken).ConfigureAwait(false))
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            envelope.Position = afterHeaderPos;
        }

        using var dekMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var payloadKeyMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var ctBuffer = new SecureBuffer(header.ChunkSize);
        using var ptBuffer = new SecureBuffer(header.ChunkSize);

        byte[] callerAadDigest = new byte[32];
        byte[] headerAadDigest = new byte[32];
        byte[] chunkHdr = new byte[5];
        byte[] tag = new byte[EnvelopeConstants.AeadTagSize];
        byte[] eofProbe = new byte[1];
        byte[] nonceBuf = new byte[header.AeadAlgorithm == CommittingAeadAlgorithm.XChaCha20Poly1305 ? 24 : 12];
        byte[] signatureTranscript = new byte[32];
        Blake3Hasher? chunkHasher = null;
        bool bufferForSig = opts.RequireSignatureBeforeRelease && (hasSig || opts.RequireSignature || opts.ExpectedSigners is not null);
        VerifiedPlaintextSpool? spooledPlaintext = bufferForSig ? new VerifiedPlaintextSpool(header.ChunkSize, isAsync: true) : null;

        try
        {
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData.Span, callerAadDigest);
            EnvelopeHeaderCodec.UnwrapDekAndVerifyHeaderMac(header, credentials, callerAadDigest, dekMem.Span, opts.MaxTotalArgon2idWorkKbIterations);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(header.ImmutableHeaderParams, callerAadDigest, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dekMem.ReadOnlySpan, header.EnvelopeId, payloadKeyMem.Span);

            // Always hash chunks and re-verify during the decrypting pass to defeat seekable double-fetch swaps.
            if (hasSig && opts.ExpectedSigners is not null)
            {
                chunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasher(header);
            }

            using var cipher = new CommittingAeadCipher(payloadKeyMem.ReadOnlySpan, header.AeadAlgorithm);
            int nonceLen = cipher.NonceSizeInBytes;

            ulong chunkIndex = 0;
            while (true)
            {
                await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(envelope, chunkHdr, cancellationToken).ConfigureAwait(false);
                byte flags = chunkHdr[0];
                if (flags != 0x00 && flags != 0x01)
                    throw EnvelopeConstants.CreateAuthException();

                bool isFinal = flags == 0x01;
                uint lenU = BinaryPrimitives.ReadUInt32LittleEndian(chunkHdr.AsSpan(1, 4));
                if ((!isFinal && lenU != (uint)header.ChunkSize) || (isFinal && lenU > (uint)header.ChunkSize))
                    throw EnvelopeConstants.CreateAuthException();

                int len = (int)lenU;
                if (len > 0)
                {
                    await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(envelope, ctBuffer.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                }
                await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(envelope, tag, cancellationToken).ConfigureAwait(false);

                DecryptAsyncChunkSync(
                    cipher,
                    ctBuffer.Span,
                    ptBuffer.Span,
                    len,
                    chunkIndex,
                    flags,
                    isFinal,
                    nonceLen,
                    header.EnvelopeId,
                    headerAadDigest,
                    tag);

                if (chunkHasher is not null)
                {
                    EnvelopeTrailerCodec.UpdateTranscriptForAsyncChunkSync(
                        chunkHasher,
                        header.AeadAlgorithm,
                        header.EnvelopeId,
                        chunkIndex,
                        flags,
                        isFinal,
                        lenU,
                        nonceBuf,
                        ctBuffer.Span,
                        tag);
                }

                if (isFinal)
                {
                    if (!hasSig)
                    {
                        int extra = await envelope.ReadAsync(eofProbe, cancellationToken).ConfigureAwait(false);
                        if (extra != 0)
                            throw EnvelopeConstants.CreateAuthException();
                    }
                    else
                    {
                        if (chunkHasher is not null)
                        {
                            EnvelopeTrailerCodec.FinalizeSignatureTranscript(chunkHasher, header.HeaderMac, signatureTranscript);
                        }

                        EnvelopeVerifierSet? verifiers = opts.ExpectedSigners;
                        if (!await EnvelopeTrailerCodec.ReadAndVerifyTrailerAsync(envelope, header.EnvelopeId, signatureTranscript, verifiers, cancellationToken).ConfigureAwait(false))
                        {
                            throw EnvelopeConstants.CreateAuthException();
                        }
                    }
                }

                if (len > 0)
                {
                    if (spooledPlaintext is not null)
                    {
                        await spooledPlaintext.WriteAsync(ptBuffer.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await destination.WriteAsync(ptBuffer.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                    }
                }

                if (isFinal)
                {
                    if (spooledPlaintext is not null && spooledPlaintext.Length > 0)
                    {
                        await spooledPlaintext.FlushToAsync(destination, cancellationToken).ConfigureAwait(false);
                    }
                    break;
                }

                chunkIndex = checked(chunkIndex + 1);
            }
        }
        finally
        {
            spooledPlaintext?.Dispose();
            chunkHasher?.Dispose();
            CryptographicOperations.ZeroMemory(callerAadDigest);
            CryptographicOperations.ZeroMemory(headerAadDigest);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    private static void DecryptAsyncChunkSync(
        CommittingAeadCipher cipher,
        Span<byte> ctBuf,
        Span<byte> ptBuf,
        int len,
        ulong chunkIndex,
        byte flags,
        bool isFinal,
        int nonceLen,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> headerAadDigest32,
        ReadOnlySpan<byte> tag48)
    {
        Span<byte> nonce = stackalloc byte[nonceLen];
        Span<byte> chunkAad = stackalloc byte[45];
        try
        {
            EnvelopeKeySchedule.BuildChunkNonce(cipher.Algorithm, envelopeId16, chunkIndex, isFinal, nonce);
            EnvelopeKeySchedule.BuildChunkAad(headerAadDigest32, chunkIndex, flags, (uint)len, chunkAad);

            ReadOnlySpan<byte> ctSlice = len == 0 ? ReadOnlySpan<byte>.Empty : ctBuf.Slice(0, len);
            Span<byte> ptSlice = len == 0 ? Span<byte>.Empty : ptBuf.Slice(0, len);

            if (!cipher.Decrypt(ctSlice, chunkAad, nonce, tag48, ptSlice))
            {
                throw EnvelopeConstants.CreateAuthException();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(chunkAad);
        }
    }

    #endregion

    #region RewrapRecipients & RotateDataKey / RekeyStream

    /// <summary>
    /// Re-wraps the existing data encryption key (DEK) for <paramref name="newRecipients"/> without re-encrypting payload chunks.
    /// <para>
    /// <b>SECURITY BOUNDARY:</b> <c>RewrapRecipients</c> rotates header access only and preserves the existing <c>DEK</c> and <c>EnvelopeId</c>.
    /// It does <b>NOT</b> revoke access for an adversary who already captured a prior header (or DEK). Use <see cref="RotateDataKey(ReadOnlySpan{byte}, EnvelopeCredentialSet, EnvelopeRecipientSet, ReadOnlySpan{byte}, EnvelopeEncryptionOptions?, EnvelopeDecryptionOptions?)"/>
    /// to re-encrypt under a fresh DEK.
    /// </para>
    /// </summary>
    public static byte[] RewrapRecipients(
        ReadOnlySpan<byte> envelope,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(newRecipients);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        EnvelopeHeaderCodec.ParsedHeader header = EnvelopeHeaderCodec.ParseHeader(
            envelope,
            opts,
            enforceRfc9106Floor: !opts.AllowUnsafeWeakArgon2idForTesting);

        if (header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer))
        {
            throw new NotSupportedException("RewrapRecipients cannot modify recipients on a signed GlacierEnvelope because HeaderMac is bound into the sender signature. Use RotateDataKey instead.");
        }

        EnvelopeTrailerCodec.ValidateSignaturePolicyOnHeader(header.Flags, opts);

        ReadOnlySpan<byte> payload = envelope.Slice(header.TotalHeaderBytes);
        if (!TryPreScanChunks(payload, header.ChunkSize, hasSignatureTrailer: false, out _, out _))
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        var rewrapEncOpts = new EnvelopeEncryptionOptions
        {
            AeadAlgorithm = header.AeadAlgorithm,
            ChunkSize = header.ChunkSize,
            AllowUnsafeWeakArgon2idForTesting = opts.AllowUnsafeWeakArgon2idForTesting
        };

        int newHeaderLen = EnvelopeHeaderCodec.ComputeHeaderByteLength(newRecipients);

        Span<byte> callerAadDigest = stackalloc byte[32];
        Span<byte> headerAadDigest = stackalloc byte[32];
        Span<byte> dek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> payloadKey = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> chunkAad = stackalloc byte[45];
        Span<byte> nonceBuf = stackalloc byte[24];
        SlabLease ptScratch = default;

        try
        {
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData, callerAadDigest);
            EnvelopeHeaderCodec.UnwrapDekAndVerifyHeaderMac(header, credentials, callerAadDigest, dek, opts.MaxTotalArgon2idWorkKbIterations);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(header.ImmutableHeaderParams, callerAadDigest, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dek, header.EnvelopeId, payloadKey);

            // Verify all payload chunks before emitting the re-wrapped envelope
            ptScratch = UnmanagedSlabPool.Shared.Rent(header.ChunkSize);
            Span<byte> ptBuf = ptScratch.Span.Slice(0, header.ChunkSize);
            using var cipher = new CommittingAeadCipher(payloadKey, header.AeadAlgorithm);
            Span<byte> nonce = nonceBuf.Slice(0, cipher.NonceSizeInBytes);

            int pOff = 0;
            ulong chunkIndex = 0;
            while (pOff < payload.Length)
            {
                byte flags = payload[pOff];
                bool isFinal = flags == 0x01;
                int len = (int)BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(pOff + 1, 4));
                pOff += 5;

                ReadOnlySpan<byte> ct = payload.Slice(pOff, len);
                pOff += len;
                ReadOnlySpan<byte> tag = payload.Slice(pOff, EnvelopeConstants.AeadTagSize);
                pOff += EnvelopeConstants.AeadTagSize;

                EnvelopeKeySchedule.BuildChunkNonce(cipher.Algorithm, header.EnvelopeId, chunkIndex, isFinal, nonce);
                EnvelopeKeySchedule.BuildChunkAad(headerAadDigest, chunkIndex, flags, (uint)len, chunkAad);

                Span<byte> ptDest = len == 0 ? Span<byte>.Empty : ptBuf.Slice(0, len);
                if (!cipher.Decrypt(ct, chunkAad, nonce, tag, ptDest))
                    throw EnvelopeConstants.CreateAuthException();

                chunkIndex = checked(chunkIndex + 1);
                if (isFinal)
                    break;
            }

            byte[] result = new byte[checked(newHeaderLen + payload.Length)];
            EnvelopeHeaderCodec.BuildHeader(newRecipients, rewrapEncOpts, dek, header.EnvelopeId, callerAadDigest, result);
            payload.CopyTo(result.AsSpan(newHeaderLen));
            return result;
        }
        finally
        {
            ptScratch.Dispose();
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(payloadKey);
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(chunkAad);
        }
    }

    /// <summary>
    /// Streams-rewraps the existing DEK for <paramref name="newRecipients"/> without re-encrypting payload chunks,
    /// while verifying every chunk's CMT-1 tag and trailing EOF as chunks are copied to <paramref name="destination"/>.
    /// <para>
    /// <b>SECURITY BOUNDARY:</b> Does <b>NOT</b> revoke an adversary who captured a prior header/DEK. Use <see cref="RotateDataKey(Stream, Stream, EnvelopeCredentialSet, EnvelopeRecipientSet, ReadOnlySpan{byte}, EnvelopeEncryptionOptions?, EnvelopeDecryptionOptions?)"/> for full re-encryption.
    /// On non-seekable <paramref name="destination"/> streams, the re-wrapped header is written first; a mid-stream tag failure leaves only partial ciphertext in <paramref name="destination"/> and throws <see cref="CryptographicException"/>.
    /// </para>
    /// </summary>
    public static void RewrapRecipients(
        Stream source,
        Stream destination,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null)
    {
        ValidateStreamPair(source, destination);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(newRecipients);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        EnvelopeHeaderCodec.ParsedHeader header = EnvelopeHeaderCodec.ReadHeader(
            source,
            opts,
            enforceRfc9106Floor: !opts.AllowUnsafeWeakArgon2idForTesting);

        if (header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer))
        {
            throw new NotSupportedException("RewrapRecipients cannot modify recipients on a signed GlacierEnvelope because HeaderMac is bound into the sender signature. Use RotateDataKey instead.");
        }

        EnvelopeTrailerCodec.ValidateSignaturePolicyOnHeader(header.Flags, opts);

        var rewrapEncOpts = new EnvelopeEncryptionOptions
        {
            AeadAlgorithm = header.AeadAlgorithm,
            ChunkSize = header.ChunkSize,
            AllowUnsafeWeakArgon2idForTesting = opts.AllowUnsafeWeakArgon2idForTesting
        };

        int newHeaderLen = EnvelopeHeaderCodec.ComputeHeaderByteLength(newRecipients);
        byte[] newHeaderBuf = new byte[newHeaderLen];

        Span<byte> callerAadDigest = stackalloc byte[32];
        Span<byte> headerAadDigest = stackalloc byte[32];
        Span<byte> dek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> payloadKey = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> chunkHdr = stackalloc byte[5];
        Span<byte> tag = stackalloc byte[EnvelopeConstants.AeadTagSize];
        Span<byte> chunkAad = stackalloc byte[45];
        Span<byte> nonceBuf = stackalloc byte[24];
        Span<byte> eofProbe = stackalloc byte[1];

        SlabLease ctLease = default;
        SlabLease ptLease = default;

        try
        {
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData, callerAadDigest);
            EnvelopeHeaderCodec.UnwrapDekAndVerifyHeaderMac(header, credentials, callerAadDigest, dek, opts.MaxTotalArgon2idWorkKbIterations);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(header.ImmutableHeaderParams, callerAadDigest, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dek, header.EnvelopeId, payloadKey);

            EnvelopeHeaderCodec.BuildHeader(newRecipients, rewrapEncOpts, dek, header.EnvelopeId, callerAadDigest, newHeaderBuf);
            destination.Write(newHeaderBuf);

            ctLease = UnmanagedSlabPool.Shared.Rent(header.ChunkSize);
            ptLease = UnmanagedSlabPool.Shared.Rent(header.ChunkSize);
            Span<byte> ctBuf = ctLease.Span.Slice(0, header.ChunkSize);
            Span<byte> ptBuf = ptLease.Span.Slice(0, header.ChunkSize);

            using var cipher = new CommittingAeadCipher(payloadKey, header.AeadAlgorithm);
            Span<byte> nonce = nonceBuf.Slice(0, cipher.NonceSizeInBytes);

            ulong chunkIndex = 0;
            while (true)
            {
                EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(source, chunkHdr);
                byte flags = chunkHdr[0];
                if (flags != 0x00 && flags != 0x01)
                    throw EnvelopeConstants.CreateAuthException();

                bool isFinal = flags == 0x01;
                uint lenU = BinaryPrimitives.ReadUInt32LittleEndian(chunkHdr.Slice(1, 4));
                if ((!isFinal && lenU != (uint)header.ChunkSize) || (isFinal && lenU > (uint)header.ChunkSize))
                    throw EnvelopeConstants.CreateAuthException();

                int len = (int)lenU;
                Span<byte> ctSlice = len == 0 ? Span<byte>.Empty : ctBuf.Slice(0, len);
                Span<byte> ptSlice = len == 0 ? Span<byte>.Empty : ptBuf.Slice(0, len);

                if (len > 0)
                    EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(source, ctSlice);
                EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(source, tag);

                EnvelopeKeySchedule.BuildChunkNonce(cipher.Algorithm, header.EnvelopeId, chunkIndex, isFinal, nonce);
                EnvelopeKeySchedule.BuildChunkAad(headerAadDigest, chunkIndex, flags, lenU, chunkAad);

                if (!cipher.Decrypt(ctSlice, chunkAad, nonce, tag, ptSlice))
                    throw EnvelopeConstants.CreateAuthException();

                if (isFinal && source.Read(eofProbe) != 0)
                    throw EnvelopeConstants.CreateAuthException();

                destination.Write(chunkHdr);
                if (len > 0)
                    destination.Write(ctSlice);
                destination.Write(tag);

                if (isFinal)
                    break;

                chunkIndex = checked(chunkIndex + 1);
            }
        }
        finally
        {
            ctLease.Dispose();
            ptLease.Dispose();
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(payloadKey);
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(chunkAad);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    /// <summary>Asynchronously re-wraps the existing DEK for <paramref name="newRecipients"/> while verifying every payload chunk.</summary>
    public static Task RewrapRecipientsAsync(
        Stream source,
        Stream destination,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlyMemory<byte> associatedData = default,
        EnvelopeDecryptionOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ValidateStreamPair(source, destination);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(newRecipients);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions opts = options ?? new EnvelopeDecryptionOptions();
        opts.Validate();
        return RewrapRecipientsAsyncCore(source, destination, credentials, newRecipients, associatedData, opts, cancellationToken);
    }

    private static async Task RewrapRecipientsAsyncCore(
        Stream source,
        Stream destination,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlyMemory<byte> associatedData,
        EnvelopeDecryptionOptions opts,
        CancellationToken cancellationToken)
    {
        EnvelopeHeaderCodec.ParsedHeader header = await EnvelopeHeaderCodec.ReadHeaderAsync(
            source,
            opts,
            enforceRfc9106Floor: !opts.AllowUnsafeWeakArgon2idForTesting,
            cancellationToken).ConfigureAwait(false);

        if (header.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer))
        {
            throw new NotSupportedException("RewrapRecipients cannot modify recipients on a signed GlacierEnvelope because HeaderMac is bound into the sender signature. Use RotateDataKey instead.");
        }

        EnvelopeTrailerCodec.ValidateSignaturePolicyOnHeader(header.Flags, opts);

        var rewrapEncOpts = new EnvelopeEncryptionOptions
        {
            AeadAlgorithm = header.AeadAlgorithm,
            ChunkSize = header.ChunkSize,
            AllowUnsafeWeakArgon2idForTesting = opts.AllowUnsafeWeakArgon2idForTesting
        };

        int newHeaderLen = EnvelopeHeaderCodec.ComputeHeaderByteLength(newRecipients);
        byte[] newHeaderBuf = new byte[newHeaderLen];

        using var dekMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var payloadKeyMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var ctBuffer = new SecureBuffer(header.ChunkSize);
        using var ptBuffer = new SecureBuffer(header.ChunkSize);

        byte[] callerAadDigest = new byte[32];
        byte[] headerAadDigest = new byte[32];
        byte[] chunkHdr = new byte[5];
        byte[] tag = new byte[EnvelopeConstants.AeadTagSize];
        byte[] eofProbe = new byte[1];

        try
        {
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData.Span, callerAadDigest);
            EnvelopeHeaderCodec.UnwrapDekAndVerifyHeaderMac(header, credentials, callerAadDigest, dekMem.Span, opts.MaxTotalArgon2idWorkKbIterations);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(header.ImmutableHeaderParams, callerAadDigest, headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dekMem.ReadOnlySpan, header.EnvelopeId, payloadKeyMem.Span);

            EnvelopeHeaderCodec.BuildHeader(newRecipients, rewrapEncOpts, dekMem.ReadOnlySpan, header.EnvelopeId, callerAadDigest, newHeaderBuf);
            await destination.WriteAsync(newHeaderBuf, cancellationToken).ConfigureAwait(false);

            using var cipher = new CommittingAeadCipher(payloadKeyMem.ReadOnlySpan, header.AeadAlgorithm);
            int nonceLen = cipher.NonceSizeInBytes;

            ulong chunkIndex = 0;
            while (true)
            {
                await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, chunkHdr, cancellationToken).ConfigureAwait(false);
                byte flags = chunkHdr[0];
                if (flags != 0x00 && flags != 0x01)
                    throw EnvelopeConstants.CreateAuthException();

                bool isFinal = flags == 0x01;
                uint lenU = BinaryPrimitives.ReadUInt32LittleEndian(chunkHdr.AsSpan(1, 4));
                if ((!isFinal && lenU != (uint)header.ChunkSize) || (isFinal && lenU > (uint)header.ChunkSize))
                    throw EnvelopeConstants.CreateAuthException();

                int len = (int)lenU;
                if (len > 0)
                {
                    await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, ctBuffer.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                }
                await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, tag, cancellationToken).ConfigureAwait(false);

                DecryptAsyncChunkSync(
                    cipher,
                    ctBuffer.Span,
                    ptBuffer.Span,
                    len,
                    chunkIndex,
                    flags,
                    isFinal,
                    nonceLen,
                    header.EnvelopeId,
                    headerAadDigest,
                    tag);

                if (isFinal)
                {
                    int extra = await source.ReadAsync(eofProbe, cancellationToken).ConfigureAwait(false);
                    if (extra != 0)
                        throw EnvelopeConstants.CreateAuthException();
                }

                await destination.WriteAsync(chunkHdr, cancellationToken).ConfigureAwait(false);
                if (len > 0)
                    await destination.WriteAsync(ctBuffer.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                await destination.WriteAsync(tag, cancellationToken).ConfigureAwait(false);

                if (isFinal)
                    break;

                chunkIndex = checked(chunkIndex + 1);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    /// <summary>
    /// Decrypts <paramref name="envelope"/> and re-encrypts the payload under a fresh random <c>DEK</c> and <c>EnvelopeId</c>
    /// for <paramref name="newRecipients"/>. Provides genuine cryptographic revocation for rotated ciphertexts.
    /// </summary>
    public static byte[] RotateDataKey(
        ReadOnlySpan<byte> envelope,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? encryptionOptions = null,
        EnvelopeDecryptionOptions? decryptionOptions = null)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(newRecipients);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions decOpts = decryptionOptions ?? new EnvelopeDecryptionOptions();
        (EnvelopeHeaderCodec.ParsedHeader header, long totalPlaintextLong, int trailerOffset) = PrepareSpanDecryption(envelope, decOpts);

        EnvelopeEncryptionOptions encOpts = encryptionOptions ?? new EnvelopeEncryptionOptions
        {
            AeadAlgorithm = header.AeadAlgorithm,
            ChunkSize = header.ChunkSize,
            AllowUnsafeWeakArgon2idForTesting = decOpts.AllowUnsafeWeakArgon2idForTesting
        };
        encOpts.Validate();

        ValidateRotateSignaturePolicy(header.Flags, encOpts, decOpts);

        if (totalPlaintextLong > Array.MaxLength)
            throw EnvelopeConstants.CreateAuthException();

        int ptLen = (int)totalPlaintextLong;
        using var ptMem = ptLen > 0 ? new SecureMemory(ptLen) : null;
        Span<byte> ptSpan = ptMem is null ? Span<byte>.Empty : ptMem.Span;

        DecryptSpanWithHeader(envelope, header, totalPlaintextLong, trailerOffset, ptSpan, credentials, associatedData, decOpts, throwOnFailure: true, allocateOutput: false, out _, out _);
        return Encrypt(ptSpan, newRecipients, associatedData, encOpts);
    }

    /// <summary>
    /// Streams-decrypts <paramref name="source"/> and streams-reencrypts every chunk under a fresh random <c>DEK</c> and <c>EnvelopeId</c>
    /// for <paramref name="newRecipients"/> without buffering the full payload in memory.
    /// </summary>
    public static void RotateDataKey(
        Stream source,
        Stream destination,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? encryptionOptions = null,
        EnvelopeDecryptionOptions? decryptionOptions = null)
    {
        ValidateStreamPair(source, destination);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(newRecipients);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions decOpts = decryptionOptions ?? new EnvelopeDecryptionOptions();
        EnvelopeHeaderCodec.ParsedHeader srcHeader = EnvelopeHeaderCodec.ReadHeader(
            source,
            decOpts,
            enforceRfc9106Floor: !decOpts.AllowUnsafeWeakArgon2idForTesting);

        EnvelopeTrailerCodec.ValidateSignaturePolicyOnHeader(srcHeader.Flags, decOpts);

        EnvelopeEncryptionOptions encOpts = encryptionOptions ?? new EnvelopeEncryptionOptions
        {
            AeadAlgorithm = srcHeader.AeadAlgorithm,
            ChunkSize = srcHeader.ChunkSize,
            AllowUnsafeWeakArgon2idForTesting = decOpts.AllowUnsafeWeakArgon2idForTesting
        };
        encOpts.Validate();

        ValidateRotateSignaturePolicy(srcHeader.Flags, encOpts, decOpts);

        if (srcHeader.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer) && source.CanSeek)
        {
            long afterHeaderPos = source.Position;
            if (!EnvelopeTrailerCodec.VerifyStreamSignatureAfterHeaderSync(source, srcHeader, decOpts.ExpectedSigners))
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            source.Position = afterHeaderPos;
        }

        using var bridgeStream = new EnvelopeRekeyPipeStream(destination, newRecipients, associatedData, encOpts);
        DecryptStreamWithHeader(source, bridgeStream, srcHeader, credentials, associatedData, decOpts);
        bridgeStream.CompleteFinalChunk();
    }

    /// <summary>Asynchronously streams-reencrypts <paramref name="source"/> under a fresh random <c>DEK</c> and <c>EnvelopeId</c>.</summary>
    public static Task RotateDataKeyAsync(
        Stream source,
        Stream destination,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlyMemory<byte> associatedData = default,
        EnvelopeEncryptionOptions? encryptionOptions = null,
        EnvelopeDecryptionOptions? decryptionOptions = null,
        CancellationToken cancellationToken = default)
    {
        ValidateStreamPair(source, destination);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(newRecipients);
        if (credentials.Count == 0)
            throw new ArgumentException("At least one credential is required.", nameof(credentials));

        EnvelopeDecryptionOptions decOpts = decryptionOptions ?? new EnvelopeDecryptionOptions();
        decOpts.Validate();
        return RotateDataKeyAsyncCore(source, destination, credentials, newRecipients, associatedData, encryptionOptions, decOpts, cancellationToken);
    }

    /// <summary>Alias for <see cref="RotateDataKey(Stream, Stream, EnvelopeCredentialSet, EnvelopeRecipientSet, ReadOnlySpan{byte}, EnvelopeEncryptionOptions?, EnvelopeDecryptionOptions?)"/>.</summary>
    public static void RekeyStream(
        Stream source,
        Stream destination,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlySpan<byte> associatedData = default,
        EnvelopeEncryptionOptions? encryptionOptions = null,
        EnvelopeDecryptionOptions? decryptionOptions = null)
        => RotateDataKey(source, destination, credentials, newRecipients, associatedData, encryptionOptions, decryptionOptions);

    /// <summary>Alias for <see cref="RotateDataKeyAsync"/>.</summary>
    public static Task RekeyStreamAsync(
        Stream source,
        Stream destination,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlyMemory<byte> associatedData = default,
        EnvelopeEncryptionOptions? encryptionOptions = null,
        EnvelopeDecryptionOptions? decryptionOptions = null,
        CancellationToken cancellationToken = default)
        => RotateDataKeyAsync(source, destination, credentials, newRecipients, associatedData, encryptionOptions, decryptionOptions, cancellationToken);

    private static async Task RotateDataKeyAsyncCore(
        Stream source,
        Stream destination,
        EnvelopeCredentialSet credentials,
        EnvelopeRecipientSet newRecipients,
        ReadOnlyMemory<byte> associatedData,
        EnvelopeEncryptionOptions? encryptionOptions,
        EnvelopeDecryptionOptions decOpts,
        CancellationToken cancellationToken)
    {
        EnvelopeHeaderCodec.ParsedHeader srcHeader = await EnvelopeHeaderCodec.ReadHeaderAsync(
            source,
            decOpts,
            enforceRfc9106Floor: !decOpts.AllowUnsafeWeakArgon2idForTesting,
            cancellationToken).ConfigureAwait(false);

        EnvelopeTrailerCodec.ValidateSignaturePolicyOnHeader(srcHeader.Flags, decOpts);

        EnvelopeEncryptionOptions encOpts = encryptionOptions ?? new EnvelopeEncryptionOptions
        {
            AeadAlgorithm = srcHeader.AeadAlgorithm,
            ChunkSize = srcHeader.ChunkSize,
            AllowUnsafeWeakArgon2idForTesting = decOpts.AllowUnsafeWeakArgon2idForTesting
        };
        encOpts.Validate();

        ValidateRotateSignaturePolicy(srcHeader.Flags, encOpts, decOpts);

        bool srcHasSig = srcHeader.Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer);
        if (srcHasSig && source.CanSeek)
        {
            long afterHeaderPos = source.Position;
            if (!await EnvelopeTrailerCodec.VerifyStreamSignatureAfterHeaderAsync(source, srcHeader, decOpts.ExpectedSigners, cancellationToken).ConfigureAwait(false))
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            source.Position = afterHeaderPos;
        }

        using var srcDekMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var srcPayloadKeyMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var dstDekMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var dstPayloadKeyMem = new SecureMemory(EnvelopeConstants.DekSize);
        using var srcCtBuf = new SecureBuffer(srcHeader.ChunkSize);
        using var ptStageBuf = new SecureBuffer(Math.Max(srcHeader.ChunkSize, encOpts.ChunkSize));
        using var dstCtBuf = new SecureBuffer(encOpts.ChunkSize);

        byte[] callerAadDigest = new byte[32];
        byte[] srcHeaderAadDigest = new byte[32];
        byte[] dstEnvelopeId = new byte[EnvelopeConstants.EnvelopeIdSize];
        byte[] dstHeaderAadDigest = new byte[32];
        byte[] chunkHdr = new byte[5];
        byte[] tag = new byte[EnvelopeConstants.AeadTagSize];
        byte[] eofProbe = new byte[1];
        byte[] srcNonceBuf = new byte[srcHeader.AeadAlgorithm == CommittingAeadAlgorithm.XChaCha20Poly1305 ? 24 : 12];
        byte[] srcSignatureTranscript = new byte[32];
        byte[] dstSignatureTranscript = new byte[32];

        int dstHeaderLen = EnvelopeHeaderCodec.ComputeHeaderByteLength(newRecipients);
        byte[] dstHeaderBuf = new byte[dstHeaderLen];
        Blake3Hasher? srcChunkHasher = null;
        Blake3Hasher? dstChunkHasher = null;
        bool bufferForSig = decOpts.RequireSignatureBeforeRelease && (srcHasSig || decOpts.RequireSignature || decOpts.ExpectedSigners is not null);
        VerifiedPlaintextSpool? spooledPlaintext = bufferForSig ? new VerifiedPlaintextSpool(srcHeader.ChunkSize, isAsync: true) : null;

        try
        {
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData.Span, callerAadDigest);
            EnvelopeHeaderCodec.UnwrapDekAndVerifyHeaderMac(srcHeader, credentials, callerAadDigest, srcDekMem.Span, decOpts.MaxTotalArgon2idWorkKbIterations);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(srcHeader.ImmutableHeaderParams, callerAadDigest, srcHeaderAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(srcDekMem.ReadOnlySpan, srcHeader.EnvelopeId, srcPayloadKeyMem.Span);

            if (srcHasSig && decOpts.ExpectedSigners is not null)
            {
                srcChunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasher(srcHeader);
            }

            RandomNumberGenerator.Fill(dstDekMem.Span);
            RandomNumberGenerator.Fill(dstEnvelopeId);
            EnvelopeHeaderCodec.BuildHeader(newRecipients, encOpts, dstDekMem.ReadOnlySpan, dstEnvelopeId, callerAadDigest, dstHeaderBuf);

            if (encOpts.SigningCredentials is not null)
            {
                dstChunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasherForWriter(dstHeaderBuf);
            }

            byte[] dstImmutable34 = new byte[EnvelopeConstants.ImmutableHeaderParamsSize];
            EnvelopeKeySchedule.ExtractImmutableHeaderParams(dstHeaderBuf.AsSpan(0, EnvelopeConstants.FixedHeaderSize), dstImmutable34);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(dstImmutable34, callerAadDigest, dstHeaderAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(dstDekMem.ReadOnlySpan, dstEnvelopeId, dstPayloadKeyMem.Span);

            // Re-encrypt chunks cleanly via bounded chunking pipe (defer writing dstHeaderBuf until chunk 0 authenticates,
            // or until the source signature trailer authenticates when RequireSignatureBeforeRelease is enabled).
            using var srcCipher = new CommittingAeadCipher(srcPayloadKeyMem.ReadOnlySpan, srcHeader.AeadAlgorithm);
            using var dstCipher = new CommittingAeadCipher(dstPayloadKeyMem.ReadOnlySpan, encOpts.AeadAlgorithm);
            using var encStage = new SecureBuffer(encOpts.ChunkSize);
            bool dstHeaderWritten = false;
            int encStageFilled = 0;
            ulong srcChunkIdx = 0;
            ulong dstChunkIdx = 0;

            while (true)
            {
                await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, chunkHdr, cancellationToken).ConfigureAwait(false);
                byte flags = chunkHdr[0];
                if (flags != 0x00 && flags != 0x01)
                    throw EnvelopeConstants.CreateAuthException();

                bool srcFinal = flags == 0x01;
                uint lenU = BinaryPrimitives.ReadUInt32LittleEndian(chunkHdr.AsSpan(1, 4));
                if ((!srcFinal && lenU != (uint)srcHeader.ChunkSize) || (srcFinal && lenU > (uint)srcHeader.ChunkSize))
                    throw EnvelopeConstants.CreateAuthException();

                int len = (int)lenU;
                if (len > 0)
                {
                    await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, srcCtBuf.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                }
                await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, tag, cancellationToken).ConfigureAwait(false);

                DecryptAsyncChunkSync(
                    srcCipher,
                    srcCtBuf.Span,
                    ptStageBuf.Span,
                    len,
                    srcChunkIdx,
                    flags,
                    srcFinal,
                    srcCipher.NonceSizeInBytes,
                    srcHeader.EnvelopeId,
                    srcHeaderAadDigest,
                    tag);

                if (srcChunkHasher is not null)
                {
                    EnvelopeTrailerCodec.UpdateTranscriptForAsyncChunkSync(
                        srcChunkHasher,
                        srcHeader.AeadAlgorithm,
                        srcHeader.EnvelopeId,
                        srcChunkIdx,
                        flags,
                        srcFinal,
                        lenU,
                        srcNonceBuf,
                        srcCtBuf.Span,
                        tag);
                }

                if (srcFinal)
                {
                    if (!srcHasSig)
                    {
                        int extra = await source.ReadAsync(eofProbe, cancellationToken).ConfigureAwait(false);
                        if (extra != 0)
                            throw EnvelopeConstants.CreateAuthException();
                    }
                    else
                    {
                        if (srcChunkHasher is not null)
                        {
                            EnvelopeTrailerCodec.FinalizeSignatureTranscript(srcChunkHasher, srcHeader.HeaderMac, srcSignatureTranscript);
                        }

                        EnvelopeVerifierSet? verifiers = decOpts.ExpectedSigners;
                        if (!await EnvelopeTrailerCodec.ReadAndVerifyTrailerAsync(source, srcHeader.EnvelopeId, srcSignatureTranscript, verifiers, cancellationToken).ConfigureAwait(false))
                        {
                            throw EnvelopeConstants.CreateAuthException();
                        }
                    }
                }

                if (spooledPlaintext is not null)
                {
                    if (len > 0)
                    {
                        await spooledPlaintext.WriteAsync(ptStageBuf.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                    }

                    if (srcFinal)
                    {
                        await spooledPlaintext.DrainAsync(async slice =>
                        {
                            int sOff = 0;
                            while (sOff < slice.Length)
                            {
                                if (encStageFilled == encOpts.ChunkSize)
                                {
                                    EncryptAsyncChunkSync(
                                        dstCipher,
                                        encStage.Span,
                                        dstCtBuf.Span,
                                        encStageFilled,
                                        dstChunkIdx,
                                        isFinal: false,
                                        dstCipher.NonceSizeInBytes,
                                        dstEnvelopeId,
                                        dstHeaderAadDigest,
                                        chunkHdr,
                                        tag,
                                        dstChunkHasher);

                                    if (!dstHeaderWritten)
                                    {
                                        await destination.WriteAsync(dstHeaderBuf, cancellationToken).ConfigureAwait(false);
                                        dstHeaderWritten = true;
                                    }

                                    await destination.WriteAsync(chunkHdr, cancellationToken).ConfigureAwait(false);
                                    await destination.WriteAsync(dstCtBuf.Memory.Slice(0, encStageFilled), cancellationToken).ConfigureAwait(false);
                                    await destination.WriteAsync(tag, cancellationToken).ConfigureAwait(false);

                                    encStageFilled = 0;
                                    dstChunkIdx = checked(dstChunkIdx + 1);
                                }

                                int room = encOpts.ChunkSize - encStageFilled;
                                int copy = Math.Min(room, slice.Length - sOff);
                                slice.Span.Slice(sOff, copy).CopyTo(encStage.Span.Slice(encStageFilled, copy));
                                encStageFilled += copy;
                                sOff += copy;
                            }
                        }, cancellationToken).ConfigureAwait(false);

                        EncryptAsyncChunkSync(
                            dstCipher,
                            encStage.Span,
                            dstCtBuf.Span,
                            encStageFilled,
                            dstChunkIdx,
                            isFinal: true,
                            dstCipher.NonceSizeInBytes,
                            dstEnvelopeId,
                            dstHeaderAadDigest,
                            chunkHdr,
                            tag,
                            dstChunkHasher);

                        if (!dstHeaderWritten)
                        {
                            await destination.WriteAsync(dstHeaderBuf, cancellationToken).ConfigureAwait(false);
                            dstHeaderWritten = true;
                        }

                        await destination.WriteAsync(chunkHdr, cancellationToken).ConfigureAwait(false);
                        if (encStageFilled > 0)
                            await destination.WriteAsync(dstCtBuf.Memory.Slice(0, encStageFilled), cancellationToken).ConfigureAwait(false);
                        await destination.WriteAsync(tag, cancellationToken).ConfigureAwait(false);

                        if (encOpts.SigningCredentials is not null && dstChunkHasher is not null)
                        {
                            EnvelopeTrailerCodec.FinalizeSignatureTranscript(
                                dstChunkHasher,
                                dstHeaderBuf.AsSpan(dstHeaderLen - EnvelopeConstants.HeaderMacSize, EnvelopeConstants.HeaderMacSize),
                                dstSignatureTranscript);
                            byte[] trailerBuf = new byte[EnvelopeTrailerCodec.GetTrailerByteLength(encOpts.SigningCredentials)];
                            int writtenTrailer = EnvelopeTrailerCodec.BuildTrailer(encOpts.SigningCredentials, dstEnvelopeId, dstSignatureTranscript, trailerBuf);
                            await destination.WriteAsync(trailerBuf.AsMemory(0, writtenTrailer), cancellationToken).ConfigureAwait(false);
                        }

                        break;
                    }
                }
                else
                {
                    // Feed verified plaintext slice into destination chunker
                    int ptOff = 0;
                    while (ptOff < len)
                    {
                        int room = encOpts.ChunkSize - encStageFilled;
                        int copy = Math.Min(room, len - ptOff);
                        ptStageBuf.Span.Slice(ptOff, copy).CopyTo(encStage.Span.Slice(encStageFilled, copy));
                        encStageFilled += copy;
                        ptOff += copy;

                        if (encStageFilled == encOpts.ChunkSize && (!srcFinal || ptOff < len))
                        {
                            EncryptAsyncChunkSync(
                                dstCipher,
                                encStage.Span,
                                dstCtBuf.Span,
                                encStageFilled,
                                dstChunkIdx,
                                isFinal: false,
                                dstCipher.NonceSizeInBytes,
                                dstEnvelopeId,
                                dstHeaderAadDigest,
                                chunkHdr,
                                tag,
                                dstChunkHasher);

                            if (!dstHeaderWritten)
                            {
                                await destination.WriteAsync(dstHeaderBuf, cancellationToken).ConfigureAwait(false);
                                dstHeaderWritten = true;
                            }

                            await destination.WriteAsync(chunkHdr, cancellationToken).ConfigureAwait(false);
                            await destination.WriteAsync(dstCtBuf.Memory.Slice(0, encStageFilled), cancellationToken).ConfigureAwait(false);
                            await destination.WriteAsync(tag, cancellationToken).ConfigureAwait(false);

                            encStageFilled = 0;
                            dstChunkIdx = checked(dstChunkIdx + 1);
                        }
                    }

                    if (srcFinal)
                    {
                        EncryptAsyncChunkSync(
                            dstCipher,
                            encStage.Span,
                            dstCtBuf.Span,
                            encStageFilled,
                            dstChunkIdx,
                            isFinal: true,
                            dstCipher.NonceSizeInBytes,
                            dstEnvelopeId,
                            dstHeaderAadDigest,
                            chunkHdr,
                            tag,
                            dstChunkHasher);

                        if (!dstHeaderWritten)
                        {
                            await destination.WriteAsync(dstHeaderBuf, cancellationToken).ConfigureAwait(false);
                            dstHeaderWritten = true;
                        }

                        await destination.WriteAsync(chunkHdr, cancellationToken).ConfigureAwait(false);
                        if (encStageFilled > 0)
                            await destination.WriteAsync(dstCtBuf.Memory.Slice(0, encStageFilled), cancellationToken).ConfigureAwait(false);
                        await destination.WriteAsync(tag, cancellationToken).ConfigureAwait(false);

                        if (encOpts.SigningCredentials is not null && dstChunkHasher is not null)
                        {
                            EnvelopeTrailerCodec.FinalizeSignatureTranscript(
                                dstChunkHasher,
                                dstHeaderBuf.AsSpan(dstHeaderLen - EnvelopeConstants.HeaderMacSize, EnvelopeConstants.HeaderMacSize),
                                dstSignatureTranscript);
                            byte[] trailerBuf = new byte[EnvelopeTrailerCodec.GetTrailerByteLength(encOpts.SigningCredentials)];
                            int writtenTrailer = EnvelopeTrailerCodec.BuildTrailer(encOpts.SigningCredentials, dstEnvelopeId, dstSignatureTranscript, trailerBuf);
                            await destination.WriteAsync(trailerBuf.AsMemory(0, writtenTrailer), cancellationToken).ConfigureAwait(false);
                        }

                        break;
                    }
                }

                srcChunkIdx = checked(srcChunkIdx + 1);
            }
        }
        finally
        {
            spooledPlaintext?.Dispose();
            srcChunkHasher?.Dispose();
            dstChunkHasher?.Dispose();
            CryptographicOperations.ZeroMemory(callerAadDigest);
            CryptographicOperations.ZeroMemory(srcHeaderAadDigest);
            CryptographicOperations.ZeroMemory(dstHeaderAadDigest);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(srcNonceBuf);
            CryptographicOperations.ZeroMemory(srcSignatureTranscript);
            CryptographicOperations.ZeroMemory(dstSignatureTranscript);
        }
    }

    private sealed class EnvelopeRekeyPipeStream : Stream
    {
        private readonly Stream _destination;
        private readonly EnvelopeEncryptionOptions _opts;
        private readonly SecureMemory _dekMem;
        private readonly SecureMemory _payloadKeyMem;
        private readonly byte[] _envelopeId = new byte[EnvelopeConstants.EnvelopeIdSize];
        private readonly byte[] _headerAadDigest = new byte[32];
        private readonly byte[] _callerAadDigest = new byte[32];
        private readonly byte[] _dstHeaderMac = new byte[EnvelopeConstants.HeaderMacSize];
        private readonly CommittingAeadCipher _cipher;
        private readonly SecureMemory _stagePlaintext;
        private readonly Blake3Hasher? _chunkHasher;
        private byte[]? _pendingHeader;
        private int _stageFilled;
        private ulong _chunkIndex;
        private bool _completed;
        private bool _disposed;

        public EnvelopeRekeyPipeStream(
            Stream destination,
            EnvelopeRecipientSet newRecipients,
            ReadOnlySpan<byte> associatedData,
            EnvelopeEncryptionOptions opts)
        {
            _destination = destination;
            _opts = opts;
            _dekMem = new SecureMemory(EnvelopeConstants.DekSize);
            _payloadKeyMem = new SecureMemory(EnvelopeConstants.DekSize);
            _stagePlaintext = new SecureMemory(opts.ChunkSize);

            RandomNumberGenerator.Fill(_dekMem.Span);
            RandomNumberGenerator.Fill(_envelopeId);
            EnvelopeKeySchedule.ComputeCallerAadDigest(associatedData, _callerAadDigest);

            int headerLen = EnvelopeHeaderCodec.ComputeHeaderByteLength(newRecipients);
            byte[] headerBuf = new byte[headerLen];
            EnvelopeHeaderCodec.BuildHeader(newRecipients, opts, _dekMem.ReadOnlySpan, _envelopeId, _callerAadDigest, headerBuf);

            headerBuf.AsSpan(headerLen - EnvelopeConstants.HeaderMacSize, EnvelopeConstants.HeaderMacSize).CopyTo(_dstHeaderMac);
            if (opts.SigningCredentials is not null)
            {
                _chunkHasher = EnvelopeTrailerCodec.CreateChunkTranscriptHasherForWriter(headerBuf);
            }

            Span<byte> immutable34 = stackalloc byte[EnvelopeConstants.ImmutableHeaderParamsSize];
            EnvelopeKeySchedule.ExtractImmutableHeaderParams(headerBuf.AsSpan(0, EnvelopeConstants.FixedHeaderSize), immutable34);
            EnvelopeKeySchedule.ComputeHeaderAadDigest(immutable34, _callerAadDigest, _headerAadDigest);
            EnvelopeKeySchedule.DerivePayloadKey(_dekMem.ReadOnlySpan, _envelopeId, _payloadKeyMem.Span);

            _cipher = new CommittingAeadCipher(_payloadKeyMem.ReadOnlySpan, opts.AeadAlgorithm);
            _pendingHeader = headerBuf;
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => !_disposed && !_completed;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_completed)
                throw new InvalidOperationException();

            int off = 0;
            while (off < buffer.Length)
            {
                if (_stageFilled == _opts.ChunkSize)
                {
                    EmitChunk(isFinal: false);
                }

                int room = _opts.ChunkSize - _stageFilled;
                int copy = Math.Min(room, buffer.Length - off);
                buffer.Slice(off, copy).CopyTo(_stagePlaintext.Span.Slice(_stageFilled, copy));
                _stageFilled += copy;
                off += copy;
            }
        }

        public void CompleteFinalChunk()
        {
            if (!_completed)
            {
                _completed = true;
                EmitChunk(isFinal: true);

                if (_opts.SigningCredentials is not null && _chunkHasher is not null)
                {
                    Span<byte> signatureTranscript = stackalloc byte[32];
                    try
                    {
                        EnvelopeTrailerCodec.FinalizeSignatureTranscript(_chunkHasher, _dstHeaderMac, signatureTranscript);
                        byte[] trailerBuf = new byte[EnvelopeTrailerCodec.GetTrailerByteLength(_opts.SigningCredentials)];
                        int writtenTrailer = EnvelopeTrailerCodec.BuildTrailer(_opts.SigningCredentials, _envelopeId, signatureTranscript, trailerBuf);
                        _destination.Write(trailerBuf.AsSpan(0, writtenTrailer));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(signatureTranscript);
                    }
                }
            }
        }

        private void EmitChunk(bool isFinal)
        {
            Span<byte> chunkHdr = stackalloc byte[5];
            Span<byte> tag = stackalloc byte[EnvelopeConstants.AeadTagSize];
            Span<byte> chunkAad = stackalloc byte[45];
            Span<byte> nonce = stackalloc byte[_cipher.NonceSizeInBytes];
            SlabLease ctLease = UnmanagedSlabPool.Shared.Rent(_opts.ChunkSize);

            try
            {
                byte flags = isFinal ? (byte)0x01 : (byte)0x00;
                chunkHdr[0] = flags;
                BinaryPrimitives.WriteUInt32LittleEndian(chunkHdr.Slice(1, 4), (uint)_stageFilled);

                EnvelopeKeySchedule.BuildChunkNonce(_cipher.Algorithm, _envelopeId, _chunkIndex, isFinal, nonce);
                EnvelopeKeySchedule.BuildChunkAad(_headerAadDigest, _chunkIndex, flags, (uint)_stageFilled, chunkAad);

                ReadOnlySpan<byte> pt = _stageFilled == 0 ? ReadOnlySpan<byte>.Empty : _stagePlaintext.ReadOnlySpan.Slice(0, _stageFilled);
                Span<byte> ct = _stageFilled == 0 ? Span<byte>.Empty : ctLease.Span.Slice(0, _stageFilled);

                _cipher.Encrypt(pt, chunkAad, nonce, ct, tag);

                if (_chunkHasher is not null)
                {
                    EnvelopeTrailerCodec.AppendChunkToTranscript(_chunkHasher, _chunkIndex, flags, (uint)_stageFilled, nonce, ct, tag);
                }

                if (_pendingHeader is not null)
                {
                    _destination.Write(_pendingHeader);
                    _pendingHeader = null;
                }

                _destination.Write(chunkHdr);
                if (_stageFilled > 0)
                    _destination.Write(ct);
                _destination.Write(tag);

                _stageFilled = 0;
                _chunkIndex = checked(_chunkIndex + 1);
            }
            finally
            {
                ctLease.Dispose();
                CryptographicOperations.ZeroMemory(nonce);
                CryptographicOperations.ZeroMemory(chunkAad);
                CryptographicOperations.ZeroMemory(tag);
            }
        }

        public override void Flush() => _destination.Flush();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                _disposed = true;
                _chunkHasher?.Dispose();
                _cipher.Dispose();
                _stagePlaintext.Dispose();
                _payloadKeyMem.Dispose();
                _dekMem.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    #endregion

    private static void ValidateRotateSignaturePolicy(
        EnvelopeFlags srcFlags,
        EnvelopeEncryptionOptions encOpts,
        EnvelopeDecryptionOptions decOpts)
    {
        if (srcFlags.HasFlag(EnvelopeFlags.HasSignatureTrailer) &&
            encOpts.SigningCredentials is null &&
            !encOpts.AllowDropSignatureOnRotate)
        {
            throw new InvalidOperationException("Rotating a signed GlacierEnvelope without EncryptionOptions.SigningCredentials would silently drop the sender signature. Supply SigningCredentials or set AllowDropSignatureOnRotate = true.");
        }

        if (encOpts.SigningCredentials is not null &&
            decOpts.ExpectedSigners is null &&
            !encOpts.AllowResignUnauthenticatedSource)
        {
            throw new InvalidOperationException("Rotating with EncryptionOptions.SigningCredentials without DecryptionOptions.ExpectedSigners would sign unauthenticated source content. Supply ExpectedSigners or set AllowResignUnauthenticatedSource = true.");
        }
    }

    private static void ValidateStreamPair(Stream source, Stream destination)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);
        if (!source.CanRead)
            throw new ArgumentException("Source stream must be readable.", nameof(source));
        if (!destination.CanWrite)
            throw new ArgumentException("Destination stream must be writable.", nameof(destination));
        if (ReferenceEquals(source, destination))
            throw new ArgumentException("Source and destination streams must be distinct.", nameof(destination));
    }
}
