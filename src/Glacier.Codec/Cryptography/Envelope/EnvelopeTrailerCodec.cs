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
/// Internal encoder, transcript builder, and verifier for GlacierEnvelope v1 <c>"GSIG"</c> PQC signature trailers.
/// </summary>
internal static class EnvelopeTrailerCodec
{
    private static ReadOnlySpan<byte> SignerKeyIdPrefix => "Glacier.Envelope.v1.SignerKeyId"u8;              // 31 B
    private static ReadOnlySpan<byte> ChunkTranscriptPrefix => "Glacier.Envelope.v1.ChunkTranscript"u8;      // 35 B
    private static ReadOnlySpan<byte> ChunkTranscriptPrefixV2 => "Glacier.Envelope.v2.ChunkTranscript"u8;    // 35 B
    private static ReadOnlySpan<byte> HeaderDigestPrefixV2 => "Glacier.Envelope.v2.HeaderDigest"u8;          // 32 B
    private static ReadOnlySpan<byte> SignatureTranscriptPrefix => "Glacier.Envelope.v1.SignatureTranscript"u8; // 39 B
    internal static ReadOnlySpan<byte> SignatureContext => "Glacier.Envelope.v1.Sig"u8;                      // 23 B

    public static int GetTrailerByteLength(EnvelopeSigningCredentials credentials)
        => EnvelopeConstants.SignatureTrailerFixedSize + credentials.Engine.SignatureSizeInBytes;

    public static void ValidateSignaturePolicyOnHeader(EnvelopeFlags flags, EnvelopeDecryptionOptions options)
    {
        const EnvelopeFlags knownMask = EnvelopeFlags.HasSignatureTrailer | EnvelopeFlags.SignatureCoversHeader;
        if ((flags & ~knownMask) != 0)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        bool hasSig = flags.HasFlag(EnvelopeFlags.HasSignatureTrailer);
        if (flags.HasFlag(EnvelopeFlags.SignatureCoversHeader) && !hasSig)
        {
            throw EnvelopeConstants.CreateAuthException();
        }
        if (!hasSig)
        {
            if (options.ExpectedSigners is not null || options.RequireSignature)
            {
                throw EnvelopeConstants.CreateAuthException();
            }
        }
        else
        {
            if (options.ExpectedSigners is null && !options.AllowUnverifiedSignatureTrailer)
            {
                throw EnvelopeConstants.CreateAuthException();
            }
        }
    }

    public static void ComputeSignerKeyId(
        ReadOnlySpan<byte> envelopeId16,
        SignatureAlgorithm algorithm,
        ReadOnlySpan<byte> publicKey,
        Span<byte> signerKeyId32)
    {
        Span<byte> algByte = stackalloc byte[1];
        algByte[0] = (byte)algorithm;

        using var hasher = new Blake3Hasher();
        hasher.Append(SignerKeyIdPrefix);
        hasher.Append(envelopeId16);
        hasher.Append(algByte);
        hasher.Append(publicKey);
        hasher.Finalize(signerKeyId32);
    }

    internal static void ComputeHeaderDigest(EnvelopeHeaderCodec.ParsedHeader header, Span<byte> headerDigest32)
    {
        using var hasher = new Blake3Hasher();
        hasher.Append(HeaderDigestPrefixV2);
        hasher.Append(header.FixedHeader);
        foreach (EnvelopeHeaderCodec.ParsedSlot slot in header.Slots)
        {
            hasher.Append(slot.RawSlotBytes);
        }
        hasher.Finalize(headerDigest32);
    }

    internal static void ComputeHeaderDigest(ReadOnlySpan<byte> headerBytesWithoutMac, Span<byte> headerDigest32)
    {
        using var hasher = new Blake3Hasher();
        hasher.Append(HeaderDigestPrefixV2);
        hasher.Append(headerBytesWithoutMac);
        hasher.Finalize(headerDigest32);
    }

    public static Blake3Hasher CreateChunkTranscriptHasher(ReadOnlySpan<byte> headerMac32)
        => CreateChunkTranscriptHasher(headerMac32, ReadOnlySpan<byte>.Empty);

    public static Blake3Hasher CreateChunkTranscriptHasher(
        ReadOnlySpan<byte> headerMac32,
        ReadOnlySpan<byte> headerDigest32)
    {
        var hasher = new Blake3Hasher();
        if (!headerDigest32.IsEmpty)
        {
            hasher.Append(ChunkTranscriptPrefixV2);
            hasher.Append(headerDigest32);
            hasher.Append(headerMac32);
        }
        else
        {
            hasher.Append(ChunkTranscriptPrefix);
            hasher.Append(headerMac32);
        }
        return hasher;
    }

    public static Blake3Hasher CreateChunkTranscriptHasher(EnvelopeHeaderCodec.ParsedHeader header)
    {
        if (header.Flags.HasFlag(EnvelopeFlags.SignatureCoversHeader))
        {
            Span<byte> headerDigest = stackalloc byte[32];
            try
            {
                ComputeHeaderDigest(header, headerDigest);
                return CreateChunkTranscriptHasher(header.HeaderMac, headerDigest);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(headerDigest);
            }
        }

        return CreateChunkTranscriptHasher(header.HeaderMac);
    }

    public static Blake3Hasher CreateChunkTranscriptHasherForWriter(ReadOnlySpan<byte> serializedHeader)
    {
        if (serializedHeader.Length < EnvelopeConstants.FixedHeaderSize + EnvelopeConstants.HeaderMacSize)
        {
            throw new ArgumentException("Serialized header too small.", nameof(serializedHeader));
        }

        var flags = (EnvelopeFlags)BinaryPrimitives.ReadUInt16LittleEndian(serializedHeader.Slice(6, 2));
        if (!flags.HasFlag(EnvelopeFlags.HasSignatureTrailer) || !flags.HasFlag(EnvelopeFlags.SignatureCoversHeader))
        {
            throw new InvalidOperationException("Signed writer header must have HasSignatureTrailer | SignatureCoversHeader flags set.");
        }

        int bodyLen = serializedHeader.Length - EnvelopeConstants.HeaderMacSize;
        ReadOnlySpan<byte> headerBytesWithoutMac = serializedHeader.Slice(0, bodyLen);
        ReadOnlySpan<byte> headerMac32 = serializedHeader.Slice(bodyLen, EnvelopeConstants.HeaderMacSize);

        Span<byte> headerDigest = stackalloc byte[32];
        try
        {
            ComputeHeaderDigest(headerBytesWithoutMac, headerDigest);
            return CreateChunkTranscriptHasher(headerMac32, headerDigest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(headerDigest);
        }
    }

    public static void AppendChunkToTranscript(
        Blake3Hasher hasher,
        ulong chunkIndex,
        byte chunkFlags,
        uint plaintextLength,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag48)
    {
        Span<byte> chunkMeta = stackalloc byte[13];
        BinaryPrimitives.WriteUInt64LittleEndian(chunkMeta.Slice(0, 8), chunkIndex);
        chunkMeta[8] = chunkFlags;
        BinaryPrimitives.WriteUInt32LittleEndian(chunkMeta.Slice(9, 4), plaintextLength);

        hasher.Append(chunkMeta);
        hasher.Append(nonce);
        if (!ciphertext.IsEmpty)
        {
            hasher.Append(ciphertext);
        }
        hasher.Append(tag48);
    }

    public static void FinalizeSignatureTranscript(
        Blake3Hasher chunkHasher,
        ReadOnlySpan<byte> headerMac32,
        Span<byte> signatureTranscript32)
    {
        Span<byte> chunkDigest = stackalloc byte[32];
        Span<byte> input = stackalloc byte[39 + EnvelopeConstants.HeaderMacSize + 32];
        try
        {
            chunkHasher.Finalize(chunkDigest);
            SignatureTranscriptPrefix.CopyTo(input.Slice(0, 39));
            headerMac32.CopyTo(input.Slice(39, EnvelopeConstants.HeaderMacSize));
            chunkDigest.CopyTo(input.Slice(39 + EnvelopeConstants.HeaderMacSize, 32));
            Blake3Hasher.Hash(input, signatureTranscript32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunkDigest);
            CryptographicOperations.ZeroMemory(input);
        }
    }

    public static int BuildTrailer(
        EnvelopeSigningCredentials credentials,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> signatureTranscript32,
        Span<byte> destination)
    {
        credentials.ThrowIfDisposed();
        int sigLen = credentials.Engine.SignatureSizeInBytes;
        int totalLen = EnvelopeConstants.SignatureTrailerFixedSize + sigLen;
        if (destination.Length < totalLen)
        {
            throw new ArgumentException($"Trailer destination too small ({destination.Length} B < {totalLen} B).", nameof(destination));
        }

        int off = 0;
        EnvelopeConstants.SignatureTrailerMagic.CopyTo(destination.Slice(off, 4));
        off += 4;
        destination[off++] = EnvelopeConstants.SignatureTrailerVersion;
        destination[off++] = (byte)credentials.Algorithm;

        ComputeSignerKeyId(
            envelopeId16,
            credentials.Algorithm,
            credentials.PublicKeySpan,
            destination.Slice(off, EnvelopeConstants.KeyIdSize));
        off += EnvelopeConstants.KeyIdSize;

        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(off, 4), (uint)sigLen);
        off += 4;

        using (SecureMemoryLease skLease = credentials.AcquireSecretKeyLease())
        {
            credentials.Engine.Sign(
                skLease.ReadOnlySpan,
                signatureTranscript32,
                destination.Slice(off, sigLen),
                SignatureContext);
        }

        return totalLen;
    }

    public static bool TryValidateTrailerStructureSpan(
        ReadOnlySpan<byte> trailerSlice,
        out SignatureAlgorithm algorithm,
        out ISignatureAlgorithm? engine,
        out int totalTrailerBytes)
    {
        algorithm = default;
        engine = null;
        totalTrailerBytes = 0;

        if (trailerSlice.Length < EnvelopeConstants.SignatureTrailerFixedSize)
            return false;

        if (!trailerSlice.Slice(0, 4).SequenceEqual(EnvelopeConstants.SignatureTrailerMagic))
            return false;

        if (trailerSlice[4] != EnvelopeConstants.SignatureTrailerVersion)
            return false;

        byte algByte = trailerSlice[5];
        var sigAlg = (SignatureAlgorithm)algByte;
        if (sigAlg == SignatureAlgorithm.CustomHybrid || !SignatureFactory.TryCreate(sigAlg, out engine))
            return false;

        uint sigLenU = BinaryPrimitives.ReadUInt32LittleEndian(trailerSlice.Slice(6 + EnvelopeConstants.KeyIdSize, 4));
        if (sigLenU > (uint)EnvelopeConstants.MaxSignatureBytes || sigLenU != (uint)engine.SignatureSizeInBytes)
            return false;

        int expectedTotal = EnvelopeConstants.SignatureTrailerFixedSize + (int)sigLenU;
        if (trailerSlice.Length != expectedTotal)
            return false;

        algorithm = sigAlg;
        totalTrailerBytes = expectedTotal;
        return true;
    }

    public static bool VerifyParsedTrailerSpan(
        ReadOnlySpan<byte> trailerSlice,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> signatureTranscript32,
        EnvelopeVerifierSet? expectedSigners)
    {
        if (!TryValidateTrailerStructureSpan(trailerSlice, out SignatureAlgorithm alg, out ISignatureAlgorithm? _, out _))
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        if (expectedSigners is null)
        {
            return true;
        }

        ReadOnlySpan<byte> trailerKeyId = trailerSlice.Slice(6, EnvelopeConstants.KeyIdSize);
        ReadOnlySpan<byte> sigBytes = trailerSlice.Slice(EnvelopeConstants.SignatureTrailerFixedSize);
        return VerifyAgainstExpectedSigners(alg, trailerKeyId, sigBytes, envelopeId16, signatureTranscript32, expectedSigners);
    }

    public static bool ReadAndVerifyTrailerSync(
        Stream source,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> signatureTranscript32,
        EnvelopeVerifierSet? expectedSigners)
    {
        Span<byte> fixedPrefix = stackalloc byte[EnvelopeConstants.SignatureTrailerFixedSize];
        EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(source, fixedPrefix);

        ParseTrailerPrefixOrThrow(fixedPrefix, out SignatureAlgorithm alg, out int sigLen);

        byte[] sigBuf = new byte[sigLen];
        EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(source, sigBuf);

        Span<byte> eofProbe = stackalloc byte[1];
        if (source.Read(eofProbe) != 0)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        if (expectedSigners is null)
        {
            return true;
        }

        ReadOnlySpan<byte> trailerKeyId = fixedPrefix.Slice(6, EnvelopeConstants.KeyIdSize);
        return VerifyAgainstExpectedSigners(alg, trailerKeyId, sigBuf, envelopeId16, signatureTranscript32, expectedSigners);
    }

    public static async Task<bool> ReadAndVerifyTrailerAsync(
        Stream source,
        byte[] envelopeId16,
        byte[] signatureTranscript32,
        EnvelopeVerifierSet? expectedSigners,
        CancellationToken cancellationToken)
    {
        byte[] fixedPrefix = new byte[EnvelopeConstants.SignatureTrailerFixedSize];
        await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, fixedPrefix, cancellationToken).ConfigureAwait(false);

        ParseTrailerPrefixOrThrow(fixedPrefix, out SignatureAlgorithm alg, out int sigLen);

        byte[] sigBuf = new byte[sigLen];
        await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, sigBuf, cancellationToken).ConfigureAwait(false);

        byte[] eofProbe = new byte[1];
        int extra = await source.ReadAsync(eofProbe, cancellationToken).ConfigureAwait(false);
        if (extra != 0)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        if (expectedSigners is null)
        {
            return true;
        }

        return VerifyAgainstExpectedSigners(
            alg,
            fixedPrefix.AsSpan(6, EnvelopeConstants.KeyIdSize),
            sigBuf,
            envelopeId16,
            signatureTranscript32,
            expectedSigners);
    }

    public static bool VerifySpanSignature(
        ReadOnlySpan<byte> payload,
        int trailerOffset,
        EnvelopeHeaderCodec.ParsedHeader header,
        EnvelopeVerifierSet? expectedSigners)
    {
        ReadOnlySpan<byte> trailerSlice = payload.Slice(trailerOffset);
        if (!TryValidateTrailerStructureSpan(trailerSlice, out _, out _, out _))
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        Span<byte> nonceBuf = stackalloc byte[24];
        int nonceLen = header.AeadAlgorithm == CommittingAeadAlgorithm.XChaCha20Poly1305 ? 24 : 12;
        Span<byte> nonce = nonceBuf.Slice(0, nonceLen);
        Span<byte> signatureTranscript = stackalloc byte[32];

        using Blake3Hasher chunkHasher = CreateChunkTranscriptHasher(header);
        try
        {
            int pOff = 0;
            ulong chunkIndex = 0;
            bool sawFinal = false;
            while (pOff < trailerOffset)
            {
                if (trailerOffset - pOff < EnvelopeConstants.ChunkFrameOverhead)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                byte flags = payload[pOff];
                if (flags != 0x00 && flags != 0x01)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                bool isFinal = flags == 0x01;
                uint lenU = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(pOff + 1, 4));
                if ((!isFinal && lenU != (uint)header.ChunkSize) || (isFinal && lenU > (uint)header.ChunkSize))
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                pOff += 5;

                int len = (int)lenU;
                if (trailerOffset - pOff < len + EnvelopeConstants.AeadTagSize)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                ReadOnlySpan<byte> ct = len == 0 ? ReadOnlySpan<byte>.Empty : payload.Slice(pOff, len);
                pOff += len;
                ReadOnlySpan<byte> tag = payload.Slice(pOff, EnvelopeConstants.AeadTagSize);
                pOff += EnvelopeConstants.AeadTagSize;

                EnvelopeKeySchedule.BuildChunkNonce(header.AeadAlgorithm, header.EnvelopeId, chunkIndex, isFinal, nonce);
                AppendChunkToTranscript(chunkHasher, chunkIndex, flags, lenU, nonce, ct, tag);

                chunkIndex = checked(chunkIndex + 1);
                if (isFinal)
                {
                    sawFinal = true;
                    break;
                }
            }

            if (!sawFinal || pOff != trailerOffset)
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            FinalizeSignatureTranscript(chunkHasher, header.HeaderMac, signatureTranscript);
            return VerifyParsedTrailerSpan(trailerSlice, header.EnvelopeId, signatureTranscript, expectedSigners);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    public static bool VerifyStreamSignatureAfterHeaderSync(
        Stream source,
        EnvelopeHeaderCodec.ParsedHeader header,
        EnvelopeVerifierSet? expectedSigners)
    {
        Span<byte> chunkHdr = stackalloc byte[5];
        Span<byte> tag = stackalloc byte[EnvelopeConstants.AeadTagSize];
        Span<byte> nonceBuf = stackalloc byte[24];
        int nonceLen = header.AeadAlgorithm == CommittingAeadAlgorithm.XChaCha20Poly1305 ? 24 : 12;
        Span<byte> nonce = nonceBuf.Slice(0, nonceLen);
        Span<byte> signatureTranscript = stackalloc byte[32];

        using Blake3Hasher chunkHasher = CreateChunkTranscriptHasher(header);
        SlabLease ctLease = UnmanagedSlabPool.Shared.Rent(header.ChunkSize);
        try
        {
            Span<byte> ctBuf = ctLease.Span.Slice(0, header.ChunkSize);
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
                if (len > 0)
                    EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(source, ctSlice);
                EnvelopeHeaderCodec.ReadExactlyOrThrowAuth(source, tag);

                EnvelopeKeySchedule.BuildChunkNonce(header.AeadAlgorithm, header.EnvelopeId, chunkIndex, isFinal, nonce);
                AppendChunkToTranscript(chunkHasher, chunkIndex, flags, lenU, nonce, ctSlice, tag);

                if (isFinal)
                    break;

                chunkIndex = checked(chunkIndex + 1);
            }

            FinalizeSignatureTranscript(chunkHasher, header.HeaderMac, signatureTranscript);
            return ReadAndVerifyTrailerSync(source, header.EnvelopeId, signatureTranscript, expectedSigners);
        }
        finally
        {
            ctLease.Dispose();
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    public static async Task<bool> VerifyStreamSignatureAfterHeaderAsync(
        Stream source,
        EnvelopeHeaderCodec.ParsedHeader header,
        EnvelopeVerifierSet? expectedSigners,
        CancellationToken cancellationToken)
    {
        byte[] chunkHdr = new byte[5];
        byte[] tag = new byte[EnvelopeConstants.AeadTagSize];
        byte[] nonceBuf = new byte[header.AeadAlgorithm == CommittingAeadAlgorithm.XChaCha20Poly1305 ? 24 : 12];
        byte[] signatureTranscript = new byte[32];

        using Blake3Hasher chunkHasher = CreateChunkTranscriptHasher(header);
        using var ctBuffer = new SecureBuffer(header.ChunkSize);
        try
        {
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
                    await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, ctBuffer.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                await EnvelopeHeaderCodec.ReadExactlyOrThrowAuthAsync(source, tag, cancellationToken).ConfigureAwait(false);

                UpdateTranscriptForAsyncChunkSync(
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

                if (isFinal)
                    break;

                chunkIndex = checked(chunkIndex + 1);
            }

            FinalizeSignatureTranscript(chunkHasher, header.HeaderMac, signatureTranscript);
            return await ReadAndVerifyTrailerAsync(source, header.EnvelopeId, signatureTranscript, expectedSigners, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonceBuf);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(signatureTranscript);
        }
    }

    public static void UpdateTranscriptForAsyncChunkSync(
        Blake3Hasher chunkHasher,
        CommittingAeadAlgorithm aeadAlgorithm,
        byte[] envelopeId16,
        ulong chunkIndex,
        byte flags,
        bool isFinal,
        uint lenU,
        byte[] nonceBuf,
        Span<byte> ctSpan,
        byte[] tag)
    {
        int nonceLen = aeadAlgorithm == CommittingAeadAlgorithm.XChaCha20Poly1305 ? 24 : 12;
        Span<byte> nonce = nonceBuf.AsSpan(0, nonceLen);
        EnvelopeKeySchedule.BuildChunkNonce(aeadAlgorithm, envelopeId16, chunkIndex, isFinal, nonce);
        ReadOnlySpan<byte> ctSlice = lenU == 0 ? ReadOnlySpan<byte>.Empty : ctSpan.Slice(0, (int)lenU);
        AppendChunkToTranscript(chunkHasher, chunkIndex, flags, lenU, nonce, ctSlice, tag);
    }

    private static void ParseTrailerPrefixOrThrow(
        ReadOnlySpan<byte> fixedPrefix,
        out SignatureAlgorithm alg,
        out int sigLen)
    {
        if (!fixedPrefix.Slice(0, 4).SequenceEqual(EnvelopeConstants.SignatureTrailerMagic) ||
            fixedPrefix[4] != EnvelopeConstants.SignatureTrailerVersion)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        byte algByte = fixedPrefix[5];
        alg = (SignatureAlgorithm)algByte;
        if (alg == SignatureAlgorithm.CustomHybrid || !SignatureFactory.TryCreate(alg, out ISignatureAlgorithm? engine))
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        uint sigLenU = BinaryPrimitives.ReadUInt32LittleEndian(fixedPrefix.Slice(6 + EnvelopeConstants.KeyIdSize, 4));
        if (sigLenU > (uint)EnvelopeConstants.MaxSignatureBytes || sigLenU != (uint)engine.SignatureSizeInBytes)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        sigLen = (int)sigLenU;
    }

    private static bool VerifyAgainstExpectedSigners(
        SignatureAlgorithm trailerAlg,
        ReadOnlySpan<byte> trailerKeyId,
        ReadOnlySpan<byte> sigBytes,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> signatureTranscript32,
        EnvelopeVerifierSet expectedSigners)
    {
        Span<byte> candidateKeyId = stackalloc byte[EnvelopeConstants.KeyIdSize];
        try
        {
            foreach (EnvelopeVerifierSet.TrustedSigner signer in expectedSigners.SnapshotSigners())
            {
                if (signer.Algorithm != trailerAlg)
                    continue;

                ComputeSignerKeyId(envelopeId16, signer.Algorithm, signer.PublicKey, candidateKeyId);
                if (!CryptographicOperations.FixedTimeEquals(candidateKeyId, trailerKeyId))
                    continue;

                if (signer.Engine.Verify(signer.PublicKey, signatureTranscript32, sigBytes, SignatureContext))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidateKeyId);
        }
    }
}
