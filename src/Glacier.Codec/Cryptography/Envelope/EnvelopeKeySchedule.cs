namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.Kdf;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Hashing.Blake3;

/// <summary>
/// Domain-separated BLAKE3 and Argon2id key schedule for GlacierEnvelope v1.
/// All intermediate buffers are stack-allocated and scrubbed with <see cref="CryptographicOperations.ZeroMemory"/>.
/// </summary>
internal static class EnvelopeKeySchedule
{
    private static ReadOnlySpan<byte> CallerAadPrefix => "Glacier.Envelope.v1.CallerAad"u8;      // 29 B
    private static ReadOnlySpan<byte> HeaderAadPrefix => "Glacier.Envelope.v1.HeaderAad"u8;      // 29 B
    private static ReadOnlySpan<byte> PayloadKeyPrefix => "Glacier.Envelope.v1.PayloadKey.."u8;  // 32 B
    private static ReadOnlySpan<byte> HeaderMacKeyPrefix => "Glacier.Envelope.v1.HeaderMacKey"u8; // 32 B
    private static ReadOnlySpan<byte> KemSsPrefix => "Glacier.Envelope.v1.KemSs"u8;              // 25 B
    private static ReadOnlySpan<byte> SlotKeyIdPrefix => "Glacier.Envelope.v1.SlotKeyId"u8;      // 29 B
    private static ReadOnlySpan<byte> KemKekPrefix => "Glacier.Envelope.v1.KemKek"u8;            // 26 B
    private static ReadOnlySpan<byte> KemWrapAadPrefix => "Glacier.Envelope.v1.KemWrapAad"u8;    // 30 B
    private static ReadOnlySpan<byte> Argon2SlotPrefix => "Glacier.Envelope.v1.Argon2idSlot"u8;  // 32 B
    private static ReadOnlySpan<byte> Argon2KekPrefix => "Glacier.Envelope.v1.Argon2Kek"u8;      // 29 B
    private static ReadOnlySpan<byte> Argon2WrapAadPrefix => "Glacier.Envelope.v1.ArgonWrapAad"u8; // 32 B

    public static void ExtractImmutableHeaderParams(ReadOnlySpan<byte> fixedHeader36, Span<byte> immutable34)
    {
        fixedHeader36.Slice(0, 32).CopyTo(immutable34.Slice(0, 32));
        fixedHeader36.Slice(34, 2).CopyTo(immutable34.Slice(32, 2));
    }

    public static void ComputeCallerAadDigest(ReadOnlySpan<byte> callerAad, Span<byte> callerAadDigest32)
    {
        Span<byte> lenBuf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(lenBuf, (ulong)callerAad.Length);

        using var hasher = new Blake3Hasher();
        hasher.Append(CallerAadPrefix);
        hasher.Append(lenBuf);
        if (!callerAad.IsEmpty)
        {
            hasher.Append(callerAad);
        }
        hasher.Finalize(callerAadDigest32);
    }

    public static void ComputeHeaderAadDigest(
        ReadOnlySpan<byte> immutableHeader34,
        ReadOnlySpan<byte> callerAadDigest32,
        Span<byte> headerAadDigest32)
    {
        Span<byte> buf = stackalloc byte[29 + EnvelopeConstants.ImmutableHeaderParamsSize + 32];
        HeaderAadPrefix.CopyTo(buf.Slice(0, 29));
        immutableHeader34.CopyTo(buf.Slice(29, EnvelopeConstants.ImmutableHeaderParamsSize));
        callerAadDigest32.CopyTo(buf.Slice(29 + EnvelopeConstants.ImmutableHeaderParamsSize, 32));
        Blake3Hasher.Hash(buf, headerAadDigest32);
    }

    public static void DerivePayloadKey(
        ReadOnlySpan<byte> dek32,
        ReadOnlySpan<byte> envelopeId16,
        Span<byte> payloadKey32)
    {
        Span<byte> input = stackalloc byte[32 + EnvelopeConstants.EnvelopeIdSize];
        try
        {
            PayloadKeyPrefix.CopyTo(input.Slice(0, 32));
            envelopeId16.CopyTo(input.Slice(32, EnvelopeConstants.EnvelopeIdSize));
            Blake3Hasher.HashKeyed(input, dek32, payloadKey32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    public static void DeriveHeaderMacKey(
        ReadOnlySpan<byte> dek32,
        ReadOnlySpan<byte> envelopeId16,
        Span<byte> headerMacKey32)
    {
        Span<byte> input = stackalloc byte[32 + EnvelopeConstants.EnvelopeIdSize];
        try
        {
            HeaderMacKeyPrefix.CopyTo(input.Slice(0, 32));
            envelopeId16.CopyTo(input.Slice(32, EnvelopeConstants.EnvelopeIdSize));
            Blake3Hasher.HashKeyed(input, dek32, headerMacKey32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    public static void ComputeSlotKeyId(
        ReadOnlySpan<byte> envelopeId16,
        KemAlgorithm algorithm,
        ReadOnlySpan<byte> publicKey,
        Span<byte> keyId32)
    {
        Span<byte> algByte = stackalloc byte[1];
        algByte[0] = (byte)algorithm;

        using var hasher = new Blake3Hasher();
        hasher.Append(SlotKeyIdPrefix);
        hasher.Append(envelopeId16);
        hasher.Append(algByte);
        hasher.Append(publicKey);
        hasher.Finalize(keyId32);
    }

    public static void DeriveKemKek(
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> immutableHeader34,
        ReadOnlySpan<byte> callerAadDigest32,
        int slotIndex,
        KemAlgorithm algorithm,
        ReadOnlySpan<byte> keyId32,
        ReadOnlySpan<byte> kemCiphertext,
        Span<byte> kek32)
    {
        Span<byte> ssInput = stackalloc byte[25 + 4 + sharedSecret.Length];
        Span<byte> ssKey = stackalloc byte[32];
        Span<byte> ctDigest = stackalloc byte[32];
        Span<byte> kekInput = stackalloc byte[26 + EnvelopeConstants.ImmutableHeaderParamsSize + 32 + 4 + 1 + 32 + 32];

        try
        {
            KemSsPrefix.CopyTo(ssInput.Slice(0, 25));
            BinaryPrimitives.WriteInt32LittleEndian(ssInput.Slice(25, 4), sharedSecret.Length);
            sharedSecret.CopyTo(ssInput.Slice(29));
            Blake3Hasher.Hash(ssInput, ssKey);

            Blake3Hasher.Hash(kemCiphertext, ctDigest);

            int offset = 0;
            KemKekPrefix.CopyTo(kekInput.Slice(offset, 26)); offset += 26;
            immutableHeader34.CopyTo(kekInput.Slice(offset, EnvelopeConstants.ImmutableHeaderParamsSize)); offset += EnvelopeConstants.ImmutableHeaderParamsSize;
            callerAadDigest32.CopyTo(kekInput.Slice(offset, 32)); offset += 32;
            BinaryPrimitives.WriteInt32LittleEndian(kekInput.Slice(offset, 4), slotIndex); offset += 4;
            kekInput[offset++] = (byte)algorithm;
            keyId32.CopyTo(kekInput.Slice(offset, 32)); offset += 32;
            ctDigest.CopyTo(kekInput.Slice(offset, 32));

            Blake3Hasher.HashKeyed(kekInput, ssKey, kek32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ssInput);
            CryptographicOperations.ZeroMemory(ssKey);
            CryptographicOperations.ZeroMemory(kekInput);
        }
    }

    public static void BuildKemWrapAad(
        ReadOnlySpan<byte> immutableHeader34,
        ReadOnlySpan<byte> callerAadDigest32,
        int slotIndex,
        KemAlgorithm algorithm,
        ReadOnlySpan<byte> keyId32,
        ReadOnlySpan<byte> kemCiphertext,
        Span<byte> wrapAad167)
    {
        Span<byte> ctDigest = stackalloc byte[32];
        Blake3Hasher.Hash(kemCiphertext, ctDigest);

        int offset = 0;
        KemWrapAadPrefix.CopyTo(wrapAad167.Slice(offset, 30)); offset += 30;
        immutableHeader34.CopyTo(wrapAad167.Slice(offset, EnvelopeConstants.ImmutableHeaderParamsSize)); offset += EnvelopeConstants.ImmutableHeaderParamsSize;
        callerAadDigest32.CopyTo(wrapAad167.Slice(offset, 32)); offset += 32;
        BinaryPrimitives.WriteInt32LittleEndian(wrapAad167.Slice(offset, 4), slotIndex); offset += 4;
        wrapAad167[offset++] = (byte)EnvelopeRecipientType.PqcKem;
        wrapAad167[offset++] = 0; // SlotFlags
        wrapAad167[offset++] = (byte)algorithm;
        keyId32.CopyTo(wrapAad167.Slice(offset, 32)); offset += 32;
        ctDigest.CopyTo(wrapAad167.Slice(offset, 32));
    }

    public static void DeriveArgon2Kek(
        ReadOnlySpan<byte> passwordUtf8,
        ReadOnlySpan<byte> salt32,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> immutableHeader34,
        ReadOnlySpan<byte> callerAadDigest32,
        int slotIndex,
        int iterations,
        int memoryKb,
        int parallelism,
        Span<byte> kek32)
    {
        Span<byte> argonAd = stackalloc byte[32 + EnvelopeConstants.EnvelopeIdSize + 4 + 4 + 4 + 4 + EnvelopeConstants.ImmutableHeaderParamsSize];
        Span<byte> argonKey = stackalloc byte[32];
        Span<byte> kekInput = stackalloc byte[29 + EnvelopeConstants.ImmutableHeaderParamsSize + 32 + 4 + EnvelopeConstants.Argon2idSaltSize];

        try
        {
            int offset = 0;
            Argon2SlotPrefix.CopyTo(argonAd.Slice(offset, 32)); offset += 32;
            envelopeId16.CopyTo(argonAd.Slice(offset, EnvelopeConstants.EnvelopeIdSize)); offset += EnvelopeConstants.EnvelopeIdSize;
            BinaryPrimitives.WriteInt32LittleEndian(argonAd.Slice(offset, 4), slotIndex); offset += 4;
            BinaryPrimitives.WriteInt32LittleEndian(argonAd.Slice(offset, 4), iterations); offset += 4;
            BinaryPrimitives.WriteInt32LittleEndian(argonAd.Slice(offset, 4), memoryKb); offset += 4;
            BinaryPrimitives.WriteInt32LittleEndian(argonAd.Slice(offset, 4), parallelism); offset += 4;
            immutableHeader34.CopyTo(argonAd.Slice(offset, EnvelopeConstants.ImmutableHeaderParamsSize));

            Argon2id.DeriveKey(
                passwordUtf8,
                salt32,
                ReadOnlySpan<byte>.Empty,
                argonAd,
                argonKey,
                iterations,
                memoryKb,
                parallelism);

            int kOffset = 0;
            Argon2KekPrefix.CopyTo(kekInput.Slice(kOffset, 29)); kOffset += 29;
            immutableHeader34.CopyTo(kekInput.Slice(kOffset, EnvelopeConstants.ImmutableHeaderParamsSize)); kOffset += EnvelopeConstants.ImmutableHeaderParamsSize;
            callerAadDigest32.CopyTo(kekInput.Slice(kOffset, 32)); kOffset += 32;
            BinaryPrimitives.WriteInt32LittleEndian(kekInput.Slice(kOffset, 4), slotIndex); kOffset += 4;
            salt32.CopyTo(kekInput.Slice(kOffset, EnvelopeConstants.Argon2idSaltSize));

            Blake3Hasher.HashKeyed(kekInput, argonKey, kek32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(argonAd);
            CryptographicOperations.ZeroMemory(argonKey);
            CryptographicOperations.ZeroMemory(kekInput);
        }
    }

    public static void BuildArgon2WrapAad(
        ReadOnlySpan<byte> immutableHeader34,
        ReadOnlySpan<byte> callerAadDigest32,
        int slotIndex,
        int iterations,
        int memoryKb,
        int parallelism,
        ReadOnlySpan<byte> salt32,
        Span<byte> wrapAad148)
    {
        int offset = 0;
        Argon2WrapAadPrefix.CopyTo(wrapAad148.Slice(offset, 32)); offset += 32;
        immutableHeader34.CopyTo(wrapAad148.Slice(offset, EnvelopeConstants.ImmutableHeaderParamsSize)); offset += EnvelopeConstants.ImmutableHeaderParamsSize;
        callerAadDigest32.CopyTo(wrapAad148.Slice(offset, 32)); offset += 32;
        BinaryPrimitives.WriteInt32LittleEndian(wrapAad148.Slice(offset, 4), slotIndex); offset += 4;
        wrapAad148[offset++] = (byte)EnvelopeRecipientType.Argon2idPassphrase;
        wrapAad148[offset++] = 0; // SlotFlags
        BinaryPrimitives.WriteInt32LittleEndian(wrapAad148.Slice(offset, 4), iterations); offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(wrapAad148.Slice(offset, 4), memoryKb); offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(wrapAad148.Slice(offset, 4), parallelism); offset += 4;
        salt32.CopyTo(wrapAad148.Slice(offset, EnvelopeConstants.Argon2idSaltSize));
    }

    public static void BuildChunkNonce(
        CommittingAeadAlgorithm aeadAlgorithm,
        ReadOnlySpan<byte> envelopeId16,
        ulong chunkIndex,
        bool isFinal,
        Span<byte> nonce)
    {
        byte finalByte = isFinal ? (byte)0x01 : (byte)0x00;
        if (aeadAlgorithm == CommittingAeadAlgorithm.XChaCha20Poly1305)
        {
            envelopeId16.Slice(0, 12).CopyTo(nonce.Slice(0, 12));
            BinaryPrimitives.WriteUInt64LittleEndian(nonce.Slice(12, 8), chunkIndex);
            nonce[20] = finalByte;
            envelopeId16.Slice(12, 3).CopyTo(nonce.Slice(21, 3));
        }
        else
        {
            BinaryPrimitives.WriteUInt64LittleEndian(nonce.Slice(0, 8), chunkIndex);
            nonce[8] = finalByte;
            envelopeId16.Slice(0, 3).CopyTo(nonce.Slice(9, 3));
        }
    }

    public static void BuildChunkAad(
        ReadOnlySpan<byte> headerAadDigest32,
        ulong chunkIndex,
        byte chunkFlags,
        uint plaintextLength,
        Span<byte> chunkAad45)
    {
        headerAadDigest32.CopyTo(chunkAad45.Slice(0, 32));
        BinaryPrimitives.WriteUInt64LittleEndian(chunkAad45.Slice(32, 8), chunkIndex);
        chunkAad45[40] = chunkFlags;
        BinaryPrimitives.WriteUInt32LittleEndian(chunkAad45.Slice(41, 4), plaintextLength);
    }
}
