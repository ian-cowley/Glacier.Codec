namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Hashing.Blake3;
using Glacier.Codec.Memory;

/// <summary>
/// Serializes, parses, validates, and authenticates GlacierEnvelope v1 headers and recipient slots.
/// </summary>
internal static class EnvelopeHeaderCodec
{
    internal sealed class ParsedSlot
    {
        public EnvelopeRecipientType Type;
        public int SlotIndex;
        public byte[] RawSlotBytes = Array.Empty<byte>();

        // PqcKem
        public KemAlgorithm KemAlgorithm;
        public IKeyEncapsulationMechanism? KemEngine;
        public byte[]? KeyId;
        public int KemCtOffsetInRaw;
        public int KemCtLength;
        public int WrapNonceOffsetInRaw;
        public int WrappedDekOffsetInRaw;
        public int WrapTagOffsetInRaw;

        // Argon2idPassphrase
        public int Iterations;
        public int MemoryKb;
        public int Parallelism;
        public int SaltOffsetInRaw;
    }

    internal sealed class ParsedHeader
    {
        public byte[] FixedHeader = new byte[EnvelopeConstants.FixedHeaderSize];
        public byte[] ImmutableHeaderParams = new byte[EnvelopeConstants.ImmutableHeaderParamsSize];
        public EnvelopeFlags Flags;
        public CommittingAeadAlgorithm AeadAlgorithm;
        public int ChunkSize;
        public byte[] EnvelopeId = new byte[EnvelopeConstants.EnvelopeIdSize];
        public List<ParsedSlot> Slots = new();
        public byte[] HeaderMac = new byte[EnvelopeConstants.HeaderMacSize];
        public int TotalHeaderBytes;

        public EnvelopeHeaderInfo ToHeaderInfo()
        {
            var infos = new EnvelopeRecipientInfo[Slots.Count];
            for (int i = 0; i < Slots.Count; i++)
            {
                ParsedSlot s = Slots[i];
                if (s.Type == EnvelopeRecipientType.PqcKem)
                {
                    infos[i] = new EnvelopeRecipientInfo(
                        s.SlotIndex,
                        s.Type,
                        s.KemAlgorithm,
                        s.KeyId!.ToArray(),
                        argon2idParameters: null);
                }
                else
                {
                    infos[i] = new EnvelopeRecipientInfo(
                        s.SlotIndex,
                        s.Type,
                        kemAlgorithm: null,
                        keyId: null,
                        new EnvelopeArgon2idParameters(s.Iterations, s.MemoryKb, s.Parallelism));
                }
            }

            return new EnvelopeHeaderInfo(
                EnvelopeConstants.CurrentVersion,
                Flags,
                AeadAlgorithm,
                ChunkSize,
                EnvelopeId.ToArray(),
                TotalHeaderBytes,
                infos);
        }
    }

    public static int ComputeHeaderByteLength(EnvelopeRecipientSet recipients)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        (EnvelopeRecipientSet.KemTarget[] kems, EnvelopeRecipientSet.PassphraseTarget[] passphrases) = recipients.Snapshot();
        return ComputeHeaderByteLength(kems, passphrases);
    }

    private static int ComputeHeaderByteLength(
        EnvelopeRecipientSet.KemTarget[] kems,
        EnvelopeRecipientSet.PassphraseTarget[] passphrases)
    {
        int count = kems.Length + passphrases.Length;
        if (count == 0)
            throw new ArgumentException("At least one recipient is required.");
        if (count > EnvelopeConstants.MaxRecipientCount)
            throw new ArgumentException($"Recipient count exceeds maximum of {EnvelopeConstants.MaxRecipientCount}.");
        if (passphrases.Length > EnvelopeConstants.MaxArgon2idSlots)
            throw new ArgumentException($"Argon2id recipient count exceeds maximum of {EnvelopeConstants.MaxArgon2idSlots}.");

        long total = EnvelopeConstants.FixedHeaderSize + EnvelopeConstants.HeaderMacSize;
        foreach (EnvelopeRecipientSet.KemTarget kem in kems)
        {
            total = checked(total + EnvelopeConstants.SlotPrefixSize + EnvelopeConstants.KemSlotFixedBodySize + kem.Kem.CiphertextSizeInBytes);
        }

        foreach (EnvelopeRecipientSet.PassphraseTarget _ in passphrases)
        {
            total = checked(total + EnvelopeConstants.SlotPrefixSize + EnvelopeConstants.Argon2idSlotBodySize);
        }

        if (total > EnvelopeConstants.MaxHeaderBytes)
        {
            throw new ArgumentException($"Serialized header size ({total} B) exceeds MaxHeaderBytes ({EnvelopeConstants.MaxHeaderBytes} B).");
        }

        return (int)total;
    }

    public static int BuildHeader(
        EnvelopeRecipientSet recipients,
        EnvelopeEncryptionOptions options,
        ReadOnlySpan<byte> dek32,
        ReadOnlySpan<byte> envelopeId16,
        ReadOnlySpan<byte> callerAadDigest32,
        Span<byte> headerDestination)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        options.Validate();
        (EnvelopeRecipientSet.KemTarget[] kemTargets, EnvelopeRecipientSet.PassphraseTarget[] passTargets) = recipients.Snapshot();
        int totalHeaderBytes = ComputeHeaderByteLength(kemTargets, passTargets);
        if (headerDestination.Length < totalHeaderBytes)
        {
            throw new ArgumentException($"Header destination too small ({headerDestination.Length} B < {totalHeaderBytes} B).", nameof(headerDestination));
        }

        foreach (EnvelopeRecipientSet.PassphraseTarget pass in passTargets)
        {
            pass.Parameters.ValidateForEncryption(options.AllowUnsafeWeakArgon2idForTesting);
        }

        // Reject duplicate KEM public keys before writing
        Span<byte> immutable34 = stackalloc byte[EnvelopeConstants.ImmutableHeaderParamsSize];
        Span<byte> headerMacKey = stackalloc byte[EnvelopeConstants.DekSize];

        Span<byte> fixedHeader = headerDestination.Slice(0, EnvelopeConstants.FixedHeaderSize);
        fixedHeader.Clear();
        EnvelopeConstants.Magic.CopyTo(fixedHeader.Slice(0, 4));
        BinaryPrimitives.WriteUInt16LittleEndian(fixedHeader.Slice(4, 2), EnvelopeConstants.CurrentVersion);
        EnvelopeFlags flags = options.SigningCredentials is not null
            ? EnvelopeFlags.HasSignatureTrailer | EnvelopeFlags.SignatureCoversHeader
            : EnvelopeFlags.None;
        BinaryPrimitives.WriteUInt16LittleEndian(fixedHeader.Slice(6, 2), (ushort)flags);
        fixedHeader[8] = (byte)options.AeadAlgorithm;
        // 9..11 Reserved1 = 0
        BinaryPrimitives.WriteUInt32LittleEndian(fixedHeader.Slice(12, 4), (uint)options.ChunkSize);
        envelopeId16.CopyTo(fixedHeader.Slice(16, EnvelopeConstants.EnvelopeIdSize));
        BinaryPrimitives.WriteUInt16LittleEndian(fixedHeader.Slice(32, 2), (ushort)(kemTargets.Length + passTargets.Length));
        // 34..35 Reserved2 = 0

        EnvelopeKeySchedule.ExtractImmutableHeaderParams(fixedHeader, immutable34);

        var seenKeyIds = new List<byte[]>(kemTargets.Length);
        int offset = EnvelopeConstants.FixedHeaderSize;
        int slotIndex = 0;

        Span<byte> kek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> kemWrapAad = stackalloc byte[167];
        Span<byte> argonWrapAad = stackalloc byte[148];
        Span<byte> ssStack = stackalloc byte[64];

        try
        {
            // Write KEM slots
            foreach (EnvelopeRecipientSet.KemTarget target in kemTargets)
            {
                int kemCtLen = target.Kem.CiphertextSizeInBytes;
                int bodyLen = EnvelopeConstants.KemSlotFixedBodySize + kemCtLen;

                Span<byte> slotSpan = headerDestination.Slice(offset, EnvelopeConstants.SlotPrefixSize + bodyLen);
                slotSpan[0] = (byte)EnvelopeRecipientType.PqcKem;
                slotSpan[1] = 0; // SlotFlags
                BinaryPrimitives.WriteUInt32LittleEndian(slotSpan.Slice(2, 4), (uint)bodyLen);

                int sOff = EnvelopeConstants.SlotPrefixSize;
                slotSpan[sOff++] = (byte)target.Algorithm;

                Span<byte> keyId = slotSpan.Slice(sOff, EnvelopeConstants.KeyIdSize);
                EnvelopeKeySchedule.ComputeSlotKeyId(envelopeId16, target.Algorithm, target.PublicKey, keyId);
                sOff += EnvelopeConstants.KeyIdSize;

                foreach (byte[] existing in seenKeyIds)
                {
                    if (CryptographicOperations.FixedTimeEquals(existing, keyId))
                    {
                        throw new ArgumentException("Duplicate KEM recipient public key in recipient set.", nameof(recipients));
                    }
                }
                seenKeyIds.Add(keyId.ToArray());

                BinaryPrimitives.WriteUInt32LittleEndian(slotSpan.Slice(sOff, 4), (uint)kemCtLen);
                sOff += 4;

                Span<byte> kemCt = slotSpan.Slice(sOff, kemCtLen);
                sOff += kemCtLen;

                Span<byte> ssBuf = ssStack.Slice(0, target.Kem.SharedSecretSizeInBytes);
                try
                {
                    target.Kem.Encapsulate(target.PublicKey, kemCt, ssBuf);
                    EnvelopeKeySchedule.DeriveKemKek(
                        ssBuf,
                        immutable34,
                        callerAadDigest32,
                        slotIndex,
                        target.Algorithm,
                        keyId,
                        kemCt,
                        kek);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(ssStack);
                }

                Span<byte> wrapNonceSlice = slotSpan.Slice(sOff, EnvelopeConstants.WrapNonceSize);
                RandomNumberGenerator.Fill(wrapNonceSlice);
                sOff += EnvelopeConstants.WrapNonceSize;

                Span<byte> wrappedDek = slotSpan.Slice(sOff, EnvelopeConstants.DekSize);
                sOff += EnvelopeConstants.DekSize;

                Span<byte> wrapTag = slotSpan.Slice(sOff, EnvelopeConstants.AeadTagSize);

                EnvelopeKeySchedule.BuildKemWrapAad(
                    immutable34,
                    callerAadDigest32,
                    slotIndex,
                    target.Algorithm,
                    keyId,
                    kemCt,
                    kemWrapAad);

                CommittingAead.Encrypt(
                    kek,
                    wrapNonceSlice,
                    dek32,
                    wrappedDek,
                    wrapTag,
                    kemWrapAad,
                    CommittingAeadAlgorithm.Aes256GcmSiv);

                CryptographicOperations.ZeroMemory(kek);
                offset += EnvelopeConstants.SlotPrefixSize + bodyLen;
                slotIndex++;
            }

            // Write Argon2id passphrase slots
            foreach (EnvelopeRecipientSet.PassphraseTarget pass in passTargets)
            {
                int bodyLen = EnvelopeConstants.Argon2idSlotBodySize;
                Span<byte> slotSpan = headerDestination.Slice(offset, EnvelopeConstants.SlotPrefixSize + bodyLen);
                slotSpan[0] = (byte)EnvelopeRecipientType.Argon2idPassphrase;
                slotSpan[1] = 0; // SlotFlags
                BinaryPrimitives.WriteUInt32LittleEndian(slotSpan.Slice(2, 4), (uint)bodyLen);

                int sOff = EnvelopeConstants.SlotPrefixSize;
                BinaryPrimitives.WriteUInt32LittleEndian(slotSpan.Slice(sOff, 4), (uint)pass.Parameters.Iterations); sOff += 4;
                BinaryPrimitives.WriteUInt32LittleEndian(slotSpan.Slice(sOff, 4), (uint)pass.Parameters.MemoryKb); sOff += 4;
                BinaryPrimitives.WriteUInt32LittleEndian(slotSpan.Slice(sOff, 4), (uint)pass.Parameters.Parallelism); sOff += 4;
                slotSpan[sOff++] = EnvelopeConstants.Argon2idSaltSize;

                Span<byte> salt = slotSpan.Slice(sOff, EnvelopeConstants.Argon2idSaltSize);
                RandomNumberGenerator.Fill(salt);
                sOff += EnvelopeConstants.Argon2idSaltSize;

                using (SecureMemoryLease pwLease = pass.Utf8Secret!.AcquireLease())
                {
                    EnvelopeKeySchedule.DeriveArgon2Kek(
                        pwLease.ReadOnlySpan,
                        salt,
                        envelopeId16,
                        immutable34,
                        callerAadDigest32,
                        slotIndex,
                        pass.Parameters.Iterations,
                        pass.Parameters.MemoryKb,
                        pass.Parameters.Parallelism,
                        kek);
                }

                Span<byte> wrapNonceSlice = slotSpan.Slice(sOff, EnvelopeConstants.WrapNonceSize);
                RandomNumberGenerator.Fill(wrapNonceSlice);
                sOff += EnvelopeConstants.WrapNonceSize;

                Span<byte> wrappedDek = slotSpan.Slice(sOff, EnvelopeConstants.DekSize);
                sOff += EnvelopeConstants.DekSize;

                Span<byte> wrapTag = slotSpan.Slice(sOff, EnvelopeConstants.AeadTagSize);

                EnvelopeKeySchedule.BuildArgon2WrapAad(
                    immutable34,
                    callerAadDigest32,
                    slotIndex,
                    pass.Parameters.Iterations,
                    pass.Parameters.MemoryKb,
                    pass.Parameters.Parallelism,
                    salt,
                    argonWrapAad);

                CommittingAead.Encrypt(
                    kek,
                    wrapNonceSlice,
                    dek32,
                    wrappedDek,
                    wrapTag,
                    argonWrapAad,
                    CommittingAeadAlgorithm.Aes256GcmSiv);

                CryptographicOperations.ZeroMemory(kek);
                offset += EnvelopeConstants.SlotPrefixSize + bodyLen;
                slotIndex++;
            }

            // Compute HeaderMac over FixedHeader || AllRecipientSlotsBytes || CallerAadDigest
            EnvelopeKeySchedule.DeriveHeaderMacKey(dek32, envelopeId16, headerMacKey);
            Span<byte> headerMacDest = headerDestination.Slice(offset, EnvelopeConstants.HeaderMacSize);

            using (var macHasher = new Blake3Hasher(headerMacKey))
            {
                macHasher.Append(headerDestination.Slice(0, offset));
                macHasher.Append(callerAadDigest32);
                macHasher.Finalize(headerMacDest);
            }

            return offset + EnvelopeConstants.HeaderMacSize;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(headerMacKey);
            CryptographicOperations.ZeroMemory(kemWrapAad);
            CryptographicOperations.ZeroMemory(argonWrapAad);
        }
    }

    public static ParsedHeader ParseHeader(
        ReadOnlySpan<byte> envelope,
        EnvelopeDecryptionOptions options,
        bool enforceRfc9106Floor)
    {
        options.Validate();

        if (envelope.Length < EnvelopeConstants.FixedHeaderSize + EnvelopeConstants.HeaderMacSize)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        var header = new ParsedHeader();
        envelope.Slice(0, EnvelopeConstants.FixedHeaderSize).CopyTo(header.FixedHeader);
        int recipientCount = ValidateAndInitFixedHeader(header, options);

        int remainingBudget = options.MaxHeaderBytes - EnvelopeConstants.FixedHeaderSize - EnvelopeConstants.HeaderMacSize;
        int offset = EnvelopeConstants.FixedHeaderSize;
        int argon2Count = 0;

        for (int i = 0; i < recipientCount; i++)
        {
            if (remainingBudget < EnvelopeConstants.SlotPrefixSize || envelope.Length - offset < EnvelopeConstants.SlotPrefixSize)
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            ReadOnlySpan<byte> prefix = envelope.Slice(offset, EnvelopeConstants.SlotPrefixSize);
            byte slotTypeByte = prefix[0];
            byte slotFlags = prefix[1];
            uint bodyLenU = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(2, 4));
            offset += EnvelopeConstants.SlotPrefixSize;
            remainingBudget -= EnvelopeConstants.SlotPrefixSize;

            if (slotFlags != 0)
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            if (slotTypeByte == (byte)EnvelopeRecipientType.PqcKem)
            {
                if (bodyLenU < EnvelopeConstants.KemSlotFixedBodySize ||
                    bodyLenU > (uint)(EnvelopeConstants.KemSlotFixedBodySize + EnvelopeConstants.MaxBuiltInKemCiphertextBytes) ||
                    bodyLenU > (uint)remainingBudget ||
                    envelope.Length - offset < (int)bodyLenU)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                byte kemAlgByte = envelope[offset];
                if (!KemFactory.TryCreate((KemAlgorithm)kemAlgByte, out IKeyEncapsulationMechanism? kem))
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                int expectedBodyLen = EnvelopeConstants.KemSlotFixedBodySize + kem.CiphertextSizeInBytes;
                if (bodyLenU != (uint)expectedBodyLen)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                byte[] rawSlot = envelope.Slice(offset - EnvelopeConstants.SlotPrefixSize, EnvelopeConstants.SlotPrefixSize + expectedBodyLen).ToArray();
                ParsedSlot parsed = ParseKemSlotRaw(i, rawSlot, (KemAlgorithm)kemAlgByte, kem, header.Slots);
                header.Slots.Add(parsed);
                offset += expectedBodyLen;
                remainingBudget -= expectedBodyLen;
            }
            else if (slotTypeByte == (byte)EnvelopeRecipientType.Argon2idPassphrase)
            {
                argon2Count++;
                if (argon2Count > options.MaxArgon2idSlots ||
                    bodyLenU != EnvelopeConstants.Argon2idSlotBodySize ||
                    bodyLenU > (uint)remainingBudget ||
                    envelope.Length - offset < EnvelopeConstants.Argon2idSlotBodySize)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                byte[] rawSlot = envelope.Slice(offset - EnvelopeConstants.SlotPrefixSize, EnvelopeConstants.SlotPrefixSize + EnvelopeConstants.Argon2idSlotBodySize).ToArray();
                ParsedSlot parsed = ParseArgon2SlotRaw(i, rawSlot, options, enforceRfc9106Floor);
                header.Slots.Add(parsed);
                offset += EnvelopeConstants.Argon2idSlotBodySize;
                remainingBudget -= EnvelopeConstants.Argon2idSlotBodySize;
            }
            else
            {
                throw EnvelopeConstants.CreateAuthException();
            }
        }

        if (envelope.Length - offset < EnvelopeConstants.HeaderMacSize)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        envelope.Slice(offset, EnvelopeConstants.HeaderMacSize).CopyTo(header.HeaderMac);
        header.TotalHeaderBytes = offset + EnvelopeConstants.HeaderMacSize;
        return header;
    }

    public static ParsedHeader ReadHeader(
        Stream source,
        EnvelopeDecryptionOptions options,
        bool enforceRfc9106Floor)
    {
        options.Validate();

        var header = new ParsedHeader();
        ReadExactlyOrThrowAuth(source, header.FixedHeader);
        int recipientCount = ValidateAndInitFixedHeader(header, options);

        int remainingBudget = options.MaxHeaderBytes - EnvelopeConstants.FixedHeaderSize - EnvelopeConstants.HeaderMacSize;
        int totalBytes = EnvelopeConstants.FixedHeaderSize;
        int argon2Count = 0;

        Span<byte> prefix = stackalloc byte[EnvelopeConstants.SlotPrefixSize];
        Span<byte> kemAlgBuf = stackalloc byte[1];

        for (int i = 0; i < recipientCount; i++)
        {
            if (remainingBudget < EnvelopeConstants.SlotPrefixSize)
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            ReadExactlyOrThrowAuth(source, prefix);
            remainingBudget -= EnvelopeConstants.SlotPrefixSize;
            totalBytes += EnvelopeConstants.SlotPrefixSize;

            byte slotTypeByte = prefix[0];
            byte slotFlags = prefix[1];
            uint bodyLenU = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(2, 4));

            if (slotFlags != 0)
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            if (slotTypeByte == (byte)EnvelopeRecipientType.PqcKem)
            {
                if (bodyLenU < EnvelopeConstants.KemSlotFixedBodySize ||
                    bodyLenU > (uint)(EnvelopeConstants.KemSlotFixedBodySize + EnvelopeConstants.MaxBuiltInKemCiphertextBytes) ||
                    bodyLenU > (uint)remainingBudget)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                ReadExactlyOrThrowAuth(source, kemAlgBuf);
                byte kemAlgByte = kemAlgBuf[0];
                if (!KemFactory.TryCreate((KemAlgorithm)kemAlgByte, out IKeyEncapsulationMechanism? kem))
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                int expectedBodyLen = EnvelopeConstants.KemSlotFixedBodySize + kem.CiphertextSizeInBytes;
                if (bodyLenU != (uint)expectedBodyLen)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                byte[] rawSlot = new byte[EnvelopeConstants.SlotPrefixSize + expectedBodyLen];
                prefix.CopyTo(rawSlot.AsSpan(0, EnvelopeConstants.SlotPrefixSize));
                rawSlot[EnvelopeConstants.SlotPrefixSize] = kemAlgByte;
                ReadExactlyOrThrowAuth(source, rawSlot.AsSpan(EnvelopeConstants.SlotPrefixSize + 1));

                ParsedSlot parsed = ParseKemSlotRaw(i, rawSlot, (KemAlgorithm)kemAlgByte, kem, header.Slots);
                header.Slots.Add(parsed);
                remainingBudget -= expectedBodyLen;
                totalBytes += expectedBodyLen;
            }
            else if (slotTypeByte == (byte)EnvelopeRecipientType.Argon2idPassphrase)
            {
                argon2Count++;
                if (argon2Count > options.MaxArgon2idSlots ||
                    bodyLenU != EnvelopeConstants.Argon2idSlotBodySize ||
                    bodyLenU > (uint)remainingBudget)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                byte[] rawSlot = new byte[EnvelopeConstants.SlotPrefixSize + EnvelopeConstants.Argon2idSlotBodySize];
                prefix.CopyTo(rawSlot.AsSpan(0, EnvelopeConstants.SlotPrefixSize));
                ReadExactlyOrThrowAuth(source, rawSlot.AsSpan(EnvelopeConstants.SlotPrefixSize));

                ParsedSlot parsed = ParseArgon2SlotRaw(i, rawSlot, options, enforceRfc9106Floor);
                header.Slots.Add(parsed);
                remainingBudget -= EnvelopeConstants.Argon2idSlotBodySize;
                totalBytes += EnvelopeConstants.Argon2idSlotBodySize;
            }
            else
            {
                throw EnvelopeConstants.CreateAuthException();
            }
        }

        ReadExactlyOrThrowAuth(source, header.HeaderMac);
        header.TotalHeaderBytes = totalBytes + EnvelopeConstants.HeaderMacSize;
        return header;
    }

    public static async ValueTask<ParsedHeader> ReadHeaderAsync(
        Stream source,
        EnvelopeDecryptionOptions options,
        bool enforceRfc9106Floor,
        CancellationToken cancellationToken)
    {
        options.Validate();

        var header = new ParsedHeader();
        await ReadExactlyOrThrowAuthAsync(source, header.FixedHeader, cancellationToken).ConfigureAwait(false);
        int recipientCount = ValidateAndInitFixedHeader(header, options);

        int remainingBudget = options.MaxHeaderBytes - EnvelopeConstants.FixedHeaderSize - EnvelopeConstants.HeaderMacSize;
        int totalBytes = EnvelopeConstants.FixedHeaderSize;
        int argon2Count = 0;

        byte[] prefix = new byte[EnvelopeConstants.SlotPrefixSize];
        byte[] kemAlgBuf = new byte[1];

        for (int i = 0; i < recipientCount; i++)
        {
            if (remainingBudget < EnvelopeConstants.SlotPrefixSize)
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            await ReadExactlyOrThrowAuthAsync(source, prefix, cancellationToken).ConfigureAwait(false);
            remainingBudget -= EnvelopeConstants.SlotPrefixSize;
            totalBytes += EnvelopeConstants.SlotPrefixSize;

            byte slotTypeByte = prefix[0];
            byte slotFlags = prefix[1];
            uint bodyLenU = BinaryPrimitives.ReadUInt32LittleEndian(prefix.AsSpan(2, 4));

            if (slotFlags != 0)
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            if (slotTypeByte == (byte)EnvelopeRecipientType.PqcKem)
            {
                if (bodyLenU < EnvelopeConstants.KemSlotFixedBodySize ||
                    bodyLenU > (uint)(EnvelopeConstants.KemSlotFixedBodySize + EnvelopeConstants.MaxBuiltInKemCiphertextBytes) ||
                    bodyLenU > (uint)remainingBudget)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                await ReadExactlyOrThrowAuthAsync(source, kemAlgBuf, cancellationToken).ConfigureAwait(false);
                byte kemAlgByte = kemAlgBuf[0];
                if (!KemFactory.TryCreate((KemAlgorithm)kemAlgByte, out IKeyEncapsulationMechanism? kem))
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                int expectedBodyLen = EnvelopeConstants.KemSlotFixedBodySize + kem.CiphertextSizeInBytes;
                if (bodyLenU != (uint)expectedBodyLen)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                byte[] rawSlot = new byte[EnvelopeConstants.SlotPrefixSize + expectedBodyLen];
                prefix.AsSpan().CopyTo(rawSlot.AsSpan(0, EnvelopeConstants.SlotPrefixSize));
                rawSlot[EnvelopeConstants.SlotPrefixSize] = kemAlgByte;
                await ReadExactlyOrThrowAuthAsync(source, rawSlot.AsMemory(EnvelopeConstants.SlotPrefixSize + 1), cancellationToken).ConfigureAwait(false);

                ParsedSlot parsed = ParseKemSlotRaw(i, rawSlot, (KemAlgorithm)kemAlgByte, kem, header.Slots);
                header.Slots.Add(parsed);
                remainingBudget -= expectedBodyLen;
                totalBytes += expectedBodyLen;
            }
            else if (slotTypeByte == (byte)EnvelopeRecipientType.Argon2idPassphrase)
            {
                argon2Count++;
                if (argon2Count > options.MaxArgon2idSlots ||
                    bodyLenU != EnvelopeConstants.Argon2idSlotBodySize ||
                    bodyLenU > (uint)remainingBudget)
                {
                    throw EnvelopeConstants.CreateAuthException();
                }

                byte[] rawSlot = new byte[EnvelopeConstants.SlotPrefixSize + EnvelopeConstants.Argon2idSlotBodySize];
                prefix.AsSpan().CopyTo(rawSlot.AsSpan(0, EnvelopeConstants.SlotPrefixSize));
                await ReadExactlyOrThrowAuthAsync(source, rawSlot.AsMemory(EnvelopeConstants.SlotPrefixSize), cancellationToken).ConfigureAwait(false);

                ParsedSlot parsed = ParseArgon2SlotRaw(i, rawSlot, options, enforceRfc9106Floor);
                header.Slots.Add(parsed);
                remainingBudget -= EnvelopeConstants.Argon2idSlotBodySize;
                totalBytes += EnvelopeConstants.Argon2idSlotBodySize;
            }
            else
            {
                throw EnvelopeConstants.CreateAuthException();
            }
        }

        await ReadExactlyOrThrowAuthAsync(source, header.HeaderMac, cancellationToken).ConfigureAwait(false);
        header.TotalHeaderBytes = totalBytes + EnvelopeConstants.HeaderMacSize;
        return header;
    }

    public static void UnwrapDekAndVerifyHeaderMac(
        ParsedHeader header,
        EnvelopeCredentialSet credentials,
        ReadOnlySpan<byte> callerAadDigest32,
        Span<byte> dekDest32,
        long maxTotalArgon2idWorkKbIterations = long.MaxValue)
    {
        Span<byte> candidateDek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> kek = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> expectedKeyId = stackalloc byte[EnvelopeConstants.KeyIdSize];
        Span<byte> kemWrapAad = stackalloc byte[167];
        Span<byte> argonWrapAad = stackalloc byte[148];
        Span<byte> ssStack = stackalloc byte[64];

        (EnvelopeCredentialSet.KemCredential[] kems, EnvelopeCredentialSet.PassphraseCredential[] passphrases) = credentials.Snapshot();
        bool unwrapped = false;

        try
        {
            // 1. Always try PQC KEM credentials first so KEM recipients never pay Argon2id cost
            if (kems.Length > 0)
            {
                foreach (EnvelopeCredentialSet.KemCredential cred in kems)
                {
                    EnvelopeKeySchedule.ComputeSlotKeyId(header.EnvelopeId, cred.Algorithm, cred.PublicKey, expectedKeyId);

                    foreach (ParsedSlot slot in header.Slots)
                    {
                        if (slot.Type != EnvelopeRecipientType.PqcKem || slot.KemAlgorithm != cred.Algorithm)
                            continue;
                        if (!CryptographicOperations.FixedTimeEquals(slot.KeyId, expectedKeyId))
                            continue;

                        Span<byte> ssBuf = ssStack.Slice(0, cred.Kem.SharedSecretSizeInBytes);
                        try
                        {
                            ReadOnlySpan<byte> kemCt = slot.RawSlotBytes.AsSpan(slot.KemCtOffsetInRaw, slot.KemCtLength);
                            using (SecureMemoryLease skLease = cred.SecretKey.AcquireLease())
                            {
                                cred.Kem.Decapsulate(skLease.ReadOnlySpan, kemCt, ssBuf);
                            }

                            EnvelopeKeySchedule.DeriveKemKek(
                                ssBuf,
                                header.ImmutableHeaderParams,
                                callerAadDigest32,
                                slot.SlotIndex,
                                slot.KemAlgorithm,
                                slot.KeyId,
                                kemCt,
                                kek);

                            EnvelopeKeySchedule.BuildKemWrapAad(
                                header.ImmutableHeaderParams,
                                callerAadDigest32,
                                slot.SlotIndex,
                                slot.KemAlgorithm,
                                slot.KeyId,
                                kemCt,
                                kemWrapAad);

                            ReadOnlySpan<byte> wrapNonce = slot.RawSlotBytes.AsSpan(slot.WrapNonceOffsetInRaw, EnvelopeConstants.WrapNonceSize);
                            ReadOnlySpan<byte> wrappedDek = slot.RawSlotBytes.AsSpan(slot.WrappedDekOffsetInRaw, EnvelopeConstants.DekSize);
                            ReadOnlySpan<byte> wrapTag = slot.RawSlotBytes.AsSpan(slot.WrapTagOffsetInRaw, EnvelopeConstants.AeadTagSize);

                            if (CommittingAead.Decrypt(
                                kek,
                                wrapNonce,
                                wrappedDek,
                                wrapTag,
                                candidateDek,
                                kemWrapAad,
                                CommittingAeadAlgorithm.Aes256GcmSiv))
                            {
                                unwrapped = true;
                                break;
                            }
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(ssStack);
                            CryptographicOperations.ZeroMemory(kek);
                        }
                    }

                    if (unwrapped)
                        break;
                }
            }

            // 2. Try Argon2id passphrase credentials only if KEM credentials did not succeed
            if (!unwrapped && passphrases.Length > 0)
            {
                long cumulativeWork = 0;
                foreach (EnvelopeCredentialSet.PassphraseCredential passCred in passphrases)
                {
                    using SecureMemoryLease pwLease = passCred.Utf8Secret is null ? default : passCred.Utf8Secret.AcquireLease();
                    ReadOnlySpan<byte> pwBytes = passCred.Utf8Secret is null ? ReadOnlySpan<byte>.Empty : pwLease.ReadOnlySpan;

                    foreach (ParsedSlot slot in header.Slots)
                    {
                        if (slot.Type != EnvelopeRecipientType.Argon2idPassphrase)
                            continue;

                        long slotWork = (long)slot.MemoryKb * slot.Iterations;
                        if (slotWork > maxTotalArgon2idWorkKbIterations - cumulativeWork)
                        {
                            throw EnvelopeConstants.CreateAuthException();
                        }
                        cumulativeWork += slotWork;

                        try
                        {
                            ReadOnlySpan<byte> salt = slot.RawSlotBytes.AsSpan(slot.SaltOffsetInRaw, EnvelopeConstants.Argon2idSaltSize);
                            EnvelopeKeySchedule.DeriveArgon2Kek(
                                pwBytes,
                                salt,
                                header.EnvelopeId,
                                header.ImmutableHeaderParams,
                                callerAadDigest32,
                                slot.SlotIndex,
                                slot.Iterations,
                                slot.MemoryKb,
                                slot.Parallelism,
                                kek);

                            EnvelopeKeySchedule.BuildArgon2WrapAad(
                                header.ImmutableHeaderParams,
                                callerAadDigest32,
                                slot.SlotIndex,
                                slot.Iterations,
                                slot.MemoryKb,
                                slot.Parallelism,
                                salt,
                                argonWrapAad);

                            ReadOnlySpan<byte> wrapNonce = slot.RawSlotBytes.AsSpan(slot.WrapNonceOffsetInRaw, EnvelopeConstants.WrapNonceSize);
                            ReadOnlySpan<byte> wrappedDek = slot.RawSlotBytes.AsSpan(slot.WrappedDekOffsetInRaw, EnvelopeConstants.DekSize);
                            ReadOnlySpan<byte> wrapTag = slot.RawSlotBytes.AsSpan(slot.WrapTagOffsetInRaw, EnvelopeConstants.AeadTagSize);

                            if (CommittingAead.Decrypt(
                                kek,
                                wrapNonce,
                                wrappedDek,
                                wrapTag,
                                candidateDek,
                                argonWrapAad,
                                CommittingAeadAlgorithm.Aes256GcmSiv))
                            {
                                unwrapped = true;
                                break;
                            }
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(kek);
                        }
                    }

                    if (unwrapped)
                        break;
                }
            }

            if (!unwrapped)
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            // 3. Verify HeaderMac over FixedHeader || AllRecipientSlotsBytes || CallerAadDigest
            if (!VerifyHeaderMac(header, candidateDek, callerAadDigest32))
            {
                throw EnvelopeConstants.CreateAuthException();
            }

            candidateDek.CopyTo(dekDest32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidateDek);
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(expectedKeyId);
            CryptographicOperations.ZeroMemory(kemWrapAad);
            CryptographicOperations.ZeroMemory(argonWrapAad);
        }
    }

    private static bool VerifyHeaderMac(
        ParsedHeader header,
        ReadOnlySpan<byte> dek32,
        ReadOnlySpan<byte> callerAadDigest32)
    {
        Span<byte> headerMacKey = stackalloc byte[EnvelopeConstants.DekSize];
        Span<byte> computedMac = stackalloc byte[EnvelopeConstants.HeaderMacSize];
        try
        {
            EnvelopeKeySchedule.DeriveHeaderMacKey(dek32, header.EnvelopeId, headerMacKey);
            using var macHasher = new Blake3Hasher(headerMacKey);
            macHasher.Append(header.FixedHeader);
            foreach (ParsedSlot slot in header.Slots)
            {
                macHasher.Append(slot.RawSlotBytes);
            }
            macHasher.Append(callerAadDigest32);
            macHasher.Finalize(computedMac);

            return CryptographicOperations.FixedTimeEquals(computedMac, header.HeaderMac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(headerMacKey);
            CryptographicOperations.ZeroMemory(computedMac);
        }
    }

    private static int ValidateAndInitFixedHeader(ParsedHeader header, EnvelopeDecryptionOptions options)
    {
        ReadOnlySpan<byte> fh = header.FixedHeader;
        if (!fh.Slice(0, 4).SequenceEqual(EnvelopeConstants.Magic))
            throw EnvelopeConstants.CreateAuthException();

        ushort version = BinaryPrimitives.ReadUInt16LittleEndian(fh.Slice(4, 2));
        if (version != EnvelopeConstants.CurrentVersion)
            throw EnvelopeConstants.CreateAuthException();

        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(fh.Slice(6, 2));
        const ushort knownFlagsMask = (ushort)(EnvelopeFlags.HasSignatureTrailer | EnvelopeFlags.SignatureCoversHeader);
        if ((flags & ~knownFlagsMask) != 0)
            throw EnvelopeConstants.CreateAuthException();
        var typedFlags = (EnvelopeFlags)flags;
        if (typedFlags.HasFlag(EnvelopeFlags.SignatureCoversHeader) && !typedFlags.HasFlag(EnvelopeFlags.HasSignatureTrailer))
            throw EnvelopeConstants.CreateAuthException();
        header.Flags = typedFlags;

        byte aeadByte = fh[8];
        if (!Enum.IsDefined((CommittingAeadAlgorithm)aeadByte))
            throw EnvelopeConstants.CreateAuthException();
        header.AeadAlgorithm = (CommittingAeadAlgorithm)aeadByte;

        if (fh[9] != 0 || fh[10] != 0 || fh[11] != 0)
            throw EnvelopeConstants.CreateAuthException();

        uint chunkSizeU = BinaryPrimitives.ReadUInt32LittleEndian(fh.Slice(12, 4));
        if (chunkSizeU < (uint)EnvelopeConstants.MinChunkSize || chunkSizeU > (uint)options.MaxChunkSize)
            throw EnvelopeConstants.CreateAuthException();
        header.ChunkSize = (int)chunkSizeU;

        fh.Slice(16, EnvelopeConstants.EnvelopeIdSize).CopyTo(header.EnvelopeId);

        ushort recipientCount = BinaryPrimitives.ReadUInt16LittleEndian(fh.Slice(32, 2));
        if (recipientCount < 1 || recipientCount > options.MaxRecipientCount)
            throw EnvelopeConstants.CreateAuthException();

        if (fh[34] != 0 || fh[35] != 0)
            throw EnvelopeConstants.CreateAuthException();

        EnvelopeKeySchedule.ExtractImmutableHeaderParams(fh, header.ImmutableHeaderParams);
        return recipientCount;
    }

    private static ParsedSlot ParseKemSlotRaw(
        int slotIndex,
        byte[] rawSlot,
        KemAlgorithm kemAlg,
        IKeyEncapsulationMechanism kem,
        List<ParsedSlot> priorSlots)
    {
        int off = EnvelopeConstants.SlotPrefixSize + 1; // past prefix + KemAlg
        byte[] keyId = rawSlot.AsSpan(off, EnvelopeConstants.KeyIdSize).ToArray();
        off += EnvelopeConstants.KeyIdSize;

        foreach (ParsedSlot existing in priorSlots)
        {
            if (existing.Type == EnvelopeRecipientType.PqcKem &&
                CryptographicOperations.FixedTimeEquals(existing.KeyId, keyId))
            {
                throw EnvelopeConstants.CreateAuthException();
            }
        }

        uint kemCtLenU = BinaryPrimitives.ReadUInt32LittleEndian(rawSlot.AsSpan(off, 4));
        if (kemCtLenU != (uint)kem.CiphertextSizeInBytes)
        {
            throw EnvelopeConstants.CreateAuthException();
        }
        off += 4;

        int kemCtOffset = off;
        off += kem.CiphertextSizeInBytes;

        int wrapNonceOffset = off;
        off += EnvelopeConstants.WrapNonceSize;

        int wrappedDekOffset = off;
        off += EnvelopeConstants.DekSize;

        int wrapTagOffset = off;
        off += EnvelopeConstants.AeadTagSize;

        if (off != rawSlot.Length)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        return new ParsedSlot
        {
            Type = EnvelopeRecipientType.PqcKem,
            SlotIndex = slotIndex,
            RawSlotBytes = rawSlot,
            KemAlgorithm = kemAlg,
            KemEngine = kem,
            KeyId = keyId,
            KemCtOffsetInRaw = kemCtOffset,
            KemCtLength = kem.CiphertextSizeInBytes,
            WrapNonceOffsetInRaw = wrapNonceOffset,
            WrappedDekOffsetInRaw = wrappedDekOffset,
            WrapTagOffsetInRaw = wrapTagOffset
        };
    }

    private static ParsedSlot ParseArgon2SlotRaw(
        int slotIndex,
        byte[] rawSlot,
        EnvelopeDecryptionOptions options,
        bool enforceRfc9106Floor)
    {
        int off = EnvelopeConstants.SlotPrefixSize;
        uint iterU = BinaryPrimitives.ReadUInt32LittleEndian(rawSlot.AsSpan(off, 4)); off += 4;
        uint memU = BinaryPrimitives.ReadUInt32LittleEndian(rawSlot.AsSpan(off, 4)); off += 4;
        uint paraU = BinaryPrimitives.ReadUInt32LittleEndian(rawSlot.AsSpan(off, 4)); off += 4;
        byte saltLen = rawSlot[off++];

        if (saltLen != EnvelopeConstants.Argon2idSaltSize)
            throw EnvelopeConstants.CreateAuthException();

        if (iterU > (uint)options.MaxArgon2idIterations ||
            memU > (uint)options.MaxArgon2idMemoryKb ||
            paraU > (uint)options.MaxArgon2idParallelism)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        int iter = (int)iterU;
        int mem = (int)memU;
        int para = (int)paraU;

        if (!EnvelopeArgon2idParameters.IsValidStructural(iter, mem, para))
            throw EnvelopeConstants.CreateAuthException();

        if (enforceRfc9106Floor && !EnvelopeArgon2idParameters.MeetsRfc9106ProductionFloor(iter, mem, para))
            throw EnvelopeConstants.CreateAuthException();

        int saltOffset = off;
        off += EnvelopeConstants.Argon2idSaltSize;

        int wrapNonceOffset = off;
        off += EnvelopeConstants.WrapNonceSize;

        int wrappedDekOffset = off;
        off += EnvelopeConstants.DekSize;

        int wrapTagOffset = off;
        off += EnvelopeConstants.AeadTagSize;

        if (off != rawSlot.Length)
        {
            throw EnvelopeConstants.CreateAuthException();
        }

        return new ParsedSlot
        {
            Type = EnvelopeRecipientType.Argon2idPassphrase,
            SlotIndex = slotIndex,
            RawSlotBytes = rawSlot,
            Iterations = iter,
            MemoryKb = mem,
            Parallelism = para,
            SaltOffsetInRaw = saltOffset,
            WrapNonceOffsetInRaw = wrapNonceOffset,
            WrappedDekOffsetInRaw = wrappedDekOffset,
            WrapTagOffsetInRaw = wrapTagOffset
        };
    }

    internal static void ReadExactlyOrThrowAuth(Stream stream, Span<byte> buffer)
    {
        try
        {
            stream.ReadExactly(buffer);
        }
        catch (EndOfStreamException)
        {
            throw EnvelopeConstants.CreateAuthException();
        }
    }

    internal static async ValueTask ReadExactlyOrThrowAuthAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        try
        {
            await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException)
        {
            throw EnvelopeConstants.CreateAuthException();
        }
    }
}
