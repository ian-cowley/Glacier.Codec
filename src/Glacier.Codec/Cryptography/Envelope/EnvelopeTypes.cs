namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Collections.Generic;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Memory;

/// <summary>
/// Envelope header feature flags.
/// </summary>
[Flags]
public enum EnvelopeFlags : ushort
{
    /// <summary>No optional flags set.</summary>
    None = 0,

    /// <summary>
    /// Indicates an embedded post-quantum <c>"GSIG"</c> signature trailer (ML-DSA / SLH-DSA / hybrid)
    /// immediately following the final payload chunk.
    /// </summary>
    HasSignatureTrailer = 1 << 0
}

/// <summary>
/// Recipient slot types supported in GlacierEnvelope v1.
/// </summary>
public enum EnvelopeRecipientType : byte
{
    /// <summary>Post-quantum or hybrid KEM slot (built-in <see cref="KemAlgorithm"/>).</summary>
    PqcKem = 1,

    /// <summary>Memory-hard RFC 9106 Argon2id passphrase slot.</summary>
    Argon2idPassphrase = 2
}

/// <summary>
/// RFC 9106 Argon2id cost parameters for a passphrase recipient slot.
/// </summary>
public readonly record struct EnvelopeArgon2idParameters
{
    /// <summary>Default RFC 9106 §4.2 cost parameters (t=3, m=64 MiB, p=4).</summary>
    public static EnvelopeArgon2idParameters Default { get; } = new(
        EnvelopeConstants.DefaultArgon2idIterations,
        EnvelopeConstants.DefaultArgon2idMemoryKb,
        EnvelopeConstants.DefaultArgon2idParallelism);

    /// <summary>Number of passes (t).</summary>
    public int Iterations { get; }

    /// <summary>Memory size in KiB (m).</summary>
    public int MemoryKb { get; }

    /// <summary>Degree of parallelism in lanes (p).</summary>
    public int Parallelism { get; }

    /// <summary>Initializes Argon2id parameters.</summary>
    public EnvelopeArgon2idParameters(int iterations, int memoryKb, int parallelism)
    {
        Iterations = iterations;
        MemoryKb = memoryKb;
        Parallelism = parallelism;
    }

    internal static bool IsValidStructural(int iterations, int memoryKb, int parallelism)
    {
        if (iterations < 1 || iterations > EnvelopeConstants.HardMaxArgon2idIterations)
            return false;
        if (parallelism < 1 || parallelism > EnvelopeConstants.MaxArgon2idParallelism)
            return false;
        if ((long)memoryKb < 8L * parallelism || memoryKb > EnvelopeConstants.HardMaxArgon2idMemoryKb)
            return false;
        return true;
    }

    internal static bool MeetsRfc9106ProductionFloor(int iterations, int memoryKb, int parallelism)
    {
        if (!IsValidStructural(iterations, memoryKb, parallelism))
            return false;

        // RFC 9106 §4.2: >= 64 MiB with >= 3 passes, OR RFC 9106 §4.1: >= 2 GiB with >= 1 pass
        return (memoryKb >= EnvelopeConstants.MinArgon2idMemoryKb && iterations >= EnvelopeConstants.MinArgon2idIterations)
            || (memoryKb >= EnvelopeConstants.Rfc9106PrimaryMemoryKb && iterations >= 1);
    }

    internal void ValidateForEncryption(bool allowUnsafeWeakForTesting)
    {
        if (!IsValidStructural(Iterations, MemoryKb, Parallelism))
        {
            throw new ArgumentOutOfRangeException(
                nameof(EnvelopeArgon2idParameters),
                $"Argon2id parameters (t={Iterations}, m={MemoryKb} KiB, p={Parallelism}) violate structural or anti-DoS limits.");
        }

        if (!allowUnsafeWeakForTesting && !MeetsRfc9106ProductionFloor(Iterations, MemoryKb, Parallelism))
        {
            throw new ArgumentOutOfRangeException(
                nameof(EnvelopeArgon2idParameters),
                $"Argon2id parameters (t={Iterations}, m={MemoryKb} KiB, p={Parallelism}) are below the mandatory RFC 9106 production floor (>=64 MiB & >=3 passes, or >=2 GiB & >=1 pass). Set AllowUnsafeWeakArgon2idForTesting=true only in non-production tests.");
        }
    }
}

/// <summary>
/// Options controlling GlacierEnvelope encryption.
/// </summary>
public sealed class EnvelopeEncryptionOptions
{
    /// <summary>Key-committing AEAD cipher algorithm. Defaults to <see cref="CommittingAeadAlgorithm.Aes256GcmSiv"/>.</summary>
    public CommittingAeadAlgorithm AeadAlgorithm { get; set; } = EnvelopeConstants.DefaultAeadAlgorithm;

    /// <summary>Plaintext chunk size in bytes within [4096, 4 MiB]. Defaults to 64 KiB.</summary>
    public int ChunkSize { get; set; } = EnvelopeConstants.DefaultChunkSize;

    /// <summary>
    /// Allows Argon2id parameters below the RFC 9106 production floor for fast unit/fuzz testing.
    /// MUST remain <c>false</c> in production.
    /// </summary>
    public bool AllowUnsafeWeakArgon2idForTesting { get; set; }

    /// <summary>
    /// Optional post-quantum signing credentials (<c>ML-DSA</c> / <c>SLH-DSA</c> / hybrid).
    /// When set, sets <see cref="EnvelopeFlags.HasSignatureTrailer"/> and appends an authenticated <c>"GSIG"</c> trailer.
    /// </summary>
    public EnvelopeSigningCredentials? SigningCredentials { get; set; }

    /// <summary>
    /// Explicit opt-in required to drop an existing <c>"GSIG"</c> signature when calling
    /// <c>RotateDataKey</c> / <c>RekeyStream</c> without supplying <see cref="SigningCredentials"/>.
    /// </summary>
    public bool AllowDropSignatureOnRotate { get; set; }

    internal void Validate()
    {
        if (!Enum.IsDefined(AeadAlgorithm))
        {
            throw new ArgumentOutOfRangeException(nameof(AeadAlgorithm), AeadAlgorithm, "Unsupported committing AEAD algorithm.");
        }

        if (ChunkSize < EnvelopeConstants.MinChunkSize || ChunkSize > EnvelopeConstants.MaxChunkSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(ChunkSize),
                ChunkSize,
                $"ChunkSize must be between {EnvelopeConstants.MinChunkSize} and {EnvelopeConstants.MaxChunkSize} bytes.");
        }

        SigningCredentials?.ThrowIfDisposed();
    }
}

/// <summary>
/// Options and anti-DoS bounds controlling GlacierEnvelope decryption, inspection, and rewrap operations.
/// </summary>
public sealed class EnvelopeDecryptionOptions
{
    /// <summary>Maximum accepted chunk size in bytes. Defaults to <see cref="EnvelopeConstants.MaxChunkSize"/> (4 MiB).</summary>
    public int MaxChunkSize { get; set; } = EnvelopeConstants.MaxChunkSize;

    /// <summary>Maximum accepted recipient slots. Defaults to <see cref="EnvelopeConstants.MaxRecipientCount"/> (64).</summary>
    public int MaxRecipientCount { get; set; } = EnvelopeConstants.MaxRecipientCount;

    /// <summary>Maximum accepted total header length in bytes. Defaults to <see cref="EnvelopeConstants.MaxHeaderBytes"/> (4 MiB).</summary>
    public int MaxHeaderBytes { get; set; } = EnvelopeConstants.MaxHeaderBytes;

    /// <summary>Maximum accepted Argon2id passphrase slots per envelope. Defaults to <see cref="EnvelopeConstants.MaxArgon2idSlots"/> (8).</summary>
    public int MaxArgon2idSlots { get; set; } = EnvelopeConstants.MaxArgon2idSlots;

    /// <summary>
    /// Maximum accepted Argon2id memory in KiB during decryption. Defaults to 512 MiB.
    /// Raise to 2_097_152 (2 GiB) only when opening envelopes created with RFC 9106 §4.1 (2 GiB, t=1).
    /// </summary>
    public int MaxArgon2idMemoryKb { get; set; } = EnvelopeConstants.DefaultMaxArgon2idMemoryKb;

    /// <summary>Maximum accepted Argon2id iterations during decryption. Defaults to 16 (hard cap 32).</summary>
    public int MaxArgon2idIterations { get; set; } = EnvelopeConstants.DefaultMaxArgon2idIterations;

    /// <summary>Maximum accepted Argon2id parallelism lanes during decryption. Defaults to 16.</summary>
    public int MaxArgon2idParallelism { get; set; } = EnvelopeConstants.MaxArgon2idParallelism;

    /// <summary>
    /// Allows opening envelopes whose Argon2id parameters are below the RFC 9106 production floor.
    /// MUST remain <c>false</c> in production.
    /// </summary>
    public bool AllowUnsafeWeakArgon2idForTesting { get; set; }

    /// <summary>
    /// Trusted sender public keys allowed to verify a <c>"GSIG"</c> trailer.
    /// When set, signed envelopes MUST verify under a key in this set and unsigned envelopes are rejected.
    /// </summary>
    public EnvelopeVerifierSet? ExpectedSigners { get; set; }

    /// <summary>
    /// When <c>true</c>, unsigned envelopes (<see cref="EnvelopeFlags.None"/>) are rejected.
    /// </summary>
    public bool RequireSignature { get; set; }

    /// <summary>
    /// Explicit opt-in allowing decryption of a signed envelope (<see cref="EnvelopeFlags.HasSignatureTrailer"/>)
    /// when <see cref="ExpectedSigners"/> is <c>null</c> (the <c>"GSIG"</c> trailer structure and EOF are still strictly validated).
    /// </summary>
    public bool AllowUnverifiedSignatureTrailer { get; set; }

    internal void Validate()
    {
        if (MaxChunkSize < EnvelopeConstants.MinChunkSize || MaxChunkSize > EnvelopeConstants.MaxChunkSize)
            throw new ArgumentOutOfRangeException(nameof(MaxChunkSize), MaxChunkSize, "MaxChunkSize out of specification bounds.");
        if (MaxRecipientCount < 1 || MaxRecipientCount > EnvelopeConstants.MaxRecipientCount)
            throw new ArgumentOutOfRangeException(nameof(MaxRecipientCount), MaxRecipientCount, "MaxRecipientCount out of specification bounds.");
        if (MaxHeaderBytes < EnvelopeConstants.FixedHeaderSize + EnvelopeConstants.HeaderMacSize || MaxHeaderBytes > EnvelopeConstants.MaxHeaderBytes)
            throw new ArgumentOutOfRangeException(nameof(MaxHeaderBytes), MaxHeaderBytes, "MaxHeaderBytes out of specification bounds.");
        if (MaxArgon2idSlots < 1 || MaxArgon2idSlots > EnvelopeConstants.MaxArgon2idSlots)
            throw new ArgumentOutOfRangeException(nameof(MaxArgon2idSlots), MaxArgon2idSlots, "MaxArgon2idSlots out of specification bounds.");
        if (MaxArgon2idMemoryKb < 8 || MaxArgon2idMemoryKb > EnvelopeConstants.HardMaxArgon2idMemoryKb)
            throw new ArgumentOutOfRangeException(nameof(MaxArgon2idMemoryKb), MaxArgon2idMemoryKb, "MaxArgon2idMemoryKb out of specification bounds.");
        if (MaxArgon2idIterations < 1 || MaxArgon2idIterations > EnvelopeConstants.HardMaxArgon2idIterations)
            throw new ArgumentOutOfRangeException(nameof(MaxArgon2idIterations), MaxArgon2idIterations, "MaxArgon2idIterations out of specification bounds.");
        if (MaxArgon2idParallelism < 1 || MaxArgon2idParallelism > EnvelopeConstants.MaxArgon2idParallelism)
            throw new ArgumentOutOfRangeException(nameof(MaxArgon2idParallelism), MaxArgon2idParallelism, "MaxArgon2idParallelism out of specification bounds.");

        ExpectedSigners?.ThrowIfDisposed();
    }
}

/// <summary>
/// Unauthenticated metadata summary for a single recipient slot inside a parsed envelope header.
/// </summary>
public sealed class EnvelopeRecipientInfo
{
    /// <summary>Zero-based slot index.</summary>
    public int SlotIndex { get; }

    /// <summary>Recipient slot type.</summary>
    public EnvelopeRecipientType Type { get; }

    /// <summary>KEM algorithm if <see cref="Type"/> is <see cref="EnvelopeRecipientType.PqcKem"/>; otherwise <c>null</c>.</summary>
    public KemAlgorithm? KemAlgorithm { get; }

    /// <summary>Copy of the 32-byte envelope-salted key identifier if <see cref="Type"/> is <see cref="EnvelopeRecipientType.PqcKem"/>.</summary>
    public ReadOnlyMemory<byte> KeyId { get; }

    /// <summary>Argon2id parameters if <see cref="Type"/> is <see cref="EnvelopeRecipientType.Argon2idPassphrase"/>; otherwise <c>null</c>.</summary>
    public EnvelopeArgon2idParameters? Argon2idParameters { get; }

    internal EnvelopeRecipientInfo(
        int slotIndex,
        EnvelopeRecipientType type,
        KemAlgorithm? kemAlgorithm,
        byte[]? keyId,
        EnvelopeArgon2idParameters? argon2idParameters)
    {
        SlotIndex = slotIndex;
        Type = type;
        KemAlgorithm = kemAlgorithm;
        KeyId = keyId is null ? ReadOnlyMemory<byte>.Empty : keyId;
        Argon2idParameters = argon2idParameters;
    }
}

/// <summary>
/// Unauthenticated header metadata extracted by <see cref="GlacierEnvelope.InspectHeader(ReadOnlySpan{byte}, EnvelopeDecryptionOptions?)"/>.
/// Do NOT trust any field until <see cref="GlacierEnvelope"/> verifies <c>HeaderMac</c> and payload tags during decryption.
/// </summary>
public sealed class EnvelopeHeaderInfo
{
    /// <summary>Wire format version.</summary>
    public ushort Version { get; }

    /// <summary>Wire flags.</summary>
    public EnvelopeFlags Flags { get; }

    /// <summary>
    /// <c>true</c> if the unauthenticated header indicates a <c>"GSIG"</c> signature trailer is present.
    /// Do NOT trust until <see cref="GlacierEnvelope.VerifySignature(ReadOnlySpan{byte}, EnvelopeVerifierSet, EnvelopeDecryptionOptions?)"/>
    /// or authenticated decryption completes.
    /// </summary>
    public bool HasSignatureTrailer => Flags.HasFlag(EnvelopeFlags.HasSignatureTrailer);

    /// <summary>Committing AEAD cipher algorithm.</summary>
    public CommittingAeadAlgorithm AeadAlgorithm { get; }

    /// <summary>Plaintext chunk size in bytes.</summary>
    public int ChunkSize { get; }

    /// <summary>16-byte unique envelope identifier.</summary>
    public ReadOnlyMemory<byte> EnvelopeId { get; }

    /// <summary>Total header size in bytes including FixedHeader, all recipient slots, and 32-byte HeaderMac.</summary>
    public int TotalHeaderBytes { get; }

    /// <summary>Parsed recipient slot descriptors.</summary>
    public IReadOnlyList<EnvelopeRecipientInfo> Recipients { get; }

    internal EnvelopeHeaderInfo(
        ushort version,
        EnvelopeFlags flags,
        CommittingAeadAlgorithm aeadAlgorithm,
        int chunkSize,
        byte[] envelopeId,
        int totalHeaderBytes,
        IReadOnlyList<EnvelopeRecipientInfo> recipients)
    {
        Version = version;
        Flags = flags;
        AeadAlgorithm = aeadAlgorithm;
        ChunkSize = chunkSize;
        EnvelopeId = envelopeId;
        TotalHeaderBytes = totalHeaderBytes;
        Recipients = recipients;
    }
}

/// <summary>
/// Post-quantum sender signing credentials (<c>ML-DSA</c> / <c>SLH-DSA</c> / hybrid) backed by <see cref="SecureMemory"/>.
/// </summary>
public sealed class EnvelopeSigningCredentials : IDisposable
{
    private readonly byte[] _publicKey;
    private readonly SecureMemory _secretKey;
    private bool _disposed;

    /// <summary>Post-quantum signature algorithm identifier.</summary>
    public SignatureAlgorithm Algorithm { get; }

    internal ISignatureAlgorithm Engine { get; }

    internal ReadOnlySpan<byte> PublicKeySpan
    {
        get
        {
            ThrowIfDisposed();
            return _publicKey;
        }
    }

    internal ReadOnlySpan<byte> SecretKeySpan
    {
        get
        {
            ThrowIfDisposed();
            return _secretKey.ReadOnlySpan;
        }
    }

    /// <summary>Initializes signing credentials from a <see cref="SignatureKeyPair"/>, defensively copying keys into unmanaged <see cref="SecureMemory"/>.</summary>
    public EnvelopeSigningCredentials(in SignatureKeyPair keyPair)
        : this(keyPair.Algorithm, keyPair.PublicKey, keyPair.SecretKey)
    {
    }

    /// <summary>Initializes signing credentials from raw public/secret keys, validating exact lengths against <see cref="SignatureFactory"/>.</summary>
    public EnvelopeSigningCredentials(SignatureAlgorithm algorithm, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> secretKey)
    {
        if (algorithm == SignatureAlgorithm.CustomHybrid || !SignatureFactory.TryCreate(algorithm, out ISignatureAlgorithm? engine))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unsupported or custom signature algorithm: {algorithm}.");
        }

        if (engine.SignatureSizeInBytes > EnvelopeConstants.MaxSignatureBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Signature size ({engine.SignatureSizeInBytes} B) exceeds envelope maximum of {EnvelopeConstants.MaxSignatureBytes} B.");
        }

        if (publicKey.Length != engine.PublicKeySizeInBytes)
        {
            throw new ArgumentException($"Public key for {engine.AlgorithmName} must be exactly {engine.PublicKeySizeInBytes} bytes (received {publicKey.Length}).", nameof(publicKey));
        }

        if (secretKey.Length != engine.SecretKeySizeInBytes)
        {
            throw new ArgumentException($"Secret key for {engine.AlgorithmName} must be exactly {engine.SecretKeySizeInBytes} bytes (received {secretKey.Length}).", nameof(secretKey));
        }

        Algorithm = algorithm;
        Engine = engine;
        _publicKey = publicKey.ToArray();
        _secretKey = new SecureMemory(secretKey.Length);
        secretKey.CopyTo(_secretKey.Span);
    }

    internal void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    /// <summary>Deterministically wipes secret key material from unmanaged memory.</summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _secretKey.Dispose();
        }
    }
}

/// <summary>
/// Collects trusted sender public keys used to authenticate a signed <c>GlacierEnvelope</c> (<c>"GSIG"</c> trailer).
/// </summary>
public sealed class EnvelopeVerifierSet : IDisposable
{
    internal readonly struct TrustedSigner
    {
        public readonly SignatureAlgorithm Algorithm;
        public readonly ISignatureAlgorithm Engine;
        public readonly byte[] PublicKey;

        public TrustedSigner(SignatureAlgorithm algorithm, ISignatureAlgorithm engine, byte[] publicKey)
        {
            Algorithm = algorithm;
            Engine = engine;
            PublicKey = publicKey;
        }
    }

    private readonly List<TrustedSigner> _signers = new();
    private bool _disposed;

    /// <summary>Total number of configured trusted signers.</summary>
    public int Count => _signers.Count;

    internal IReadOnlyList<TrustedSigner> Signers
    {
        get
        {
            ThrowIfDisposed();
            return _signers;
        }
    }

    /// <summary>Adds a trusted PQC/hybrid sender public key.</summary>
    public EnvelopeVerifierSet AddSigner(SignatureAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        ThrowIfDisposed();
        if (algorithm == SignatureAlgorithm.CustomHybrid || !SignatureFactory.TryCreate(algorithm, out ISignatureAlgorithm? engine))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unsupported or custom signature algorithm: {algorithm}.");
        }

        if (publicKey.Length != engine.PublicKeySizeInBytes)
        {
            throw new ArgumentException($"Public key for {engine.AlgorithmName} must be exactly {engine.PublicKeySizeInBytes} bytes (received {publicKey.Length}).", nameof(publicKey));
        }

        _signers.Add(new TrustedSigner(algorithm, engine, publicKey.ToArray()));
        return this;
    }

    /// <summary>Adds the public key from <paramref name="keyPair"/> as a trusted sender.</summary>
    public EnvelopeVerifierSet AddSigner(in SignatureKeyPair keyPair)
        => AddSigner(keyPair.Algorithm, keyPair.PublicKey);

    internal void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    /// <summary>Clears trusted signer entries.</summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _signers.Clear();
        }
    }
}
