namespace Glacier.Codec.Cryptography.Envelope;

using System.Security.Cryptography;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.PostQuantum;

/// <summary>
/// Wire constants, security bounds, and default algorithm selections for GlacierEnvelope v1 (.gpqc).
/// </summary>
public static class EnvelopeConstants
{
    /// <summary>4-byte ASCII magic header ("GPQC").</summary>
    public static ReadOnlySpan<byte> Magic => "GPQC"u8;

    /// <summary>Current wire format version.</summary>
    public const ushort CurrentVersion = 1;

    /// <summary>Fixed header prefix size in bytes.</summary>
    public const int FixedHeaderSize = 36;

    /// <summary>Immutable header params size in bytes (FixedHeader excluding 2-byte RecipientCount).</summary>
    internal const int ImmutableHeaderParamsSize = 34;

    /// <summary>Envelope identifier size in bytes (128-bit CSPRNG).</summary>
    public const int EnvelopeIdSize = 16;

    /// <summary>Data encryption key (DEK) size in bytes (256-bit).</summary>
    public const int DekSize = 32;

    /// <summary>Keyed BLAKE3 header commitment MAC size in bytes.</summary>
    public const int HeaderMacSize = 32;

    /// <summary>Envelope-salted recipient key identifier size in bytes.</summary>
    public const int KeyIdSize = 32;

    /// <summary>Argon2id passphrase salt size in bytes.</summary>
    public const int Argon2idSaltSize = 32;

    /// <summary>Key-wrap nonce size in bytes (AES-256-GCM-SIV).</summary>
    public const int WrapNonceSize = 12;

    /// <summary>CMT-4 tag size in bytes (32B commitment || 16B inner AEAD tag).</summary>
    public const int AeadTagSize = CommittingAeadCipher.TagSize; // 48

    /// <summary>Per-chunk wire framing overhead in bytes: ChunkFlags (1) + PlaintextLength (4) + Tag (48).</summary>
    public const int ChunkFrameOverhead = 1 + 4 + AeadTagSize; // 53

    /// <summary>Minimum allowed plaintext chunk size in bytes (4 KiB).</summary>
    public const int MinChunkSize = 4096;

    /// <summary>Default plaintext chunk size in bytes (64 KiB).</summary>
    public const int DefaultChunkSize = 65_536;

    /// <summary>Maximum allowed plaintext chunk size in bytes (4 MiB, aligned with UnmanagedSlabPool.HugeSlabSize).</summary>
    public const int MaxChunkSize = 4 * 1024 * 1024;

    /// <summary>Maximum total recipient slots allowed per envelope.</summary>
    public const int MaxRecipientCount = 64;

    /// <summary>Maximum Argon2id passphrase slots allowed per envelope to prevent KDF DoS amplification.</summary>
    public const int MaxArgon2idSlots = 8;

    /// <summary>Maximum total serialized header length in bytes (4 MiB).</summary>
    public const int MaxHeaderBytes = 4 * 1024 * 1024;

    /// <summary>Maximum built-in KEM ciphertext size (ML-KEM-1024 + FrodoKEM-1344-AES = 23,264 B).</summary>
    internal const int MaxBuiltInKemCiphertextBytes = 23_264;

    /// <summary>Fixed outer prefix size of a recipient slot: SlotType (1) + SlotFlags (1) + SlotBodyLength (4).</summary>
    internal const int SlotPrefixSize = 6;

    /// <summary>Fixed non-ciphertext overhead of a PqcKem slot body: KemAlg (1) + KeyId (32) + CtLen (4) + Nonce (12) + WrappedDek (32) + Tag (48).</summary>
    internal const int KemSlotFixedBodySize = 1 + KeyIdSize + 4 + WrapNonceSize + DekSize + AeadTagSize; // 129

    /// <summary>Exact fixed body size of an Argon2idPassphrase slot.</summary>
    internal const int Argon2idSlotBodySize = 4 + 4 + 4 + 1 + Argon2idSaltSize + WrapNonceSize + DekSize + AeadTagSize; // 137

    /// <summary>Default dual-PQC hybrid KEM (CNSA 2.0 ML-KEM-1024 + code-based HQC-256).</summary>
    public const KemAlgorithm DefaultKemAlgorithm = KemAlgorithm.MlKem1024Hqc256;

    /// <summary>Default dual-assumption L5 PQC hybrid signature algorithm (ML-DSA-87 + SLH-DSA-SHAKE-256s).</summary>
    public const SignatureAlgorithm DefaultSignatureAlgorithm = SignatureAlgorithm.MlDsa87SlhDsaShake256s;

    /// <summary>4-byte trailer magic (<c>"GSIG"</c>) for signed GlacierEnvelope v1 trailers.</summary>
    internal static ReadOnlySpan<byte> SignatureTrailerMagic => "GSIG"u8;

    /// <summary>Current trailer format version.</summary>
    public const byte SignatureTrailerVersion = 1;

    /// <summary>Fixed byte overhead of a <c>"GSIG"</c> signature trailer: Magic(4) + Ver(1) + Alg(1) + KeyId(32) + SigLen(4).</summary>
    public const int SignatureTrailerFixedSize = 4 + 1 + 1 + KeyIdSize + 4; // 42

    /// <summary>Hard maximum accepted signature byte length in a <c>"GSIG"</c> trailer (64 KiB).</summary>
    public const int MaxSignatureBytes = 65_536;

    /// <summary>Hard maximum total <c>"GSIG"</c> trailer length (42 + 65,536 B).</summary>
    public const int MaxSignatureTrailerBytes = SignatureTrailerFixedSize + MaxSignatureBytes; // 65_578

    /// <summary>Default key-committing AEAD cipher (BLAKE3 CMT-4 + RFC 8452 AES-256-GCM-SIV).</summary>
    public const CommittingAeadAlgorithm DefaultAeadAlgorithm = CommittingAeadAlgorithm.Aes256GcmSiv;

    /// <summary>RFC 9106 §4.2 uniform memory floor in KiB (64 MiB).</summary>
    public const int MinArgon2idMemoryKb = 65_536;

    /// <summary>RFC 9106 §4.2 minimum iterations when memory is 64 MiB.</summary>
    public const int MinArgon2idIterations = 3;

    /// <summary>RFC 9106 §4.1 primary memory floor in KiB (2 GiB) allowing t >= 1.</summary>
    public const int Rfc9106PrimaryMemoryKb = 2_097_152;

    /// <summary>Default Argon2id iterations (t = 3).</summary>
    public const int DefaultArgon2idIterations = 3;

    /// <summary>Default Argon2id memory in KiB (64 MiB).</summary>
    public const int DefaultArgon2idMemoryKb = 65_536;

    /// <summary>Default Argon2id parallelism (p = 4).</summary>
    public const int DefaultArgon2idParallelism = 4;

    /// <summary>Default anti-DoS Argon2id memory cap during decryption in KiB (512 MiB).</summary>
    public const int DefaultMaxArgon2idMemoryKb = 524_288;

    /// <summary>Absolute hard cap for Argon2id memory in KiB (2 GiB).</summary>
    public const int HardMaxArgon2idMemoryKb = 2_097_152;

    /// <summary>Default anti-DoS Argon2id iteration cap during decryption.</summary>
    public const int DefaultMaxArgon2idIterations = 16;

    /// <summary>Absolute hard cap for Argon2id iterations.</summary>
    public const int HardMaxArgon2idIterations = 32;

    /// <summary>Default and absolute hard cap for Argon2id parallelism lanes.</summary>
    public const int MaxArgon2idParallelism = 16;

    /// <summary>Uniform oracle-free authentication failure message.</summary>
    internal const string AuthFailureMessage = "GlacierEnvelope authentication or decryption failed.";

    internal static CryptographicException CreateAuthException() => new(AuthFailureMessage);
}
