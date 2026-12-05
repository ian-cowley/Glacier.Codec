namespace Glacier.Codec.Cryptography.PostQuantum;

using System;

/// <summary>
/// Crypto-agile abstraction over post-quantum and hybrid digital signature schemes.
/// </summary>
public interface ISignatureAlgorithm
{
    /// <summary>Wire-protocol algorithm identifier.</summary>
    SignatureAlgorithm Algorithm { get; }

    /// <summary>Canonical NIST/standard algorithm name.</summary>
    string AlgorithmName { get; }

    /// <summary>Public verification key size in bytes.</summary>
    int PublicKeySizeInBytes { get; }

    /// <summary>Secret signing key size in bytes.</summary>
    int SecretKeySizeInBytes { get; }

    /// <summary>Signature size in bytes.</summary>
    int SignatureSizeInBytes { get; }

    /// <summary>Generates a fresh key pair into caller-provided buffers.</summary>
    void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey);

    /// <summary>Signs <paramref name="message"/> with fresh CSPRNG hedging and optional <paramref name="context"/> (&lt;= 255 bytes).</summary>
    void Sign(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default);

    /// <summary>Deterministically signs <paramref name="message"/> with optional <paramref name="context"/> (&lt;= 255 bytes).</summary>
    void SignDeterministic(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default);

    /// <summary>
    /// Verifies <paramref name="signature"/> over <paramref name="message"/> with optional <paramref name="context"/> (&lt;= 255 bytes).
    /// Throws <see cref="ArgumentException"/> when <paramref name="context"/> exceeds 255 bytes (matching FIPS 204/205 and .NET BCL).
    /// </summary>
    bool Verify(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default);
}
