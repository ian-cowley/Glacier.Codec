namespace Glacier.Codec.Cryptography.PostQuantum;

using System;

/// <summary>
/// Post-quantum Key Encapsulation Mechanism (KEM) contract.
/// </summary>
public interface IKeyEncapsulationMechanism
{
    /// <summary>Stable crypto-agility identifier for wire negotiation and <see cref="KemFactory"/>.</summary>
    KemAlgorithm Algorithm => KemAlgorithm.CustomHybrid;

    /// <summary>Canonical human-readable algorithm name (e.g. "ML-KEM-1024", "X-Wing").</summary>
    string AlgorithmName => Algorithm.ToString();

    /// <summary>Public key size in bytes.</summary>
    int PublicKeySizeInBytes { get; }

    /// <summary>Secret key size in bytes.</summary>
    int SecretKeySizeInBytes { get; }

    /// <summary>Ciphertext size in bytes.</summary>
    int CiphertextSizeInBytes { get; }

    /// <summary>Shared secret size in bytes.</summary>
    int SharedSecretSizeInBytes { get; }

    /// <summary>Generates a public/secret key pair.</summary>
    void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey);

    /// <summary>Encapsulates a shared secret using the recipient's public key.</summary>
    void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret);

    /// <summary>Decapsulates a shared secret from ciphertext using secret key (FIPS 203 implicit rejection).</summary>
    void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret);
}
