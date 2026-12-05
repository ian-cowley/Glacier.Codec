namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Security.Cryptography;
using Glacier.Codec.Cryptography.EllipticCurve;

/// <summary>
/// Wraps RFC 7748 X25519 Elliptic Curve Diffie-Hellman as an <see cref="IKeyEncapsulationMechanism"/>
/// building block for composable hybrid KEMs (via <see cref="HybridKem"/>).
/// Uses raw constant-time Montgomery ladder scalar multiplication on decapsulation so
/// IND-CCA2 implicit rejection holds when combined with a post-quantum KEM.
/// </summary>
internal sealed class X25519Kem : IKeyEncapsulationMechanism
{
    public const int PublicKeyBytes = X25519.KeySize;
    public const int SecretKeyBytes = X25519.KeySize;
    public const int CiphertextBytes = X25519.KeySize;
    public const int SharedSecretBytes = X25519.KeySize;

    /// <summary>Singleton <see cref="X25519Kem"/> instance.</summary>
    public static X25519Kem Instance { get; } = new();

    public KemAlgorithm Algorithm => KemAlgorithm.CustomHybrid;
    public string AlgorithmName => "X25519";
    public int PublicKeySizeInBytes => PublicKeyBytes;
    public int SecretKeySizeInBytes => SecretKeyBytes;
    public int CiphertextSizeInBytes => CiphertextBytes;
    public int SharedSecretSizeInBytes => SharedSecretBytes;

    private X25519Kem() { }

    public void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length < PublicKeyBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeyBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeyBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeyBytes} bytes.", nameof(secretKey));

        X25519.GenerateKeyPair(publicKey, secretKey);
    }

    public void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (publicKey.Length != PublicKeyBytes)
            throw new ArgumentException($"Public key must be {PublicKeyBytes} bytes.", nameof(publicKey));
        if (ciphertext.Length < CiphertextBytes)
            throw new ArgumentException($"Ciphertext buffer must be at least {CiphertextBytes} bytes.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretBytes)
            throw new ArgumentException($"Shared secret buffer must be at least {SharedSecretBytes} bytes.", nameof(sharedSecret));

        Span<byte> ephemeralKey = stackalloc byte[X25519.KeySize];
        try
        {
            RandomNumberGenerator.Fill(ephemeralKey);
            EncapsulateDerand(publicKey, ephemeralKey, ciphertext, sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ephemeralKey);
        }
    }

    public void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (secretKey.Length != SecretKeyBytes)
            throw new ArgumentException($"Secret key must be {SecretKeyBytes} bytes.", nameof(secretKey));
        if (ciphertext.Length != CiphertextBytes)
            throw new ArgumentException($"Ciphertext must be {CiphertextBytes} bytes.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretBytes)
            throw new ArgumentException($"Shared secret buffer must be at least {SharedSecretBytes} bytes.", nameof(sharedSecret));

        // Raw ScalarMult (including all-zero output on low-order ct) avoids branching and preserves IND-CCA2 implicit rejection.
        X25519.ScalarMult(secretKey, ciphertext, sharedSecret);
    }

    internal void GenerateKeyPairDerand(ReadOnlySpan<byte> secretScalar, Span<byte> publicKey, Span<byte> secretKey)
    {
        if (secretScalar.Length != SecretKeyBytes)
            throw new ArgumentException($"Secret scalar must be {SecretKeyBytes} bytes.", nameof(secretScalar));
        if (publicKey.Length < PublicKeyBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeyBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeyBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeyBytes} bytes.", nameof(secretKey));

        secretScalar.CopyTo(secretKey.Slice(0, SecretKeyBytes));
        X25519.ScalarMultBase(secretKey.Slice(0, SecretKeyBytes), publicKey.Slice(0, PublicKeyBytes));
    }

    internal void EncapsulateDerand(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> ephemeralKey,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        if (publicKey.Length != PublicKeyBytes)
            throw new ArgumentException($"Public key must be {PublicKeyBytes} bytes.", nameof(publicKey));
        if (ephemeralKey.Length != X25519.KeySize)
            throw new ArgumentException($"Ephemeral key must be {X25519.KeySize} bytes.", nameof(ephemeralKey));
        if (ciphertext.Length < CiphertextBytes)
            throw new ArgumentException($"Ciphertext buffer must be at least {CiphertextBytes} bytes.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretBytes)
            throw new ArgumentException($"Shared secret buffer must be at least {SharedSecretBytes} bytes.", nameof(sharedSecret));

        X25519.ScalarMultBase(ephemeralKey, ciphertext);
        X25519.ScalarMult(ephemeralKey, publicKey, sharedSecret);
    }
}
