namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Security.Cryptography;

/// <summary>
/// HQC-256 Round-4 (2024-02-23 / PQClean) code-based Key Encapsulation Mechanism (Security Level 5).
/// </summary>
public sealed class Hqc256 : HqcEngine
{
    public const int PublicKeyBytes = 7245;
    public const int SecretKeyBytes = 7317;
    public const int CiphertextBytes = 14421;
    public const int SharedSecretBytes = 64;

    public override KemAlgorithm Algorithm => KemAlgorithm.Hqc256;
    public override string AlgorithmName => "HQC-256";

    public Hqc256() : base(HqcParameters.Hqc256) { }

    public override void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length < PublicKeyBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeyBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeyBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeyBytes} bytes.", nameof(secretKey));

        Span<byte> skSeed = stackalloc byte[HqcParameters.SeedBytes];
        Span<byte> sigma = stackalloc byte[Params.K];
        Span<byte> pkSeed = stackalloc byte[HqcParameters.SeedBytes];
        try
        {
            RandomNumberGenerator.Fill(skSeed);
            RandomNumberGenerator.Fill(sigma);
            RandomNumberGenerator.Fill(pkSeed);
            KeyGenInternal(skSeed, sigma, pkSeed, publicKey, secretKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(skSeed);
            CryptographicOperations.ZeroMemory(sigma);
            CryptographicOperations.ZeroMemory(pkSeed);
        }
    }

    public override void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (publicKey.Length != PublicKeyBytes)
            throw new ArgumentException($"Public key must be {PublicKeyBytes} bytes.", nameof(publicKey));
        if (ciphertext.Length < CiphertextBytes)
            throw new ArgumentException($"Ciphertext buffer must be at least {CiphertextBytes} bytes.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretBytes)
            throw new ArgumentException($"Shared secret buffer must be at least {SharedSecretBytes} bytes.", nameof(sharedSecret));

        Span<byte> m = stackalloc byte[Params.K];
        Span<byte> salt = stackalloc byte[HqcParameters.SaltBytes];
        try
        {
            RandomNumberGenerator.Fill(m);
            RandomNumberGenerator.Fill(salt);
            EncapsInternal(publicKey, m, salt, ciphertext, sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(m);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    public override void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (secretKey.Length != SecretKeyBytes)
            throw new ArgumentException($"Secret key must be {SecretKeyBytes} bytes.", nameof(secretKey));
        if (ciphertext.Length != CiphertextBytes)
            throw new ArgumentException($"Ciphertext must be {CiphertextBytes} bytes.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretBytes)
            throw new ArgumentException($"Shared secret buffer must be at least {SharedSecretBytes} bytes.", nameof(sharedSecret));

        DecapsInternal(secretKey, ciphertext, sharedSecret);
    }

    internal void GenerateKeyPairDerand(
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> sigma,
        ReadOnlySpan<byte> pkSeed,
        Span<byte> publicKey,
        Span<byte> secretKey)
    {
        KeyGenInternal(skSeed, sigma, pkSeed, publicKey, secretKey);
    }

    internal void EncapsulateDerand(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> m,
        ReadOnlySpan<byte> salt,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        EncapsInternal(publicKey, m, salt, ciphertext, sharedSecret);
    }

    public static void GenerateKeys(Span<byte> publicKey, Span<byte> secretKey) => Hqc256.GenerateKeyPair(publicKey, secretKey);
    public static void EncapsulateSecret(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret) => Hqc256.Encapsulate(publicKey, ciphertext, sharedSecret);
    public static void DecapsulateSecret(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret) => Hqc256.Decapsulate(secretKey, ciphertext, sharedSecret);
}
