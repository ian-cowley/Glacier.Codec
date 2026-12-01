namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Security.Cryptography;

/// <summary>
/// FrodoKEM-1344-AES Key Encapsulation Mechanism (Unstructured LWE, n=1344, NIST Security Level 5).
/// </summary>
public sealed class FrodoKem1344Aes : FrodoKemEngine
{
    public const int PublicKeyBytes = 21520;
    public const int SecretKeyBytes = 43088;
    public const int CiphertextBytes = 21696;
    public const int SharedSecretBytes = 32;

    private static ReadOnlySpan<ushort> Cdf1344 =>
        [9142, 23462, 30338, 32361, 32725, 32765, 32767];

    public override KemAlgorithm Algorithm => KemAlgorithm.FrodoKem1344Aes;
    public override string AlgorithmName => "FrodoKEM-1344-AES";
    public override int PublicKeySizeInBytes => PublicKeyBytes;
    public override int SecretKeySizeInBytes => SecretKeyBytes;
    public override int CiphertextSizeInBytes => CiphertextBytes;
    public override int SharedSecretSizeInBytes => SharedSecretBytes;

    protected override ReadOnlySpan<ushort> CdfTable => Cdf1344;

    public FrodoKem1344Aes() : base(dimensionN: 1344, extractedBits: 4, sharedSecretBytes: SharedSecretBytes) { }

    public override void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length < PublicKeyBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeyBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeyBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeyBytes} bytes.", nameof(secretKey));

        Span<byte> randomness = stackalloc byte[SharedSecretBytes + BytesSeedSE + BytesSeedA];
        try
        {
            RandomNumberGenerator.Fill(randomness);
            KeyGenInternal(randomness, publicKey, secretKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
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

        Span<byte> muAndSalt = stackalloc byte[BytesMu + BytesSalt];
        try
        {
            RandomNumberGenerator.Fill(muAndSalt);
            EncapsInternal(publicKey, muAndSalt, ciphertext, sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(muAndSalt);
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

    internal void GenerateKeyPairDerand(ReadOnlySpan<byte> randomness, Span<byte> publicKey, Span<byte> secretKey)
    {
        if (randomness.Length != SharedSecretBytes + BytesSeedSE + BytesSeedA)
            throw new ArgumentException("Invalid randomness length.", nameof(randomness));
        if (publicKey.Length < PublicKeyBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeyBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeyBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeyBytes} bytes.", nameof(secretKey));

        KeyGenInternal(randomness, publicKey, secretKey);
    }

    internal void EncapsulateDerand(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> muAndSalt,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        if (publicKey.Length != PublicKeyBytes)
            throw new ArgumentException($"Public key must be {PublicKeyBytes} bytes.", nameof(publicKey));
        if (muAndSalt.Length != BytesMu + BytesSalt)
            throw new ArgumentException("Invalid mu||salt length.", nameof(muAndSalt));
        if (ciphertext.Length < CiphertextBytes)
            throw new ArgumentException($"Ciphertext buffer must be at least {CiphertextBytes} bytes.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretBytes)
            throw new ArgumentException($"Shared secret buffer must be at least {SharedSecretBytes} bytes.", nameof(sharedSecret));

        EncapsInternal(publicKey, muAndSalt, ciphertext, sharedSecret);
    }

    public static void GenerateKeys(Span<byte> publicKey, Span<byte> secretKey) => FrodoKem1344Aes.GenerateKeyPair(publicKey, secretKey);
    public static void EncapsulateSecret(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret) => FrodoKem1344Aes.Encapsulate(publicKey, ciphertext, sharedSecret);
    public static void DecapsulateSecret(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret) => FrodoKem1344Aes.Decapsulate(secretKey, ciphertext, sharedSecret);
}
