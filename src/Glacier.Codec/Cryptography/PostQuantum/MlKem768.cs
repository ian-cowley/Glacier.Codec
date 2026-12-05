namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Security.Cryptography;

/// <summary>
/// FIPS 203 ML-KEM-768 Key Encapsulation Mechanism (Rank k=3, NIST Security Level 3).
/// </summary>
public sealed class MlKem768 : MlKemEngine
{
    public const int PublicKeyBytes = 1184;
    public const int SecretKeyBytes = 2400;
    public const int CiphertextBytes = 1088;
    public const int SharedSecretBytes = 32;

    public override KemAlgorithm Algorithm => KemAlgorithm.MlKem768;
    public override string AlgorithmName => "ML-KEM-768";
    public override int PublicKeySizeInBytes => PublicKeyBytes;
    public override int SecretKeySizeInBytes => SecretKeyBytes;
    public override int CiphertextSizeInBytes => CiphertextBytes;

    public MlKem768() : base(rankK: 3, du: 10, dv: 4) { }

    public override void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length < PublicKeyBytes)
            throw new ArgumentException("Public key buffer too small.", nameof(publicKey));
        if (secretKey.Length < SecretKeyBytes)
            throw new ArgumentException("Secret key buffer too small.", nameof(secretKey));

        Span<byte> d = stackalloc byte[32];
        Span<byte> z = stackalloc byte[32];
        try
        {
            RandomNumberGenerator.Fill(d);
            RandomNumberGenerator.Fill(z);

            KeyGenInternal(d, z, publicKey, secretKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(d);
            CryptographicOperations.ZeroMemory(z);
        }
    }

    public override void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        ValidateEncapsulationKey(publicKey);
        if (ciphertext.Length < CiphertextBytes)
            throw new ArgumentException("Ciphertext buffer too small.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretBytes)
            throw new ArgumentException("Shared secret buffer too small.", nameof(sharedSecret));

        Span<byte> m = stackalloc byte[32];
        try
        {
            RandomNumberGenerator.Fill(m);

            EncapsInternal(publicKey, m, ciphertext, sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(m);
        }
    }

    public override void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        ValidateDecapsulationInputs(secretKey, ciphertext);
        if (sharedSecret.Length < SharedSecretBytes)
            throw new ArgumentException("Shared secret buffer too small.", nameof(sharedSecret));

        DecapsInternal(secretKey, ciphertext, sharedSecret);
    }

    /// <summary>Deterministic key generation for NIST ACVP KAT test vectors.</summary>
    internal void GenerateKeyPairDerand(
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> z,
        Span<byte> publicKey,
        Span<byte> secretKey)
    {
        if (d.Length != 32) throw new ArgumentException("Seed d must be 32 bytes.", nameof(d));
        if (z.Length != 32) throw new ArgumentException("Seed z must be 32 bytes.", nameof(z));
        if (publicKey.Length < PublicKeyBytes) throw new ArgumentException("Public key buffer too small.", nameof(publicKey));
        if (secretKey.Length < SecretKeyBytes) throw new ArgumentException("Secret key buffer too small.", nameof(secretKey));

        KeyGenInternal(d, z, publicKey, secretKey);
    }

    /// <summary>Deterministic encapsulation for NIST ACVP KAT test vectors.</summary>
    internal void EncapsulateDerand(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> m,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        if (m.Length != 32) throw new ArgumentException("Randomness m must be 32 bytes.", nameof(m));
        ValidateEncapsulationKey(publicKey);
        if (ciphertext.Length < CiphertextBytes) throw new ArgumentException("Ciphertext buffer too small.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretBytes) throw new ArgumentException("Shared secret buffer too small.", nameof(sharedSecret));

        EncapsInternal(publicKey, m, ciphertext, sharedSecret);
    }

    // Static convenience helpers
    public static void GenerateKeys(Span<byte> publicKey, Span<byte> secretKey) => MlKem768.GenerateKeyPair(publicKey, secretKey);
    public static void EncapsulateSecret(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret) => MlKem768.Encapsulate(publicKey, ciphertext, sharedSecret);
    public static void DecapsulateSecret(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret) => MlKem768.Decapsulate(secretKey, ciphertext, sharedSecret);
}
