namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Composable, zero-allocation hybrid Key Encapsulation Mechanism (KEM) combiner.
/// Combines two independent <see cref="IKeyEncapsulationMechanism"/> primitives using a streaming
/// domain-separated SHA3-256 combiner over <c>ss1 || ss2 || ct1 || ct2 || SHA3-256(pk1 || pk2) || domainLabel</c>.
/// </summary>
public sealed class HybridKem : IKeyEncapsulationMechanism
{
    private const int MaxComponentSharedSecretBytes = 64;
    private const int PkHashBytes = 32;

    private readonly byte[] _domainLabel;

    /// <summary>
    /// Built-in NIST Level 5 hybrid combining FIPS 203 ML-KEM-1024 with RFC 7748 X25519.
    /// </summary>
    public static HybridKem MlKem1024X25519 { get; } = new(
        KemAlgorithm.MlKem1024X25519,
        "ML-KEM-1024+X25519",
        MlKemEngine.MlKem1024,
        X25519Kem.Instance);

    /// <summary>
    /// Built-in dual-PQC NIST Level 5 hybrid combining structured Module-LWE (ML-KEM-1024)
    /// with unstructured LWE (FrodoKEM-1344-AES).
    /// </summary>
    public static HybridKem MlKem1024FrodoKem1344 { get; } = new(
        KemAlgorithm.MlKem1024FrodoKem1344,
        "ML-KEM-1024+FrodoKEM-1344-AES",
        MlKemEngine.MlKem1024,
        FrodoKemEngine.FrodoKem1344Aes);

    /// <summary>
    /// Built-in dual-PQC NIST Level 5 hybrid combining Module-LWE (ML-KEM-1024)
    /// with code-based Quasi-Cyclic Syndrome Decoding (HQC-256) for zero common mathematical assumptions.
    /// </summary>
    public static HybridKem MlKem1024Hqc256 { get; } = new(
        KemAlgorithm.MlKem1024Hqc256,
        "ML-KEM-1024+HQC-256",
        MlKemEngine.MlKem1024,
        HqcEngine.Hqc256);

    public IKeyEncapsulationMechanism Primary { get; }
    public IKeyEncapsulationMechanism Secondary { get; }

    public KemAlgorithm Algorithm { get; }
    public string AlgorithmName { get; }

    public int PublicKeySizeInBytes { get; }
    public int SecretKeySizeInBytes { get; }
    public int CiphertextSizeInBytes { get; }
    public int SharedSecretSizeInBytes => 32;

    /// <summary>The domain separation label bound into the SHA3-256 combiner.</summary>
    public ReadOnlySpan<byte> DomainLabel => _domainLabel;

    /// <summary>
    /// Composes two KEMs into a single <see cref="IKeyEncapsulationMechanism"/> with optional domain separation.
    /// </summary>
    public HybridKem(
        IKeyEncapsulationMechanism primary,
        IKeyEncapsulationMechanism secondary,
        ReadOnlySpan<byte> domainLabel = default)
        : this(
            KemAlgorithm.CustomHybrid,
            $"{(primary ?? throw new ArgumentNullException(nameof(primary))).AlgorithmName}+{(secondary ?? throw new ArgumentNullException(nameof(secondary))).AlgorithmName}",
            primary,
            secondary,
            domainLabel)
    {
    }

    internal HybridKem(
        KemAlgorithm algorithm,
        string algorithmName,
        IKeyEncapsulationMechanism primary,
        IKeyEncapsulationMechanism secondary,
        ReadOnlySpan<byte> domainLabel = default)
    {
        ArgumentNullException.ThrowIfNull(primary);
        ArgumentNullException.ThrowIfNull(secondary);

        if ((uint)primary.SharedSecretSizeInBytes > MaxComponentSharedSecretBytes || primary.SharedSecretSizeInBytes <= 0)
            throw new ArgumentOutOfRangeException(nameof(primary), $"Primary shared secret size must be in 1..{MaxComponentSharedSecretBytes} bytes.");
        if ((uint)secondary.SharedSecretSizeInBytes > MaxComponentSharedSecretBytes || secondary.SharedSecretSizeInBytes <= 0)
            throw new ArgumentOutOfRangeException(nameof(secondary), $"Secondary shared secret size must be in 1..{MaxComponentSharedSecretBytes} bytes.");

        Algorithm = algorithm;
        AlgorithmName = algorithmName;
        Primary = primary;
        Secondary = secondary;

        PublicKeySizeInBytes = checked(primary.PublicKeySizeInBytes + secondary.PublicKeySizeInBytes);
        SecretKeySizeInBytes = checked(primary.SecretKeySizeInBytes + secondary.SecretKeySizeInBytes + PkHashBytes);
        CiphertextSizeInBytes = checked(primary.CiphertextSizeInBytes + secondary.CiphertextSizeInBytes);

        if (algorithm != KemAlgorithm.CustomHybrid)
        {
            string algBinding = $"Glacier.HybridKem.v1|{primary.AlgorithmName}+{secondary.AlgorithmName}";
            if (domainLabel.IsEmpty)
            {
                _domainLabel = Encoding.UTF8.GetBytes(algBinding);
            }
            else
            {
                byte[] prefix = Encoding.UTF8.GetBytes($"{algBinding}|");
                _domainLabel = new byte[prefix.Length + domainLabel.Length];
                prefix.CopyTo(_domainLabel.AsSpan());
                domainLabel.CopyTo(_domainLabel.AsSpan(prefix.Length));
            }
        }
        else
        {
            // Length-delimit custom component names and caller label so delimiters inside AlgorithmName cannot collide.
            byte[] headerPrefix = "Glacier.HybridKem.v1|"u8.ToArray();
            byte[] p1Bytes = Encoding.UTF8.GetBytes(primary.AlgorithmName);
            byte[] p2Bytes = Encoding.UTF8.GetBytes(secondary.AlgorithmName);
            int totalLen = headerPrefix.Length + 4 + p1Bytes.Length + 4 + p2Bytes.Length + 4 + domainLabel.Length;
            _domainLabel = new byte[totalLen];

            int off = 0;
            headerPrefix.CopyTo(_domainLabel.AsSpan(off)); off += headerPrefix.Length;
            BinaryPrimitives.WriteInt32LittleEndian(_domainLabel.AsSpan(off, 4), p1Bytes.Length); off += 4;
            p1Bytes.CopyTo(_domainLabel.AsSpan(off)); off += p1Bytes.Length;
            BinaryPrimitives.WriteInt32LittleEndian(_domainLabel.AsSpan(off, 4), p2Bytes.Length); off += 4;
            p2Bytes.CopyTo(_domainLabel.AsSpan(off)); off += p2Bytes.Length;
            BinaryPrimitives.WriteInt32LittleEndian(_domainLabel.AsSpan(off, 4), domainLabel.Length); off += 4;
            if (!domainLabel.IsEmpty)
            {
                domainLabel.CopyTo(_domainLabel.AsSpan(off));
            }
        }
    }

    /// <summary>Generates a <see cref="KemKeyPair"/> backed by <see cref="Memory.SecureMemory"/>.</summary>
    public KemKeyPair CreateKeyPair() => KemFactory.CreateKeyPair(this);

    public void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length < PublicKeySizeInBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeySizeInBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeySizeInBytes} bytes.", nameof(secretKey));

        int pk1Len = Primary.PublicKeySizeInBytes;
        int pk2Len = Secondary.PublicKeySizeInBytes;
        int sk1Len = Primary.SecretKeySizeInBytes;
        int sk2Len = Secondary.SecretKeySizeInBytes;

        Span<byte> pk1 = publicKey.Slice(0, pk1Len);
        Span<byte> pk2 = publicKey.Slice(pk1Len, pk2Len);
        Span<byte> sk1 = secretKey.Slice(0, sk1Len);
        Span<byte> sk2 = secretKey.Slice(sk1Len, sk2Len);
        Span<byte> pkHashDest = secretKey.Slice(sk1Len + sk2Len, PkHashBytes);

        Primary.GenerateKeyPair(pk1, sk1);
        Secondary.GenerateKeyPair(pk2, sk2);

        KeccakSponge.Sha3_256(publicKey.Slice(0, PublicKeySizeInBytes), pkHashDest);
    }

    public void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (publicKey.Length != PublicKeySizeInBytes)
            throw new ArgumentException($"Encapsulation key must be {PublicKeySizeInBytes} bytes.", nameof(publicKey));
        if (ciphertext.Length < CiphertextSizeInBytes)
            throw new ArgumentException($"Ciphertext buffer must be at least {CiphertextSizeInBytes} bytes.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretSizeInBytes)
            throw new ArgumentException($"Shared secret buffer must be at least {SharedSecretSizeInBytes} bytes.", nameof(sharedSecret));

        int pk1Len = Primary.PublicKeySizeInBytes;
        int pk2Len = Secondary.PublicKeySizeInBytes;
        int ct1Len = Primary.CiphertextSizeInBytes;
        int ct2Len = Secondary.CiphertextSizeInBytes;
        int ss1Len = Primary.SharedSecretSizeInBytes;
        int ss2Len = Secondary.SharedSecretSizeInBytes;

        ReadOnlySpan<byte> pk1 = publicKey.Slice(0, pk1Len);
        ReadOnlySpan<byte> pk2 = publicKey.Slice(pk1Len, pk2Len);
        Span<byte> ct1 = ciphertext.Slice(0, ct1Len);
        Span<byte> ct2 = ciphertext.Slice(ct1Len, ct2Len);

        Span<byte> ss1 = stackalloc byte[MaxComponentSharedSecretBytes];
        Span<byte> ss2 = stackalloc byte[MaxComponentSharedSecretBytes];
        Span<byte> pkHash = stackalloc byte[PkHashBytes];
        try
        {
            Span<byte> ss1Slice = ss1.Slice(0, ss1Len);
            Span<byte> ss2Slice = ss2.Slice(0, ss2Len);

            Primary.Encapsulate(pk1, ct1, ss1Slice);
            Secondary.Encapsulate(pk2, ct2, ss2Slice);
            KeccakSponge.Sha3_256(publicKey, pkHash);

            CombineSecrets(ss1Slice, ss2Slice, ct1, ct2, pkHash, sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ss1);
            CryptographicOperations.ZeroMemory(ss2);
            CryptographicOperations.ZeroMemory(pkHash);
        }
    }

    public void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (secretKey.Length != SecretKeySizeInBytes)
            throw new ArgumentException($"Decapsulation key must be {SecretKeySizeInBytes} bytes.", nameof(secretKey));
        if (ciphertext.Length != CiphertextSizeInBytes)
            throw new ArgumentException($"Ciphertext must be {CiphertextSizeInBytes} bytes.", nameof(ciphertext));
        if (sharedSecret.Length < SharedSecretSizeInBytes)
            throw new ArgumentException($"Shared secret buffer must be at least {SharedSecretSizeInBytes} bytes.", nameof(sharedSecret));

        int sk1Len = Primary.SecretKeySizeInBytes;
        int sk2Len = Secondary.SecretKeySizeInBytes;
        int ct1Len = Primary.CiphertextSizeInBytes;
        int ct2Len = Secondary.CiphertextSizeInBytes;
        int ss1Len = Primary.SharedSecretSizeInBytes;
        int ss2Len = Secondary.SharedSecretSizeInBytes;

        ReadOnlySpan<byte> sk1 = secretKey.Slice(0, sk1Len);
        ReadOnlySpan<byte> sk2 = secretKey.Slice(sk1Len, sk2Len);
        ReadOnlySpan<byte> pkHash = secretKey.Slice(sk1Len + sk2Len, PkHashBytes);
        ReadOnlySpan<byte> ct1 = ciphertext.Slice(0, ct1Len);
        ReadOnlySpan<byte> ct2 = ciphertext.Slice(ct1Len, ct2Len);

        Span<byte> ss1 = stackalloc byte[MaxComponentSharedSecretBytes];
        Span<byte> ss2 = stackalloc byte[MaxComponentSharedSecretBytes];
        try
        {
            Span<byte> ss1Slice = ss1.Slice(0, ss1Len);
            Span<byte> ss2Slice = ss2.Slice(0, ss2Len);

            Primary.Decapsulate(sk1, ct1, ss1Slice);
            Secondary.Decapsulate(sk2, ct2, ss2Slice);

            CombineSecrets(ss1Slice, ss2Slice, ct1, ct2, pkHash, sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ss1);
            CryptographicOperations.ZeroMemory(ss2);
        }
    }

    private void CombineSecrets(
        ReadOnlySpan<byte> ss1,
        ReadOnlySpan<byte> ss2,
        ReadOnlySpan<byte> ct1,
        ReadOnlySpan<byte> ct2,
        ReadOnlySpan<byte> pkHash,
        Span<byte> sharedSecret)
    {
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(ss1);
        sponge.Absorb(ss2);
        sponge.Absorb(ct1);
        sponge.Absorb(ct2);
        sponge.Absorb(pkHash);
        sponge.Absorb(_domainLabel);
        sponge.Pad(0x06);
        sponge.Squeeze(sharedSecret.Slice(0, SharedSecretSizeInBytes));
    }
}
