namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Hashing.Blake3;
using Glacier.Codec.Memory;

/// <summary>
/// Composable, zero-reflection hybrid digital signature combiner pairing two independent
/// <see cref="ISignatureAlgorithm"/> engines with domain-separated BLAKE3 component contexts.
/// Component algorithm identifiers/names and caller context are domain-bound into each sub-signature;
/// component public-key binding relies on the underlying components (e.g., FIPS 204 <c>tr = H(pk)</c>
/// and FIPS 205 <c>PK.seed || PK.root</c>) to preserve v1 secret-key and signature wire compatibility.
/// Fails closed unless BOTH component signatures verify cleanly.
/// </summary>
public sealed class HybridSignature : ISignatureAlgorithm
{
    private static ReadOnlySpan<byte> PrimaryPrefix => "Glacier.HybridSig.v1.Primary"u8;
    private static ReadOnlySpan<byte> SecondaryPrefix => "Glacier.HybridSig.v1.Secondary"u8;

    private readonly byte[] _domainLabel;
    private readonly byte[] _primaryAlgNameBytes;
    private readonly byte[] _secondaryAlgNameBytes;

    /// <summary>
    /// Default Level 5 dual-assumption hybrid combining structured-lattice ML-DSA-87
    /// with stateless hash-based SLH-DSA-SHAKE-256s (signature size 34,419 B).
    /// </summary>
    public static HybridSignature MlDsa87SlhDsaShake256s { get; } = new(
        SignatureAlgorithm.MlDsa87SlhDsaShake256s,
        "ML-DSA-87+SLH-DSA-SHAKE-256s",
        MlDsaEngine.MlDsa87,
        SlhDsaShakeEngine.SlhDsaShake256s);

    public ISignatureAlgorithm Primary { get; }
    public ISignatureAlgorithm Secondary { get; }
    public SignatureAlgorithm Algorithm { get; }
    public string AlgorithmName { get; }
    public int PublicKeySizeInBytes { get; }
    public int SecretKeySizeInBytes { get; }
    public int SignatureSizeInBytes { get; }

    public HybridSignature(
        ISignatureAlgorithm primary,
        ISignatureAlgorithm secondary,
        ReadOnlySpan<byte> domainLabel = default)
        : this(
            SignatureAlgorithm.CustomHybrid,
            $"{(primary ?? throw new ArgumentNullException(nameof(primary))).AlgorithmName}+{(secondary ?? throw new ArgumentNullException(nameof(secondary))).AlgorithmName}",
            primary,
            secondary,
            domainLabel)
    {
    }

    internal HybridSignature(
        SignatureAlgorithm algorithm,
        string algorithmName,
        ISignatureAlgorithm primary,
        ISignatureAlgorithm secondary,
        ReadOnlySpan<byte> domainLabel = default)
    {
        ArgumentNullException.ThrowIfNull(primary);
        ArgumentNullException.ThrowIfNull(secondary);

        Algorithm = algorithm;
        AlgorithmName = algorithmName;
        Primary = primary;
        Secondary = secondary;

        PublicKeySizeInBytes = checked(primary.PublicKeySizeInBytes + secondary.PublicKeySizeInBytes);
        SecretKeySizeInBytes = checked(primary.SecretKeySizeInBytes + secondary.SecretKeySizeInBytes);
        SignatureSizeInBytes = checked(primary.SignatureSizeInBytes + secondary.SignatureSizeInBytes);

        _domainLabel = domainLabel.IsEmpty
            ? Encoding.UTF8.GetBytes($"Glacier.HybridSig.v1|{primary.AlgorithmName}+{secondary.AlgorithmName}")
            : domainLabel.ToArray();
        _primaryAlgNameBytes = Encoding.UTF8.GetBytes(primary.AlgorithmName);
        _secondaryAlgNameBytes = Encoding.UTF8.GetBytes(secondary.AlgorithmName);
    }

    public void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length < PublicKeySizeInBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeySizeInBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeySizeInBytes} bytes.", nameof(secretKey));

        int pk1Len = Primary.PublicKeySizeInBytes;
        int sk1Len = Primary.SecretKeySizeInBytes;

        Primary.GenerateKeyPair(publicKey.Slice(0, pk1Len), secretKey.Slice(0, sk1Len));
        Secondary.GenerateKeyPair(publicKey.Slice(pk1Len, Secondary.PublicKeySizeInBytes), secretKey.Slice(sk1Len, Secondary.SecretKeySizeInBytes));
    }

    public void Sign(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default)
        => SignCore(secretKey, message, signature, context, deterministic: false);

    public void SignDeterministic(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default)
        => SignCore(secretKey, message, signature, context, deterministic: true);

    private void SignCore(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context,
        bool deterministic)
    {
        if (context.Length > 255)
            throw new ArgumentException("Signature context must be at most 255 bytes.", nameof(context));
        if (secretKey.Length != SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key must be {SecretKeySizeInBytes} bytes.", nameof(secretKey));
        if (signature.Length < SignatureSizeInBytes)
            throw new ArgumentException($"Signature buffer must be at least {SignatureSizeInBytes} bytes.", nameof(signature));
        if (signature.Overlaps(secretKey) || signature.Overlaps(message) || signature.Overlaps(context))
            throw new ArgumentException("Signature destination must not overlap input spans.", nameof(signature));

        Span<byte> ctx1 = stackalloc byte[32];
        Span<byte> ctx2 = stackalloc byte[32];
        try
        {
            DeriveComponentContext(PrimaryPrefix, context, ctx1);
            DeriveComponentContext(SecondaryPrefix, context, ctx2);

            ReadOnlySpan<byte> sk1 = secretKey.Slice(0, Primary.SecretKeySizeInBytes);
            ReadOnlySpan<byte> sk2 = secretKey.Slice(Primary.SecretKeySizeInBytes, Secondary.SecretKeySizeInBytes);
            Span<byte> sig1 = signature.Slice(0, Primary.SignatureSizeInBytes);
            Span<byte> sig2 = signature.Slice(Primary.SignatureSizeInBytes, Secondary.SignatureSizeInBytes);

            if (deterministic)
            {
                Primary.SignDeterministic(sk1, message, sig1, ctx1);
                Secondary.SignDeterministic(sk2, message, sig2, ctx2);
            }
            else
            {
                Primary.Sign(sk1, message, sig1, ctx1);
                Secondary.Sign(sk2, message, sig2, ctx2);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ctx1);
            CryptographicOperations.ZeroMemory(ctx2);
        }
    }

    public bool Verify(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
            throw new ArgumentException("Signature context must be at most 255 bytes.", nameof(context));
        if (publicKey.Length != PublicKeySizeInBytes || signature.Length != SignatureSizeInBytes)
            return false;

        Span<byte> ctx1 = stackalloc byte[32];
        Span<byte> ctx2 = stackalloc byte[32];
        try
        {
            DeriveComponentContext(PrimaryPrefix, context, ctx1);
            DeriveComponentContext(SecondaryPrefix, context, ctx2);

            ReadOnlySpan<byte> pk1 = publicKey.Slice(0, Primary.PublicKeySizeInBytes);
            ReadOnlySpan<byte> pk2 = publicKey.Slice(Primary.PublicKeySizeInBytes, Secondary.PublicKeySizeInBytes);
            ReadOnlySpan<byte> sig1 = signature.Slice(0, Primary.SignatureSizeInBytes);
            ReadOnlySpan<byte> sig2 = signature.Slice(Primary.SignatureSizeInBytes, Secondary.SignatureSizeInBytes);

            bool ok1 = Primary.Verify(pk1, message, sig1, ctx1);
            bool ok2 = Secondary.Verify(pk2, message, sig2, ctx2);
            return ok1 & ok2;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ctx1);
            CryptographicOperations.ZeroMemory(ctx2);
        }
    }

    private void DeriveComponentContext(ReadOnlySpan<byte> rolePrefix, ReadOnlySpan<byte> callerContext, Span<byte> dest32)
    {
        int totalLen = checked(
            rolePrefix.Length
            + 2
            + 16
            + _primaryAlgNameBytes.Length
            + _secondaryAlgNameBytes.Length
            + _domainLabel.Length
            + callerContext.Length);

        SlabLease lease = totalLen > 512 ? UnmanagedSlabPool.Shared.Rent(totalLen) : default;
        Span<byte> input = totalLen <= 512 ? stackalloc byte[totalLen] : lease.Span.Slice(0, totalLen);

        try
        {
            int pos = 0;
            rolePrefix.CopyTo(input.Slice(pos, rolePrefix.Length));
            pos += rolePrefix.Length;

            input[pos++] = (byte)Primary.Algorithm;
            input[pos++] = (byte)Secondary.Algorithm;

            BinaryPrimitives.WriteInt32LittleEndian(input.Slice(pos, 4), _primaryAlgNameBytes.Length);
            pos += 4;
            _primaryAlgNameBytes.CopyTo(input.Slice(pos, _primaryAlgNameBytes.Length));
            pos += _primaryAlgNameBytes.Length;

            BinaryPrimitives.WriteInt32LittleEndian(input.Slice(pos, 4), _secondaryAlgNameBytes.Length);
            pos += 4;
            _secondaryAlgNameBytes.CopyTo(input.Slice(pos, _secondaryAlgNameBytes.Length));
            pos += _secondaryAlgNameBytes.Length;

            BinaryPrimitives.WriteInt32LittleEndian(input.Slice(pos, 4), _domainLabel.Length);
            pos += 4;
            _domainLabel.CopyTo(input.Slice(pos, _domainLabel.Length));
            pos += _domainLabel.Length;

            BinaryPrimitives.WriteInt32LittleEndian(input.Slice(pos, 4), callerContext.Length);
            pos += 4;
            callerContext.CopyTo(input.Slice(pos, callerContext.Length));

            Blake3Hasher.Hash(input, dest32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            lease.Dispose();
        }
    }
}
