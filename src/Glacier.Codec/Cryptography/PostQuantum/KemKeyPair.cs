namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using Glacier.Codec.Memory;

/// <summary>
/// Crypto-agile key pair container for any <see cref="IKeyEncapsulationMechanism"/>.
/// Holds the public encapsulation key in a managed buffer and wraps the secret decapsulation key
/// in <see cref="SecureMemory"/> to guarantee zeroization upon disposal.
/// </summary>
public readonly struct KemKeyPair : IDisposable
{
    private readonly IKeyEncapsulationMechanism _engine;
    private readonly byte[] _publicKey;
    private readonly SecureMemory _secretKey;

    internal KemKeyPair(IKeyEncapsulationMechanism engine, byte[] publicKey, SecureMemory secretKey)
    {
        _engine = engine;
        _publicKey = publicKey;
        _secretKey = secretKey;
    }

    /// <summary>Crypto-agility algorithm identifier.</summary>
    public KemAlgorithm Algorithm => _engine.Algorithm;

    /// <summary>Canonical algorithm name.</summary>
    public string AlgorithmName => _engine.AlgorithmName;

    /// <summary>Public encapsulation key.</summary>
    public ReadOnlySpan<byte> PublicKey => _publicKey;

    /// <summary>Secret decapsulation key stored in <see cref="SecureMemory"/>.</summary>
    public ReadOnlySpan<byte> SecretKey => _secretKey.ReadOnlySpan;

    /// <summary>Ciphertext size in bytes produced by <see cref="Encapsulate"/>.</summary>
    public int CiphertextSizeInBytes => _engine.CiphertextSizeInBytes;

    /// <summary>Shared secret size in bytes produced by <see cref="Encapsulate"/> and <see cref="Decapsulate"/>.</summary>
    public int SharedSecretSizeInBytes => _engine.SharedSecretSizeInBytes;

    /// <summary>Encapsulates a shared secret using this key pair's public key.</summary>
    public void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        _engine.Encapsulate(_publicKey, ciphertext, sharedSecret);
    }

    /// <summary>Decapsulates a shared secret from received ciphertext using this key pair's secret key.</summary>
    public void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        using SecureMemoryLease lease = _secretKey.AcquireLease();
        _engine.Decapsulate(lease.ReadOnlySpan, ciphertext, sharedSecret);
    }

    /// <summary>Zeroizes the underlying <see cref="SecureMemory"/> secret key buffer.</summary>
    public void Dispose()
    {
        _secretKey.Dispose();
    }
}
