namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using Glacier.Codec.Memory;

/// <summary>
/// Crypto-agile key pair container for any <see cref="ISignatureAlgorithm"/>.
/// Stores the secret signing key in unmanaged zeroed <see cref="SecureMemory"/>.
/// </summary>
public readonly struct SignatureKeyPair : IDisposable
{
    private readonly ISignatureAlgorithm _engine;
    private readonly byte[] _publicKey;
    private readonly SecureMemory _secretKey;

    internal SignatureKeyPair(ISignatureAlgorithm engine, byte[] publicKey, SecureMemory secretKey)
    {
        _engine = engine;
        _publicKey = publicKey;
        _secretKey = secretKey;
    }

    public SignatureAlgorithm Algorithm => _engine.Algorithm;
    public string AlgorithmName => _engine.AlgorithmName;
    public ReadOnlySpan<byte> PublicKey => _publicKey;
    public ReadOnlySpan<byte> SecretKey => _secretKey.ReadOnlySpan;
    public int SignatureSizeInBytes => _engine.SignatureSizeInBytes;

    public void Sign(ReadOnlySpan<byte> message, Span<byte> signature, ReadOnlySpan<byte> context = default)
    {
        using SecureMemoryLease lease = _secretKey.AcquireLease();
        _engine.Sign(lease.ReadOnlySpan, message, signature, context);
    }

    public byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default)
    {
        byte[] sig = new byte[_engine.SignatureSizeInBytes];
        using SecureMemoryLease lease = _secretKey.AcquireLease();
        _engine.Sign(lease.ReadOnlySpan, message, sig, context);
        return sig;
    }

    public void SignDeterministic(ReadOnlySpan<byte> message, Span<byte> signature, ReadOnlySpan<byte> context = default)
    {
        using SecureMemoryLease lease = _secretKey.AcquireLease();
        _engine.SignDeterministic(lease.ReadOnlySpan, message, signature, context);
    }

    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
        => _engine.Verify(_publicKey, message, signature, context);

    public void Dispose() => _secretKey.Dispose();
}
