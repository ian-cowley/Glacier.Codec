namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Memory;

/// <summary>
/// Collects target recipients (PQC KEM public keys and Argon2id passphrases) for sealing a GlacierEnvelope.
/// Passphrase bytes are stored exclusively in <see cref="SecureMemory"/> and scrubbed on <see cref="Dispose"/>.
/// </summary>
public sealed class EnvelopeRecipientSet : IDisposable
{
    internal readonly struct KemTarget
    {
        public readonly KemAlgorithm Algorithm;
        public readonly IKeyEncapsulationMechanism Kem;
        public readonly byte[] PublicKey;

        public KemTarget(KemAlgorithm algorithm, IKeyEncapsulationMechanism kem, byte[] publicKey)
        {
            Algorithm = algorithm;
            Kem = kem;
            PublicKey = publicKey;
        }
    }

    internal readonly struct PassphraseTarget
    {
        public readonly SecureMemory? Utf8Secret;
        public readonly EnvelopeArgon2idParameters Parameters;

        public PassphraseTarget(SecureMemory? utf8Secret, EnvelopeArgon2idParameters parameters)
        {
            Utf8Secret = utf8Secret;
            Parameters = parameters;
        }
    }

    private readonly List<KemTarget> _kems = new();
    private readonly List<PassphraseTarget> _passphrases = new();
    private bool _disposed;

    /// <summary>Total number of configured recipients.</summary>
    public int Count => _kems.Count + _passphrases.Count;

    internal IReadOnlyList<KemTarget> Kems => _kems;
    internal IReadOnlyList<PassphraseTarget> Passphrases => _passphrases;

    /// <summary>Adds a PQC/hybrid KEM recipient public key.</summary>
    public EnvelopeRecipientSet AddKem(KemAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        ThrowIfDisposed();
        EnsureCapacityForOneMore(addingPassphrase: false);

        if (!KemFactory.TryCreate(algorithm, out IKeyEncapsulationMechanism? kem))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unsupported or custom KEM algorithm: {algorithm}.");
        }

        if (publicKey.Length != kem.PublicKeySizeInBytes)
        {
            throw new ArgumentException($"Public key for {kem.AlgorithmName} must be exactly {kem.PublicKeySizeInBytes} bytes (received {publicKey.Length}).", nameof(publicKey));
        }

        _kems.Add(new KemTarget(algorithm, kem, publicKey.ToArray()));
        return this;
    }

    /// <summary>Adds a PQC/hybrid KEM recipient using the public key from <paramref name="keyPair"/>.</summary>
    public EnvelopeRecipientSet AddKem(in KemKeyPair keyPair)
        => AddKem(keyPair.Algorithm, keyPair.PublicKey);

    /// <summary>
    /// Adds an Argon2id passphrase recipient from a character span without retaining any <see cref="string"/> secret.
    /// </summary>
    public EnvelopeRecipientSet AddPassphrase(
        ReadOnlySpan<char> passphrase,
        EnvelopeArgon2idParameters? parameters = null)
    {
        ThrowIfDisposed();
        EnsureCapacityForOneMore(addingPassphrase: true);

        EnvelopeArgon2idParameters p = parameters ?? EnvelopeArgon2idParameters.Default;
        SecureMemory? secret = EncodeCharsToSecureMemory(passphrase);
        try
        {
            _passphrases.Add(new PassphraseTarget(secret, p));
            secret = null;
            return this;
        }
        finally
        {
            secret?.Dispose();
        }
    }

    /// <summary>Adds an Argon2id passphrase recipient from raw UTF-8/byte secret material.</summary>
    public EnvelopeRecipientSet AddPassphrase(
        ReadOnlySpan<byte> passphraseUtf8,
        EnvelopeArgon2idParameters? parameters = null)
    {
        ThrowIfDisposed();
        EnsureCapacityForOneMore(addingPassphrase: true);

        EnvelopeArgon2idParameters p = parameters ?? EnvelopeArgon2idParameters.Default;
        SecureMemory? secret = passphraseUtf8.IsEmpty ? null : new SecureMemory(passphraseUtf8);
        try
        {
            _passphrases.Add(new PassphraseTarget(secret, p));
            secret = null;
            return this;
        }
        finally
        {
            secret?.Dispose();
        }
    }

    private void EnsureCapacityForOneMore(bool addingPassphrase)
    {
        if (Count >= EnvelopeConstants.MaxRecipientCount)
        {
            throw new InvalidOperationException($"Cannot exceed {EnvelopeConstants.MaxRecipientCount} recipients per envelope.");
        }

        if (addingPassphrase && _passphrases.Count >= EnvelopeConstants.MaxArgon2idSlots)
        {
            throw new InvalidOperationException($"Cannot exceed {EnvelopeConstants.MaxArgon2idSlots} Argon2id passphrase slots per envelope.");
        }
    }

    internal static SecureMemory? EncodeCharsToSecureMemory(ReadOnlySpan<char> chars)
    {
        if (chars.IsEmpty)
        {
            return null;
        }

        int byteCount = Encoding.UTF8.GetByteCount(chars);
        if (byteCount == 0)
        {
            return null;
        }

        var mem = new SecureMemory(byteCount);
        try
        {
            int written = Encoding.UTF8.GetBytes(chars, mem.Span);
            if (written != byteCount)
            {
                throw new CryptographicException("UTF-8 encoding length mismatch.");
            }

            return mem;
        }
        catch
        {
            mem.Dispose();
            throw;
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    /// <summary>Scrubs all held passphrase secrets from unmanaged memory.</summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            foreach (PassphraseTarget target in _passphrases)
            {
                target.Utf8Secret?.Dispose();
            }

            _passphrases.Clear();
            _kems.Clear();
        }
    }
}

/// <summary>
/// Holds decryption credentials (PQC KEM key pairs and/or Argon2id passphrases) in <see cref="SecureMemory"/>.
/// Copies KEM key material on insertion so disposing the caller's <see cref="KemKeyPair"/> remains safe.
/// </summary>
public sealed class EnvelopeCredentialSet : IDisposable
{
    internal readonly struct KemCredential
    {
        public readonly KemAlgorithm Algorithm;
        public readonly IKeyEncapsulationMechanism Kem;
        public readonly byte[] PublicKey;
        public readonly SecureMemory SecretKey;

        public KemCredential(KemAlgorithm algorithm, IKeyEncapsulationMechanism kem, byte[] publicKey, SecureMemory secretKey)
        {
            Algorithm = algorithm;
            Kem = kem;
            PublicKey = publicKey;
            SecretKey = secretKey;
        }
    }

    internal readonly struct PassphraseCredential
    {
        public readonly SecureMemory? Utf8Secret;

        public PassphraseCredential(SecureMemory? utf8Secret)
        {
            Utf8Secret = utf8Secret;
        }
    }

    private readonly List<KemCredential> _kems = new();
    private readonly List<PassphraseCredential> _passphrases = new();
    private bool _disposed;

    /// <summary>Total number of credentials stored.</summary>
    public int Count => _kems.Count + _passphrases.Count;

    internal IReadOnlyList<KemCredential> Kems => _kems;
    internal IReadOnlyList<PassphraseCredential> Passphrases => _passphrases;

    /// <summary>Copies a <see cref="KemKeyPair"/> into <see cref="EnvelopeCredentialSet"/>-owned secure memory.</summary>
    public EnvelopeCredentialSet AddKem(in KemKeyPair keyPair)
        => AddKem(keyPair.Algorithm, keyPair.PublicKey, keyPair.SecretKey);

    /// <summary>Copies a KEM public/secret key pair into <see cref="EnvelopeCredentialSet"/>-owned secure memory.</summary>
    public EnvelopeCredentialSet AddKem(KemAlgorithm algorithm, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> secretKey)
    {
        ThrowIfDisposed();

        if (!KemFactory.TryCreate(algorithm, out IKeyEncapsulationMechanism? kem))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unsupported or custom KEM algorithm: {algorithm}.");
        }

        if (publicKey.Length != kem.PublicKeySizeInBytes)
        {
            throw new ArgumentException($"Public key for {kem.AlgorithmName} must be exactly {kem.PublicKeySizeInBytes} bytes (received {publicKey.Length}).", nameof(publicKey));
        }

        if (secretKey.Length != kem.SecretKeySizeInBytes)
        {
            throw new ArgumentException($"Secret key for {kem.AlgorithmName} must be exactly {kem.SecretKeySizeInBytes} bytes (received {secretKey.Length}).", nameof(secretKey));
        }

        var skCopy = new SecureMemory(secretKey);
        try
        {
            _kems.Add(new KemCredential(algorithm, kem, publicKey.ToArray(), skCopy));
            skCopy = null;
            return this;
        }
        finally
        {
            skCopy?.Dispose();
        }
    }

    /// <summary>Adds an Argon2id passphrase credential without retaining any <see cref="string"/> secret.</summary>
    public EnvelopeCredentialSet AddPassphrase(ReadOnlySpan<char> passphrase)
    {
        ThrowIfDisposed();
        SecureMemory? mem = EnvelopeRecipientSet.EncodeCharsToSecureMemory(passphrase);
        try
        {
            _passphrases.Add(new PassphraseCredential(mem));
            mem = null;
            return this;
        }
        finally
        {
            mem?.Dispose();
        }
    }

    /// <summary>Adds a raw byte passphrase credential.</summary>
    public EnvelopeCredentialSet AddPassphrase(ReadOnlySpan<byte> passphraseUtf8)
    {
        ThrowIfDisposed();
        SecureMemory? mem = passphraseUtf8.IsEmpty ? null : new SecureMemory(passphraseUtf8);
        try
        {
            _passphrases.Add(new PassphraseCredential(mem));
            mem = null;
            return this;
        }
        finally
        {
            mem?.Dispose();
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    /// <summary>Zeroizes and frees all owned secret keys and passphrases.</summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            foreach (KemCredential kem in _kems)
            {
                kem.SecretKey.Dispose();
            }

            foreach (PassphraseCredential pass in _passphrases)
            {
                pass.Utf8Secret?.Dispose();
            }

            _kems.Clear();
            _passphrases.Clear();
        }
    }
}
