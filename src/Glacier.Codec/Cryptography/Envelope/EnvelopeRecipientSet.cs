namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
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

    private readonly Lock _sync = new();
    private readonly List<KemTarget> _kems = new();
    private readonly List<PassphraseTarget> _passphrases = new();
    private bool _disposed;

    /// <summary>Total number of configured recipients.</summary>
    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _kems.Count + _passphrases.Count;
            }
        }
    }

    internal (KemTarget[] Kems, PassphraseTarget[] Passphrases) Snapshot()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return (_kems.ToArray(), _passphrases.ToArray());
        }
    }

    /// <summary>Adds a PQC/hybrid KEM recipient public key.</summary>
    public EnvelopeRecipientSet AddKem(KemAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        if (!KemFactory.TryCreate(algorithm, out IKeyEncapsulationMechanism? kem))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unsupported or custom KEM algorithm: {algorithm}.");
        }

        if (publicKey.Length != kem.PublicKeySizeInBytes)
        {
            throw new ArgumentException($"Public key for {kem.AlgorithmName} must be exactly {kem.PublicKeySizeInBytes} bytes (received {publicKey.Length}).", nameof(publicKey));
        }

        byte[] pkCopy = publicKey.ToArray();
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCapacityForOneMoreUnsafe(addingPassphrase: false);
            _kems.Add(new KemTarget(algorithm, kem, pkCopy));
        }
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
        if (passphrase.IsEmpty)
            throw new ArgumentException("Passphrase must not be empty.", nameof(passphrase));

        EnvelopeArgon2idParameters p = parameters ?? EnvelopeArgon2idParameters.Default;
        SecureMemory? secret = EncodeCharsToSecureMemory(passphrase);
        try
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                EnsureCapacityForOneMoreUnsafe(addingPassphrase: true);
                _passphrases.Add(new PassphraseTarget(secret, p));
                secret = null;
            }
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
        if (passphraseUtf8.IsEmpty)
            throw new ArgumentException("Passphrase must not be empty.", nameof(passphraseUtf8));

        EnvelopeArgon2idParameters p = parameters ?? EnvelopeArgon2idParameters.Default;
        SecureMemory? secret = new SecureMemory(passphraseUtf8);
        try
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                EnsureCapacityForOneMoreUnsafe(addingPassphrase: true);
                _passphrases.Add(new PassphraseTarget(secret, p));
                secret = null;
            }
            return this;
        }
        finally
        {
            secret?.Dispose();
        }
    }

    private void EnsureCapacityForOneMoreUnsafe(bool addingPassphrase)
    {
        if (_kems.Count + _passphrases.Count >= EnvelopeConstants.MaxRecipientCount)
        {
            throw new InvalidOperationException($"Cannot exceed {EnvelopeConstants.MaxRecipientCount} recipients per envelope.");
        }

        if (addingPassphrase && _passphrases.Count >= EnvelopeConstants.MaxArgon2idSlots)
        {
            throw new InvalidOperationException($"Cannot exceed {EnvelopeConstants.MaxArgon2idSlots} Argon2id passphrase slots per envelope.");
        }
    }

    internal static SecureMemory EncodeCharsToSecureMemory(ReadOnlySpan<char> chars)
    {
        if (chars.IsEmpty)
        {
            throw new ArgumentException("Passphrase must not be empty.", nameof(chars));
        }

        int byteCount = Encoding.UTF8.GetByteCount(chars);
        if (byteCount == 0)
        {
            throw new ArgumentException("Passphrase must not be empty.", nameof(chars));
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

    /// <summary>Scrubs all held passphrase secrets from unmanaged memory.</summary>
    public void Dispose()
    {
        lock (_sync)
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

    private readonly Lock _sync = new();
    private readonly List<KemCredential> _kems = new();
    private readonly List<PassphraseCredential> _passphrases = new();
    private bool _disposed;

    /// <summary>Total number of credentials stored.</summary>
    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _kems.Count + _passphrases.Count;
            }
        }
    }

    internal (KemCredential[] Kems, PassphraseCredential[] Passphrases) Snapshot()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return (_kems.ToArray(), _passphrases.ToArray());
        }
    }

    /// <summary>Copies a <see cref="KemKeyPair"/> into <see cref="EnvelopeCredentialSet"/>-owned secure memory.</summary>
    public EnvelopeCredentialSet AddKem(in KemKeyPair keyPair)
        => AddKem(keyPair.Algorithm, keyPair.PublicKey, keyPair.SecretKey);

    /// <summary>Copies a KEM public/secret key pair into <see cref="EnvelopeCredentialSet"/>-owned secure memory.</summary>
    public EnvelopeCredentialSet AddKem(KemAlgorithm algorithm, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> secretKey)
    {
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

        byte[] pkCopy = publicKey.ToArray();
        var skCopy = new SecureMemory(secretKey);
        try
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _kems.Add(new KemCredential(algorithm, kem, pkCopy, skCopy));
                skCopy = null;
            }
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
        if (passphrase.IsEmpty)
            throw new ArgumentException("Passphrase must not be empty.", nameof(passphrase));
        SecureMemory? mem = EnvelopeRecipientSet.EncodeCharsToSecureMemory(passphrase);
        try
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _passphrases.Add(new PassphraseCredential(mem));
                mem = null;
            }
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
        if (passphraseUtf8.IsEmpty)
            throw new ArgumentException("Passphrase must not be empty.", nameof(passphraseUtf8));
        SecureMemory? mem = new SecureMemory(passphraseUtf8);
        try
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _passphrases.Add(new PassphraseCredential(mem));
                mem = null;
            }
            return this;
        }
        finally
        {
            mem?.Dispose();
        }
    }

    /// <summary>Zeroizes and frees all owned secret keys and passphrases.</summary>
    public void Dispose()
    {
        lock (_sync)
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
}
