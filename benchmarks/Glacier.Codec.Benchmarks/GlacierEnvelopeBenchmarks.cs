namespace Glacier.Codec.Benchmarks;

using System;
using System.IO;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.PostQuantum;

[MemoryDiagnoser]
[BenchmarkCategory("Cryptography", "Envelope")]
public class GlacierEnvelopeBenchmarks : IDisposable
{
    private const int PayloadSize = 1024 * 1024; // 1 MB
    private static ReadOnlySpan<byte> Passphrase => "benchmark-rfc9106-strong-passphrase"u8;

    private byte[] _plaintext = null!;
    private byte[] _aad = null!;

    private KemKeyPair _kemKeyPair;
    private SignatureKeyPair _sigKeyPair;

    private EnvelopeRecipientSet _unsignedKemRecipients = null!;
    private EnvelopeCredentialSet _unsignedKemCreds = null!;
    private byte[] _unsignedSpanEnvBuf = null!;
    private byte[] _unsignedEnvelope = null!;

    private EnvelopeSigningCredentials _signingCreds = null!;
    private EnvelopeVerifierSet _verifierSet = null!;
    private EnvelopeEncryptionOptions _signedEncOpts = null!;
    private EnvelopeDecryptionOptions _signedDecOpts = null!;
    private byte[] _signedSpanEnvBuf = null!;
    private byte[] _signedEnvelope = null!;

    private EnvelopeRecipientSet _passphraseRecipients = null!;
    private EnvelopeCredentialSet _passphraseCreds = null!;
    private byte[] _passphrasePlaintext = null!;
    private byte[] _passphraseEnvelope = null!;
    private byte[] _passphraseDecBuf = null!;

    private byte[] _decryptedBuf = null!;
    private MemoryStream _streamOut = null!;

    [GlobalSetup]
    public void Setup()
    {
        _plaintext = new byte[PayloadSize];
        _decryptedBuf = new byte[PayloadSize];
        _aad = "glacier-envelope-bench-aad"u8.ToArray();
        Random.Shared.NextBytes(_plaintext);

        _kemKeyPair = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        _sigKeyPair = GlacierEnvelope.CreateSigningKeyPair(SignatureAlgorithm.MlDsa65);

        _unsignedKemRecipients = new EnvelopeRecipientSet().AddKem(_kemKeyPair);
        _unsignedKemCreds = new EnvelopeCredentialSet().AddKem(_kemKeyPair);
        _unsignedSpanEnvBuf = new byte[GlacierEnvelope.GetMaxEncryptedLength(PayloadSize, _unsignedKemRecipients)];
        int uLen = GlacierEnvelope.Encrypt(_plaintext, _unsignedSpanEnvBuf, _unsignedKemRecipients, _aad);
        _unsignedEnvelope = _unsignedSpanEnvBuf.AsSpan(0, uLen).ToArray();

        _signingCreds = new EnvelopeSigningCredentials(_sigKeyPair);
        _verifierSet = new EnvelopeVerifierSet().AddSigner(_sigKeyPair);
        _signedEncOpts = new EnvelopeEncryptionOptions { SigningCredentials = _signingCreds };
        _signedDecOpts = EnvelopeDecryptionOptions.CreateStrictSigned(_verifierSet);
        _signedSpanEnvBuf = new byte[GlacierEnvelope.GetMaxEncryptedLength(PayloadSize, _unsignedKemRecipients, _signedEncOpts)];
        int sLen = GlacierEnvelope.Encrypt(_plaintext, _signedSpanEnvBuf, _unsignedKemRecipients, _aad, _signedEncOpts);
        _signedEnvelope = _signedSpanEnvBuf.AsSpan(0, sLen).ToArray();

        _passphrasePlaintext = new byte[65536];
        _passphraseDecBuf = new byte[65536];
        Random.Shared.NextBytes(_passphrasePlaintext);
        _passphraseRecipients = new EnvelopeRecipientSet().AddPassphrase(Passphrase, EnvelopeArgon2idParameters.Default);
        _passphraseCreds = new EnvelopeCredentialSet().AddPassphrase(Passphrase);
        _passphraseEnvelope = GlacierEnvelope.Encrypt(_passphrasePlaintext, _passphraseRecipients, _aad);

        _streamOut = new MemoryStream(PayloadSize + 65536);
    }

    [Benchmark(Description = "GlacierEnvelope Span Encrypt (1 MB, ML-KEM-768, Unsigned)")]
    public int Envelope_Span_Encrypt_Unsigned()
        => GlacierEnvelope.Encrypt(_plaintext, _unsignedSpanEnvBuf, _unsignedKemRecipients, _aad);

    [Benchmark(Description = "GlacierEnvelope Span Decrypt (1 MB, ML-KEM-768, Unsigned)")]
    public int Envelope_Span_Decrypt_Unsigned()
        => GlacierEnvelope.Decrypt(_unsignedEnvelope, _decryptedBuf, _unsignedKemCreds, _aad);

    [Benchmark(Description = "GlacierEnvelope Span Encrypt (1 MB, ML-KEM-768 + ML-DSA-65 Signed)")]
    public int Envelope_Span_Encrypt_Signed()
        => GlacierEnvelope.Encrypt(_plaintext, _signedSpanEnvBuf, _unsignedKemRecipients, _aad, _signedEncOpts);

    [Benchmark(Description = "GlacierEnvelope Span VerifySignature (1 MB, ML-DSA-65, No DEK)")]
    public bool Envelope_Span_VerifySignature()
        => GlacierEnvelope.VerifySignature(_signedEnvelope, _verifierSet);

    [Benchmark(Description = "GlacierEnvelope Span Decrypt (1 MB, Strict Signed)")]
    public int Envelope_Span_Decrypt_Signed()
        => GlacierEnvelope.Decrypt(_signedEnvelope, _decryptedBuf, _unsignedKemCreds, _aad, _signedDecOpts);

    [Benchmark(Description = "GlacierEnvelope Stream Encrypt (1 MB, ML-KEM-768)")]
    public long Envelope_Stream_Encrypt()
    {
        using var src = new MemoryStream(_plaintext, writable: false);
        _streamOut.SetLength(0);
        GlacierEnvelope.Encrypt(src, _streamOut, _unsignedKemRecipients, _aad);
        return _streamOut.Length;
    }

    [Benchmark(Description = "GlacierEnvelope Stream Decrypt (1 MB, Strict Signed)")]
    public long Envelope_Stream_Decrypt_Signed()
    {
        using var src = new MemoryStream(_signedEnvelope, writable: false);
        _streamOut.SetLength(0);
        GlacierEnvelope.Decrypt(src, _streamOut, _unsignedKemCreds, _aad, _signedDecOpts);
        return _streamOut.Length;
    }

    [Benchmark(Description = "GlacierEnvelope Stream RotateDataKey (1 MB, Unsigned)")]
    public long Envelope_Stream_RotateDataKey()
    {
        using var src = new MemoryStream(_unsignedEnvelope, writable: false);
        _streamOut.SetLength(0);
        GlacierEnvelope.RotateDataKey(src, _streamOut, _unsignedKemCreds, _unsignedKemRecipients, _aad);
        return _streamOut.Length;
    }

    [Benchmark(Description = "GlacierEnvelope Passphrase Encrypt (64 KB, Argon2id 64 MiB t=3)")]
    public int Envelope_Passphrase_Encrypt()
    {
        byte[] env = GlacierEnvelope.Encrypt(_passphrasePlaintext, _passphraseRecipients, _aad);
        return env.Length;
    }

    [Benchmark(Description = "GlacierEnvelope Passphrase Decrypt (64 KB, Argon2id 64 MiB t=3)")]
    public int Envelope_Passphrase_Decrypt()
        => GlacierEnvelope.Decrypt(_passphraseEnvelope, _passphraseDecBuf, _passphraseCreds, _aad);

    [GlobalCleanup]
    public void Dispose()
    {
        _streamOut.Dispose();
        _passphraseCreds.Dispose();
        _passphraseRecipients.Dispose();
        _verifierSet.Dispose();
        _signingCreds.Dispose();
        _unsignedKemCreds.Dispose();
        _unsignedKemRecipients.Dispose();
        _sigKeyPair.Dispose();
        _kemKeyPair.Dispose();
    }
}
