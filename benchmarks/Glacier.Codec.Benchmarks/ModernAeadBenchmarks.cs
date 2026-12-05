namespace Glacier.Codec.Benchmarks;

using System;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Cryptography.AesGcmSiv;
using Glacier.Codec.Cryptography.ChaCha20Poly1305;
using Glacier.Codec.Cryptography.CommittingAead;

[MemoryDiagnoser]
[BenchmarkCategory("Cryptography", "ModernAead")]
public class ModernAeadBenchmarks : IDisposable
{
    [Params(64, 4096, 1048576)]
    public int PayloadSize { get; set; }

    private byte[] _key = null!;
    private byte[] _nonce12 = null!;
    private byte[] _nonce24 = null!;
    private byte[] _aad = null!;
    private byte[] _plaintext = null!;
    private byte[] _xchachaCiphertext = null!;
    private byte[] _xchachaTag = null!;
    private byte[] _gcmSivCiphertext = null!;
    private byte[] _gcmSivTag = null!;
    private byte[] _cmtSivCiphertext = null!;
    private byte[] _cmtSivTag = null!;
    private byte[] _cmtGcmCiphertext = null!;
    private byte[] _cmtGcmTag = null!;
    private byte[] _cmtXChaChaCiphertext = null!;
    private byte[] _cmtXChaChaTag = null!;
    private byte[] _decrypted = null!;

    private XChaCha20Poly1305Cipher _xchacha = null!;
    private Aes256GcmSivCipher _gcmSiv = null!;
    private CommittingAeadCipher _committingGcmSiv = null!;
    private CommittingAeadCipher _committingAesGcm = null!;
    private CommittingAeadCipher _committingXChaCha = null!;

    [GlobalSetup]
    public void Setup()
    {
        _key = new byte[32];
        _nonce12 = new byte[12];
        _nonce24 = new byte[24];
        _aad = new byte[16];
        _plaintext = new byte[PayloadSize];
        _xchachaCiphertext = new byte[PayloadSize];
        _xchachaTag = new byte[16];
        _gcmSivCiphertext = new byte[PayloadSize];
        _gcmSivTag = new byte[16];
        _cmtSivCiphertext = new byte[PayloadSize];
        _cmtSivTag = new byte[CommittingAead.TagSize];
        _cmtGcmCiphertext = new byte[PayloadSize];
        _cmtGcmTag = new byte[CommittingAead.TagSize];
        _cmtXChaChaCiphertext = new byte[PayloadSize];
        _cmtXChaChaTag = new byte[CommittingAead.TagSize];
        _decrypted = new byte[PayloadSize];

        Random.Shared.NextBytes(_key);
        Random.Shared.NextBytes(_nonce12);
        Random.Shared.NextBytes(_nonce24);
        Random.Shared.NextBytes(_aad);
        Random.Shared.NextBytes(_plaintext);

        _xchacha = new XChaCha20Poly1305Cipher(_key);
        _gcmSiv = new Aes256GcmSivCipher(_key);
        _committingGcmSiv = new CommittingAeadCipher(_key, CommittingAeadAlgorithm.Aes256GcmSiv);
        _committingAesGcm = new CommittingAeadCipher(_key, CommittingAeadAlgorithm.Aes256Gcm);
        _committingXChaCha = new CommittingAeadCipher(_key, CommittingAeadAlgorithm.XChaCha20Poly1305);

        _xchacha.Encrypt(_plaintext, _aad, _nonce24, _xchachaCiphertext, _xchachaTag);
        _gcmSiv.Encrypt(_plaintext, _aad, _nonce12, _gcmSivCiphertext, _gcmSivTag);
        _committingGcmSiv.Encrypt(_plaintext, _aad, _nonce12, _cmtSivCiphertext, _cmtSivTag);
        _committingAesGcm.Encrypt(_plaintext, _aad, _nonce12, _cmtGcmCiphertext, _cmtGcmTag);
        _committingXChaCha.Encrypt(_plaintext, _aad, _nonce24, _cmtXChaChaCiphertext, _cmtXChaChaTag);
    }

    [Benchmark(Description = "XChaCha20-Poly1305 Encrypt")]
    public byte XChaCha20_Encrypt()
    {
        _xchacha.Encrypt(_plaintext, _aad, _nonce24, _xchachaCiphertext, _xchachaTag);
        return _xchachaTag[0];
    }

    [Benchmark(Description = "XChaCha20-Poly1305 Decrypt")]
    public int XChaCha20_Decrypt()
        => _xchacha.Decrypt(_xchachaCiphertext, _aad, _nonce24, _xchachaTag, _decrypted) ? _decrypted[0] : -1;

    [Benchmark(Description = "AES-256-GCM-SIV Encrypt (RFC 8452)")]
    public byte Aes256GcmSiv_Encrypt()
    {
        _gcmSiv.Encrypt(_plaintext, _aad, _nonce12, _gcmSivCiphertext, _gcmSivTag);
        return _gcmSivTag[0];
    }

    [Benchmark(Description = "AES-256-GCM-SIV Decrypt (RFC 8452)")]
    public int Aes256GcmSiv_Decrypt()
        => _gcmSiv.Decrypt(_gcmSivCiphertext, _aad, _nonce12, _gcmSivTag, _decrypted) ? _decrypted[0] : -1;

    [Benchmark(Description = "CommittingAead (CMT-1 + GCM-SIV) Encrypt")]
    public byte CommittingAead_GcmSiv_Encrypt()
    {
        _committingGcmSiv.Encrypt(_plaintext, _aad, _nonce12, _cmtSivCiphertext, _cmtSivTag);
        return _cmtSivTag[0];
    }

    [Benchmark(Description = "CommittingAead (CMT-1 + GCM-SIV) Decrypt")]
    public int CommittingAead_GcmSiv_Decrypt()
        => _committingGcmSiv.Decrypt(_cmtSivCiphertext, _aad, _nonce12, _cmtSivTag, _decrypted) ? _decrypted[0] : -1;

    [Benchmark(Description = "CommittingAead (CMT-1 + AES-GCM) Encrypt")]
    public byte CommittingAead_AesGcm_Encrypt()
    {
        _committingAesGcm.Encrypt(_plaintext, _aad, _nonce12, _cmtGcmCiphertext, _cmtGcmTag);
        return _cmtGcmTag[0];
    }

    [Benchmark(Description = "CommittingAead (CMT-1 + AES-GCM) Decrypt")]
    public int CommittingAead_AesGcm_Decrypt()
        => _committingAesGcm.Decrypt(_cmtGcmCiphertext, _aad, _nonce12, _cmtGcmTag, _decrypted) ? _decrypted[0] : -1;

    [Benchmark(Description = "CommittingAead (CMT-1 + XChaCha20) Encrypt")]
    public byte CommittingAead_XChaCha_Encrypt()
    {
        _committingXChaCha.Encrypt(_plaintext, _aad, _nonce24, _cmtXChaChaCiphertext, _cmtXChaChaTag);
        return _cmtXChaChaTag[0];
    }

    [Benchmark(Description = "CommittingAead (CMT-1 + XChaCha20) Decrypt")]
    public int CommittingAead_XChaCha_Decrypt()
        => _committingXChaCha.Decrypt(_cmtXChaChaCiphertext, _aad, _nonce24, _cmtXChaChaTag, _decrypted) ? _decrypted[0] : -1;

    [GlobalCleanup]
    public void Dispose()
    {
        _xchacha.Dispose();
        _gcmSiv.Dispose();
        _committingGcmSiv.Dispose();
        _committingAesGcm.Dispose();
        _committingXChaCha.Dispose();
    }
}
