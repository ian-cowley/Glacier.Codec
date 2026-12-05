namespace Glacier.Codec.Benchmarks;

using System;
using System.Collections.Generic;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Cryptography.PostQuantum;

[MemoryDiagnoser]
[BenchmarkCategory("Cryptography", "PostQuantum", "Signatures")]
public class SignatureBenchmarks
{
    public static IEnumerable<object[]> Algorithms()
    {
        yield return new object[] { SignatureAlgorithm.MlDsa65 };
        yield return new object[] { SignatureAlgorithm.MlDsa87 };
        yield return new object[] { SignatureAlgorithm.SlhDsaShake128f };
        yield return new object[] { SignatureAlgorithm.SlhDsaShake256f };
        yield return new object[] { SignatureAlgorithm.SlhDsaShake256s };
        yield return new object[] { SignatureAlgorithm.MlDsa87SlhDsaShake256s };
    }

    [ParamsSource(nameof(Algorithms))]
    public SignatureAlgorithm Algorithm { get; set; }

    private ISignatureAlgorithm _signer = null!;
    private byte[] _pk = null!;
    private byte[] _sk = null!;
    private byte[] _sig = null!;
    private byte[] _msg = null!;

    [GlobalSetup]
    public void Setup()
    {
        _signer = SignatureFactory.Create(Algorithm);
        _pk = new byte[_signer.PublicKeySizeInBytes];
        _sk = new byte[_signer.SecretKeySizeInBytes];
        _sig = new byte[_signer.SignatureSizeInBytes];
        _msg = new byte[1024];
        Random.Shared.NextBytes(_msg);

        _signer.GenerateKeyPair(_pk, _sk);
        _signer.Sign(_sk, _msg, _sig);
    }

    [Benchmark(Description = "Signature KeyGen")]
    public byte KeyGen()
    {
        _signer.GenerateKeyPair(_pk, _sk);
        return _pk[0];
    }

    [Benchmark(Description = "Signature Sign (Hedged)")]
    public byte Sign()
    {
        _signer.Sign(_sk, _msg, _sig);
        return _sig[0];
    }

    [Benchmark(Description = "Signature Sign (Deterministic)")]
    public byte SignDeterministic()
    {
        _signer.SignDeterministic(_sk, _msg, _sig);
        return _sig[0];
    }

    [Benchmark(Description = "Signature Verify")]
    public bool Verify() => _signer.Verify(_pk, _msg, _sig);
}
