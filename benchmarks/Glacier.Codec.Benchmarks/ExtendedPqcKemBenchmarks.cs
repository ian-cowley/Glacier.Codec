namespace Glacier.Codec.Benchmarks;

using System.Collections.Generic;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Cryptography.PostQuantum;

[MemoryDiagnoser]
[BenchmarkCategory("Cryptography", "PostQuantum", "Kem")]
public class ExtendedPqcKemBenchmarks
{
    public static IEnumerable<object[]> Algorithms()
    {
        yield return new object[] { KemAlgorithm.FrodoKem976Aes };
        yield return new object[] { KemAlgorithm.FrodoKem1344Aes };
        yield return new object[] { KemAlgorithm.Hqc128 };
        yield return new object[] { KemAlgorithm.Hqc192 };
        yield return new object[] { KemAlgorithm.Hqc256 };
        yield return new object[] { KemAlgorithm.MlKem1024X25519 };
        yield return new object[] { KemAlgorithm.MlKem1024FrodoKem1344 };
        yield return new object[] { KemAlgorithm.MlKem1024Hqc256 };
    }

    [ParamsSource(nameof(Algorithms))]
    public KemAlgorithm Algorithm { get; set; }

    private IKeyEncapsulationMechanism _kem = null!;
    private byte[] _pk = null!;
    private byte[] _sk = null!;
    private byte[] _ct = null!;
    private byte[] _ss = null!;

    [GlobalSetup]
    public void Setup()
    {
        _kem = KemFactory.Create(Algorithm);
        _pk = new byte[_kem.PublicKeySizeInBytes];
        _sk = new byte[_kem.SecretKeySizeInBytes];
        _ct = new byte[_kem.CiphertextSizeInBytes];
        _ss = new byte[_kem.SharedSecretSizeInBytes];
        _kem.GenerateKeyPair(_pk, _sk);
        _kem.Encapsulate(_pk, _ct, _ss);
    }

    [Benchmark(Description = "KEM KeyGen")]
    public byte KeyGen()
    {
        _kem.GenerateKeyPair(_pk, _sk);
        return _pk[0];
    }

    [Benchmark(Description = "KEM Encapsulate")]
    public byte Encapsulate()
    {
        _kem.Encapsulate(_pk, _ct, _ss);
        return _ss[0];
    }

    [Benchmark(Description = "KEM Decapsulate")]
    public byte Decapsulate()
    {
        _kem.Decapsulate(_sk, _ct, _ss);
        return _ss[0];
    }
}
