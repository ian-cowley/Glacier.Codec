namespace Glacier.Codec.Benchmarks;

using BenchmarkDotNet.Attributes;
using Glacier.Codec.Cryptography.EllipticCurve;
using Glacier.Codec.Cryptography.PostQuantum;

[MemoryDiagnoser]
[BenchmarkCategory("Cryptography", "PostQuantum", "Hybrid")]
public class XWingBenchmarks
{
    private byte[] _pk = null!;
    private byte[] _sk = null!;
    private byte[] _ct = null!;
    private byte[] _ss = null!;

    private byte[] _xSk = null!;
    private byte[] _xPk = null!;
    private byte[] _xOut = null!;

    [GlobalSetup]
    public void Setup()
    {
        _pk = new byte[XWing.PublicKeyBytes];
        _sk = new byte[XWing.SecretKeyBytes];
        _ct = new byte[XWing.CiphertextBytes];
        _ss = new byte[XWing.SharedSecretBytes];
        XWing.GenerateKeys(_pk, _sk);
        XWing.EncapsulateSecret(_pk, _ct, _ss);

        _xSk = new byte[X25519.KeySize];
        _xPk = new byte[X25519.KeySize];
        _xOut = new byte[X25519.KeySize];
        X25519.GenerateKeyPair(_xPk, _xSk);
    }

    [Benchmark(Description = "X25519 ScalarMultBase (RFC 7748)")]
    public byte X25519_ScalarMultBase()
    {
        X25519.ScalarMultBase(_xSk, _xOut);
        return _xOut[0];
    }

    [Benchmark(Description = "X25519 ScalarMult (RFC 7748)")]
    public byte X25519_ScalarMult()
    {
        X25519.ScalarMult(_xSk, _xPk, _xOut);
        return _xOut[0];
    }

    [Benchmark(Description = "X-Wing KeyGen (ML-KEM-768 + X25519)")]
    public byte XWing_KeyGen()
    {
        XWing.GenerateKeys(_pk, _sk);
        return _pk[0];
    }

    [Benchmark(Description = "X-Wing Encapsulate (ML-KEM-768 + X25519)")]
    public byte XWing_Encaps()
    {
        XWing.EncapsulateSecret(_pk, _ct, _ss);
        return _ss[0];
    }

    [Benchmark(Description = "X-Wing Decapsulate (ML-KEM-768 + X25519)")]
    public byte XWing_Decaps()
    {
        XWing.DecapsulateSecret(_sk, _ct, _ss);
        return _ss[0];
    }
}
