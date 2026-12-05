namespace Glacier.Codec.Benchmarks;

using System;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Hashing.Sha256;

[MemoryDiagnoser]
[BenchmarkCategory("Hashing", "Sha256")]
public class Sha256ThroughputBenchmarks : IDisposable
{
    [Params(64, 1024, 4096, 65536, 1048576)]
    public int PayloadSize { get; set; }

    private byte[] _input = null!;
    private byte[] _digest = null!;
    private Sha256Hasher _hasher = null!;

    [GlobalSetup]
    public void Setup()
    {
        _input = new byte[PayloadSize];
        _digest = new byte[32];
        Random.Shared.NextBytes(_input);
        _hasher = new Sha256Hasher();
    }

    [Benchmark(Description = "SHA-256 One-Shot")]
    public byte Sha256_Hash_OneShot()
    {
        Sha256.Hash(_input, _digest);
        return _digest[0];
    }

    [Benchmark(Description = "SHA-256 Streaming Ingestion")]
    public byte Sha256_Streaming()
    {
        _hasher.Reset();
        _hasher.Append(_input);
        _hasher.Finalize(_digest);
        return _digest[0];
    }

    [GlobalCleanup]
    public void Dispose()
    {
        _hasher.Dispose();
    }
}
