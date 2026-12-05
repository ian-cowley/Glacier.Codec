namespace Glacier.Codec.Benchmarks;

using System;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Hashing.Blake3;

[MemoryDiagnoser]
[BenchmarkCategory("Hashing", "Blake3")]
public class Blake3ThroughputBenchmarks : IDisposable
{
    [Params(64, 4096, 65536, 262144, 1048576, 16777216, 67108864)]
    public int PayloadSize { get; set; }

    private byte[] _input = null!;
    private byte[] _output = null!;
    private byte[] _key = null!;
    private Blake3Hasher _streamingHasher = null!;

    [GlobalSetup]
    public void Setup()
    {
        _input = new byte[PayloadSize];
        _output = new byte[32];
        _key = new byte[32];

        Random.Shared.NextBytes(_input);
        Random.Shared.NextBytes(_key);

        _streamingHasher = new Blake3Hasher();
    }

    [Benchmark(Description = "BLAKE3 One-Shot Hash (Single-Thread <1MB, Parallel >=1MB)")]
    public byte Blake3_Hash_OneShot()
    {
        Blake3Hasher.Hash(_input, _output);
        return _output[0];
    }

    [Benchmark(Description = "BLAKE3 Keyed MAC")]
    public byte Blake3_Hash_Keyed()
    {
        Blake3Hasher.HashKeyed(_input, _key, _output);
        return _output[0];
    }

    [Benchmark(Description = "BLAKE3 Streaming Append & Finalize (Single-Threaded SIMD)")]
    public byte Blake3_Streaming()
    {
        _streamingHasher.Reset();
        _streamingHasher.Append(_input);
        _streamingHasher.Finalize(_output);
        return _output[0];
    }

    [GlobalCleanup]
    public void Dispose()
    {
        _streamingHasher.Dispose();
    }
}
