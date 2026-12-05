namespace Glacier.Codec.Benchmarks;

using System;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Hashing.XxHash32;

[MemoryDiagnoser]
[BenchmarkCategory("Hashing", "XxHash32")]
public class XxHash32Benchmarks
{
    [Params(64, 240, 4096, 65536, 1048576, 16777216)]
    public int PayloadSize { get; set; }

    private byte[] _input = null!;

    [GlobalSetup]
    public void Setup()
    {
        _input = new byte[PayloadSize];
        Random.Shared.NextBytes(_input);
    }

    [Benchmark(Description = "xxHash32 32-bit Non-Cryptographic Hash")]
    public uint XxHash32_Hash() => XxHash32.Hash(_input);

    [Benchmark(Description = "xxHash64 64-bit Non-Cryptographic Hash (RFC 8878)")]
    public ulong XxHash32_Hash64() => XxHash32.Hash64(_input);
}
