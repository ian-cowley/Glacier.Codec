namespace Glacier.Codec.Benchmarks;

using System;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Hashing.XxHash3;

[MemoryDiagnoser]
[BenchmarkCategory("Hashing", "XxHash3")]
public class XxHash3ThroughputBenchmarks : IDisposable
{
    [Params(64, 240, 4096, 65536, 1048576, 16777216)]
    public int PayloadSize { get; set; }

    private byte[] _input = null!;
    private byte[] _digest = null!;
    private XxHash3Stream _stream64 = null!;
    private XxHash3Stream _stream128 = null!;

    [GlobalSetup]
    public void Setup()
    {
        _input = new byte[PayloadSize];
        _digest = new byte[16];
        Random.Shared.NextBytes(_input);
        _stream64 = new XxHash3Stream(hashSize: 8);
        _stream128 = new XxHash3Stream(hashSize: 16);
    }

    [Benchmark(Description = "xxHash3 64-bit Non-Cryptographic Hash")]
    public ulong XxHash3_Hash64() => XxHash3.Hash64(_input);

    [Benchmark(Description = "xxHash3 128-bit Non-Cryptographic Hash")]
    public UInt128 XxHash3_Hash128() => XxHash3.Hash128(_input);

    [Benchmark(Description = "xxHash3 64-bit Streaming")]
    public byte XxHash3_Stream64()
    {
        _stream64.Reset();
        _stream64.Append(_input);
        _stream64.Finalize(_digest.AsSpan(0, 8));
        return _digest[0];
    }

    [Benchmark(Description = "xxHash3 128-bit Streaming")]
    public byte XxHash3_Stream128()
    {
        _stream128.Reset();
        _stream128.Append(_input);
        _stream128.Finalize(_digest);
        return _digest[0];
    }

    [GlobalCleanup]
    public void Dispose()
    {
        _stream64.Dispose();
        _stream128.Dispose();
    }
}
