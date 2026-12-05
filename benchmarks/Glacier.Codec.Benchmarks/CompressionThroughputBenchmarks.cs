namespace Glacier.Codec.Benchmarks;

using System;
using System.Text;
using BenchmarkDotNet.Attributes;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Compression.Zstd;

[MemoryDiagnoser]
[BenchmarkCategory("Compression")]
public class CompressionThroughputBenchmarks : IDisposable
{
    [Params(64, 65536, 1048576)]
    public int PayloadSize { get; set; }

    private byte[] _compressible = null!;
    private byte[] _incompressible = null!;
    private byte[] _compressBlockDest = null!;
    private byte[] _compressFrameDest = null!;
    private byte[] _compressZstdDest = null!;
    private byte[] _lz4BlockCompressed = null!;
    private byte[] _lz4FrameCompressed = null!;
    private byte[] _zstdCompressed = null!;
    private byte[] _decompressed = null!;
    private Lz4StreamCompressor _lz4StreamComp = null!;
    private Lz4StreamDecompressor _lz4StreamDecomp = null!;
    private ZstdStreamCompressor _zstdStreamComp = null!;
    private ZstdStreamDecompressor _zstdStreamDecomp = null!;

    [GlobalSetup]
    public void Setup()
    {
        _compressible = new byte[PayloadSize];
        _incompressible = new byte[PayloadSize];
        _decompressed = new byte[PayloadSize];

        string samplePattern = "2026-10-24T12:00:00.000Z [INFO] Host=192.168.1.111 Service=Glacier.Codec RequestId=7f8b2c4e-1234 Status=200 Latency=1.42ms\n";
        byte[] patternBytes = Encoding.UTF8.GetBytes(samplePattern);
        for (int i = 0; i < PayloadSize; i += patternBytes.Length)
        {
            int copyLen = Math.Min(patternBytes.Length, PayloadSize - i);
            Array.Copy(patternBytes, 0, _compressible, i, copyLen);
        }

        new Random(42).NextBytes(_incompressible);

        int maxLz4 = Lz4Codec.MaximumCompressedSize(PayloadSize);
        _compressBlockDest = new byte[maxLz4];
        _compressFrameDest = new byte[maxLz4 + 1024];
        _lz4BlockCompressed = new byte[maxLz4];
        _lz4FrameCompressed = new byte[maxLz4 + 1024];

        int maxZstd = ZstdCodec.MaximumCompressedSize(PayloadSize);
        _compressZstdDest = new byte[maxZstd];
        _zstdCompressed = new byte[maxZstd];

        int lz4Len = Lz4Codec.Compress(_compressible, _lz4BlockCompressed);
        Array.Resize(ref _lz4BlockCompressed, lz4Len);

        int lz4FrameLen = Lz4FrameCodec.EncodeFrame(_compressible, _lz4FrameCompressed);
        Array.Resize(ref _lz4FrameCompressed, lz4FrameLen);

        int zstdLen = ZstdCodec.Compress(_compressible, _zstdCompressed);
        Array.Resize(ref _zstdCompressed, zstdLen);

        _lz4StreamComp = new Lz4StreamCompressor();
        _lz4StreamDecomp = new Lz4StreamDecompressor();
        _zstdStreamComp = new ZstdStreamCompressor();
        _zstdStreamDecomp = new ZstdStreamDecompressor();
    }

    [Benchmark(Description = "LZ4 Compress Block (Fast)")]
    public int Lz4_CompressBlock_Fast() => Lz4Codec.Compress(_compressible, _compressBlockDest, Lz4CompressionLevel.Fast);

    [Benchmark(Description = "LZ4 Compress Block (Default)")]
    public int Lz4_CompressBlock() => Lz4Codec.Compress(_compressible, _compressBlockDest, Lz4CompressionLevel.Default);

    [Benchmark(Description = "LZ4 Compress Block (High)")]
    public int Lz4_CompressBlock_High() => Lz4Codec.Compress(_compressible, _compressBlockDest, Lz4CompressionLevel.High);

    [Benchmark(Description = "LZ4 Compress Block (Incompressible)")]
    public int Lz4_CompressBlock_Incompressible() => Lz4Codec.Compress(_incompressible, _compressBlockDest, Lz4CompressionLevel.Default);

    [Benchmark(Description = "LZ4 Decompress Block")]
    public int Lz4_DecompressBlock() => Lz4Codec.Decompress(_lz4BlockCompressed, _decompressed);

    [Benchmark(Description = "LZ4 Frame Encode")]
    public int Lz4Frame_Encode() => Lz4FrameCodec.EncodeFrame(_compressible, _compressFrameDest);

    [Benchmark(Description = "LZ4 Frame Decode")]
    public int Lz4Frame_Decode() => Lz4FrameCodec.DecodeFrame(_lz4FrameCompressed, _decompressed);

    [Benchmark(Description = "LZ4 Incremental Frame Stream Encode")]
    public long Lz4FrameStream_Encode()
    {
        using var sink = new System.IO.MemoryStream(_compressFrameDest.Length);
        using var enc = new Lz4FrameEncoderStream(sink, level: Lz4CompressionLevel.Default, leaveOpen: true);
        enc.Write(_compressible);
        enc.Finish();
        return sink.Length;
    }

    [Benchmark(Description = "LZ4 Incremental Frame Stream Decode")]
    public int Lz4FrameStream_Decode()
    {
        using var src = new System.IO.MemoryStream(_lz4FrameCompressed, writable: false);
        using var dec = new Lz4FrameDecoderStream(src, leaveOpen: true);
        int total = 0;
        int read;
        while ((read = dec.Read(_decompressed, total, _decompressed.Length - total)) > 0)
        {
            total += read;
        }
        return total;
    }

    [Benchmark(Description = "LZ4 Stream Compress Chunk")]
    public int Lz4Stream_Compress()
    {
        _lz4StreamComp.Reset();
        return _lz4StreamComp.CompressChunk(_compressible, _compressBlockDest, isFinalChunk: true);
    }

    [Benchmark(Description = "LZ4 Stream Decompress Chunk")]
    public int Lz4Stream_Decompress()
    {
        _lz4StreamDecomp.Reset();
        return _lz4StreamDecomp.DecompressChunk(_lz4BlockCompressed, _decompressed, out _);
    }

    [Benchmark(Description = "Zstd Compress Frame (Fast)")]
    public int Zstd_Compress_Fast() => ZstdCodec.Compress(_compressible, _compressZstdDest, ZstdCompressionLevel.Fast);

    [Benchmark(Description = "Zstd Compress Frame (Default)")]
    public int Zstd_Compress() => ZstdCodec.Compress(_compressible, _compressZstdDest, ZstdCompressionLevel.Default);

    [Benchmark(Description = "Zstd Compress Frame (High)")]
    public int Zstd_Compress_High() => ZstdCodec.Compress(_compressible, _compressZstdDest, ZstdCompressionLevel.High);

    [Benchmark(Description = "Zstd Compress Frame (Incompressible)")]
    public int Zstd_Compress_Incompressible() => ZstdCodec.Compress(_incompressible, _compressZstdDest, ZstdCompressionLevel.Default);

    [Benchmark(Description = "Zstd Decompress Frame (RFC 8878)")]
    public int Zstd_Decompress() => ZstdCodec.Decompress(_zstdCompressed, _decompressed);

    [Benchmark(Description = "Zstd Incremental Stream Encode")]
    public long ZstdStream_Encode()
    {
        using var sink = new System.IO.MemoryStream(_compressZstdDest.Length);
        using var enc = new ZstdEncoderStream(sink, ZstdCompressionLevel.Default, leaveOpen: true);
        enc.Write(_compressible);
        enc.Finish();
        return sink.Length;
    }

    [Benchmark(Description = "Zstd Incremental Stream Decode")]
    public int ZstdStream_Decode()
    {
        using var src = new System.IO.MemoryStream(_zstdCompressed, writable: false);
        using var dec = new ZstdDecoderStream(src, leaveOpen: true);
        int total = 0;
        int read;
        while ((read = dec.Read(_decompressed, total, _decompressed.Length - total)) > 0)
        {
            total += read;
        }
        return total;
    }

    [Benchmark(Description = "Zstd Stream Compress Chunk")]
    public int ZstdStream_Compress()
    {
        _zstdStreamComp.Reset();
        return _zstdStreamComp.CompressChunk(_compressible, _compressZstdDest, isFinalChunk: true);
    }

    [Benchmark(Description = "Zstd Stream Decompress Chunk")]
    public int ZstdStream_Decompress()
    {
        _zstdStreamDecomp.Reset();
        return _zstdStreamDecomp.DecompressChunk(_zstdCompressed, _decompressed, out _);
    }

    [GlobalCleanup]
    public void Dispose()
    {
        _lz4StreamComp.Dispose();
        _lz4StreamDecomp.Dispose();
        _zstdStreamComp.Dispose();
        _zstdStreamDecomp.Dispose();
    }
}
