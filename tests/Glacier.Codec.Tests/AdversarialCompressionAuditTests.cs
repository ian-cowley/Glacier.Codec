namespace Glacier.Codec.Tests;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Compression.Zstd;
using Glacier.Codec.Hashing.XxHash32;
using Xunit;

/// <summary>
/// Adversarial RFC 8878 (Zstd) and LZ4 Block/Frame compliance, security (bomb/fuzz),
/// 1-byte-at-a-time streaming, and compression level/ratio tests.
/// </summary>
public sealed class AdversarialCompressionAuditTests
{
    private static string FixturePath(string fileName)
        => Path.Combine(AppContext.BaseDirectory, "Compression", "Fixtures", fileName);

    private sealed class TrickleOneByteStream : Stream
    {
        private readonly Stream _inner;
        public TrickleOneByteStream(Stream inner) => _inner = inner;
        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => _inner.Flush();
        public override int Read(byte[] buffer, int offset, int count)
            => count == 0 ? 0 : _inner.Read(buffer, offset, 1);
        public override int Read(Span<byte> buffer)
            => buffer.IsEmpty ? 0 : _inner.Read(buffer.Slice(0, 1));
        public override void Write(byte[] buffer, int offset, int count)
        {
            for (int i = 0; i < count; i++) _inner.Write(buffer, offset + i, 1);
        }
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            for (int i = 0; i < buffer.Length; i++) _inner.Write(buffer.Slice(i, 1));
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    // =========================================================================
    // 1. Decompression Bombs & Bounded Memory Protections
    // =========================================================================

    [Fact]
    public void Zstd_WindowDescriptorExceeding128MB_Rejected()
    {
        // Magic + FHD(SingleSegment=0, 0x00) + Window_Descriptor(0xFF => ~3.75 TB) + empty block
        byte[] bomb = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xFF, 0x01, 0x00, 0x00];
        byte[] dst = new byte[64];

        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(bomb, dst));

        using var ms = new MemoryStream(bomb);
        using var dec = new ZstdDecoderStream(ms);
        Assert.Throws<InvalidDataException>(() => dec.Read(dst, 0, dst.Length));
    }

    [Fact]
    public void Zstd_SingleSegmentHugeFcsBomb_RejectedImmediately()
    {
        // Magic + FHD(FCS_Flag=3 (8B), SingleSegment=1 => 0xE0) + FCS=ulong.MaxValue
        byte[] bomb =
        [
            0x28, 0xB5, 0x2F, 0xFD, 0xE0,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x01, 0x00, 0x00
        ];
        byte[] dst = new byte[64];

        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(bomb, dst));

        using var ms = new MemoryStream(bomb);
        using var dec = new ZstdDecoderStream(ms, maxDecompressedBytes: 1024 * 1024);
        Assert.Throws<InvalidDataException>(() => dec.Read(dst, 0, dst.Length));
    }

    [Fact]
    public void Zstd_RleBomb_EnforcesMaxDecompressedBytesLimit()
    {
        byte[] payload = new byte[256 * 1024];
        Array.Fill(payload, (byte)'Z');
        byte[] comp = new byte[ZstdCodec.MaximumCompressedSize(payload.Length)];
        int compLen = ZstdCodec.Compress(payload, comp);

        using var ms = new MemoryStream(comp, 0, compLen);
        using var dec = new ZstdDecoderStream(ms, maxDecompressedBytes: 64 * 1024);
        byte[] outBuf = new byte[4096];

        Assert.Throws<InvalidDataException>(() =>
        {
            while (dec.Read(outBuf, 0, outBuf.Length) > 0) { }
        });
    }

    [Fact]
    public void Lz4Frame_MaxDecompressedBytesBomb_Rejected()
    {
        byte[] payload = new byte[256 * 1024];
        Array.Fill(payload, (byte)'Q');
        byte[] frame = new byte[Lz4FrameCodec.MaximumCompressedFrameSize(payload.Length)];
        int frameLen = Lz4FrameCodec.EncodeFrame(payload, frame);

        using var ms = new MemoryStream(frame, 0, frameLen);
        using var dec = new Lz4FrameDecoderStream(ms, maxDecompressedBytes: 128 * 1024);
        byte[] outBuf = new byte[4096];

        Assert.Throws<InvalidDataException>(() =>
        {
            while (dec.Read(outBuf, 0, outBuf.Length) > 0) { }
        });
    }

    [Fact]
    public void Lz4Frame_RejectsEmptyUncompressedBlockFlag_0x80000000()
    {
        // Valid 7-byte header (FLG=0x60, BD=0x40), followed by 0x80000000 (invalid empty raw block), then EndMark
        byte[] frame = new byte[15];
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), Lz4Constants.MagicNumber);
        frame[4] = 0x60;
        frame[5] = 0x40;
        frame[6] = (byte)((XxHash32.Hash(frame.AsSpan(4, 2), 0) >> 8) & 0xFF);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(7, 4), 0x80000000U);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(11, 4), 0U);

        byte[] dst = new byte[64];
        Assert.Throws<InvalidDataException>(() => Lz4FrameCodec.DecodeFrame(frame, dst));

        using var ms = new MemoryStream(frame);
        using var dec = new Lz4FrameDecoderStream(ms);
        Assert.Throws<InvalidDataException>(() => dec.Read(dst, 0, dst.Length));
    }

    // =========================================================================
    // 2. Zstd RFC 8878 Strict Parsing & Corruption Rejection
    // =========================================================================

    [Fact]
    public void Zstd_TrailingBytesAfterZeroSequences_Rejected()
    {
        // Compressed block: Raw literals (1B "A" => 0x08, 'A'), SeqCount=0 (0x00), trailing garbage 0xDE, 0xAD
        byte[] block = [0x08, (byte)'A', 0x00, 0xDE, 0xAD];
        uint bh = 1U | ((uint)ZstdConstants.BlockTypeCompressed << 1) | ((uint)block.Length << 3);
        byte[] frame =
        [
            0x28, 0xB5, 0x2F, 0xFD,
            0x20, 0x01, // SingleSegment=1, FCS=1
            (byte)(bh & 0xFF), (byte)((bh >> 8) & 0xFF), (byte)((bh >> 16) & 0xFF),
            .. block
        ];

        byte[] dst = new byte[16];
        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(frame, dst));
    }

    [Fact]
    public void Zstd_EmptySequenceBitstreamWithAllRleTables_Rejected()
    {
        // Compressed block: Raw literals (2B "AB" => 0x10, 'A', 'B'), SeqCount=1 (0x01),
        // Modes = RLE for all 3 (LL=1<<6 | OF=1<<4 | ML=1<<2 = 0x54),
        // LL sym=0, OF sym=0, ML sym=0, and ZERO bytes left for backward bitstream!
        byte[] block = [0x10, (byte)'A', (byte)'B', 0x01, 0x54, 0x00, 0x00, 0x00];
        uint bh = 1U | ((uint)ZstdConstants.BlockTypeCompressed << 1) | ((uint)block.Length << 3);
        byte[] frame =
        [
            0x28, 0xB5, 0x2F, 0xFD,
            0x20, 0x05,
            (byte)(bh & 0xFF), (byte)((bh >> 8) & 0xFF), (byte)((bh >> 16) & 0xFF),
            .. block
        ];

        byte[] dst = new byte[16];
        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(frame, dst));
    }

    [Fact]
    public void Zstd_LiteralsSizeExceedingSmallWindowMaxBlockSize_Rejected()
    {
        // Window_Descriptor = 0x00 => windowSize = 1024 => maxBlockSize = 1024.
        // Compressed block has RLE literals with regSize = 2048 (> 1024):
        // sizeFormat=1 (2B): litType=1, sizeFormat=1 => (2048 << 4) | (1 << 2) | 1 = 0x8005 => 0x05, 0x80, literal 'X', seqCount=0
        byte[] block = [0x05, 0x80, (byte)'X', 0x00];
        uint bh = 1U | ((uint)ZstdConstants.BlockTypeCompressed << 1) | ((uint)block.Length << 3);
        byte[] frame =
        [
            0x28, 0xB5, 0x2F, 0xFD,
            0x00, 0x00, // SingleSegment=0, WD=0x00 (1024)
            (byte)(bh & 0xFF), (byte)((bh >> 8) & 0xFF), (byte)((bh >> 16) & 0xFF),
            .. block
        ];

        byte[] dst = new byte[4096];
        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(frame, dst));
    }

    [Fact]
    public void Zstd_DeterministicMutationFuzzing_ThrowsOnlyInvalidDataException()
    {
        byte[] original = Encoding.UTF8.GetBytes(string.Concat(
            System.Linq.Enumerable.Range(0, 120).Select(i => $"{{\"idx\":{i},\"msg\":\"glacier-zstd-fuzz-payload\"}}\n")));
        byte[] comp = new byte[ZstdCodec.MaximumCompressedSize(original.Length)];
        int compLen = ZstdCodec.Compress(original, comp, ZstdCompressionLevel.Default);
        byte[] dst = new byte[original.Length * 2];

        // 1. Every truncation length 0..compLen-1 must throw InvalidDataException cleanly
        for (int len = 0; len < compLen; len++)
        {
            Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(comp.AsSpan(0, len), dst));
        }

        // 2. Single-byte mutations across the compressed frame must either reject cleanly or never crash out-of-bounds
        var rng = new Random(20261205);
        byte[] mutated = new byte[compLen];
        for (int iter = 0; iter < 150; iter++)
        {
            Array.Copy(comp, mutated, compLen);
            int idx = rng.Next(compLen);
            mutated[idx] ^= (byte)(1 + rng.Next(255));
            try
            {
                ZstdCodec.Decompress(mutated, dst);
            }
            catch (InvalidDataException)
            {
                // Expected rejection path
            }
        }
    }

    // =========================================================================
    // 3. 1-Byte-at-a-Time Streaming vs Multi-MB Streaming & Multi-Frame/Skippable
    // =========================================================================

    [Fact]
    public void Zstd_OneByteAtATime_StreamingRoundtrip_And_CrossCompat()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < 6000; i++)
        {
            sb.Append($"row={i},status=OK,cluster=eu-north-1,metric=0.{i % 100:D2}\n");
        }
        byte[] original = Encoding.UTF8.GetBytes(sb.ToString()); // ~300 KB (>2 blocks, tests cross-block history!)

        using var compressedMs = new MemoryStream();
        using (var trickleWrite = new TrickleOneByteStream(compressedMs))
        using (var enc = new ZstdEncoderStream(trickleWrite, ZstdCompressionLevel.Default, contentChecksum: true, leaveOpen: true))
        {
            // Mix 1-byte writes and block writes
            enc.Write(original.AsSpan(0, 37));
            enc.Write(original.AsSpan(37, 130_000));
            enc.Write(original.AsSpan(130_037));
            enc.Finish();
        }

        byte[] wireBytes = compressedMs.ToArray();

        // Decode 1 byte at a time via TrickleOneByteStream
        using var readMs = new MemoryStream(wireBytes);
        using var trickleRead = new TrickleOneByteStream(readMs);
        using var dec = new ZstdDecoderStream(trickleRead);
        using var decodedMs = new MemoryStream();
        byte[] smallRead = new byte[17];
        int n;
        while ((n = dec.Read(smallRead, 0, smallRead.Length)) > 0)
        {
            decodedMs.Write(smallRead, 0, n);
        }
        Assert.Equal(original, decodedMs.ToArray());

        // Cross-check: single-shot ZstdCodec.Decompress decodes ZstdEncoderStream output identically
        byte[] oneShotOut = new byte[original.Length];
        int oneShotLen = ZstdCodec.Decompress(wireBytes, oneShotOut);
        Assert.Equal(original.Length, oneShotLen);
        Assert.Equal(original, oneShotOut);
    }

    [Fact]
    public void Zstd_OneByteAtATime_DecodesConcatenatedAndSkippableFixture()
    {
        byte[] fixture = File.ReadAllBytes(FixturePath("multi_skippable.zst"));
        byte[] part1 = File.ReadAllBytes(FixturePath("short.bin"));
        byte[] part2 = File.ReadAllBytes(FixturePath("rep.bin"));
        byte[] expected = [.. part1, .. part2];

        using var ms = new MemoryStream(fixture);
        using var trickle = new TrickleOneByteStream(ms);
        using var dec = new ZstdDecoderStream(trickle);
        using var outMs = new MemoryStream();

        byte[] buf = new byte[1];
        while (dec.Read(buf, 0, 1) == 1)
        {
            outMs.WriteByte(buf[0]);
        }

        Assert.Equal(expected, outMs.ToArray());
    }

    [Fact]
    public void Lz4Frame_OneByteAtATime_DecodesConcatenatedAndSkippableFixture()
    {
        byte[] fixture = File.ReadAllBytes(FixturePath("multi_skippable.lz4"));
        byte[] part1 = File.ReadAllBytes(FixturePath("short.bin"));
        byte[] part2 = File.ReadAllBytes(FixturePath("rep.bin"));
        byte[] expected = [.. part1, .. part2];

        using var ms = new MemoryStream(fixture);
        using var trickle = new TrickleOneByteStream(ms);
        using var dec = new Lz4FrameDecoderStream(trickle);
        using var outMs = new MemoryStream();

        byte[] buf = new byte[1];
        while (dec.Read(buf, 0, 1) == 1)
        {
            outMs.WriteByte(buf[0]);
        }

        Assert.Equal(expected, outMs.ToArray());
    }

    [Fact]
    public void Lz4Frame_Streaming_EmptyAndMultiMegabyte_Roundtrip()
    {
        // Empty stream roundtrip
        using (var emptyWire = new MemoryStream())
        {
            using (var enc = new Lz4FrameEncoderStream(emptyWire, contentChecksum: true, blockChecksum: true, leaveOpen: true))
            {
                enc.Finish();
            }
            emptyWire.Position = 0;
            using var dec = new Lz4FrameDecoderStream(emptyWire);
            Assert.Equal(0, dec.Read(new byte[16], 0, 16));
        }

        // 1.5 MB mixed structured + random payload
        byte[] payload = new byte[1_500_000];
        for (int i = 0; i < 1_000_000; i++) payload[i] = (byte)((i % 29) + 'A');
        RandomNumberGenerator.Fill(payload.AsSpan(1_000_000));

        using var wire = new MemoryStream();
        using (var enc = new Lz4FrameEncoderStream(wire, contentChecksum: true, blockChecksum: true, Lz4CompressionLevel.High, leaveOpen: true))
        {
            enc.Write(payload.AsSpan(0, 500_000));
            enc.Write(payload.AsSpan(500_000));
            enc.Finish();
        }

        wire.Position = 0;
        using var trickle = new TrickleOneByteStream(wire);
        using var decStream = new Lz4FrameDecoderStream(trickle);
        using var decoded = new MemoryStream();
        decStream.CopyTo(decoded);
        Assert.Equal(payload, decoded.ToArray());

        // Also cross-check single-shot Lz4FrameCodec.DecodeFrame
        byte[] singleOut = new byte[payload.Length];
        int singleLen = Lz4FrameCodec.DecodeFrame(wire.ToArray(), singleOut);
        Assert.Equal(payload.Length, singleLen);
        Assert.Equal(payload, singleOut);
    }

    [Fact]
    public void Zstd_EmptyStream_EncoderDecoderRoundtrip()
    {
        using var wire = new MemoryStream();
        using (var enc = new ZstdEncoderStream(wire, ZstdCompressionLevel.Default, contentChecksum: true, leaveOpen: true))
        {
            enc.Finish();
        }

        wire.Position = 0;
        using var dec = new ZstdDecoderStream(wire);
        Assert.Equal(0, dec.Read(new byte[16], 0, 16));
    }

    // =========================================================================
    // 4. Compression Levels, Huffman Direct & FSE Weights, & Ratio Parity
    // =========================================================================

    [Theory]
    [InlineData(ZstdCompressionLevel.Fast)]
    [InlineData(ZstdCompressionLevel.Default)]
    [InlineData(ZstdCompressionLevel.High)]
    public void Zstd_AllLevels_StructuredAndAll256Alphabet_RoundtripAndRatio(ZstdCompressionLevel level)
    {
        // 1. Structured JSON (exercises Huffman Direct weights + Repeat Offsets + cross-block matches)
        var sb = new StringBuilder();
        for (int i = 0; i < 3000; i++)
        {
            sb.Append($"{{\"id\":{i},\"region\":\"eu-north-1\",\"service\":\"glacier\",\"ok\":true,\"val\":{i % 97}}}\n");
        }
        byte[] json = Encoding.UTF8.GetBytes(sb.ToString());
        byte[] compJson = new byte[ZstdCodec.MaximumCompressedSize(json.Length)];
        int compJsonLen = ZstdCodec.Compress(json, compJson, level);

        double ratio = (double)compJsonLen / json.Length;
        Assert.True(ratio < 0.25, $"Expected <0.25 ratio on repetitive JSON for Zstd {level}, got {ratio:F3} ({compJsonLen}/{json.Length})");

        byte[] decompJson = new byte[json.Length];
        Assert.Equal(json.Length, ZstdCodec.Decompress(compJson.AsSpan(0, compJsonLen), decompJson));
        Assert.Equal(json, decompJson);

        // 2. Skewed 256-byte alphabet (exercises FSE-compressed Huffman weights where lastNonZeroSym >= 128!)
        byte[] skewed256 = new byte[64 * 1024];
        var rng = new Random(9191);
        for (int i = 0; i < skewed256.Length; i++)
        {
            // Heavily skewed towards 0..15 while including all 0..255 symbols
            skewed256[i] = i < 512 ? (byte)(i & 0xFF) : (byte)(rng.Next(10) == 0 ? rng.Next(256) : rng.Next(8));
        }

        byte[] compSkew = new byte[ZstdCodec.MaximumCompressedSize(skewed256.Length)];
        int compSkewLen = ZstdCodec.Compress(skewed256, compSkew, level);
        Assert.True(compSkewLen < skewed256.Length, $"Expected compression on skewed 256-symbol data ({level}), got {compSkewLen}/{skewed256.Length}");

        byte[] decompSkew = new byte[skewed256.Length];
        Assert.Equal(skewed256.Length, ZstdCodec.Decompress(compSkew.AsSpan(0, compSkewLen), decompSkew));
        Assert.Equal(skewed256, decompSkew);
    }

    [Fact]
    public void Zstd_High_CrossBlockRatio_MatchesOrBeatsDefault_On1MbRepeatingLog()
    {
        byte[] pattern = Encoding.UTF8.GetBytes("2026-12-05T08:00:00Z INFO [Glacier.Engine] Processed batch 1048576 bytes status=OK latency=0.14ms region=eu-north-1\n");
        byte[] payload = new byte[1024 * 1024];
        for (int i = 0; i < payload.Length; i++)
        {
            payload[i] = pattern[i % pattern.Length];
        }

        byte[] compDefault = new byte[ZstdCodec.MaximumCompressedSize(payload.Length)];
        byte[] compHigh = new byte[ZstdCodec.MaximumCompressedSize(payload.Length)];
        int defaultLen = ZstdCodec.Compress(payload, compDefault, ZstdCompressionLevel.Default);
        int highLen = ZstdCodec.Compress(payload, compHigh, ZstdCompressionLevel.High);

        Assert.True(highLen <= defaultLen && highLen < 400,
            $"Expected Zstd High ({highLen} B) <= Default ({defaultLen} B) and <400 B on 1MB repeating log.");

        byte[] decomp = new byte[payload.Length];
        Assert.Equal(payload.Length, ZstdCodec.Decompress(compHigh.AsSpan(0, highLen), decomp));
        Assert.Equal(payload, decomp);
    }

    [Theory]
    [InlineData(Lz4CompressionLevel.Fast)]
    [InlineData(Lz4CompressionLevel.Default)]
    [InlineData(Lz4CompressionLevel.High)]
    public void Lz4_AllLevels_And_FrameEmptyBound_Verified(Lz4CompressionLevel level)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < 2000; i++)
        {
            sb.Append($"record_{i:D5}_alpha_beta_gamma_delta_epsilon\n");
        }
        byte[] text = Encoding.UTF8.GetBytes(sb.ToString());
        byte[] comp = new byte[Lz4Codec.MaximumCompressedSize(text.Length)];
        int compLen = Lz4Codec.Compress(text, comp, level);
        Assert.True(compLen < text.Length / 2);

        byte[] decomp = new byte[text.Length];
        Assert.Equal(text.Length, Lz4Codec.Decompress(comp.AsSpan(0, compLen), decomp));
        Assert.Equal(text, decomp);

        // Verify exact 11-byte empty LZ4 frame without content checksum
        byte[] emptyFrame11 = new byte[11];
        int fLen = Lz4FrameCodec.EncodeFrame(ReadOnlySpan<byte>.Empty, emptyFrame11, contentChecksum: false, blockChecksum: false, level);
        Assert.Equal(11, fLen);
        Assert.Equal(0, Lz4FrameCodec.DecodeFrame(emptyFrame11, Span<byte>.Empty));

        // Verify MaximumCompressedFrameSize on incompressible input
        byte[] rnd = new byte[150_000];
        RandomNumberGenerator.Fill(rnd);
        int maxFrame = Lz4FrameCodec.MaximumCompressedFrameSize(rnd.Length, contentChecksum: true, blockChecksum: true);
        byte[] frame = new byte[maxFrame];
        int actualFrameLen = Lz4FrameCodec.EncodeFrame(rnd, frame, contentChecksum: true, blockChecksum: true, level);
        Assert.InRange(actualFrameLen, rnd.Length, maxFrame);

        byte[] rndOut = new byte[rnd.Length];
        Assert.Equal(rnd.Length, Lz4FrameCodec.DecodeFrame(frame.AsSpan(0, actualFrameLen), rndOut));
        Assert.Equal(rnd, rndOut);
    }
}
