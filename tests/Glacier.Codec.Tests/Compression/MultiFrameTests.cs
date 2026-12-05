namespace Glacier.Codec.Tests.Compression;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Compression.Zstd;
using Xunit;

public sealed class MultiFrameTests
{
    private static byte[] MakeSkippableFrame(uint magic = 0x184D2A50u, byte[]? userData = null)
    {
        byte[] payload = userData ?? [0xDE, 0xAD, 0xBE, 0xEF];
        byte[] buf = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), magic);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), (uint)payload.Length);
        payload.CopyTo(buf.AsSpan(8));
        return buf;
    }

    private static byte[] MakePayload(int length, byte seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++)
        {
            data[i] = (byte)((i * 17 + seed + (i / 13)) & 0xFF);
        }
        return data;
    }

    [Fact]
    public void Zstd_ConcatenatedFrames_DecodesAllFramesExact()
    {
        byte[] p1 = Encoding.UTF8.GetBytes(new string('A', 250) + "zstd-frame-one");
        byte[] p2 = Encoding.UTF8.GetBytes(new string('B', 180) + "zstd-frame-two-with-suffix");

        byte[] c1 = new byte[ZstdCodec.MaximumCompressedSize(p1.Length)];
        byte[] c2 = new byte[ZstdCodec.MaximumCompressedSize(p2.Length)];
        int n1 = ZstdCodec.Compress(p1, c1);
        int n2 = ZstdCodec.Compress(p2, c2);

        byte[] combined = new byte[n1 + n2];
        c1.AsSpan(0, n1).CopyTo(combined);
        c2.AsSpan(0, n2).CopyTo(combined.AsSpan(n1));

        byte[] output = new byte[p1.Length + p2.Length];
        int decoded = ZstdCodec.Decompress(combined, output);

        Assert.Equal(output.Length, decoded);
        Assert.Equal(p1, output.AsSpan(0, p1.Length).ToArray());
        Assert.Equal(p2, output.AsSpan(p1.Length, p2.Length).ToArray());
    }

    [Fact]
    public void Zstd_SkippableFrameFollowedByDataFrame_DecodesDataFrame()
    {
        byte[] p = MakePayload(300, seed: 5);
        byte[] comp = new byte[ZstdCodec.MaximumCompressedSize(p.Length)];
        int compLen = ZstdCodec.Compress(p, comp);

        byte[] skippable = MakeSkippableFrame();
        byte[] combined = new byte[skippable.Length + compLen];
        skippable.CopyTo(combined, 0);
        comp.AsSpan(0, compLen).CopyTo(combined.AsSpan(skippable.Length));

        byte[] output = new byte[p.Length];
        int decoded = ZstdCodec.Decompress(combined, output);

        Assert.Equal(p.Length, decoded);
        Assert.Equal(p, output);
    }

    [Fact]
    public void Zstd_FrameWithTrailingJunk_ThrowsInvalidDataException()
    {
        byte[] p = MakePayload(128, seed: 9);
        byte[] comp = new byte[ZstdCodec.MaximumCompressedSize(p.Length)];
        int compLen = ZstdCodec.Compress(p, comp);

        byte[] withJunk = new byte[compLen + 3];
        comp.AsSpan(0, compLen).CopyTo(withJunk);
        withJunk[compLen] = 0xAA;
        withJunk[compLen + 1] = 0xBB;
        withJunk[compLen + 2] = 0xCC;

        byte[] output = new byte[p.Length + 64];
        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(withJunk, output));
    }

    [Fact]
    public void Zstd_SkippableOnly_ReturnsZero()
    {
        byte[] skippable = MakeSkippableFrame();
        byte[] output = new byte[16];

        int decoded = ZstdCodec.Decompress(skippable, output);
        Assert.Equal(0, decoded);
    }

    [Fact]
    public void ZstdStreamDecompressor_ConcatenatedFrames_ReportsExactBytesConsumedAndOutput()
    {
        byte[] p1 = Encoding.UTF8.GetBytes("streaming-zstd-chunk-alpha-0123456789");
        byte[] p2 = Encoding.UTF8.GetBytes("streaming-zstd-chunk-beta-9876543210");

        using var compressor = new ZstdStreamCompressor();
        using var decompressor = new ZstdStreamDecompressor();

        byte[] c1 = new byte[compressor.GetMaxCompressedChunkSize(p1.Length)];
        byte[] c2 = new byte[compressor.GetMaxCompressedChunkSize(p2.Length)];
        int n1 = compressor.CompressChunk(p1, c1, isFinalChunk: false);
        int n2 = compressor.CompressChunk(p2, c2, isFinalChunk: true);

        byte[] combined = new byte[n1 + n2];
        c1.AsSpan(0, n1).CopyTo(combined);
        c2.AsSpan(0, n2).CopyTo(combined.AsSpan(n1));

        byte[] output = new byte[p1.Length + p2.Length];
        int decoded = decompressor.DecompressChunk(combined, output, out int bytesConsumed);

        Assert.Equal(combined.Length, bytesConsumed);
        Assert.Equal(output.Length, decoded);
        Assert.Equal(p1, output.AsSpan(0, p1.Length).ToArray());
        Assert.Equal(p2, output.AsSpan(p1.Length, p2.Length).ToArray());
    }

    [Fact]
    public void Lz4Frame_ConcatenatedFrames_DecodesAllFramesExact()
    {
        byte[] p1 = MakePayload(5000, seed: 3);
        byte[] p2 = MakePayload(5000, seed: 11);

        byte[] c1 = new byte[p1.Length + 512];
        byte[] c2 = new byte[p2.Length + 512];
        int n1 = Lz4FrameCodec.EncodeFrame(p1, c1, contentChecksum: true, blockChecksum: false);
        int n2 = Lz4FrameCodec.EncodeFrame(p2, c2, contentChecksum: true, blockChecksum: true);

        byte[] combined = new byte[n1 + n2];
        c1.AsSpan(0, n1).CopyTo(combined);
        c2.AsSpan(0, n2).CopyTo(combined.AsSpan(n1));

        byte[] output = new byte[p1.Length + p2.Length];
        int decoded = Lz4FrameCodec.DecodeFrame(combined, output);

        Assert.Equal(output.Length, decoded);
        Assert.Equal(p1, output.AsSpan(0, p1.Length).ToArray());
        Assert.Equal(p2, output.AsSpan(p1.Length, p2.Length).ToArray());
    }

    [Fact]
    public void Lz4Frame_SkippableFrameFollowedByDataFrame_DecodesDataFrame()
    {
        byte[] p = MakePayload(400, seed: 19);
        byte[] comp = new byte[p.Length + 256];
        int compLen = Lz4FrameCodec.EncodeFrame(p, comp);

        byte[] skippable = MakeSkippableFrame();
        byte[] combined = new byte[skippable.Length + compLen];
        skippable.CopyTo(combined, 0);
        comp.AsSpan(0, compLen).CopyTo(combined.AsSpan(skippable.Length));

        byte[] output = new byte[p.Length];
        int decoded = Lz4FrameCodec.DecodeFrame(combined, output);

        Assert.Equal(p.Length, decoded);
        Assert.Equal(p, output);
    }

    [Fact]
    public void Lz4Frame_FrameWithTrailingJunk_ThrowsInvalidDataException()
    {
        byte[] p = MakePayload(200, seed: 23);
        byte[] comp = new byte[p.Length + 256];
        int compLen = Lz4FrameCodec.EncodeFrame(p, comp);

        byte[] withJunk = new byte[compLen + 3];
        comp.AsSpan(0, compLen).CopyTo(withJunk);
        withJunk[compLen] = 0x11;
        withJunk[compLen + 1] = 0x22;
        withJunk[compLen + 2] = 0x33;

        byte[] output = new byte[p.Length + 64];
        Assert.Throws<InvalidDataException>(() => Lz4FrameCodec.DecodeFrame(withJunk, output));
    }

    [Fact]
    public void Lz4Frame_SkippableOnly_ReturnsZero()
    {
        byte[] skippable = MakeSkippableFrame();
        byte[] output = new byte[16];

        int decoded = Lz4FrameCodec.DecodeFrame(skippable, output);
        Assert.Equal(0, decoded);
    }
}
