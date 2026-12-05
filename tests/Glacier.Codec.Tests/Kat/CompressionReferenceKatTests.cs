namespace Glacier.Codec.Tests.Kat;

using System;
using System.IO;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Compression.Zstd;
using Xunit;

public sealed class CompressionReferenceKatTests
{
    private static string FixturePath(string fileName)
        => Path.Combine(AppContext.BaseDirectory, "Compression", "Fixtures", fileName);

    [Theory]
    [InlineData("rep_l1.zst", "rep.bin")]
    [InlineData("rep_l3.zst", "rep.bin")]
    [InlineData("rep_l19.zst", "rep.bin")]
    [InlineData("rle_l3.zst", "rle.bin")]
    [InlineData("mixed_l3.zst", "mixed.bin")]
    [InlineData("mixed_l19.zst", "mixed.bin")]
    [InlineData("short_l3.zst", "short.bin")]
    [InlineData("empty_l3.zst", "empty.bin")]
    public void Zstd_DecompressesRealZstdCliReferenceFixtures(string zstFixture, string expectedFixture)
    {
        byte[] compressed = File.ReadAllBytes(FixturePath(zstFixture));
        byte[] expected = File.ReadAllBytes(FixturePath(expectedFixture));
        byte[] dest = new byte[expected.Length + 64];

        int written = ZstdCodec.Decompress(compressed, dest);
        Assert.Equal(expected.Length, written);
        Assert.Equal(expected, dest.AsSpan(0, written).ToArray());
    }

    [Fact]
    public void Zstd_DecompressesRealZstdConcatenatedAndSkippableFixture()
    {
        byte[] compressed = File.ReadAllBytes(FixturePath("multi_skippable.zst"));
        byte[] part1 = File.ReadAllBytes(FixturePath("short.bin"));
        byte[] part2 = File.ReadAllBytes(FixturePath("rep.bin"));
        byte[] expected = [.. part1, .. part2];
        byte[] dest = new byte[expected.Length + 64];

        int written = ZstdCodec.Decompress(compressed, dest);
        Assert.Equal(expected.Length, written);
        Assert.Equal(expected, dest.AsSpan(0, written).ToArray());
    }

    [Theory]
    [InlineData("rep_l1.lz4", "rep.bin")]
    [InlineData("rep_l9.lz4", "rep.bin")]
    [InlineData("mixed_l1.lz4", "mixed.bin")]
    [InlineData("short_l1.lz4", "short.bin")]
    [InlineData("empty_l1.lz4", "empty.bin")]
    public void Lz4Frame_DecompressesRealLz4CliReferenceFixtures(string lz4Fixture, string expectedFixture)
    {
        byte[] compressed = File.ReadAllBytes(FixturePath(lz4Fixture));
        byte[] expected = File.ReadAllBytes(FixturePath(expectedFixture));
        byte[] dest = new byte[expected.Length + 64];

        int written = Lz4FrameCodec.DecodeFrame(compressed, dest);
        Assert.Equal(expected.Length, written);
        Assert.Equal(expected, dest.AsSpan(0, written).ToArray());
    }

    [Fact]
    public void Lz4Frame_DecompressesRealLz4ConcatenatedAndSkippableFixture()
    {
        byte[] compressed = File.ReadAllBytes(FixturePath("multi_skippable.lz4"));
        byte[] part1 = File.ReadAllBytes(FixturePath("short.bin"));
        byte[] part2 = File.ReadAllBytes(FixturePath("rep.bin"));
        byte[] expected = [.. part1, .. part2];
        byte[] dest = new byte[expected.Length + 64];

        int written = Lz4FrameCodec.DecodeFrame(compressed, dest);
        Assert.Equal(expected.Length, written);
        Assert.Equal(expected, dest.AsSpan(0, written).ToArray());
    }

    [Fact]
    public void Zstd_RejectsNonZeroDictionaryId_And_AcceptsZeroDictionaryId()
    {
        // Minimal valid Zstd frame with SingleSegment=1, FCS=0 (1 byte), DictIDFlag=1 (1-byte dictId), 0-byte Raw last block
        byte[] zeroDictFrame = [0x28, 0xB5, 0x2F, 0xFD, 0x21, 0x00, 0x00, 0x01, 0x00, 0x00];
        byte[] outZero = new byte[8];
        Assert.Equal(0, ZstdCodec.Decompress(zeroDictFrame, outZero));

        byte[] nonZeroDictFrame = [0x28, 0xB5, 0x2F, 0xFD, 0x21, 0x42, 0x00, 0x01, 0x00, 0x00];
        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(nonZeroDictFrame, outZero));
    }

    [Fact]
    public void Zstd_AcceptsFhdUnusedBit4_RejectsReservedBit3_And_EmptyCompressedBlock()
    {
        // Bit 4 (0x10) is Unused in RFC 8878 §3.1.1.1.1 (SingleSegment=1 => 0x30)
        // LE24 block header = (blockSize << 3) | (blockType << 1) | isLast = (1 << 3) | 1 = 0x09
        byte[] unusedBitFrame = [0x28, 0xB5, 0x2F, 0xFD, 0x30, 0x01, 0x09, 0x00, 0x00, (byte)'A'];
        byte[] dest = new byte[4];
        Assert.Equal(1, ZstdCodec.Decompress(unusedBitFrame, dest));
        Assert.Equal((byte)'A', dest[0]);

        // Bit 3 (0x08) is Reserved and must be rejected
        byte[] reservedBitFrame = [0x28, 0xB5, 0x2F, 0xFD, 0x28, 0x01, 0x09, 0x00, 0x00, (byte)'A'];
        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(reservedBitFrame, dest));

        // 0-byte Compressed block (blockType=2, blockSize=0, last=1 => header24=0x000005) must throw
        byte[] emptyCompressedBlockFrame = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x05, 0x00, 0x00];
        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(emptyCompressedBlockFrame, dest));
    }

    [Fact]
    public void Lz4_RejectsNonZeroDictId_And_InvalidFinalSequences()
    {
        // Non-zero DictID in LZ4 frame (FLG=0x41 Version=1+DictID, BD=0x40 Max64KB, DictID=1)
        byte[] lz4WithDict = new byte[12];
        lz4WithDict[0] = 0x04; lz4WithDict[1] = 0x22; lz4WithDict[2] = 0x4D; lz4WithDict[3] = 0x18;
        lz4WithDict[4] = 0x41; lz4WithDict[5] = 0x40;
        lz4WithDict[6] = 0x01; lz4WithDict[7] = 0x00; lz4WithDict[8] = 0x00; lz4WithDict[9] = 0x00;
        byte[] dst = new byte[64];
        Assert.Throws<InvalidDataException>(() => Lz4FrameCodec.DecodeFrame(lz4WithDict, dst));

        // Final sequence with non-zero match length nibble (token=0x11: 1 literal + match len 5, truncated right after literal)
        byte[] badMatchToken = [0x11, (byte)'X'];
        Assert.Throws<InvalidDataException>(() => Lz4Codec.Decompress(badMatchToken, dst));

        // Block ending immediately after a match (no trailing literal-only sequence)
        // token=0x50 -> 5 literals "abcde"; token=0x00 offset=1 -> total: 0x50 'a''b''c''d''e' 0x00 0x01 0x00
        byte[] endedWithMatch = [0x50, (byte)'a', (byte)'b', (byte)'c', (byte)'d', (byte)'e', 0x00, 0x01, 0x00];
        Assert.Throws<InvalidDataException>(() => Lz4Codec.Decompress(endedWithMatch, dst));
    }
}
