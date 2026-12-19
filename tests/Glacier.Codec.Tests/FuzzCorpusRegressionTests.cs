namespace Glacier.Codec.Tests;

using System.Buffers.Binary;
using System.IO;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Compression.Zstd;
using Xunit;

/// <summary>
/// Deterministic regression suite committing the LZ4 and Zstd adversarial fuzz payloads
/// from the Phase 1 parser audit.
/// </summary>
public sealed class FuzzCorpusRegressionTests
{
    [Fact]
    public void Lz4_ZeroMatchOffsetOn8ByteDestination_ThrowsInvalidDataException()
    {
        byte[] src = { 0x1F, 0x41, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x00 };
        byte[] dst = new byte[8];

        Assert.Throws<InvalidDataException>(() => Lz4Codec.Decompress(src, dst));
    }

    [Fact]
    public void Zstd_Truncated1GiBFrameContentSizeOn64ByteDestination_ThrowsInvalidDataException()
    {
        byte[] src = new byte[16];
        BinaryPrimitives.WriteUInt32LittleEndian(src.AsSpan(0, 4), 0xFD2FB528u);
        src[4] = 0xE0; // FCS_Flag = 3 (8-byte FCS), single segment
        BinaryPrimitives.WriteUInt64LittleEndian(src.AsSpan(5, 8), 1024UL * 1024 * 1024);
        byte[] dst = new byte[64];

        Assert.Throws<InvalidDataException>(() => ZstdCodec.Decompress(src, dst));
    }
}
