namespace Glacier.Codec.Compression.Lz4;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Runtime.CompilerServices;
using Glacier.Codec.Hashing.XxHash32;
using Glacier.Codec.Memory;

/// <summary>
/// High-throughput streaming LZ4 frame codec conforming to the LZ4 Frame Format v1.6.2 specification.
/// Features FLG/BD descriptor parsing, header validation, uncompressed/compressed blocks,
/// block checksums, EndMark termination, and xxHash32 content checksum verification.
/// </summary>
public static class Lz4FrameCodec
{
    /// <summary>Standard LZ4 frame magic number (0x184D2204).</summary>
    public const uint MagicNumber = Lz4Constants.MagicNumber;

    /// <summary>
    /// Computes the worst-case compressed LZ4 Frame size for an input buffer of length <paramref name="inputLength"/>.
    /// </summary>
    public static int MaximumCompressedFrameSize(int inputLength, bool contentChecksum = true, bool blockChecksum = false)
    {
        if (inputLength < 0 || inputLength > 2_113_929_216)
        {
            throw new ArgumentOutOfRangeException(nameof(inputLength));
        }

        int blockOverhead = 4 + (blockChecksum ? 4 : 0);
        int numBlocks = inputLength == 0 ? 0 : (inputLength + Lz4Constants.BlockMaxSize64K - 1) / Lz4Constants.BlockMaxSize64K;
        int trailerBytes = 4 + (contentChecksum ? 4 : 0);
        long total = 7L + (long)numBlocks * blockOverhead + inputLength + trailerBytes;
        if (total > int.MaxValue) throw new ArgumentOutOfRangeException(nameof(inputLength));
        return (int)total;
    }

    /// <summary>
    /// Encodes uncompressed payload into a self-contained LZ4 Frame format byte stream.
    /// </summary>
    public static int EncodeFrame(
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        bool contentChecksum = true,
        bool blockChecksum = false)
        => EncodeFrame(source, destination, contentChecksum, blockChecksum, Lz4CompressionLevel.Default);

    /// <summary>
    /// Encodes uncompressed payload into a self-contained LZ4 Frame format byte stream using the specified level.
    /// </summary>
    public static int EncodeFrame(
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        bool contentChecksum,
        bool blockChecksum,
        Lz4CompressionLevel level)
    {
        int minRequired = 7 + 4 + (contentChecksum ? 4 : 0);
        if (destination.Length < minRequired)
        {
            throw new ArgumentException("Destination buffer too small for LZ4 frame header and trailer.", nameof(destination));
        }

        int dst = 0;

        // 1. Magic Number (0x184D2204 LE: 04 22 4D 18)
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), MagicNumber);
        dst += 4;

        int descriptorStart = dst;

        // 2. FLG byte: Version 01, BlockIndependence=1
        byte flg = 0x60;
        if (contentChecksum) flg |= 0x04;
        if (blockChecksum) flg |= 0x10;
        destination[dst++] = flg;

        // 3. BD byte: 64KB maximum block size (0x40)
        destination[dst++] = 0x40;

        int descriptorLength = dst - descriptorStart;

        // 4. Header Checksum: (XXH32(descriptor) >> 8) & 0xFF
        uint hc = (XxHash32.Hash(destination.Slice(descriptorStart, descriptorLength), 0) >> 8) & 0xFF;
        destination[dst++] = (byte)hc;

        if (source.IsEmpty)
        {
            // EndMark 0x00000000
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), 0);
            dst += 4;

            if (contentChecksum)
            {
                // XXH32 empty content checksum (0x02CC5D05)
                uint emptyCsum = XxHash32.Hash(ReadOnlySpan<byte>.Empty, 0);
                BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), emptyCsum);
                dst += 4;
            }

            return dst;
        }

        // 5. Data Blocks (Chunked by 64KB max block size; rent scratch slab once for all blocks)
        int maxFirstChunk = Math.Min(source.Length, Lz4Constants.BlockMaxSize64K);
        using var slab = UnmanagedSlabPool.Shared.Rent(Lz4Codec.MaximumCompressedSize(maxFirstChunk));

        int srcPos = 0;
        while (srcPos < source.Length)
        {
            int chunkSize = Math.Min(source.Length - srcPos, Lz4Constants.BlockMaxSize64K);
            ReadOnlySpan<byte> chunk = source.Slice(srcPos, chunkSize);

            int compLen = Lz4Codec.Compress(chunk, slab.Span, level);

            if (compLen >= chunkSize)
            {
                int needed = 4 + chunkSize + (blockChecksum ? 4 : 0);
                if (destination.Length - dst < needed)
                {
                    throw new ArgumentException("Destination buffer too small for LZ4 frame raw block.", nameof(destination));
                }

                // Uncompressed / Raw Block (MSB set)
                uint rawBlockHeader = 0x80000000U | (uint)chunkSize;
                BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), rawBlockHeader);
                dst += 4;

                chunk.CopyTo(destination.Slice(dst, chunkSize));
                dst += chunkSize;

                if (blockChecksum)
                {
                    uint bsum = XxHash32.Hash(chunk, 0);
                    BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), bsum);
                    dst += 4;
                }
            }
            else
            {
                int needed = 4 + compLen + (blockChecksum ? 4 : 0);
                if (destination.Length - dst < needed)
                {
                    throw new ArgumentException("Destination buffer too small for LZ4 frame compressed block.", nameof(destination));
                }

                // Compressed Block (MSB = 0)
                BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), (uint)compLen);
                dst += 4;

                slab.Span.Slice(0, compLen).CopyTo(destination.Slice(dst, compLen));
                dst += compLen;

                if (blockChecksum)
                {
                    uint bsum = XxHash32.Hash(slab.Span.Slice(0, compLen), 0);
                    BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), bsum);
                    dst += 4;
                }
            }

            srcPos += chunkSize;
        }

        int trailerNeeded = 4 + (contentChecksum ? 4 : 0);
        if (destination.Length - dst < trailerNeeded)
        {
            throw new ArgumentException("Destination buffer too small for LZ4 frame trailer.", nameof(destination));
        }

        // 6. EndMark (0x00000000)
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), 0);
        dst += 4;

        // 7. Content Checksum
        if (contentChecksum)
        {
            uint csum = XxHash32.Hash(source, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), csum);
            dst += 4;
        }

        return dst;
    }

    /// <summary>
    /// Decodes all concatenated LZ4 Frame format streams into destination uncompressed buffer;
    /// skippable frames are skipped, and trailing non-frame bytes throw <see cref="InvalidDataException"/>.
    /// </summary>
    public static int DecodeFrame(ReadOnlySpan<byte> source, Span<byte> destination)
        => DecodeFrame(source, destination, out _);

    internal static int DecodeFrame(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed)
    {
        if (source.Length < 7) throw new InvalidDataException("LZ4 frame too short.");

        int src = 0;
        int dst = 0;
        while (src < source.Length)
        {
            int written = DecodeSingleFrame(source.Slice(src), destination.Slice(dst), out int frameConsumed);
            src += frameConsumed;
            dst = checked(dst + written);
        }

        bytesConsumed = src;
        return dst;
    }

    private static int DecodeSingleFrame(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed)
    {
        if (source.Length < 7) throw new InvalidDataException("LZ4 frame too short.");

        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(0, 4));

        // Check for skippable frames (0x184D2A50 - 0x184D2A5F)
        if (magic >= Lz4Constants.SkippableMagicMin && magic <= Lz4Constants.SkippableMagicMax)
        {
            if (source.Length < 8) throw new InvalidDataException("Truncated skippable frame.");
            uint skipSize = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(4, 4));
            if ((ulong)skipSize > (ulong)(source.Length - 8)) throw new InvalidDataException("Skippable frame size exceeds buffer.");
            consumed = 8 + (int)skipSize;
            return 0;
        }

        if (magic != MagicNumber) throw new InvalidDataException($"Invalid LZ4 magic: 0x{magic:X8}");

        int src = 4;
        int descriptorStart = src;

        byte flg = source[src++];
        byte bd = source[src++];

        // Validate version
        int version = (flg >> 6) & 0x03;
        if (version != 1) throw new InvalidDataException($"Unsupported LZ4 frame version: {version}");

        // Validate reserved bits
        if ((flg & 0x02) != 0) throw new InvalidDataException("Corrupted LZ4 FLG: reserved bit 1 is set.");
        if ((bd & 0x8F) != 0) throw new InvalidDataException("Corrupted LZ4 BD: reserved bits are set.");

        bool blockIndependence = (flg & 0x20) != 0;
        bool blockChecksum = (flg & 0x10) != 0;
        bool contentSizeFlag = (flg & 0x08) != 0;
        bool contentChecksumFlag = (flg & 0x04) != 0;
        bool dictIdFlag = (flg & 0x01) != 0;

        int blockMaxSizeId = (bd >> 4) & 0x07;
        if (blockMaxSizeId < 4 || blockMaxSizeId > 7)
        {
            throw new InvalidDataException($"Invalid LZ4 block max size ID: {blockMaxSizeId}");
        }
        int blockMaxSize = blockMaxSizeId switch
        {
            4 => 64 * 1024,
            5 => 256 * 1024,
            6 => 1024 * 1024,
            7 => 4 * 1024 * 1024,
            _ => throw new InvalidDataException($"Invalid LZ4 block max size ID: {blockMaxSizeId}")
        };

        ulong contentSize = 0;
        if (contentSizeFlag)
        {
            if (8 > source.Length - src) throw new InvalidDataException("LZ4 truncated content size field.");
            contentSize = BinaryPrimitives.ReadUInt64LittleEndian(source.Slice(src, 8));
            src += 8;
        }

        if (dictIdFlag)
        {
            if (4 > source.Length - src) throw new InvalidDataException("LZ4 truncated dict ID field.");
            uint dictId = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(src, 4));
            src += 4;
            if (dictId != 0)
            {
                throw new InvalidDataException($"LZ4 dictionary frames (DictID=0x{dictId:X8}) are not supported.");
            }
        }

        // Validate Header Checksum
        if (src >= source.Length) throw new InvalidDataException("LZ4 truncated header checksum.");
        byte storedHc = source[src++];
        int descLen = (src - 1) - descriptorStart;
        byte computedHc = (byte)((XxHash32.Hash(source.Slice(descriptorStart, descLen), 0) >> 8) & 0xFF);
        if (storedHc != computedHc)
        {
            throw new InvalidDataException($"Corrupt LZ4 frame header checksum: expected 0x{computedHc:X2}, got 0x{storedHc:X2}.");
        }

        // Read Data Blocks
        int dst = 0;
        bool sawEndMark = false;
        while (source.Length - src >= 4)
        {
            uint blockSize = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(src, 4));
            src += 4;

            if (blockSize == 0)
            {
                // EndMark reached
                sawEndMark = true;
                break;
            }

            bool isUncompressed = (blockSize & 0x80000000U) != 0;
            int size = (int)(blockSize & 0x7FFFFFFFU);

            if (size == 0) throw new InvalidDataException("Invalid LZ4 uncompressed block with zero payload size.");
            if (size > blockMaxSize) throw new InvalidDataException($"LZ4 block compressed size ({size}) exceeds frame block maximum ({blockMaxSize}).");
            if (size > source.Length - src) throw new InvalidDataException("LZ4 data block truncated.");

            ReadOnlySpan<byte> blockData = source.Slice(src, size);
            src += size;

            if (blockChecksum)
            {
                if (4 > source.Length - src) throw new InvalidDataException("LZ4 truncated block checksum.");
                uint storedBsum = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(src, 4));
                src += 4;
                uint computedBsum = XxHash32.Hash(blockData, 0);
                if (storedBsum != computedBsum) throw new InvalidDataException("LZ4 block checksum mismatch.");
            }

            if (isUncompressed)
            {
                if (size > destination.Length - dst) throw new InvalidDataException("Destination buffer too small.");
                blockData.CopyTo(destination.Slice(dst, size));
                dst += size;
            }
            else if (blockIndependence)
            {
                int decomp = Lz4Codec.Decompress(blockData, destination.Slice(dst));
                if (decomp > blockMaxSize) throw new InvalidDataException($"LZ4 decompressed block size ({decomp}) exceeds frame block maximum ({blockMaxSize}).");
                dst += decomp;
            }
            else
            {
                int historyStart = Math.Max(0, dst - Lz4Constants.MaxDistance);
                int decomp = Lz4Codec.DecompressFromOffset(blockData, destination, dst, historyStart);
                if (decomp > blockMaxSize) throw new InvalidDataException($"LZ4 decompressed block size ({decomp}) exceeds frame block maximum ({blockMaxSize}).");
                dst += decomp;
            }
        }

        if (!sawEndMark)
        {
            throw new InvalidDataException("LZ4 frame truncated before EndMark.");
        }

        if (contentSizeFlag && (ulong)dst != contentSize)
        {
            throw new InvalidDataException($"LZ4 frame content size mismatch: expected {contentSize}, decoded {dst}.");
        }

        // Verify Content Checksum if requested
        if (contentChecksumFlag)
        {
            if (4 > source.Length - src) throw new InvalidDataException("LZ4 truncated content checksum.");
            uint storedCsum = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(src, 4));
            src += 4;

            uint computedCsum = XxHash32.Hash(destination.Slice(0, dst), 0);
            if (storedCsum != computedCsum)
            {
                destination.Slice(0, dst).Clear();
                throw new InvalidDataException($"Corrupt LZ4 content checksum: expected 0x{computedCsum:X8}, got 0x{storedCsum:X8}.");
            }
        }

        consumed = src;
        return dst;
    }
}

/// <summary>
/// Zero-allocation chunk-framed LZ4 compressor (encodes each chunk as an independent raw LZ4 block).
/// For stateful multi-chunk LZ4 Frame compression with a single frame header, checksums, and EndMark,
/// use <see cref="Lz4FrameEncoderStream"/>.
/// </summary>
public sealed class Lz4StreamCompressor : IStreamingCompressor
{
    private readonly Lz4CompressionLevel _level;
    private bool _isDisposed;

    public Lz4StreamCompressor(Lz4CompressionLevel level = Lz4CompressionLevel.Default)
    {
        _level = level;
    }

    /// <inheritdoc />
    public void Reset()
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
    }

    /// <inheritdoc />
    public int CompressChunk(ReadOnlySpan<byte> source, Span<byte> destination, bool isFinalChunk)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        return Lz4Codec.Compress(source, destination, _level);
    }

    /// <inheritdoc />
    public int GetMaxCompressedChunkSize(int chunkLength)
    {
        return Lz4Codec.MaximumCompressedSize(chunkLength);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _isDisposed = true;
    }
}

/// <summary>
/// Zero-allocation chunk-framed LZ4 decompressor (decodes complete raw LZ4 blocks per call).
/// For arbitrary byte-at-a-time or split-frame streaming decompression, use <see cref="Lz4FrameDecoderStream"/>.
/// </summary>
public sealed class Lz4StreamDecompressor : IStreamingDecompressor
{
    private bool _isDisposed;

    /// <inheritdoc />
    public void Reset()
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
    }

    /// <inheritdoc />
    public int DecompressChunk(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        int written = Lz4Codec.Decompress(source, destination);
        bytesConsumed = source.Length;
        return written;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _isDisposed = true;
    }
}
