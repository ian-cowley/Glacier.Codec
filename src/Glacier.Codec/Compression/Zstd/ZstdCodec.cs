namespace Glacier.Codec.Compression.Zstd;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Runtime.CompilerServices;
using Glacier.Codec.Hashing.XxHash32;
using Glacier.Codec.Memory;

/// <summary>
/// Ultra-high-throughput Zstandard (RFC 8878) block and frame codec.
/// Supports standard and skippable frames, raw/RLE/compressed blocks,
/// 1-stream and 4-stream backward Huffman literals, FSE sequence encoding and decoding,
/// 3-entry repeat offset rolling history, and xxHash64 content checksums.
/// </summary>
public sealed partial class ZstdCodec : ICompressionCodec
{
    /// <summary>RFC 8878 Zstandard standard frame magic number (0xFD2FB528).</summary>
    public const uint MagicNumber = ZstdConstants.MagicNumber;

    /// <inheritdoc />
    public int CompressBlock(ReadOnlySpan<byte> source, Span<byte> destination) => Compress(source, destination);

    /// <inheritdoc />
    public int DecompressBlock(ReadOnlySpan<byte> source, Span<byte> destination) => Decompress(source, destination);

    /// <inheritdoc />
    public int GetMaxCompressedSize(int sourceLength) => MaximumCompressedSize(sourceLength);

    /// <summary>
    /// Computes maximum compressed frame buffer size required for input length.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int MaximumCompressedSize(int inputLength)
    {
        if (inputLength < 0 || inputLength > 2_130_706_367)
        {
            throw new ArgumentOutOfRangeException(nameof(inputLength));
        }
        return inputLength + (inputLength / 128) + 64;
    }

    /// <summary>
    /// Decompresses all concatenated RFC 8878 Zstandard frames into destination uncompressed buffer;
    /// skippable frames are skipped, and trailing non-frame bytes throw <see cref="InvalidDataException"/>.
    /// </summary>
    public static int Decompress(ReadOnlySpan<byte> source, Span<byte> destination)
        => Decompress(source, destination, out _);

    internal static int Decompress(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed)
    {
        if (source.IsEmpty) throw new InvalidDataException("Zstd frame is truncated: empty input.");

        int src = 0;
        int dst = 0;
        while (src < source.Length)
        {
            int written = DecompressSingleFrame(source.Slice(src), destination.Slice(dst), out int frameConsumed);
            src += frameConsumed;
            dst = checked(dst + written);
        }

        bytesConsumed = src;
        return dst;
    }

    private static int DecompressSingleFrame(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed)
    {
        if (source.IsEmpty) throw new InvalidDataException("Zstd frame is truncated: empty input.");
        if (source.Length < 4) throw new InvalidDataException("Zstd frame too short.");

        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(0, 4));

        // Skippable frames (0x184D2A50 - 0x184D2A5F)
        if (magic >= ZstdConstants.SkippableMagicMin && magic <= ZstdConstants.SkippableMagicMax)
        {
            if (source.Length < 8) throw new InvalidDataException("Truncated skippable frame.");
            uint skipSize = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(4, 4));
            if ((ulong)skipSize > (ulong)(source.Length - 8)) throw new InvalidDataException("Skippable frame exceeds bounds.");
            consumed = 8 + (int)skipSize;
            return 0;
        }

        if (magic != MagicNumber) throw new InvalidDataException($"Invalid Zstd magic number: 0x{magic:X8}");

        if (source.Length < 5) throw new InvalidDataException("Truncated Zstd frame header.");

        int src = 4;
        byte fhd = source[src++];

        // Verify reserved bit 3 only (RFC 8878 §3.1.1.1.1: bit 4 is Unused, reserved bits must be 0)
        if ((fhd & 0x08) != 0)
        {
            throw new InvalidDataException("Corrupted Zstd frame header descriptor: reserved bit is non-zero.");
        }

        int fcsFlag = (fhd >> 6) & 0x03;
        bool singleSegment = (fhd & 0x20) != 0;
        bool contentChecksum = (fhd & 0x04) != 0;
        int dictIdFlag = fhd & 0x03;

        const ulong MaxWindowSize = 128UL * 1024 * 1024;
        ulong windowSize = 0;
        if (!singleSegment)
        {
            if (src >= source.Length) throw new InvalidDataException("Truncated window descriptor.");
            byte wd = source[src++];
            int exp = (wd >> 3) & 0x1F;
            int mant = wd & 0x07;
            ulong windowBase = 1UL << (10 + exp);
            windowSize = windowBase + ((windowBase / 8UL) * (ulong)mant);
            if (windowSize > MaxWindowSize)
            {
                throw new InvalidDataException($"Zstd windowSize ({windowSize}) exceeds maximum allowed limit ({MaxWindowSize}).");
            }
        }

        if (dictIdFlag > 0)
        {
            int dictBytes = dictIdFlag == 1 ? 1 : (dictIdFlag == 2 ? 2 : 4);
            if (dictBytes > source.Length - src) throw new InvalidDataException("Truncated dict ID.");
            uint dictId = dictBytes == 1
                ? source[src]
                : (dictBytes == 2
                    ? BinaryPrimitives.ReadUInt16LittleEndian(source.Slice(src, 2))
                    : BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(src, 4)));
            src += dictBytes;
            if (dictId != 0)
            {
                throw new InvalidDataException($"Dictionary frames (Dictionary_ID=0x{dictId:X}) are not supported.");
            }
        }

        ulong fcs = 0;
        int fcsBytes = 0;
        if (singleSegment)
        {
            fcsBytes = fcsFlag == 0 ? 1 : (fcsFlag == 1 ? 2 : (fcsFlag == 2 ? 4 : 8));
        }
        else if (fcsFlag > 0)
        {
            fcsBytes = fcsFlag == 1 ? 2 : (fcsFlag == 2 ? 4 : 8);
        }

        if (fcsBytes > 0)
        {
            if (fcsBytes > source.Length - src) throw new InvalidDataException("Truncated frame content size.");
            if (fcsBytes == 1) fcs = source[src];
            else if (fcsBytes == 2) fcs = (ulong)(BinaryPrimitives.ReadUInt16LittleEndian(source.Slice(src, 2)) + 256);
            else if (fcsBytes == 4) fcs = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(src, 4));
            else fcs = BinaryPrimitives.ReadUInt64LittleEndian(source.Slice(src, 8));
            src += fcsBytes;

            if (fcs > (ulong)destination.Length)
            {
                throw new InvalidDataException($"Zstd frame content size ({fcs}) exceeds destination buffer length ({destination.Length}).");
            }
        }

        if (singleSegment)
        {
            windowSize = fcs;
        }
        int maxBlockSize = (int)Math.Min(windowSize, (ulong)ZstdConstants.MaxBlockSize);

        int dst = 0;
        var seqExec = new SequenceExecutor();
        Span<HuffmanTableEntry> huffTable = stackalloc HuffmanTableEntry[2048];
        int huffMaxBits = 0;
        bool hasHuffTable = false;

        Span<FseTableEntry> tableLL = stackalloc FseTableEntry[512];
        Span<FseTableEntry> tableOF = stackalloc FseTableEntry[256];
        Span<FseTableEntry> tableML = stackalloc FseTableEntry[512];
        int llAccuracy = 0, ofAccuracy = 0, mlAccuracy = 0;
        bool hasLL = false, hasOF = false, hasML = false;
        bool llIsPredefined = false, ofIsPredefined = false, mlIsPredefined = false;

        using var literalsSlab = UnmanagedSlabPool.Shared.Rent(Math.Max(maxBlockSize, 1024));

        // Decompress blocks
        bool isLastBlock = false;
        while (!isLastBlock)
        {
            if (3 > source.Length - src)
            {
                throw new InvalidDataException("Truncated block header.");
            }

            uint b0 = source[src++];
            uint b1 = source[src++];
            uint b2 = source[src++];
            uint header24 = b0 | (b1 << 8) | (b2 << 16);

            isLastBlock = (header24 & 0x01) != 0;
            int blockType = (int)((header24 >> 1) & 0x03);
            int blockSize = (int)(header24 >> 3);

            if (blockType == ZstdConstants.BlockTypeReserved)
            {
                throw new InvalidDataException("Encountered reserved block type (3).");
            }

            if (blockSize > maxBlockSize)
            {
                throw new InvalidDataException($"Block size ({blockSize}) exceeds frame block size limit ({maxBlockSize}).");
            }

            int payloadSize = blockType == ZstdConstants.BlockTypeRle ? 1 : blockSize;
            if (payloadSize > source.Length - src)
            {
                throw new InvalidDataException("Block payload truncated.");
            }

            ReadOnlySpan<byte> blockPayload = source.Slice(src, payloadSize);
            src += payloadSize;

            if (blockType == ZstdConstants.BlockTypeRaw)
            {
                if (blockSize > destination.Length - dst) throw new InvalidDataException("Destination buffer overflow.");
                blockPayload.CopyTo(destination.Slice(dst, blockSize));
                dst += blockSize;
            }
            else if (blockType == ZstdConstants.BlockTypeRle)
            {
                if (blockPayload.IsEmpty) throw new InvalidDataException("Truncated RLE block payload.");
                byte rleByte = blockPayload[0];
                if (blockSize > destination.Length - dst) throw new InvalidDataException("Destination buffer overflow.");
                destination.Slice(dst, blockSize).Fill(rleByte);
                dst += blockSize;
            }
            else if (blockType == ZstdConstants.BlockTypeCompressed)
            {
                int blockStartDst = dst;
                DecodeCompressedBlock(
                    blockPayload,
                    literalsSlab.Span,
                    maxBlockSize,
                    destination,
                    ref dst,
                    ref seqExec,
                    windowSize,
                    huffTable,
                    ref huffMaxBits,
                    ref hasHuffTable,
                    tableLL,
                    ref llAccuracy,
                    ref hasLL,
                    ref llIsPredefined,
                    tableOF,
                    ref ofAccuracy,
                    ref hasOF,
                    ref ofIsPredefined,
                    tableML,
                    ref mlAccuracy,
                    ref hasML,
                    ref mlIsPredefined);
                if (dst - blockStartDst > maxBlockSize)
                {
                    throw new InvalidDataException($"Decompressed block size ({dst - blockStartDst}) exceeds frame block size limit ({maxBlockSize}).");
                }
            }
        }

        if (fcsBytes > 0 && (ulong)dst != fcs)
        {
            throw new InvalidDataException($"Zstd frame content size mismatch: expected {fcs} bytes, decoded {dst} bytes.");
        }

        // Verify Content Checksum if present
        if (contentChecksum)
        {
            if (4 > source.Length - src) throw new InvalidDataException("Truncated content checksum trailer.");
            uint expected = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(src, 4));
            src += 4;

            ulong hash64 = XxHash32.Hash64(destination.Slice(0, dst), 0);
            uint calculated = (uint)(hash64 & 0xFFFFFFFF);
            if (expected != calculated)
            {
                destination.Slice(0, dst).Clear();
                throw new InvalidDataException($"Zstd content checksum validation failed: expected 0x{expected:X8}, got 0x{calculated:X8}.");
            }
        }

        consumed = src;
        return dst;
    }

    internal static void DecodeCompressedBlock(
        ReadOnlySpan<byte> block,
        Span<byte> literalsScratch,
        int maxBlockSize,
        Span<byte> destination,
        ref int dst,
        ref SequenceExecutor seqExec,
        ulong windowSize,
        Span<HuffmanTableEntry> huffTable,
        ref int huffMaxBits,
        ref bool hasHuffTable,
        Span<FseTableEntry> tableLL,
        ref int llAccuracy,
        ref bool hasLL,
        ref bool llIsPredefined,
        Span<FseTableEntry> tableOF,
        ref int ofAccuracy,
        ref bool hasOF,
        ref bool ofIsPredefined,
        Span<FseTableEntry> tableML,
        ref int mlAccuracy,
        ref bool hasML,
        ref bool mlIsPredefined)
    {
        if (block.IsEmpty) throw new InvalidDataException("Truncated empty Zstd compressed block.");

        // 1. Parse Literals Section Header
        byte litHeader = block[0];
        int litType = litHeader & 0x03;
        int sizeFormat = (litHeader >> 2) & 0x03;

        int regSize = 0;
        int compSize = 0;
        int litHeaderBytes = 0;
        bool is4Stream = false;

        if (litType == ZstdConstants.LiteralsTypeRaw || litType == ZstdConstants.LiteralsTypeRle)
        {
            if (sizeFormat == 0 || sizeFormat == 2)
            {
                regSize = litHeader >> 3;
                litHeaderBytes = 1;
            }
            else if (sizeFormat == 1)
            {
                if (block.Length < 2) throw new InvalidDataException("Truncated literals header.");
                regSize = (litHeader >> 4) + (block[1] << 4);
                litHeaderBytes = 2;
            }
            else // sizeFormat == 3
            {
                if (block.Length < 3) throw new InvalidDataException("Truncated literals header.");
                regSize = (litHeader >> 4) + (block[1] << 4) + (block[2] << 12);
                litHeaderBytes = 3;
            }
        }
        else // Compressed or Treeless
        {
            is4Stream = sizeFormat > 0;
            if (sizeFormat == 0 || sizeFormat == 1)
            {
                if (block.Length < 3) throw new InvalidDataException("Truncated literals header.");
                uint v = (uint)(block[0] | (block[1] << 8) | (block[2] << 16));
                regSize = (int)((v >> 4) & 0x3FF);
                compSize = (int)((v >> 14) & 0x3FF);
                litHeaderBytes = 3;
            }
            else if (sizeFormat == 2)
            {
                if (block.Length < 4) throw new InvalidDataException("Truncated literals header.");
                uint v = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(0, 4));
                regSize = (int)((v >> 4) & 0x3FFF);
                compSize = (int)((v >> 18) & 0x3FFF);
                litHeaderBytes = 4;
            }
            else // sizeFormat == 3
            {
                if (block.Length < 5) throw new InvalidDataException("Truncated literals header.");
                ulong v = block[0] | ((ulong)block[1] << 8) | ((ulong)block[2] << 16) | ((ulong)block[3] << 24) | ((ulong)block[4] << 32);
                regSize = (int)((v >> 4) & 0x3FFFF);
                compSize = (int)((v >> 22) & 0x3FFFF);
                litHeaderBytes = 5;
            }
        }

        if (regSize > maxBlockSize)
        {
            throw new InvalidDataException($"Zstd literals size ({regSize}) exceeds block size limit ({maxBlockSize}).");
        }

        Span<byte> literals = literalsScratch.Slice(0, regSize);

        int litDataOffset = litHeaderBytes;

        if (litType == ZstdConstants.LiteralsTypeRaw)
        {
            if (regSize > block.Length - litDataOffset) throw new InvalidDataException("Truncated raw literals block.");
            block.Slice(litDataOffset, regSize).CopyTo(literals);
            litDataOffset += regSize;
        }
        else if (litType == ZstdConstants.LiteralsTypeRle)
        {
            if (litDataOffset >= block.Length) throw new InvalidDataException("Truncated RLE literals block.");
            byte b = block[litDataOffset++];
            literals.Fill(b);
        }
        else if (litType == ZstdConstants.LiteralsTypeCompressed)
        {
            if (compSize > block.Length - litDataOffset) throw new InvalidDataException("Truncated compressed literals block.");
            int treeBytes = HuffmanDecoder.BuildTable(block.Slice(litDataOffset, compSize), huffTable, out huffMaxBits);
            hasHuffTable = true;
            litDataOffset += treeBytes;

            int streamsSize = compSize - treeBytes;
            if (streamsSize < 0) throw new InvalidDataException("Invalid Huffman tree size.");
            ReadOnlySpan<byte> streamsPayload = block.Slice(litDataOffset, streamsSize);
            litDataOffset += streamsSize;

            if (is4Stream)
            {
                HuffmanDecoder.Decode4Streams(streamsPayload, huffTable, huffMaxBits, literals);
            }
            else
            {
                HuffmanDecoder.Decode1Stream(streamsPayload, huffTable, huffMaxBits, literals);
            }
        }
        else if (litType == ZstdConstants.LiteralsTypeTreeless)
        {
            if (!hasHuffTable)
            {
                throw new InvalidDataException("Treeless literals block cannot appear before a Huffman table description.");
            }
            if (compSize == 0)
            {
                throw new InvalidDataException("Empty treeless literals block.");
            }
            if (compSize > block.Length - litDataOffset) throw new InvalidDataException("Truncated treeless literals block.");
            ReadOnlySpan<byte> streamsPayload = block.Slice(litDataOffset, compSize);
            litDataOffset += compSize;

            if (is4Stream)
            {
                HuffmanDecoder.Decode4Streams(streamsPayload, huffTable, huffMaxBits, literals);
            }
            else
            {
                HuffmanDecoder.Decode1Stream(streamsPayload, huffTable, huffMaxBits, literals);
            }
        }

        // 2. Parse Sequences Section
        ReadOnlySpan<byte> seqSection = block.Slice(litDataOffset);
        if (seqSection.IsEmpty)
        {
            // All literals, no sequences
            if (literals.Length > destination.Length - dst) throw new InvalidDataException("Destination buffer overflow.");
            literals.CopyTo(destination.Slice(dst));
            dst += literals.Length;
            return;
        }

        int seqOffset = 0;
        byte seqB0 = seqSection[seqOffset++];
        int numSequences;

        if (seqB0 == 0)
        {
            numSequences = 0;
        }
        else if (seqB0 < 128)
        {
            numSequences = seqB0;
        }
        else if (seqB0 < 255)
        {
            if (seqOffset >= seqSection.Length) throw new InvalidDataException("Truncated sequences header.");
            numSequences = ((seqB0 - 128) << 8) + seqSection[seqOffset++];
        }
        else
        {
            if (2 > seqSection.Length - seqOffset) throw new InvalidDataException("Truncated sequences header.");
            numSequences = seqSection[seqOffset++] + (seqSection[seqOffset++] << 8) + 0x7F00;
        }

        if (numSequences == 0)
        {
            if (seqOffset != seqSection.Length)
            {
                throw new InvalidDataException("Corrupted Zstd sequences section: trailing bytes after zero-sequence header.");
            }
            if (literals.Length > destination.Length - dst) throw new InvalidDataException("Destination buffer overflow.");
            literals.CopyTo(destination.Slice(dst));
            dst += literals.Length;
            return;
        }

        // Symbol Compression Modes
        if (seqOffset >= seqSection.Length) throw new InvalidDataException("Truncated symbol compression modes.");
        byte modes = seqSection[seqOffset++];
        if ((modes & 0x03) != 0) throw new InvalidDataException("Reserved bits in Symbol_Compression_Modes must be zero.");

        int llMode = (modes >> 6) & 0x03;
        int ofMode = (modes >> 4) & 0x03;
        int mlMode = (modes >> 2) & 0x03;

        // Setup LL Table
        if (llMode == 0)
        {
            llAccuracy = 6;
            hasLL = true;
            llIsPredefined = true;
        }
        else if (llMode == 1)
        {
            if (seqOffset >= seqSection.Length) throw new InvalidDataException("Truncated RLE LL symbol.");
            byte llSym = seqSection[seqOffset++];
            if (llSym > 35) throw new InvalidDataException($"Invalid RLE Literal_Lengths symbol: {llSym}.");
            FseDecoder.BuildRleTable(llSym, tableLL.Slice(0, 1));
            llAccuracy = 0;
            hasLL = true;
            llIsPredefined = false;
        }
        else if (llMode == 2)
        {
            int hBytes = FseDecoder.ReadTable(seqSection.Slice(seqOffset), 35, 9, tableLL, out llAccuracy);
            seqOffset += hBytes;
            hasLL = true;
            llIsPredefined = false;
        }
        else if (!hasLL)
        {
            throw new InvalidDataException("Repeat_Mode for Literal_Lengths used without prior table.");
        }

        // Setup OF Table
        if (ofMode == 0)
        {
            ofAccuracy = 5;
            hasOF = true;
            ofIsPredefined = true;
        }
        else if (ofMode == 1)
        {
            if (seqOffset >= seqSection.Length) throw new InvalidDataException("Truncated RLE OF symbol.");
            byte ofSym = seqSection[seqOffset++];
            if (ofSym > 31) throw new InvalidDataException($"Invalid RLE Offsets symbol: {ofSym}.");
            FseDecoder.BuildRleTable(ofSym, tableOF.Slice(0, 1));
            ofAccuracy = 0;
            hasOF = true;
            ofIsPredefined = false;
        }
        else if (ofMode == 2)
        {
            int hBytes = FseDecoder.ReadTable(seqSection.Slice(seqOffset), 31, 8, tableOF, out ofAccuracy);
            seqOffset += hBytes;
            hasOF = true;
            ofIsPredefined = false;
        }
        else if (!hasOF)
        {
            throw new InvalidDataException("Repeat_Mode for Offsets used without prior table.");
        }

        // Setup ML Table
        if (mlMode == 0)
        {
            mlAccuracy = 6;
            hasML = true;
            mlIsPredefined = true;
        }
        else if (mlMode == 1)
        {
            if (seqOffset >= seqSection.Length) throw new InvalidDataException("Truncated RLE ML symbol.");
            byte mlSym = seqSection[seqOffset++];
            if (mlSym > 52) throw new InvalidDataException($"Invalid RLE Match_Lengths symbol: {mlSym}.");
            FseDecoder.BuildRleTable(mlSym, tableML.Slice(0, 1));
            mlAccuracy = 0;
            hasML = true;
            mlIsPredefined = false;
        }
        else if (mlMode == 2)
        {
            int hBytes = FseDecoder.ReadTable(seqSection.Slice(seqOffset), 52, 9, tableML, out mlAccuracy);
            seqOffset += hBytes;
            hasML = true;
            mlIsPredefined = false;
        }
        else if (!hasML)
        {
            throw new InvalidDataException("Repeat_Mode for Match_Lengths used without prior table.");
        }

        ReadOnlySpan<FseTableEntry> activeLL = llIsPredefined ? FseDecoder.PredefinedLiteralLengthsTable : tableLL;
        ReadOnlySpan<FseTableEntry> activeOF = ofIsPredefined ? FseDecoder.PredefinedOffsetsTable : tableOF;
        ReadOnlySpan<FseTableEntry> activeML = mlIsPredefined ? FseDecoder.PredefinedMatchLengthsTable : tableML;

        // 3. Decode Backward Bitstream for Sequences
        if (seqOffset >= seqSection.Length)
        {
            throw new InvalidDataException("Truncated Zstd sequence bitstream: missing end-mark byte.");
        }
        var bitReader = new ZstdBitReader(seqSection.Slice(seqOffset));

        uint stateLL = bitReader.ReadBits(llAccuracy);
        uint stateOF = bitReader.ReadBits(ofAccuracy);
        uint stateML = bitReader.ReadBits(mlAccuracy);

        int litIdx = 0;

        for (int i = 0; i < numSequences; i++)
        {
            byte ofCode = activeOF[(int)stateOF].Symbol;
            byte mlCode = activeML[(int)stateML].Symbol;
            byte llCode = activeLL[(int)stateLL].Symbol;

            if (ofCode >= 31 || mlCode > 52 || llCode > 35)
            {
                throw new InvalidDataException($"Invalid Zstd sequence code (OF={ofCode}, ML={mlCode}, LL={llCode}).");
            }

            // Read Extra Bits in strict RFC 8878 order: Offset -> Match Length -> Literal Length
            int ofBits = ofCode;
            uint ofExtra = bitReader.ReadBits(ofBits);
            ulong offsetCode64 = (1UL << ofCode) + ofExtra;
            if (offsetCode64 > int.MaxValue)
            {
                throw new InvalidDataException($"Zstd sequence offset code ({offsetCode64}) exceeds 32-bit range.");
            }
            int offsetCode = (int)offsetCode64;

            int mlBits = ZstdConstants.Table17_Bits[mlCode];
            uint mlExtra = bitReader.ReadBits(mlBits);
            int matchLength = ZstdConstants.Table17_Baseline[mlCode] + (int)mlExtra;

            int llBits = ZstdConstants.Table16_Bits[llCode];
            uint llExtra = bitReader.ReadBits(llBits);
            int literalLength = ZstdConstants.Table16_Baseline[llCode] + (int)llExtra;

            int offset = seqExec.ResolveOffset(offsetCode, literalLength);

            // Update FSE states in strict order: LL -> ML -> OF
            if (i < numSequences - 1)
            {
                stateLL = activeLL[(int)stateLL].NewState + bitReader.ReadBits(activeLL[(int)stateLL].NumBits);
                stateML = activeML[(int)stateML].NewState + bitReader.ReadBits(activeML[(int)stateML].NumBits);
                stateOF = activeOF[(int)stateOF].NewState + bitReader.ReadBits(activeOF[(int)stateOF].NumBits);
            }

            seqExec.Execute(literals, ref litIdx, literalLength, matchLength, offset, destination, ref dst, windowSize);
        }

        if (!bitReader.IsFinished)
        {
            throw new InvalidDataException("Corrupted Zstd sequence bitstream: trailing unconsumed bits remain.");
        }

        // 4. Copy remaining trailing literals
        if (litIdx < literals.Length)
        {
            int remLits = literals.Length - litIdx;
            if (remLits > destination.Length - dst) throw new InvalidDataException("Destination buffer overflow.");
            literals.Slice(litIdx, remLits).CopyTo(destination.Slice(dst, remLits));
            dst += remLits;
        }
    }
}

/// <summary>
/// Zero-allocation chunk-framed Zstandard compressor (encodes each chunk as an independent standalone Zstd frame).
/// For stateful multi-chunk compression with a single frame header, cross-block history, and End-of-Frame trailer,
/// use <see cref="ZstdEncoderStream"/>.
/// </summary>
public sealed class ZstdStreamCompressor : IStreamingCompressor
{
    private readonly ZstdCompressionLevel _level;
    private bool _isDisposed;

    public ZstdStreamCompressor(ZstdCompressionLevel level = ZstdCompressionLevel.Default)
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
        return ZstdCodec.Compress(source, destination, _level);
    }

    /// <inheritdoc />
    public int GetMaxCompressedChunkSize(int chunkLength)
    {
        return ZstdCodec.MaximumCompressedSize(chunkLength);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _isDisposed = true;
    }
}

/// <summary>
/// Zero-allocation chunk-framed Zstandard decompressor (decodes complete concatenated Zstd frames per call).
/// For arbitrary byte-at-a-time or split-frame streaming decompression, use <see cref="ZstdDecoderStream"/>.
/// </summary>
public sealed class ZstdStreamDecompressor : IStreamingDecompressor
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
        return ZstdCodec.Decompress(source, destination, out bytesConsumed);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _isDisposed = true;
    }
}
