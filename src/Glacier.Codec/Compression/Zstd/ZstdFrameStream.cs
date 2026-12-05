namespace Glacier.Codec.Compression.Zstd;

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;

/// <summary>
/// Stateful incremental Zstandard (RFC 8878) encoder <see cref="Stream"/> supporting arbitrary write chunk sizes
/// (from 1 byte at a time to multi-GB streams) with a single frame header, 256 KB cross-block sliding window,
/// repeat-offset tracking, Huffman/RLE literals, and xxHash64 content checksum trailer.
/// </summary>
public sealed unsafe class ZstdEncoderStream : Stream
{
    private const int WindowSize = 256 * 1024;
    private const byte WindowDescriptorByte = 0x40; // exp = 8 (1 << 18 = 256 KB), mant = 0

    private readonly Stream _inner;
    private readonly bool _leaveOpen;
    private readonly bool _contentChecksum;
    private readonly ZstdCompressionLevel _level;
    private readonly byte[] _windowBuf;
    private readonly byte[] _outBlockBuf;
    private readonly int[] _hashTable;
    private readonly int[]? _chainTable;
    private readonly byte[] _workBuf;
    private readonly int _hashBits;
    private readonly int _maxSequences;

    private int _historyEnd;
    private int _pendingLen;
    private int _r1 = 1, _r2 = 4, _r3 = 8;
    private IncrementalXxh64 _xxh64;
    private bool _headerWritten;
    private bool _finished;
    private bool _disposed;

    public ZstdEncoderStream(
        Stream innerStream,
        ZstdCompressionLevel level = ZstdCompressionLevel.Default,
        bool contentChecksum = true,
        bool leaveOpen = false)
    {
        _inner = innerStream ?? throw new ArgumentNullException(nameof(innerStream));
        if (!innerStream.CanWrite) throw new ArgumentException("Stream must be writable.", nameof(innerStream));

        _leaveOpen = leaveOpen;
        _level = level;
        _contentChecksum = contentChecksum;
        _windowBuf = ArrayPool<byte>.Shared.Rent(WindowSize + ZstdConstants.MaxBlockSize);
        _outBlockBuf = ArrayPool<byte>.Shared.Rent(3 + ZstdConstants.MaxBlockSize);

        _hashBits = level == ZstdCompressionLevel.Fast ? 14 : 16;
        _hashTable = ArrayPool<int>.Shared.Rent(1 << _hashBits);
        _hashTable.AsSpan(0, 1 << _hashBits).Fill(-1);

        if (level == ZstdCompressionLevel.High)
        {
            _chainTable = ArrayPool<int>.Shared.Rent(65536);
            _chainTable.AsSpan(0, 65536).Fill(-1);
        }

        _maxSequences = (ZstdConstants.MaxBlockSize / 4) + 1;
        // 128 KB literals + seqs (~32K * 12B) + 128 KB output + alignment slack
        int workSize = ZstdConstants.MaxBlockSize + (_maxSequences * 16) + ZstdConstants.MaxBlockSize + 256;
        _workBuf = ArrayPool<byte>.Shared.Rent(workSize);
        _xxh64.Reset(0);
    }

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => !_disposed && !_finished;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentOutOfRangeException(nameof(count));
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_finished) throw new InvalidOperationException("Zstandard encoder stream has already been finalized.");

        EnsureHeaderWritten();
        if (buffer.IsEmpty) return;

        if (_contentChecksum)
        {
            _xxh64.Update(buffer);
        }

        int pos = 0;
        while (pos < buffer.Length)
        {
            int copy = Math.Min(ZstdConstants.MaxBlockSize - _pendingLen, buffer.Length - pos);
            buffer.Slice(pos, copy).CopyTo(_windowBuf.AsSpan(_historyEnd + _pendingLen, copy));
            _pendingLen += copy;
            pos += copy;

            if (_pendingLen == ZstdConstants.MaxBlockSize)
            {
                EmitBlock(isLast: false);
            }
        }
    }

    public override void Flush()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_finished && _pendingLen > 0)
        {
            EnsureHeaderWritten();
            EmitBlock(isLast: false);
        }
        _inner.Flush();
    }

    /// <summary>
    /// Flushes any pending block as the final block (`Last_Block=1`) and writes the optional xxHash64 content checksum trailer.
    /// </summary>
    public void Finish()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_finished) return;

        EnsureHeaderWritten();
        EmitBlock(isLast: true);

        if (_contentChecksum)
        {
            Span<byte> csum = stackalloc byte[4];
            uint checksum32 = (uint)(_xxh64.Digest() & 0xFFFFFFFFUL);
            BinaryPrimitives.WriteUInt32LittleEndian(csum, checksum32);
            _inner.Write(csum);
        }

        _inner.Flush();
        _finished = true;
    }

    private void EnsureHeaderWritten()
    {
        if (_headerWritten) return;
        Span<byte> hdr = stackalloc byte[6];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(0, 4), ZstdConstants.MagicNumber);
        // Single_Segment=0, FCS_Flag=0, Checksum=1/0
        hdr[4] = _contentChecksum ? (byte)0x04 : (byte)0x00;
        hdr[5] = WindowDescriptorByte;
        _inner.Write(hdr);
        _headerWritten = true;
    }

    private void EmitBlock(bool isLast)
    {
        int chunkSize = _pendingLen;
        int outLen;

        if (chunkSize == 0)
        {
            uint bh = (isLast ? 1U : 0U) | ((uint)ZstdConstants.BlockTypeRaw << 1);
            _outBlockBuf[0] = (byte)(bh & 0xFF);
            _outBlockBuf[1] = (byte)((bh >> 8) & 0xFF);
            _outBlockBuf[2] = (byte)((bh >> 16) & 0xFF);
            outLen = 3;
            _inner.Write(_outBlockBuf.AsSpan(0, outLen));
            return;
        }

        fixed (byte* pWindow = _windowBuf)
        fixed (int* pHash = _hashTable)
        fixed (int* pChain = _chainTable)
        fixed (byte* pWork = _workBuf)
        {
            if (chunkSize >= 4 && ZstdCodec.IsAllSameByte(pWindow + _historyEnd, chunkSize))
            {
                uint bh = (isLast ? 1U : 0U) | ((uint)ZstdConstants.BlockTypeRle << 1) | ((uint)chunkSize << 3);
                _outBlockBuf[0] = (byte)(bh & 0xFF);
                _outBlockBuf[1] = (byte)((bh >> 8) & 0xFF);
                _outBlockBuf[2] = (byte)((bh >> 16) & 0xFF);
                _outBlockBuf[3] = _windowBuf[_historyEnd];
                outLen = 4;
            }
            else
            {
                int savedR1 = _r1, savedR2 = _r2, savedR3 = _r3;
                if (chunkSize >= 16 && ZstdCodec.TryEncodeCompressedBlock(
                    pWindow,
                    _historyEnd,
                    chunkSize,
                    pWork,
                    pHash,
                    _hashBits,
                    pChain,
                    _maxSequences,
                    _level,
                    ref _r1,
                    ref _r2,
                    ref _r3,
                    WindowSize,
                    out Span<byte> compBlock))
                {
                    int compLen = compBlock.Length;
                    uint bh = (isLast ? 1U : 0U) | ((uint)ZstdConstants.BlockTypeCompressed << 1) | ((uint)compLen << 3);
                    _outBlockBuf[0] = (byte)(bh & 0xFF);
                    _outBlockBuf[1] = (byte)((bh >> 8) & 0xFF);
                    _outBlockBuf[2] = (byte)((bh >> 16) & 0xFF);
                    compBlock.CopyTo(_outBlockBuf.AsSpan(3, compLen));
                    outLen = 3 + compLen;
                }
                else
                {
                    _r1 = savedR1;
                    _r2 = savedR2;
                    _r3 = savedR3;

                    uint bh = (isLast ? 1U : 0U) | ((uint)ZstdConstants.BlockTypeRaw << 1) | ((uint)chunkSize << 3);
                    _outBlockBuf[0] = (byte)(bh & 0xFF);
                    _outBlockBuf[1] = (byte)((bh >> 8) & 0xFF);
                    _outBlockBuf[2] = (byte)((bh >> 16) & 0xFF);
                    _windowBuf.AsSpan(_historyEnd, chunkSize).CopyTo(_outBlockBuf.AsSpan(3, chunkSize));
                    outLen = 3 + chunkSize;
                }
            }
        }

        _inner.Write(_outBlockBuf.AsSpan(0, outLen));
        _historyEnd += chunkSize;
        _pendingLen = 0;

        if (!isLast && _historyEnd + ZstdConstants.MaxBlockSize > _windowBuf.Length)
        {
            int shift = _historyEnd - WindowSize;
            if (shift > 0)
            {
                Buffer.BlockCopy(_windowBuf, shift, _windowBuf, 0, WindowSize);
                int hCount = 1 << _hashBits;
                for (int i = 0; i < hCount; i++)
                {
                    int v = _hashTable[i];
                    _hashTable[i] = v >= shift ? v - shift : -1;
                }
                if (_chainTable != null)
                {
                    for (int i = 0; i < 65536; i++)
                    {
                        int v = _chainTable[i];
                        _chainTable[i] = v >= shift ? v - shift : -1;
                    }
                }
                _historyEnd = WindowSize;
            }
        }
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (!_disposed)
        {
            if (disposing)
            {
                try
                {
                    if (!_finished) Finish();
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(_windowBuf);
                    ArrayPool<byte>.Shared.Return(_outBlockBuf);
                    ArrayPool<int>.Shared.Return(_hashTable);
                    if (_chainTable != null) ArrayPool<int>.Shared.Return(_chainTable);
                    ArrayPool<byte>.Shared.Return(_workBuf);
                    if (!_leaveOpen) _inner.Dispose();
                }
            }
            _disposed = true;
        }
        base.Dispose(disposing);
    }
}

/// <summary>
/// Stateful incremental Zstandard (RFC 8878) decoder <see cref="Stream"/> supporting 1-byte-at-a-time input reads,
/// concatenated frames, skippable frames, cross-block window history, repeat Huffman/FSE tables,
/// xxHash64 content checksum verification, and decompression-bomb limits.
/// </summary>
public sealed class ZstdDecoderStream : Stream
{
    private const ulong MaxWindowSize = 128UL * 1024 * 1024;

    private readonly Stream _inner;
    private readonly bool _leaveOpen;
    private readonly long _maxDecompressedBytes;
    private long _totalDecompressedBytes;

    // Frame state
    private bool _inFrame;
    private bool _isLastBlock;
    private bool _contentChecksum;
    private bool _hasFcs;
    private ulong _expectedFcs;
    private ulong _windowSize;
    private int _maxBlockSize;
    private ulong _frameDecodedBytes;
    private IncrementalXxh64 _xxh64;

    // Cross-block state
    private SequenceExecutor _seqExec;
    private HuffmanTableEntry[] _huffTable;
    private int _huffMaxBits;
    private bool _hasHuffTable;
    private FseTableEntry[] _tableLL;
    private FseTableEntry[] _tableOF;
    private FseTableEntry[] _tableML;
    private int _llAccuracy, _ofAccuracy, _mlAccuracy;
    private bool _hasLL, _hasOF, _hasML;
    private bool _llIsPredefined, _ofIsPredefined, _mlIsPredefined;

    // Buffers
    private byte[] _historyBuf = Array.Empty<byte>();
    private byte[] _blockBuf;
    private byte[] _literalsBuf;
    private int _outReadPos;
    private int _outWritePos;
    private bool _eof;
    private bool _disposed;

    public ZstdDecoderStream(
        Stream innerStream,
        long maxDecompressedBytes = long.MaxValue,
        bool leaveOpen = false)
    {
        _inner = innerStream ?? throw new ArgumentNullException(nameof(innerStream));
        if (!innerStream.CanRead) throw new ArgumentException("Stream must be readable.", nameof(innerStream));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxDecompressedBytes);

        _leaveOpen = leaveOpen;
        _maxDecompressedBytes = maxDecompressedBytes;
        _huffTable = ArrayPool<HuffmanTableEntry>.Shared.Rent(2048);
        _tableLL = ArrayPool<FseTableEntry>.Shared.Rent(512);
        _tableOF = ArrayPool<FseTableEntry>.Shared.Rent(256);
        _tableML = ArrayPool<FseTableEntry>.Shared.Rent(512);
        _blockBuf = ArrayPool<byte>.Shared.Rent(ZstdConstants.MaxBlockSize);
        _literalsBuf = ArrayPool<byte>.Shared.Rent(ZstdConstants.MaxBlockSize);
    }

    public override bool CanRead => !_disposed;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentOutOfRangeException(nameof(count));
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (buffer.IsEmpty) return 0;

        int totalCopied = 0;
        while (totalCopied < buffer.Length)
        {
            if (_outReadPos < _outWritePos)
            {
                int avail = _outWritePos - _outReadPos;
                int copy = Math.Min(avail, buffer.Length - totalCopied);
                _historyBuf.AsSpan(_outReadPos, copy).CopyTo(buffer.Slice(totalCopied, copy));
                _outReadPos += copy;
                totalCopied += copy;
                continue;
            }

            if (_eof) break;
            if (!FillNextBlock())
            {
                _eof = true;
                break;
            }
        }

        return totalCopied;
    }

    private bool FillNextBlock()
    {
        Span<byte> hdr = stackalloc byte[3];
        while (true)
        {
            if (!_inFrame)
            {
                if (!StartNextFrame()) return false;
            }

            if (_isLastBlock)
            {
                FinishFrame();
                continue;
            }

            CompressionStreamHelpers.ReadExact(_inner, hdr, "Truncated Zstd block header.");
            uint header24 = hdr[0] | ((uint)hdr[1] << 8) | ((uint)hdr[2] << 16);

            _isLastBlock = (header24 & 0x01) != 0;
            int blockType = (int)((header24 >> 1) & 0x03);
            int blockSize = (int)(header24 >> 3);

            if (blockType == ZstdConstants.BlockTypeReserved)
            {
                throw new InvalidDataException("Encountered reserved block type (3).");
            }
            if (blockSize > _maxBlockSize)
            {
                throw new InvalidDataException($"Block size ({blockSize}) exceeds frame block size limit ({_maxBlockSize}).");
            }

            int payloadSize = blockType == ZstdConstants.BlockTypeRle ? 1 : blockSize;
            Span<byte> blockPayload = _blockBuf.AsSpan(0, payloadSize);
            CompressionStreamHelpers.ReadExact(_inner, blockPayload, "Zstd block payload truncated.");

            PrepareHistoryWindowForBlock();
            int blockStart = _outWritePos;

            if (blockType == ZstdConstants.BlockTypeRaw)
            {
                blockPayload.CopyTo(_historyBuf.AsSpan(_outWritePos, blockSize));
                _outWritePos += blockSize;
            }
            else if (blockType == ZstdConstants.BlockTypeRle)
            {
                _historyBuf.AsSpan(_outWritePos, blockSize).Fill(blockPayload[0]);
                _outWritePos += blockSize;
            }
            else
            {
                int dst = _outWritePos;
                ZstdCodec.DecodeCompressedBlock(
                    blockPayload,
                    _literalsBuf.AsSpan(0, ZstdConstants.MaxBlockSize),
                    _maxBlockSize,
                    _historyBuf.AsSpan(0, _outWritePos + _maxBlockSize),
                    ref dst,
                    ref _seqExec,
                    _windowSize,
                    _huffTable.AsSpan(0, 2048),
                    ref _huffMaxBits,
                    ref _hasHuffTable,
                    _tableLL.AsSpan(0, 512),
                    ref _llAccuracy,
                    ref _hasLL,
                    ref _llIsPredefined,
                    _tableOF.AsSpan(0, 256),
                    ref _ofAccuracy,
                    ref _hasOF,
                    ref _ofIsPredefined,
                    _tableML.AsSpan(0, 512),
                    ref _mlAccuracy,
                    ref _hasML,
                    ref _mlIsPredefined);
                _outWritePos = dst;
            }

            int decomp = _outWritePos - blockStart;
            if (decomp > _maxBlockSize)
            {
                throw new InvalidDataException($"Decompressed block size ({decomp}) exceeds frame block size limit ({_maxBlockSize}).");
            }

            _totalDecompressedBytes += decomp;
            if (_totalDecompressedBytes > _maxDecompressedBytes)
            {
                throw new InvalidDataException($"Zstd stream decompressed size exceeded configured limit ({_maxDecompressedBytes} bytes).");
            }

            _frameDecodedBytes += (ulong)decomp;
            if (_hasFcs && _frameDecodedBytes > _expectedFcs)
            {
                throw new InvalidDataException($"Zstd decoded bytes ({_frameDecodedBytes}) exceeded Frame_Content_Size ({_expectedFcs}).");
            }

            if (_contentChecksum && decomp > 0)
            {
                _xxh64.Update(_historyBuf.AsSpan(blockStart, decomp));
            }

            _outReadPos = blockStart;
            if (_outReadPos < _outWritePos)
            {
                return true;
            }

            if (_isLastBlock)
            {
                FinishFrame();
            }
        }
    }

    private void PrepareHistoryWindowForBlock()
    {
        if (_maxBlockSize == 0) return;

        int winCap = (int)Math.Min(_windowSize, MaxWindowSize);
        int maxBufCap = winCap + _maxBlockSize;
        if (_historyBuf.Length - _outWritePos >= _maxBlockSize) return;

        if (_historyBuf.Length < maxBufCap)
        {
            int nextLen = Math.Min(maxBufCap, Math.Max(_outWritePos + _maxBlockSize, Math.Max(_historyBuf.Length * 2, _maxBlockSize * 2)));
            byte[] nextBuf = ArrayPool<byte>.Shared.Rent(nextLen);
            if (_outWritePos > 0)
            {
                Buffer.BlockCopy(_historyBuf, 0, nextBuf, 0, _outWritePos);
            }
            if (_historyBuf.Length > 0)
            {
                ArrayPool<byte>.Shared.Return(_historyBuf);
            }
            _historyBuf = nextBuf;
            return;
        }

        // Slide history buffer to retain trailing winCap bytes
        int keep = Math.Min(_outWritePos, winCap);
        if (keep > 0)
        {
            Buffer.BlockCopy(_historyBuf, _outWritePos - keep, _historyBuf, 0, keep);
        }
        _outWritePos = keep;
        _outReadPos = keep;
    }

    private void FinishFrame()
    {
        if (_hasFcs && _frameDecodedBytes != _expectedFcs)
        {
            throw new InvalidDataException($"Zstd frame content size mismatch: expected {_expectedFcs} bytes, decoded {_frameDecodedBytes} bytes.");
        }

        if (_contentChecksum)
        {
            Span<byte> csumBytes = stackalloc byte[4];
            CompressionStreamHelpers.ReadExact(_inner, csumBytes, "Truncated Zstd content checksum trailer.");
            uint expected = BinaryPrimitives.ReadUInt32LittleEndian(csumBytes);
            uint calculated = (uint)(_xxh64.Digest() & 0xFFFFFFFFUL);
            if (expected != calculated)
            {
                throw new InvalidDataException($"Zstd content checksum validation failed: expected 0x{expected:X8}, got 0x{calculated:X8}.");
            }
        }

        _inFrame = false;
        _outReadPos = 0;
        _outWritePos = 0;
    }

    private bool StartNextFrame()
    {
        Span<byte> magicBytes = stackalloc byte[4];
        Span<byte> skipLenBytes = stackalloc byte[4];
        Span<byte> b = stackalloc byte[8];
        while (true)
        {
            int n = CompressionStreamHelpers.ReadAtLeastOrEof(_inner, magicBytes);
            if (n == 0) return false;
            if (n < 4) throw new InvalidDataException("Zstd frame too short.");

            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(magicBytes);
            if (magic >= ZstdConstants.SkippableMagicMin && magic <= ZstdConstants.SkippableMagicMax)
            {
                CompressionStreamHelpers.ReadExact(_inner, skipLenBytes, "Truncated Zstd skippable frame.");
                uint skipSize = BinaryPrimitives.ReadUInt32LittleEndian(skipLenBytes);
                CompressionStreamHelpers.SkipExact(_inner, skipSize, "Zstd skippable frame truncated.");
                continue;
            }

            if (magic != ZstdConstants.MagicNumber)
            {
                throw new InvalidDataException($"Invalid Zstd magic number: 0x{magic:X8}");
            }

            CompressionStreamHelpers.ReadExact(_inner, b.Slice(0, 1), "Truncated Zstd frame header.");
            byte fhd = b[0];
            if ((fhd & 0x08) != 0)
            {
                throw new InvalidDataException("Corrupted Zstd frame header descriptor: reserved bit is non-zero.");
            }

            int fcsFlag = (fhd >> 6) & 0x03;
            bool singleSegment = (fhd & 0x20) != 0;
            _contentChecksum = (fhd & 0x04) != 0;
            int dictIdFlag = fhd & 0x03;

            _windowSize = 0;
            if (!singleSegment)
            {
                CompressionStreamHelpers.ReadExact(_inner, b.Slice(0, 1), "Truncated Zstd window descriptor.");
                byte wd = b[0];
                int exp = (wd >> 3) & 0x1F;
                int mant = wd & 0x07;
                ulong windowBase = 1UL << (10 + exp);
                _windowSize = windowBase + ((windowBase / 8UL) * (ulong)mant);
                if (_windowSize > MaxWindowSize)
                {
                    throw new InvalidDataException($"Zstd windowSize ({_windowSize}) exceeds maximum allowed limit ({MaxWindowSize}).");
                }
            }

            if (dictIdFlag > 0)
            {
                int dictBytes = dictIdFlag == 1 ? 1 : (dictIdFlag == 2 ? 2 : 4);
                CompressionStreamHelpers.ReadExact(_inner, b.Slice(0, dictBytes), "Truncated Zstd dict ID.");
                uint dictId = dictBytes == 1
                    ? b[0]
                    : (dictBytes == 2
                        ? BinaryPrimitives.ReadUInt16LittleEndian(b.Slice(0, 2))
                        : BinaryPrimitives.ReadUInt32LittleEndian(b.Slice(0, 4)));
                if (dictId != 0)
                {
                    throw new InvalidDataException($"Dictionary frames (Dictionary_ID=0x{dictId:X}) are not supported.");
                }
            }

            int fcsBytes = singleSegment
                ? (fcsFlag == 0 ? 1 : (fcsFlag == 1 ? 2 : (fcsFlag == 2 ? 4 : 8)))
                : (fcsFlag > 0 ? (fcsFlag == 1 ? 2 : (fcsFlag == 2 ? 4 : 8)) : 0);

            _hasFcs = fcsBytes > 0;
            _expectedFcs = 0;
            if (_hasFcs)
            {
                CompressionStreamHelpers.ReadExact(_inner, b.Slice(0, fcsBytes), "Truncated Zstd frame content size.");
                if (fcsBytes == 1) _expectedFcs = b[0];
                else if (fcsBytes == 2) _expectedFcs = (ulong)(BinaryPrimitives.ReadUInt16LittleEndian(b.Slice(0, 2)) + 256);
                else if (fcsBytes == 4) _expectedFcs = BinaryPrimitives.ReadUInt32LittleEndian(b.Slice(0, 4));
                else _expectedFcs = BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(0, 8));

                if (_expectedFcs > (ulong)_maxDecompressedBytes)
                {
                    throw new InvalidDataException($"Zstd frame content size ({_expectedFcs}) exceeds configured limit ({_maxDecompressedBytes}).");
                }
            }

            if (singleSegment)
            {
                _windowSize = _expectedFcs;
                if (_windowSize > MaxWindowSize)
                {
                    throw new InvalidDataException($"Zstd windowSize ({_windowSize}) exceeds maximum allowed limit ({MaxWindowSize}).");
                }
            }

            _maxBlockSize = (int)Math.Min(_windowSize, (ulong)ZstdConstants.MaxBlockSize);
            int winCap = (int)Math.Min(_windowSize, MaxWindowSize);
            int initialCap = winCap <= 1024 * 1024
                ? winCap + _maxBlockSize
                : (_hasFcs && _expectedFcs <= 1024 * 1024 ? (int)_expectedFcs + _maxBlockSize : _maxBlockSize);
            initialCap = Math.Max(initialCap, 1);
            if (_historyBuf.Length < initialCap)
            {
                if (_historyBuf.Length > 0)
                {
                    ArrayPool<byte>.Shared.Return(_historyBuf);
                }
                _historyBuf = ArrayPool<byte>.Shared.Rent(initialCap);
            }

            _seqExec = new SequenceExecutor();
            _hasHuffTable = false;
            _hasLL = false;
            _hasOF = false;
            _hasML = false;
            _llIsPredefined = false;
            _ofIsPredefined = false;
            _mlIsPredefined = false;
            _isLastBlock = false;
            _frameDecodedBytes = 0;
            _outReadPos = 0;
            _outWritePos = 0;
            _xxh64.Reset(0);
            _inFrame = true;
            return true;
        }
    }

    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (!_disposed)
        {
            _disposed = true;
            if (disposing)
            {
                if (_historyBuf.Length > 0)
                {
                    ArrayPool<byte>.Shared.Return(_historyBuf);
                    _historyBuf = Array.Empty<byte>();
                }
                if (_blockBuf.Length > 0)
                {
                    ArrayPool<byte>.Shared.Return(_blockBuf);
                    _blockBuf = Array.Empty<byte>();
                }
                if (_literalsBuf.Length > 0)
                {
                    ArrayPool<byte>.Shared.Return(_literalsBuf);
                    _literalsBuf = Array.Empty<byte>();
                }
                if (_huffTable.Length > 0)
                {
                    ArrayPool<HuffmanTableEntry>.Shared.Return(_huffTable);
                    _huffTable = Array.Empty<HuffmanTableEntry>();
                }
                if (_tableLL.Length > 0)
                {
                    ArrayPool<FseTableEntry>.Shared.Return(_tableLL);
                    _tableLL = Array.Empty<FseTableEntry>();
                }
                if (_tableOF.Length > 0)
                {
                    ArrayPool<FseTableEntry>.Shared.Return(_tableOF);
                    _tableOF = Array.Empty<FseTableEntry>();
                }
                if (_tableML.Length > 0)
                {
                    ArrayPool<FseTableEntry>.Shared.Return(_tableML);
                    _tableML = Array.Empty<FseTableEntry>();
                }
                if (!_leaveOpen)
                {
                    _inner.Dispose();
                }
            }
        }
        base.Dispose(disposing);
    }
}
