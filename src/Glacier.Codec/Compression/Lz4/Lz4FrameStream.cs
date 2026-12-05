namespace Glacier.Codec.Compression.Lz4;

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using Glacier.Codec.Hashing.XxHash32;

/// <summary>
/// Stateful incremental LZ4 Frame encoder <see cref="Stream"/> supporting arbitrary write chunk sizes
/// (from 1 byte at a time to multi-MB writes) with single frame header, optional block/content checksums, and EndMark trailer.
/// </summary>
public sealed class Lz4FrameEncoderStream : Stream
{
    private readonly Stream _inner;
    private readonly bool _leaveOpen;
    private readonly bool _contentChecksum;
    private readonly bool _blockChecksum;
    private readonly Lz4CompressionLevel _level;
    private readonly byte[] _blockBuf;
    private readonly byte[] _compBuf;
    private int _blockPos;
    private IncrementalXxh32 _xxh32;
    private bool _headerWritten;
    private bool _finished;
    private bool _disposed;

    public Lz4FrameEncoderStream(
        Stream innerStream,
        bool contentChecksum = true,
        bool blockChecksum = false,
        Lz4CompressionLevel level = Lz4CompressionLevel.Default,
        bool leaveOpen = false)
    {
        _inner = innerStream ?? throw new ArgumentNullException(nameof(innerStream));
        if (!innerStream.CanWrite) throw new ArgumentException("Stream must be writable.", nameof(innerStream));

        _leaveOpen = leaveOpen;
        _contentChecksum = contentChecksum;
        _blockChecksum = blockChecksum;
        _level = level;
        _blockBuf = ArrayPool<byte>.Shared.Rent(Lz4Constants.BlockMaxSize64K);
        _compBuf = ArrayPool<byte>.Shared.Rent(4 + Lz4Codec.MaximumCompressedSize(Lz4Constants.BlockMaxSize64K) + 4);
        _xxh32.Reset(0);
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
        if (_finished) throw new InvalidOperationException("LZ4 frame stream has already been finalized.");

        EnsureHeaderWritten();
        if (buffer.IsEmpty) return;

        if (_contentChecksum)
        {
            _xxh32.Update(buffer);
        }

        int pos = 0;
        while (pos < buffer.Length)
        {
            int copy = Math.Min(Lz4Constants.BlockMaxSize64K - _blockPos, buffer.Length - pos);
            buffer.Slice(pos, copy).CopyTo(_blockBuf.AsSpan(_blockPos, copy));
            _blockPos += copy;
            pos += copy;

            if (_blockPos == Lz4Constants.BlockMaxSize64K)
            {
                FlushPendingBlock();
            }
        }
    }

    public override void Flush()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_finished && _blockPos > 0)
        {
            EnsureHeaderWritten();
            FlushPendingBlock();
        }
        _inner.Flush();
    }

    /// <summary>
    /// Flushes any buffered block and writes the LZ4 Frame EndMark and optional content checksum trailer.
    /// </summary>
    public void Finish()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_finished) return;

        EnsureHeaderWritten();
        if (_blockPos > 0)
        {
            FlushPendingBlock();
        }

        Span<byte> trailer = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(trailer.Slice(0, 4), 0);
        int trailerLen = 4;
        if (_contentChecksum)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(trailer.Slice(4, 4), _xxh32.Digest());
            trailerLen = 8;
        }
        _inner.Write(trailer.Slice(0, trailerLen));
        _inner.Flush();
        _finished = true;
    }

    private void EnsureHeaderWritten()
    {
        if (_headerWritten) return;
        Span<byte> hdr = stackalloc byte[7];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(0, 4), Lz4Constants.MagicNumber);
        byte flg = 0x60;
        if (_contentChecksum) flg |= 0x04;
        if (_blockChecksum) flg |= 0x10;
        hdr[4] = flg;
        hdr[5] = 0x40; // 64 KB max block size
        hdr[6] = (byte)((XxHash32.Hash(hdr.Slice(4, 2), 0) >> 8) & 0xFF);
        _inner.Write(hdr);
        _headerWritten = true;
    }

    private void FlushPendingBlock()
    {
        ReadOnlySpan<byte> chunk = _blockBuf.AsSpan(0, _blockPos);
        int compLen = Lz4Codec.Compress(chunk, _compBuf.AsSpan(4), _level);
        int outPos;

        if (compLen >= _blockPos)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(_compBuf.AsSpan(0, 4), 0x80000000U | (uint)_blockPos);
            chunk.CopyTo(_compBuf.AsSpan(4));
            outPos = 4 + _blockPos;
            if (_blockChecksum)
            {
                uint bsum = XxHash32.Hash(chunk, 0);
                BinaryPrimitives.WriteUInt32LittleEndian(_compBuf.AsSpan(outPos, 4), bsum);
                outPos += 4;
            }
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(_compBuf.AsSpan(0, 4), (uint)compLen);
            outPos = 4 + compLen;
            if (_blockChecksum)
            {
                uint bsum = XxHash32.Hash(_compBuf.AsSpan(4, compLen), 0);
                BinaryPrimitives.WriteUInt32LittleEndian(_compBuf.AsSpan(outPos, 4), bsum);
                outPos += 4;
            }
        }

        _inner.Write(_compBuf.AsSpan(0, outPos));
        _blockPos = 0;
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
                    ArrayPool<byte>.Shared.Return(_blockBuf);
                    ArrayPool<byte>.Shared.Return(_compBuf);
                    if (!_leaveOpen) _inner.Dispose();
                }
            }
            _disposed = true;
        }
        base.Dispose(disposing);
    }
}

/// <summary>
/// Stateful incremental LZ4 Frame decoder <see cref="Stream"/> supporting 1-byte-at-a-time input reads,
/// concatenated frames, skippable frames, dependent/independent blocks (64 KB history window),
/// header/block/content checksums, and decompression-bomb limits.
/// </summary>
public sealed class Lz4FrameDecoderStream : Stream
{
    private readonly Stream _inner;
    private readonly bool _leaveOpen;
    private readonly long _maxDecompressedBytes;
    private long _totalDecompressedBytes;

    // Frame state
    private bool _inFrame;
    private bool _blockIndependence;
    private bool _blockChecksum;
    private bool _contentSizeFlag;
    private bool _contentChecksumFlag;
    private ulong _expectedContentSize;
    private ulong _frameDecodedBytes;
    private int _blockMaxSize;
    private IncrementalXxh32 _xxh32;

    // Decoded history + current output window (up to 64 KB history + blockMaxSize)
    private byte[] _outBuf = Array.Empty<byte>();
    private byte[] _compBuf = Array.Empty<byte>();
    private int _historyLen;
    private int _outReadPos;
    private int _outWritePos;
    private bool _eof;
    private bool _disposed;

    public Lz4FrameDecoderStream(
        Stream innerStream,
        long maxDecompressedBytes = long.MaxValue,
        bool leaveOpen = false)
    {
        _inner = innerStream ?? throw new ArgumentNullException(nameof(innerStream));
        if (!innerStream.CanRead) throw new ArgumentException("Stream must be readable.", nameof(innerStream));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxDecompressedBytes);

        _leaveOpen = leaveOpen;
        _maxDecompressedBytes = maxDecompressedBytes;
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
                _outBuf.AsSpan(_outReadPos, copy).CopyTo(buffer.Slice(totalCopied, copy));
                _outReadPos += copy;
                totalCopied += copy;
                continue;
            }

            if (_eof) break;
            if (!FillNextOutputBlock())
            {
                _eof = true;
                break;
            }
        }

        return totalCopied;
    }

    private bool FillNextOutputBlock()
    {
        Span<byte> blockHdr = stackalloc byte[4];
        Span<byte> csumBytes = stackalloc byte[4];
        Span<byte> bsumBytes = stackalloc byte[4];
        while (true)
        {
            if (!_inFrame)
            {
                if (!StartNextFrame()) return false;
            }

            CompressionStreamHelpers.ReadExact(_inner, blockHdr, "LZ4 frame truncated before EndMark.");
            uint blockSize = BinaryPrimitives.ReadUInt32LittleEndian(blockHdr);

            if (blockSize == 0)
            {
                if (_contentSizeFlag && _frameDecodedBytes != _expectedContentSize)
                {
                    throw new InvalidDataException($"LZ4 frame content size mismatch: expected {_expectedContentSize}, decoded {_frameDecodedBytes}.");
                }
                if (_contentChecksumFlag)
                {
                    CompressionStreamHelpers.ReadExact(_inner, csumBytes, "LZ4 truncated content checksum.");
                    uint stored = BinaryPrimitives.ReadUInt32LittleEndian(csumBytes);
                    uint computed = _xxh32.Digest();
                    if (stored != computed)
                    {
                        throw new InvalidDataException($"Corrupt LZ4 content checksum: expected 0x{computed:X8}, got 0x{stored:X8}.");
                    }
                }
                _inFrame = false;
                _historyLen = 0;
                _outReadPos = 0;
                _outWritePos = 0;
                continue;
            }

            bool isUncompressed = (blockSize & 0x80000000U) != 0;
            int size = (int)(blockSize & 0x7FFFFFFFU);
            if (size == 0) throw new InvalidDataException("Invalid LZ4 uncompressed block with zero payload size.");
            if (size > _blockMaxSize) throw new InvalidDataException($"LZ4 block compressed size ({size}) exceeds frame block maximum ({_blockMaxSize}).");

            if (_compBuf.Length < size)
            {
                if (_compBuf.Length > 0)
                {
                    ArrayPool<byte>.Shared.Return(_compBuf);
                }
                _compBuf = ArrayPool<byte>.Shared.Rent(Math.Max(size, _blockMaxSize));
            }

            Span<byte> blockPayload = _compBuf.AsSpan(0, size);
            CompressionStreamHelpers.ReadExact(_inner, blockPayload, "LZ4 data block truncated.");

            if (_blockChecksum)
            {
                CompressionStreamHelpers.ReadExact(_inner, bsumBytes, "LZ4 truncated block checksum.");
                uint storedBsum = BinaryPrimitives.ReadUInt32LittleEndian(bsumBytes);
                uint computedBsum = XxHash32.Hash(blockPayload, 0);
                if (storedBsum != computedBsum)
                {
                    throw new InvalidDataException("LZ4 block checksum mismatch.");
                }
            }

            // Prepare sliding 64KB history window in _outBuf when dependent blocks are active
            if (!_blockIndependence)
            {
                int keep = Math.Min(_outWritePos, Lz4Constants.MaxDistance);
                if (keep > 0)
                {
                    Buffer.BlockCopy(_outBuf, _outWritePos - keep, _outBuf, 0, keep);
                }
                _historyLen = keep;
            }
            else
            {
                _historyLen = 0;
            }

            int decomp;
            if (isUncompressed)
            {
                blockPayload.CopyTo(_outBuf.AsSpan(_historyLen, size));
                decomp = size;
            }
            else
            {
                decomp = Lz4Codec.DecompressFromOffset(blockPayload, _outBuf.AsSpan(0, _historyLen + _blockMaxSize), _historyLen, 0);
                if (decomp > _blockMaxSize)
                {
                    throw new InvalidDataException($"LZ4 decompressed block size ({decomp}) exceeds frame block maximum ({_blockMaxSize}).");
                }
            }

            _totalDecompressedBytes += decomp;
            if (_totalDecompressedBytes > _maxDecompressedBytes)
            {
                throw new InvalidDataException($"LZ4 stream decompressed size exceeded configured limit ({_maxDecompressedBytes} bytes).");
            }

            _frameDecodedBytes += (ulong)decomp;
            if (_contentChecksumFlag && decomp > 0)
            {
                _xxh32.Update(_outBuf.AsSpan(_historyLen, decomp));
            }

            _outReadPos = _historyLen;
            _outWritePos = _historyLen + decomp;
            if (_outReadPos < _outWritePos)
            {
                return true;
            }
        }
    }

    private bool StartNextFrame()
    {
        Span<byte> magicBytes = stackalloc byte[4];
        Span<byte> lenBytes = stackalloc byte[4];
        Span<byte> desc = stackalloc byte[15];
        Span<byte> hcSpan = stackalloc byte[1];
        while (true)
        {
            int n = CompressionStreamHelpers.ReadAtLeastOrEof(_inner, magicBytes);
            if (n == 0) return false;
            if (n < 4) throw new InvalidDataException("LZ4 frame truncated in magic number.");

            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(magicBytes);
            if (magic >= Lz4Constants.SkippableMagicMin && magic <= Lz4Constants.SkippableMagicMax)
            {
                CompressionStreamHelpers.ReadExact(_inner, lenBytes, "Truncated LZ4 skippable frame.");
                uint skipSize = BinaryPrimitives.ReadUInt32LittleEndian(lenBytes);
                CompressionStreamHelpers.SkipExact(_inner, skipSize, "LZ4 skippable frame payload truncated.");
                continue;
            }

            if (magic != Lz4Constants.MagicNumber)
            {
                throw new InvalidDataException($"Invalid LZ4 magic: 0x{magic:X8}");
            }

            CompressionStreamHelpers.ReadExact(_inner, desc.Slice(0, 2), "LZ4 frame header truncated.");
            byte flg = desc[0];
            byte bd = desc[1];

            int version = (flg >> 6) & 0x03;
            if (version != 1) throw new InvalidDataException($"Unsupported LZ4 frame version: {version}");
            if ((flg & 0x02) != 0) throw new InvalidDataException("Corrupted LZ4 FLG: reserved bit 1 is set.");
            if ((bd & 0x8F) != 0) throw new InvalidDataException("Corrupted LZ4 BD: reserved bits are set.");

            _blockIndependence = (flg & 0x20) != 0;
            _blockChecksum = (flg & 0x10) != 0;
            _contentSizeFlag = (flg & 0x08) != 0;
            _contentChecksumFlag = (flg & 0x04) != 0;
            bool dictIdFlag = (flg & 0x01) != 0;

            int blockMaxSizeId = (bd >> 4) & 0x07;
            _blockMaxSize = blockMaxSizeId switch
            {
                4 => 64 * 1024,
                5 => 256 * 1024,
                6 => 1024 * 1024,
                7 => 4 * 1024 * 1024,
                _ => throw new InvalidDataException($"Invalid LZ4 block max size ID: {blockMaxSizeId}")
            };

            int descLen = 2;
            _expectedContentSize = 0;
            if (_contentSizeFlag)
            {
                CompressionStreamHelpers.ReadExact(_inner, desc.Slice(descLen, 8), "LZ4 truncated content size field.");
                _expectedContentSize = BinaryPrimitives.ReadUInt64LittleEndian(desc.Slice(descLen, 8));
                descLen += 8;
            }

            if (dictIdFlag)
            {
                CompressionStreamHelpers.ReadExact(_inner, desc.Slice(descLen, 4), "LZ4 truncated dict ID field.");
                uint dictId = BinaryPrimitives.ReadUInt32LittleEndian(desc.Slice(descLen, 4));
                descLen += 4;
                if (dictId != 0)
                {
                    throw new InvalidDataException($"LZ4 dictionary frames (DictID=0x{dictId:X8}) are not supported.");
                }
            }

            CompressionStreamHelpers.ReadExact(_inner, hcSpan, "LZ4 truncated header checksum.");
            byte storedHc = hcSpan[0];
            byte computedHc = (byte)((XxHash32.Hash(desc.Slice(0, descLen), 0) >> 8) & 0xFF);
            if (storedHc != computedHc)
            {
                throw new InvalidDataException($"Corrupt LZ4 frame header checksum: expected 0x{computedHc:X2}, got 0x{storedHc:X2}.");
            }

            int neededOut = (_blockIndependence ? 0 : Lz4Constants.MaxDistance) + _blockMaxSize;
            if (_outBuf.Length < neededOut)
            {
                if (_outBuf.Length > 0)
                {
                    ArrayPool<byte>.Shared.Return(_outBuf);
                }
                _outBuf = ArrayPool<byte>.Shared.Rent(neededOut);
            }

            _frameDecodedBytes = 0;
            _historyLen = 0;
            _outReadPos = 0;
            _outWritePos = 0;
            _xxh32.Reset(0);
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
                if (_outBuf.Length > 0)
                {
                    ArrayPool<byte>.Shared.Return(_outBuf);
                    _outBuf = Array.Empty<byte>();
                }
                if (_compBuf.Length > 0)
                {
                    ArrayPool<byte>.Shared.Return(_compBuf);
                    _compBuf = Array.Empty<byte>();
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
