namespace Glacier.Codec.Compression.Lz4;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using Glacier.Codec.Memory;

/// <summary>
/// Compression level presets for <see cref="Lz4Codec"/> and <see cref="Lz4FrameCodec"/>.
/// </summary>
public enum Lz4CompressionLevel
{
    /// <summary>Fastest compression with higher skip-ahead acceleration on incompressible data.</summary>
    Fast = 0,
    /// <summary>Standard LZ4 speed/ratio balance with adaptive skip-ahead on incompressible regions.</summary>
    Default = 1,
    /// <summary>High-compression LZ4-HC style hash-chain search with lazy matching.</summary>
    High = 2
}

/// <summary>
/// Ultra-high-throughput LZ4 block compressor and decompressor conforming to the official LZ4 block specification.
/// Features SIMD Vector256/Vector128 match extension, 64-bit word diffing, branchless wild-copy, and self-referential RLE resolution.
/// Zero GC heap allocations on hot paths via unmanaged slab pool.
/// </summary>
public sealed unsafe class Lz4Codec : ICompressionCodec
{
    /// <inheritdoc />
    public int CompressBlock(ReadOnlySpan<byte> source, Span<byte> destination) => Compress(source, destination);

    /// <inheritdoc />
    public int DecompressBlock(ReadOnlySpan<byte> source, Span<byte> destination) => Decompress(source, destination);

    /// <inheritdoc />
    public int GetMaxCompressedSize(int sourceLength) => MaximumCompressedSize(sourceLength);

    /// <summary>
    /// Computes the maximum worst-case compressed size for an input buffer of length <paramref name="inputLength"/>.
    /// Formula: N + floor(N / 255) + 16.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int MaximumCompressedSize(int inputLength)
    {
        if (inputLength < 0 || inputLength > 2_113_929_216)
        {
            throw new ArgumentOutOfRangeException(nameof(inputLength));
        }
        return inputLength + (inputLength / 255) + 16;
    }

    /// <summary>
    /// Compresses uncompressed data into LZ4 block format using the default compression level.
    /// </summary>
    public static int Compress(ReadOnlySpan<byte> source, Span<byte> destination)
        => Compress(source, destination, Lz4CompressionLevel.Default);

    /// <summary>
    /// Compresses uncompressed data into LZ4 block format using the specified compression level.
    /// </summary>
    /// <param name="source">Source uncompressed byte span.</param>
    /// <param name="destination">Destination span for compressed block.</param>
    /// <param name="level">Compression level preset.</param>
    /// <returns>Number of compressed bytes written.</returns>
    public static int Compress(ReadOnlySpan<byte> source, Span<byte> destination, Lz4CompressionLevel level)
    {
        int srcLen = source.Length;
        if (srcLen == 0)
        {
            if (destination.IsEmpty) throw new ArgumentException("Destination buffer too small.", nameof(destination));
            destination[0] = 0x00;
            return 1;
        }

        // Short blocks (< 13 bytes) cannot contain matches due to MfLimit (12 bytes)
        if (srcLen < Lz4Constants.MfLimit + 1)
        {
            return EmitLiteralOnlySequence(source, destination);
        }

        if (level == Lz4CompressionLevel.High)
        {
            return CompressHigh(source, destination);
        }

        int accelStepIncrement = level == Lz4CompressionLevel.Fast ? 2 : 1;

        fixed (byte* pSource = source)
        fixed (byte* pDest = destination)
        {
            byte* ip = pSource;
            byte* anchor = ip;
            byte* iend = pSource + srcLen;
            byte* mflimit = iend - Lz4Constants.MfLimit;
            byte* matchlimit = iend - Lz4Constants.LastLiterals;

            byte* op = pDest;
            byte* oend = pDest + destination.Length;

            using var lease = UnmanagedSlabPool.Shared.Rent(Lz4Constants.HashTableEntries * sizeof(int));
            int* hashTable = (int*)lease.Pointer;
            new Span<int>(hashTable, Lz4Constants.HashTableEntries).Fill(-1);

            // Prime first position
            hashTable[Lz4MatchFinder.ComputeHash(ip)] = 0;
            ip++;
            uint forwardH;

            // Main search loop
            while (ip < mflimit)
            {
                int searchMatchNb = 1 << 6;
                byte* match;
                int refIdx;

                // Find match candidate with adaptive skip-ahead on incompressible regions
                while (true)
                {
                    int step = searchMatchNb >> 6;
                    searchMatchNb += accelStepIncrement;

                    forwardH = (uint)Lz4MatchFinder.ComputeHash(ip);
                    refIdx = hashTable[forwardH];
                    hashTable[forwardH] = (int)(ip - pSource);

                    if (refIdx >= 0 && (ip - (pSource + refIdx)) <= Lz4Constants.MaxDistance)
                    {
                        match = pSource + refIdx;
                        if (Unsafe.ReadUnaligned<uint>(ip) == Unsafe.ReadUnaligned<uint>(match))
                        {
                            // 4-byte match confirmed!
                            break;
                        }
                    }

                    ip += step;
                    if (ip >= mflimit) goto _last_literals;
                }

                // Match found: extend forward beyond 4 bytes
                int matchLength = 4 + Lz4MatchFinder.ExtendMatch(ip + 4, match + 4, matchlimit);
                int litLength = (int)(ip - anchor);

                // Check exact destination space required for token + literal extensions + literals + 2B offset + match extensions
                int litExtBytes = litLength >= 15 ? ((litLength - 15) / 255 + 1) : 0;
                int matchExtBytes = (matchLength - 4) >= 15 ? ((matchLength - 19) / 255 + 1) : 0;
                long seqRequired = 1L + litExtBytes + litLength + 2L + matchExtBytes;
                if (seqRequired > (oend - op))
                {
                    throw new ArgumentException("Destination buffer too small for LZ4 compression.", nameof(destination));
                }

                // Encode Token: high 4 bits = litLength, low 4 bits = (matchLength - 4)
                int tokenL = litLength < 15 ? litLength : 15;
                int tokenM = (matchLength - 4) < 15 ? (matchLength - 4) : 15;
                *op++ = (byte)((tokenL << 4) | tokenM);

                // Multi-byte literal length extension
                if (litLength >= 15)
                {
                    int len = litLength - 15;
                    while (len >= 255)
                    {
                        *op++ = 255;
                        len -= 255;
                    }
                    *op++ = (byte)len;
                }

                // Copy literals
                if (litLength > 0)
                {
                    new ReadOnlySpan<byte>(anchor, litLength).CopyTo(new Span<byte>(op, litLength));
                    op += litLength;
                }

                // Write 2-byte match offset (little-endian)
                ushort offset = (ushort)(ip - match);
                BinaryPrimitives.WriteUInt16LittleEndian(new Span<byte>(op, 2), offset);
                op += 2;

                // Multi-byte match length extension
                if (matchLength - 4 >= 15)
                {
                    int len = (matchLength - 4) - 15;
                    while (len >= 255)
                    {
                        *op++ = 255;
                        len -= 255;
                    }
                    *op++ = (byte)len;
                }

                // Advance past match
                ip += matchLength;
                anchor = ip;

                // Update hash table for next lookup
                if (ip < mflimit)
                {
                    hashTable[Lz4MatchFinder.ComputeHash(ip - 2)] = (int)(ip - 2 - pSource);
                }
            }

        _last_literals:
            // Emit trailing literals sequence
            int lastLits = (int)(iend - anchor);
            int extensionBytes = lastLits >= 15 ? ((lastLits - 15) / 255 + 1) : 0;
            long totalTrailingRequired = 1L + extensionBytes + lastLits;
            if (totalTrailingRequired > (oend - op))
            {
                throw new ArgumentException("Destination buffer too small for LZ4 compression.", nameof(destination));
            }

            int lastTokenL = lastLits < 15 ? lastLits : 15;
            *op++ = (byte)(lastTokenL << 4);

            if (lastLits >= 15)
            {
                int len = lastLits - 15;
                while (len >= 255)
                {
                    *op++ = 255;
                    len -= 255;
                }
                *op++ = (byte)len;
            }

            if (lastLits > 0)
            {
                new ReadOnlySpan<byte>(anchor, lastLits).CopyTo(new Span<byte>(op, lastLits));
                op += lastLits;
            }

            return (int)(op - pDest);
        }
    }

    /// <summary>
    /// Decompresses an LZ4 compressed block into uncompressed bytes.
    /// </summary>
    /// <param name="source">Compressed LZ4 block span.</param>
    /// <param name="destination">Destination uncompressed span.</param>
    /// <returns>Number of decompressed bytes written.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Decompress(ReadOnlySpan<byte> source, Span<byte> destination)
        => DecompressFromOffset(source, destination, outputOffset: 0, historyStartOffset: 0);

    /// <summary>
    /// Decompresses an LZ4 block into <paramref name="destination"/> starting at <paramref name="outputOffset"/>,
    /// permitting match offsets to reference previously decoded history back to <paramref name="historyStartOffset"/>.
    /// </summary>
    internal static int DecompressFromOffset(
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        int outputOffset,
        int historyStartOffset)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(outputOffset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(outputOffset, destination.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(historyStartOffset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(historyStartOffset, outputOffset);

        if (source.IsEmpty || (source.Length == 1 && source[0] == 0x00))
        {
            return 0;
        }

        fixed (byte* pSource = source)
        fixed (byte* pDest = destination)
        {
            byte* ip = pSource;
            byte* iend = pSource + source.Length;

            byte* pHistoryStart = pDest + historyStartOffset;
            byte* opBase = pDest + outputOffset;
            byte* op = opBase;
            byte* oend = pDest + destination.Length;

            bool sawMatch = false;
            bool endedWithMatch = false;

            while (ip < iend)
            {
                endedWithMatch = false;
                // 1. Read Token
                byte token = *ip++;
                int literalLength = (token >> 4) & 0x0F;
                int tokenMatch = token & 0x0F;

                // 2. Multi-byte literal length extension
                if (literalLength == 15)
                {
                    long litLenAcc = 15;
                    while (ip < iend && *ip == 255)
                    {
                        litLenAcc += 255;
                        ip++;
                        if (litLenAcc > (iend - ip) || litLenAcc > (oend - op))
                        {
                            throw new InvalidDataException("LZ4 literal length overflow.");
                        }
                    }
                    if (ip >= iend) throw new InvalidDataException("LZ4 truncated literal length extension.");
                    litLenAcc += *ip++;
                    if (litLenAcc > (iend - ip) || litLenAcc > (oend - op))
                    {
                        throw new InvalidDataException("LZ4 literal length exceeds buffer bounds.");
                    }
                    literalLength = (int)litLenAcc;
                }

                // 3. Copy Literals
                if (literalLength > 0)
                {
                    if (literalLength > (iend - ip)) throw new InvalidDataException("LZ4 truncated literal stream.");
                    if (literalLength > (oend - op)) throw new InvalidDataException("LZ4 destination buffer too small for literals.");

                    // Wild-copy for literals when distance to output buffer end allows
                    if (literalLength >= 16 && op + literalLength <= oend - Lz4Constants.WildCopyLength)
                    {
                        byte* srcLit = ip;
                        byte* dstLit = op;
                        byte* litLimit = op + literalLength;

                        if (Vector256.IsHardwareAccelerated && op + literalLength <= oend - 32)
                        {
                            while (dstLit + 32 <= litLimit)
                            {
                                Vector256.Store(Vector256.Load(srcLit), dstLit);
                                srcLit += 32;
                                dstLit += 32;
                            }
                        }

                        if (Vector128.IsHardwareAccelerated)
                        {
                            while (dstLit + 16 <= litLimit)
                            {
                                Vector128.Store(Vector128.Load(srcLit), dstLit);
                                srcLit += 16;
                                dstLit += 16;
                            }
                        }

                        while (dstLit < litLimit)
                        {
                            *dstLit++ = *srcLit++;
                        }
                    }
                    else
                    {
                        new ReadOnlySpan<byte>(ip, literalLength).CopyTo(new Span<byte>(op, literalLength));
                    }

                    ip += literalLength;
                    op += literalLength;
                }

                // Check if end of block reached (final sequence has no match)
                if (ip >= iend)
                {
                    if (tokenMatch != 0)
                    {
                        throw new InvalidDataException("LZ4 final sequence must not specify a match length.");
                    }
                    if (sawMatch && literalLength < Lz4Constants.LastLiterals)
                    {
                        throw new InvalidDataException($"LZ4 block containing matches must end with at least {Lz4Constants.LastLiterals} literals.");
                    }
                    break;
                }

                sawMatch = true;
                // 4. Read 2-byte Match Offset
                if (ip + 2 > iend) throw new InvalidDataException("LZ4 truncated match offset.");
                ushort offset = BinaryPrimitives.ReadUInt16LittleEndian(new ReadOnlySpan<byte>(ip, 2));
                ip += 2;

                if (offset == 0) throw new InvalidDataException("LZ4 match offset cannot be zero.");

                byte* match = op - offset;
                if (match < pHistoryStart)
                {
                    throw new InvalidDataException(historyStartOffset == 0
                        ? "LZ4 offset points before start of buffer."
                        : "LZ4 offset points before start of history window.");
                }

                // 5. Read Match Length
                int matchLength = tokenMatch + Lz4Constants.MinMatch;
                if (tokenMatch == 15)
                {
                    long matchLenAcc = matchLength;
                    while (ip < iend && *ip == 255)
                    {
                        matchLenAcc += 255;
                        ip++;
                        if (matchLenAcc > (oend - op))
                        {
                            throw new InvalidDataException("LZ4 destination buffer too small for match copy.");
                        }
                    }
                    if (ip >= iend) throw new InvalidDataException("LZ4 truncated match length extension.");
                    matchLenAcc += *ip++;
                    if (matchLenAcc > (oend - op))
                    {
                        throw new InvalidDataException("LZ4 destination buffer too small for match copy.");
                    }
                    matchLength = (int)matchLenAcc;
                }

                if (matchLength > (oend - op)) throw new InvalidDataException("LZ4 destination buffer too small for match copy.");

                // 6. Execute Match Copy (with Overlap / RLE Handling)
                if (offset == 1)
                {
                    // Single-byte RLE run
                    byte b = *match;
                    new Span<byte>(op, matchLength).Fill(b);
                    op += matchLength;
                }
                else if (offset == 2)
                {
                    // 2-byte pattern repetition
                    ushort pat = BinaryPrimitives.ReadUInt16LittleEndian(new ReadOnlySpan<byte>(match, 2));
                    byte* matchEnd = op + matchLength;
                    while (op + 2 <= matchEnd)
                    {
                        BinaryPrimitives.WriteUInt16LittleEndian(new Span<byte>(op, 2), pat);
                        op += 2;
                    }
                    if (op < matchEnd) *op++ = (byte)pat;
                }
                else if (offset < 8)
                {
                    // Small irregular overlapping matches (3, 4, 5, 6, 7)
                    for (int m = 0; m < matchLength; m++)
                    {
                        *op++ = *(match + m);
                    }
                }
                else
                {
                    // Non-overlapping within 8 bytes: high-speed wild copy
                    byte* matchEnd = op + matchLength;
                    byte* mSrc = match;

                    if (offset >= 32 && op + matchLength <= oend - 32 && Vector256.IsHardwareAccelerated)
                    {
                        while (op + 32 <= matchEnd)
                        {
                            Vector256.Store(Vector256.Load(mSrc), op);
                            mSrc += 32;
                            op += 32;
                        }
                    }

                    if (offset >= 16 && op + matchLength <= oend - 16 && Vector128.IsHardwareAccelerated)
                    {
                        while (op + 16 <= matchEnd)
                        {
                            Vector128.Store(Vector128.Load(mSrc), op);
                            mSrc += 16;
                            op += 16;
                        }
                    }

                    while (op + 8 <= matchEnd)
                    {
                        BinaryPrimitives.WriteUInt64LittleEndian(new Span<byte>(op, 8),
                            BinaryPrimitives.ReadUInt64LittleEndian(new ReadOnlySpan<byte>(mSrc, 8)));
                        mSrc += 8;
                        op += 8;
                    }

                    while (op < matchEnd)
                    {
                        *op++ = *mSrc++;
                    }
                }

                endedWithMatch = true;
            }

            if (endedWithMatch)
            {
                throw new InvalidDataException("LZ4 block must terminate with a literal-only sequence.");
            }

            return (int)(op - opBase);
        }
    }

    private static int EmitLiteralOnlySequence(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        int litLen = source.Length;
        int extBytes = litLen >= 15 ? ((litLen - 15) / 255 + 1) : 0;
        int required = 1 + extBytes + litLen;
        if (destination.Length < required)
        {
            throw new ArgumentException("Destination buffer too small for LZ4 compression.", nameof(destination));
        }

        int tokenL = litLen < 15 ? litLen : 15;
        int dstIdx = 0;

        destination[dstIdx++] = (byte)(tokenL << 4);
        if (litLen >= 15)
        {
            int ext = litLen - 15;
            while (ext >= 255)
            {
                destination[dstIdx++] = 255;
                ext -= 255;
            }
            destination[dstIdx++] = (byte)ext;
        }

        source.CopyTo(destination.Slice(dstIdx, litLen));
        dstIdx += litLen;
        return dstIdx;
    }

    private static int CompressHigh(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        const int HcHashEntries = 65536;
        const int HcChainSize = 65536;
        const int MaxProbes = 16;

        fixed (byte* pSource = source)
        fixed (byte* pDest = destination)
        {
            byte* ip = pSource;
            byte* anchor = ip;
            byte* iend = pSource + source.Length;
            byte* mflimit = iend - Lz4Constants.MfLimit;
            byte* matchlimit = iend - Lz4Constants.LastLiterals;

            byte* op = pDest;
            byte* oend = pDest + destination.Length;

            using var lease = UnmanagedSlabPool.Shared.Rent((HcHashEntries + HcChainSize) * sizeof(int));
            int* hashTable = (int*)lease.Pointer;
            int* chainTable = hashTable + HcHashEntries;
            new Span<int>(hashTable, HcHashEntries + HcChainSize).Fill(-1);

            uint h0 = (Unsafe.ReadUnaligned<uint>(ip) * Lz4Constants.KnuthFactor) >> 16;
            hashTable[h0] = 0;
            ip++;

            while (ip < mflimit)
            {
                int ipIdx = (int)(ip - pSource);
                uint h = (Unsafe.ReadUnaligned<uint>(ip) * Lz4Constants.KnuthFactor) >> 16;
                int refIdx = hashTable[h];
                chainTable[ipIdx & 0xFFFF] = refIdx;
                hashTable[h] = ipIdx;

                uint ipVal = Unsafe.ReadUnaligned<uint>(ip);
                int bestIdx = -1;
                int bestLen = 0;
                int probes = 0;
                int cur = refIdx;
                while (cur >= 0 && (ipIdx - cur) <= Lz4Constants.MaxDistance && probes < MaxProbes)
                {
                    byte* cand = pSource + cur;
                    if (Unsafe.ReadUnaligned<uint>(cand) == ipVal)
                    {
                        int len = 4 + Lz4MatchFinder.ExtendMatch(ip + 4, cand + 4, matchlimit);
                        if (len > bestLen)
                        {
                            bestLen = len;
                            bestIdx = cur;
                            if (len >= 64) break;
                        }
                    }
                    cur = chainTable[cur & 0xFFFF];
                    probes++;
                }

                if (bestIdx < 0)
                {
                    ip++;
                    continue;
                }

                // 1-step lazy match lookahead
                if (ip + 1 < mflimit && bestLen < 32)
                {
                    byte* nextIp = ip + 1;
                    int nextIdx = (int)(nextIp - pSource);
                    uint nh = (Unsafe.ReadUnaligned<uint>(nextIp) * Lz4Constants.KnuthFactor) >> 16;
                    int nextRef = hashTable[nh];
                    chainTable[nextIdx & 0xFFFF] = nextRef;
                    hashTable[nh] = nextIdx;

                    uint nextVal = Unsafe.ReadUnaligned<uint>(nextIp);
                    int nextBestIdx = -1;
                    int nextBestLen = bestLen + 1;
                    int nProbes = 0;
                    int nCur = nextRef;
                    while (nCur >= 0 && (nextIdx - nCur) <= Lz4Constants.MaxDistance && nProbes < 8)
                    {
                        byte* cand = pSource + nCur;
                        if (Unsafe.ReadUnaligned<uint>(cand) == nextVal)
                        {
                            int len = 4 + Lz4MatchFinder.ExtendMatch(nextIp + 4, cand + 4, matchlimit);
                            if (len > nextBestLen)
                            {
                                nextBestLen = len;
                                nextBestIdx = nCur;
                                break;
                            }
                        }
                        nCur = chainTable[nCur & 0xFFFF];
                        nProbes++;
                    }

                    if (nextBestIdx >= 0)
                    {
                        ip = nextIp;
                        bestIdx = nextBestIdx;
                        bestLen = nextBestLen;
                    }
                }

                byte* match = pSource + bestIdx;
                int matchLength = bestLen;
                int litLength = (int)(ip - anchor);

                int litExtBytes = litLength >= 15 ? ((litLength - 15) / 255 + 1) : 0;
                int matchExtBytes = (matchLength - 4) >= 15 ? ((matchLength - 19) / 255 + 1) : 0;
                long seqRequired = 1L + litExtBytes + litLength + 2L + matchExtBytes;
                if (seqRequired > (oend - op))
                {
                    throw new ArgumentException("Destination buffer too small for LZ4 compression.", nameof(destination));
                }

                int tokenL = litLength < 15 ? litLength : 15;
                int tokenM = (matchLength - 4) < 15 ? (matchLength - 4) : 15;
                *op++ = (byte)((tokenL << 4) | tokenM);

                if (litLength >= 15)
                {
                    int len = litLength - 15;
                    while (len >= 255) { *op++ = 255; len -= 255; }
                    *op++ = (byte)len;
                }

                if (litLength > 0)
                {
                    new ReadOnlySpan<byte>(anchor, litLength).CopyTo(new Span<byte>(op, litLength));
                    op += litLength;
                }

                BinaryPrimitives.WriteUInt16LittleEndian(new Span<byte>(op, 2), (ushort)(ip - match));
                op += 2;

                if (matchLength - 4 >= 15)
                {
                    int len = (matchLength - 4) - 15;
                    while (len >= 255) { *op++ = 255; len -= 255; }
                    *op++ = (byte)len;
                }

                ip += matchLength;
                anchor = ip;

                if (ip < mflimit)
                {
                    int uIdx = (int)(ip - 2 - pSource);
                    uint uh = (Unsafe.ReadUnaligned<uint>(ip - 2) * Lz4Constants.KnuthFactor) >> 16;
                    chainTable[uIdx & 0xFFFF] = hashTable[uh];
                    hashTable[uh] = uIdx;
                }
            }

            int lastLits = (int)(iend - anchor);
            int extensionBytes = lastLits >= 15 ? ((lastLits - 15) / 255 + 1) : 0;
            long totalTrailingRequired = 1L + extensionBytes + lastLits;
            if (totalTrailingRequired > (oend - op))
            {
                throw new ArgumentException("Destination buffer too small for LZ4 compression.", nameof(destination));
            }

            int lastTokenL = lastLits < 15 ? lastLits : 15;
            *op++ = (byte)(lastTokenL << 4);
            if (lastLits >= 15)
            {
                int len = lastLits - 15;
                while (len >= 255) { *op++ = 255; len -= 255; }
                *op++ = (byte)len;
            }
            if (lastLits > 0)
            {
                new ReadOnlySpan<byte>(anchor, lastLits).CopyTo(new Span<byte>(op, lastLits));
                op += lastLits;
            }

            return (int)(op - pDest);
        }
    }
}
