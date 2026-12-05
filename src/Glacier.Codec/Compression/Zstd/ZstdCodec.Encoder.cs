namespace Glacier.Codec.Compression.Zstd;

using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Hashing.XxHash32;
using Glacier.Codec.Memory;

/// <summary>
/// Compression level presets for <see cref="ZstdCodec"/>.
/// </summary>
public enum ZstdCompressionLevel
{
    /// <summary>Fastest encoding with 16K hash table and raw/RLE literals.</summary>
    Fast = 0,
    /// <summary>Balanced encoding with 64K cross-block hash table, repeat offsets, and Huffman literals.</summary>
    Default = 1,
    /// <summary>Higher-ratio encoding with hash-chain search, lazy matching, repeat offsets, and Huffman literals.</summary>
    High = 2
}

public sealed partial class ZstdCodec
{
    [StructLayout(LayoutKind.Sequential)]
    private struct ZstdSeq
    {
        public int LiteralLength;
        public int OffsetCode;
        public int MatchLength;
    }

    /// <summary>
    /// Compresses source bytes into an RFC 8878 compliant Zstandard frame using the default compression level.
    /// </summary>
    public static int Compress(ReadOnlySpan<byte> source, Span<byte> destination)
        => Compress(source, destination, ZstdCompressionLevel.Default);

    /// <summary>
    /// Compresses source bytes into an RFC 8878 compliant Zstandard frame using LZ77 + Predefined FSE
    /// compressed blocks (Type = 2) with Huffman/RLE/Raw literals and repeat-offset tracking,
    /// RLE blocks (Type = 1), and incompressible raw block fallback (Type = 0),
    /// with zero steady-state GC heap allocations.
    /// </summary>
    public static unsafe int Compress(ReadOnlySpan<byte> source, Span<byte> destination, ZstdCompressionLevel level)
    {
        if (source.IsEmpty)
        {
            if (destination.Length < 9)
            {
                throw new ArgumentException("Destination buffer too small for empty Zstandard frame.", nameof(destination));
            }

            int emptyDst = 0;
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(emptyDst, 4), MagicNumber);
            emptyDst += 4;
            destination[emptyDst++] = 0x20; // Single_Segment=1, Checksum=0, FCS_Flag=0
            destination[emptyDst++] = 0x00; // FCS = 0
            destination[emptyDst++] = 0x01; // Block Header: Last=1, Raw=0, Size=0
            destination[emptyDst++] = 0x00;
            destination[emptyDst++] = 0x00;
            return emptyDst;
        }

        int headerSize = source.Length < 256 ? 6 : 9;
        if (destination.Length < headerSize + 4)
        {
            throw new ArgumentException("Destination buffer too small for Zstandard frame header and checksum.", nameof(destination));
        }

        int dst = 0;

        // 1. Magic Number (0xFD2FB528 LE: 28 B5 2F FD)
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), MagicNumber);
        dst += 4;

        // FHD: Single_Segment=1 (0x20), Content_Checksum=1 (0x04)
        if (source.Length < 256)
        {
            destination[dst++] = 0x24; // FCS_Flag=0, Single_Segment=1, Checksum=1
            destination[dst++] = (byte)source.Length;
        }
        else
        {
            destination[dst++] = 0xA4; // FCS_Flag=2, Single_Segment=1, Checksum=1
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), (uint)source.Length);
            dst += 4;
        }

        // Rent reusable zero-allocation unmanaged scratch slab across all blocks in the frame
        int maxChunk = Math.Min(source.Length, ZstdConstants.MaxBlockSize);
        int maxSequences = (maxChunk / 4) + 1;
        int hashBits = level == ZstdCompressionLevel.Fast ? 14 : 16;
        int hashEntries = 1 << hashBits;
        int hashBytes = hashEntries * sizeof(int);
        int chainEntries = level == ZstdCompressionLevel.High ? 65536 : 0;
        int chainBytes = chainEntries * sizeof(int);
        int seqBytes = maxSequences * Unsafe.SizeOf<ZstdSeq>();
        int totalScratchBytes = hashBytes + chainBytes + maxChunk + seqBytes + maxChunk + 256;
        using var scratchSlab = UnmanagedSlabPool.Shared.Rent(totalScratchBytes);

        byte* slabBase = (byte*)Unsafe.AsPointer(ref MemoryMarshal.GetReference(scratchSlab.Span));
        int* hashTable = (int*)slabBase;
        new Span<int>(hashTable, hashEntries).Fill(-1);
        int* chainTable = chainEntries > 0 ? (int*)(slabBase + hashBytes) : null;
        if (chainTable != null)
        {
            new Span<int>(chainTable, chainEntries).Fill(-1);
        }
        byte* workPtr = slabBase + hashBytes + chainBytes;

        int r1 = 1, r2 = 4, r3 = 8;

        fixed (byte* pSourceBase = source)
        {
            // Chunk input into RFC 8878 compliant blocks (<= 128 KB each)
            int srcPos = 0;
            while (srcPos < source.Length)
            {
                int chunkSize = Math.Min(source.Length - srcPos, ZstdConstants.MaxBlockSize);
                bool isLast = (srcPos + chunkSize >= source.Length);
                ReadOnlySpan<byte> chunk = source.Slice(srcPos, chunkSize);

                if (chunk.Length >= 4 && IsAllSameByte(pSourceBase + srcPos, chunk.Length))
                {
                    int required = 4 + (isLast ? 4 : 0);
                    if (destination.Length - dst < required)
                    {
                        throw new ArgumentException("Destination buffer too small for Zstandard RLE block.", nameof(destination));
                    }

                    uint blockHeader = (isLast ? 1U : 0U) | ((uint)ZstdConstants.BlockTypeRle << 1) | ((uint)chunkSize << 3);
                    destination[dst++] = (byte)(blockHeader & 0xFF);
                    destination[dst++] = (byte)((blockHeader >> 8) & 0xFF);
                    destination[dst++] = (byte)((blockHeader >> 16) & 0xFF);
                    destination[dst++] = chunk[0];
                }
                else
                {
                    int savedR1 = r1, savedR2 = r2, savedR3 = r3;
                    if (chunkSize >= 16 && TryEncodeCompressedBlock(
                        pSourceBase,
                        srcPos,
                        chunkSize,
                        workPtr,
                        hashTable,
                        hashBits,
                        chainTable,
                        maxSequences,
                        level,
                        ref r1,
                        ref r2,
                        ref r3,
                        source.Length,
                        out Span<byte> compBlock))
                    {
                        int compLen = compBlock.Length;
                        int required = 3 + compLen + (isLast ? 4 : 0);
                        if (destination.Length - dst < required)
                        {
                            throw new ArgumentException("Destination buffer too small for Zstandard compressed block.", nameof(destination));
                        }

                        uint blockHeader = (isLast ? 1U : 0U) | ((uint)ZstdConstants.BlockTypeCompressed << 1) | ((uint)compLen << 3);
                        destination[dst++] = (byte)(blockHeader & 0xFF);
                        destination[dst++] = (byte)((blockHeader >> 8) & 0xFF);
                        destination[dst++] = (byte)((blockHeader >> 16) & 0xFF);

                        compBlock.CopyTo(destination.Slice(dst, compLen));
                        dst += compLen;
                    }
                    else
                    {
                        // Restore repeat offsets because raw block does not execute sequences
                        r1 = savedR1;
                        r2 = savedR2;
                        r3 = savedR3;

                        int required = 3 + chunkSize + (isLast ? 4 : 0);
                        if (destination.Length - dst < required)
                        {
                            throw new ArgumentException("Destination buffer too small for Zstandard raw block.", nameof(destination));
                        }

                        uint blockHeader = (isLast ? 1U : 0U) | ((uint)ZstdConstants.BlockTypeRaw << 1) | ((uint)chunkSize << 3);
                        destination[dst++] = (byte)(blockHeader & 0xFF);
                        destination[dst++] = (byte)((blockHeader >> 8) & 0xFF);
                        destination[dst++] = (byte)((blockHeader >> 16) & 0xFF);

                        chunk.CopyTo(destination.Slice(dst, chunkSize));
                        dst += chunkSize;
                    }
                }

                srcPos += chunkSize;
            }
        }

        if (destination.Length - dst < 4)
        {
            throw new ArgumentException("Destination buffer too small for Zstandard content checksum.", nameof(destination));
        }

        // Content Checksum: lower 32-bits of XXH64(source, seed=0)
        ulong hash64 = XxHash32.Hash64(source, 0);
        uint checksum32 = (uint)(hash64 & 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(dst, 4), checksum32);
        dst += 4;

        return dst;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static unsafe bool IsAllSameByte(byte* ptr, int length)
    {
        byte first = *ptr;
        int i = 1;

        if (Vector256.IsHardwareAccelerated && length >= 32)
        {
            Vector256<byte> target = Vector256.Create(first);
            while (i + 32 <= length)
            {
                if (!Vector256.EqualsAll(Vector256.Load(ptr + i), target))
                {
                    return false;
                }
                i += 32;
            }
        }

        if (Vector128.IsHardwareAccelerated && length >= 16)
        {
            Vector128<byte> target = Vector128.Create(first);
            while (i + 16 <= length)
            {
                if (!Vector128.EqualsAll(Vector128.Load(ptr + i), target))
                {
                    return false;
                }
                i += 16;
            }
        }

        while (i < length)
        {
            if (ptr[i] != first) return false;
            i++;
        }

        return true;
    }

    internal static unsafe bool TryEncodeCompressedBlock(
        byte* pSourceBase,
        int blockStart,
        int chunkLen,
        byte* workPtr,
        int* hashTable,
        int hashBits,
        int* chainTable,
        int maxSequences,
        ZstdCompressionLevel level,
        ref int r1,
        ref int r2,
        ref int r3,
        int maxWindowDistance,
        out Span<byte> encodedBlock)
    {
        encodedBlock = Span<byte>.Empty;

        byte* litBuf = workPtr;
        ZstdSeq* seqBuf = (ZstdSeq*)(((nuint)(litBuf + chunkLen) + 7) & ~(nuint)7);
        byte* outBuf = (byte*)(seqBuf + maxSequences);

        int litCount = 0;
        int seqCount = 0;

        int ip = blockStart;
        int anchor = blockStart;
        int blockEnd = blockStart + chunkLen;
        int mfLimit = blockEnd - 8;
        int matchLimit = blockEnd - 4;
        int hashShift = 32 - hashBits;

        if (ip < mfLimit)
        {
            uint h0 = Hash4(pSourceBase + ip, hashShift);
            if (chainTable != null) chainTable[ip & 0xFFFF] = hashTable[h0];
            hashTable[h0] = ip;
            ip++;
        }

        int searchMatchNb = 1 << 6;
        bool useLazy = level == ZstdCompressionLevel.High && chainTable != null;
        int maxChainDepth = level == ZstdCompressionLevel.High ? 16 : 1;

        while (ip < mfLimit)
        {
            int bestCandidate = -1;
            int bestLen = 0;

            uint h = Hash4(pSourceBase + ip, hashShift);
            int candidate = hashTable[h];
            if (chainTable != null) chainTable[ip & 0xFFFF] = candidate;
            hashTable[h] = ip;

            uint ipVal = Unsafe.ReadUnaligned<uint>(pSourceBase + ip);

            int minWindowPos = Math.Max(0, ip - maxWindowDistance);
            if (maxChainDepth == 1)
            {
                if (candidate >= minWindowPos && candidate < ip && Unsafe.ReadUnaligned<uint>(pSourceBase + candidate) == ipVal)
                {
                    bestCandidate = candidate;
                    bestLen = 4 + Lz4MatchFinder.ExtendMatch(pSourceBase + ip + 4, pSourceBase + candidate + 4, pSourceBase + matchLimit);
                }
            }
            else
            {
                int probes = 0;
                int cur = candidate;
                int chainMinPos = Math.Max(minWindowPos, ip - 65535);
                while (cur >= minWindowPos && cur < ip && probes < maxChainDepth)
                {
                    if (Unsafe.ReadUnaligned<uint>(pSourceBase + cur) == ipVal)
                    {
                        int len = 4 + Lz4MatchFinder.ExtendMatch(pSourceBase + ip + 4, pSourceBase + cur + 4, pSourceBase + matchLimit);
                        if (len > bestLen)
                        {
                            bestLen = len;
                            bestCandidate = cur;
                            if (len >= 512) break;
                        }
                    }
                    if (cur < chainMinPos) break;
                    int next = chainTable![cur & 0xFFFF];
                    if (next >= cur) break;
                    cur = next;
                    probes++;
                }
            }

            if (bestCandidate >= 0)
            {
                // Optional 1-step lazy match lookahead in High mode
                if (useLazy && ip + 1 < mfLimit && bestLen < 32)
                {
                    int nextIp = ip + 1;
                    uint hNext = Hash4(pSourceBase + nextIp, hashShift);
                    int nextCand = hashTable[hNext];
                    chainTable![nextIp & 0xFFFF] = nextCand;
                    hashTable[hNext] = nextIp;

                    uint nextVal = Unsafe.ReadUnaligned<uint>(pSourceBase + nextIp);
                    int nextBestCand = -1;
                    int nextBestLen = bestLen + 1;
                    int probes = 0;
                    int nextMinWindowPos = Math.Max(0, nextIp - maxWindowDistance);
                    int nextChainMinPos = Math.Max(nextMinWindowPos, nextIp - 65535);
                    while (nextCand >= nextMinWindowPos && nextCand < nextIp && probes < 8)
                    {
                        if (Unsafe.ReadUnaligned<uint>(pSourceBase + nextCand) == nextVal)
                        {
                            int len = 4 + Lz4MatchFinder.ExtendMatch(pSourceBase + nextIp + 4, pSourceBase + nextCand + 4, pSourceBase + matchLimit);
                            if (len > nextBestLen)
                            {
                                nextBestLen = len;
                                nextBestCand = nextCand;
                                break;
                            }
                        }
                        if (nextCand < nextChainMinPos) break;
                        int nextPrev = chainTable[nextCand & 0xFFFF];
                        if (nextPrev >= nextCand) break;
                        nextCand = nextPrev;
                        probes++;
                    }

                    if (nextBestCand >= 0)
                    {
                        ip = nextIp;
                        bestCandidate = nextBestCand;
                        bestLen = nextBestLen;
                    }
                }

                searchMatchNb = 1 << 6;
                int litLen = ip - anchor;
                if (litLen > 0)
                {
                    new ReadOnlySpan<byte>(pSourceBase + anchor, litLen).CopyTo(new Span<byte>(litBuf + litCount, litLen));
                    litCount += litLen;
                }

                int offset = ip - bestCandidate;
                int offsetCode = EncodeRepeatOffset(offset, litLen, ref r1, ref r2, ref r3);

                seqBuf[seqCount++] = new ZstdSeq
                {
                    LiteralLength = litLen,
                    OffsetCode = offsetCode,
                    MatchLength = bestLen
                };

                ip += bestLen;
                anchor = ip;

                if (ip < mfLimit)
                {
                    int u = ip - 2;
                    uint hu = Hash4(pSourceBase + u, hashShift);
                    if (chainTable != null) chainTable[u & 0xFFFF] = hashTable[hu];
                    hashTable[hu] = u;
                }

                if (seqCount >= maxSequences || seqCount >= 0xFFFF)
                {
                    break;
                }
            }
            else
            {
                int step = level == ZstdCompressionLevel.High ? 1 : (searchMatchNb >> 6);
                searchMatchNb += level == ZstdCompressionLevel.Fast ? 2 : 1;
                ip += step;
            }
        }

        if (seqCount == 0)
        {
            return false;
        }

        int trailingLits = blockEnd - anchor;
        if (trailingLits > 0)
        {
            new ReadOnlySpan<byte>(pSourceBase + anchor, trailingLits).CopyTo(new Span<byte>(litBuf + litCount, trailingLits));
            litCount += trailingLits;
        }

        // Encode block into outBuf (must strictly beat chunkLen to be emitted as Compressed_Block)
        Span<byte> outSpan = new Span<byte>(outBuf, chunkLen);
        int pos = 0;

        // 1. Literals Section (try RLE, then Canonical Huffman when beneficial, else Raw)
        ReadOnlySpan<byte> litSpan = new ReadOnlySpan<byte>(litBuf, litCount);
        int litEncodedBytes = EncodeLiteralsSection(litSpan, outSpan, level);
        if (litEncodedBytes < 0 || pos + litEncodedBytes + 6 >= chunkLen)
        {
            return false;
        }
        pos += litEncodedBytes;

        // 2. Sequences Section Header (RFC 8878 Section 3.1.1.3.2.1)
        if (seqCount < 128)
        {
            outSpan[pos++] = (byte)seqCount;
        }
        else if (seqCount < 0x7F00)
        {
            outSpan[pos++] = (byte)((seqCount >> 8) + 128);
            outSpan[pos++] = (byte)(seqCount & 0xFF);
        }
        else
        {
            if (pos + 4 >= chunkLen) return false;
            outSpan[pos++] = 255;
            int adj = seqCount - 0x7F00;
            outSpan[pos++] = (byte)(adj & 0xFF);
            outSpan[pos++] = (byte)((adj >> 8) & 0xFF);
        }

        if (pos + 2 >= chunkLen) return false;

        // Symbol_Compression_Modes = 0x00 (Predefined_Mode for LL, OF, ML)
        outSpan[pos++] = 0x00;

        // 3. Encode Sequences Backward Bitstream (bounds-checked, zero exceptions)
        Span<byte> bitDest = outSpan.Slice(pos);
        var writer = new ZstdBitWriter(bitDest);

        uint[] llMap = FseDecoder.PredefinedLLEncodeMap;
        uint[] mlMap = FseDecoder.PredefinedMLEncodeMap;
        uint[] ofMap = FseDecoder.PredefinedOFEncodeMap;

        int lastIdx = seqCount - 1;
        GetLiteralLengthCode(seqBuf[lastIdx].LiteralLength, out byte llCodeLast, out int llBitsLast, out uint llExtraLast);
        GetMatchLengthCode(seqBuf[lastIdx].MatchLength, out byte mlCodeLast, out int mlBitsLast, out uint mlExtraLast);
        GetOffsetCode(seqBuf[lastIdx].OffsetCode, out byte ofCodeLast, out int ofBitsLast, out uint ofExtraLast);

        int stateLL = FseDecoder.PredefinedLLFirstState[llCodeLast];
        int stateML = FseDecoder.PredefinedMLFirstState[mlCodeLast];
        int stateOF = FseDecoder.PredefinedOFFirstState[ofCodeLast];

        if (!writer.TryAddBits(llExtraLast, llBitsLast) ||
            !writer.TryAddBits(mlExtraLast, mlBitsLast) ||
            !writer.TryAddBits(ofExtraLast, ofBitsLast))
        {
            return false;
        }

        for (int i = lastIdx - 1; i >= 0; i--)
        {
            GetLiteralLengthCode(seqBuf[i].LiteralLength, out byte llCode, out int llBits, out uint llExtra);
            GetMatchLengthCode(seqBuf[i].MatchLength, out byte mlCode, out int mlBits, out uint mlExtra);
            GetOffsetCode(seqBuf[i].OffsetCode, out byte ofCode, out int ofBits, out uint ofExtra);

            uint pOF = ofMap[ofCode * 32 + stateOF];
            if (!writer.TryAddBits(pOF >> 16, (int)((pOF >> 8) & 0xFF))) return false;
            stateOF = (int)(pOF & 0xFF);

            uint pML = mlMap[mlCode * 64 + stateML];
            if (!writer.TryAddBits(pML >> 16, (int)((pML >> 8) & 0xFF))) return false;
            stateML = (int)(pML & 0xFF);

            uint pLL = llMap[llCode * 64 + stateLL];
            if (!writer.TryAddBits(pLL >> 16, (int)((pLL >> 8) & 0xFF))) return false;
            stateLL = (int)(pLL & 0xFF);

            if (!writer.TryAddBits(llExtra, llBits) ||
                !writer.TryAddBits(mlExtra, mlBits) ||
                !writer.TryAddBits(ofExtra, ofBits))
            {
                return false;
            }
        }

        if (!writer.TryAddBits((uint)stateML, 6) ||
            !writer.TryAddBits((uint)stateOF, 5) ||
            !writer.TryAddBits((uint)stateLL, 6) ||
            !writer.TryFinish(out int bitBytes))
        {
            return false;
        }

        int totalCompressedLen = pos + bitBytes;
        if (totalCompressedLen >= chunkLen)
        {
            return false;
        }

        encodedBlock = new Span<byte>(outBuf, totalCompressedLen);
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int EncodeRepeatOffset(int offset, int litLen, ref int r1, ref int r2, ref int r3)
    {
        if (litLen > 0)
        {
            if (offset == r1) return 1;
            if (offset == r2)
            {
                r2 = r1;
                r1 = offset;
                return 2;
            }
            if (offset == r3)
            {
                r3 = r2;
                r2 = r1;
                r1 = offset;
                return 3;
            }
        }
        else
        {
            if (offset == r2)
            {
                r2 = r1;
                r1 = offset;
                return 1;
            }
            if (offset == r3)
            {
                r3 = r2;
                r2 = r1;
                r1 = offset;
                return 2;
            }
            if (offset == r1 - 1 && offset > 0)
            {
                r3 = r2;
                r2 = r1;
                r1 = offset;
                return 3;
            }
        }

        r3 = r2;
        r2 = r1;
        r1 = offset;
        return offset + 3;
    }

    private static unsafe int EncodeLiteralsSection(ReadOnlySpan<byte> literals, Span<byte> dest, ZstdCompressionLevel level)
    {
        int litCount = literals.Length;
        int rawHeaderBytes = litCount < 32 ? 1 : (litCount < 4096 ? 2 : 3);
        int rawTotalBytes = rawHeaderBytes + litCount;

        // Check RLE literals first (1..3 byte header + 1 byte)
        if (litCount >= 4)
        {
            fixed (byte* pLit = literals)
            {
                if (IsAllSameByte(pLit, litCount))
                {
                    if (dest.Length < rawHeaderBytes + 1) return -1;
                    WriteRawOrRleLiteralsHeader(dest, litCount, ZstdConstants.LiteralsTypeRle, rawHeaderBytes);
                    dest[rawHeaderBytes] = pLit[0];
                    return rawHeaderBytes + 1;
                }
            }
        }

        // Try Canonical Huffman literals when enough literals exist to amortize tree header
        int minHuffLits = level == ZstdCompressionLevel.Fast ? 512 : 64;
        if (litCount >= minHuffLits && dest.Length > rawTotalBytes)
        {
            int huffBytes = TryEncodeHuffmanLiterals(literals, dest.Slice(0, rawTotalBytes));
            if (huffBytes > 0 && huffBytes < rawTotalBytes)
            {
                return huffBytes;
            }
        }

        if (dest.Length < rawTotalBytes)
        {
            return -1;
        }

        WriteRawOrRleLiteralsHeader(dest, litCount, ZstdConstants.LiteralsTypeRaw, rawHeaderBytes);
        if (litCount > 0)
        {
            literals.CopyTo(dest.Slice(rawHeaderBytes, litCount));
        }
        return rawTotalBytes;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteRawOrRleLiteralsHeader(Span<byte> dest, int litCount, int litType, int headerBytes)
    {
        if (headerBytes == 1)
        {
            dest[0] = (byte)((litCount << 3) | litType);
        }
        else if (headerBytes == 2)
        {
            uint lh = (uint)((litCount << 4) | (1 << 2) | litType);
            dest[0] = (byte)(lh & 0xFF);
            dest[1] = (byte)((lh >> 8) & 0xFF);
        }
        else
        {
            uint lh = (uint)((litCount << 4) | (3 << 2) | litType);
            dest[0] = (byte)(lh & 0xFF);
            dest[1] = (byte)((lh >> 8) & 0xFF);
            dest[2] = (byte)((lh >> 16) & 0xFF);
        }
    }

    private struct HuffSortSym
    {
        public byte Symbol;
        public byte Weight;
        public byte NumBits;
        public int Freq;
    }

    private static void SortByFreq(Span<HuffSortSym> s)
    {
        for (int i = 1; i < s.Length; i++)
        {
            var key = s[i];
            int j = i - 1;
            while (j >= 0 && (s[j].Freq > key.Freq || (s[j].Freq == key.Freq && s[j].Symbol > key.Symbol)))
            {
                s[j + 1] = s[j];
                j--;
            }
            s[j + 1] = key;
        }
    }

    private static void SortByWeight(Span<HuffSortSym> s)
    {
        for (int i = 1; i < s.Length; i++)
        {
            var key = s[i];
            int j = i - 1;
            while (j >= 0 && (s[j].Weight > key.Weight || (s[j].Weight == key.Weight && s[j].Symbol > key.Symbol)))
            {
                s[j + 1] = s[j];
                j--;
            }
            s[j + 1] = key;
        }
    }

    private static int TryEncodeHuffmanLiterals(ReadOnlySpan<byte> literals, Span<byte> budgetDest)
    {
        int litCount = literals.Length;
        Span<int> freq = stackalloc int[256];
        for (int i = 0; i < litCount; i++)
        {
            freq[literals[i]]++;
        }

        Span<HuffSortSym> active = stackalloc HuffSortSym[256];
        int activeCount = 0;
        int lastNonZeroSym = 0;
        for (int s = 0; s < 256; s++)
        {
            if (freq[s] > 0)
            {
                active[activeCount++] = new HuffSortSym { Symbol = (byte)s, Freq = freq[s] };
                lastNonZeroSym = s;
            }
        }

        if (activeCount <= 1) return -1;

        var activeSlice = active.Slice(0, activeCount);
        SortByFreq(activeSlice);

        // Build optimal Huffman tree using two queues over sorted leaves
        int totalNodes = activeCount * 2 - 1;
        Span<int> nodeFreq = stackalloc int[totalNodes];
        Span<short> left = stackalloc short[totalNodes];
        Span<short> right = stackalloc short[totalNodes];
        for (int i = 0; i < activeCount; i++)
        {
            nodeFreq[i] = activeSlice[i].Freq;
            left[i] = -1;
            right[i] = -1;
        }

        int leafIdx = 0;
        int internalHead = activeCount;
        int internalTail = activeCount;
        for (int k = 0; k < activeCount - 1; k++)
        {
            short c1;
            if (leafIdx < activeCount && (internalHead >= internalTail || nodeFreq[leafIdx] <= nodeFreq[internalHead]))
                c1 = (short)leafIdx++;
            else
                c1 = (short)internalHead++;

            short c2;
            if (leafIdx < activeCount && (internalHead >= internalTail || nodeFreq[leafIdx] <= nodeFreq[internalHead]))
                c2 = (short)leafIdx++;
            else
                c2 = (short)internalHead++;

            nodeFreq[internalTail] = nodeFreq[c1] + nodeFreq[c2];
            left[internalTail] = c1;
            right[internalTail] = c2;
            internalTail++;
        }

        // Compute depths iteratively from root (index totalNodes - 1)
        Span<byte> depths = stackalloc byte[totalNodes];
        depths[totalNodes - 1] = 0;
        for (int n = totalNodes - 1; n >= activeCount; n--)
        {
            byte d = (byte)(depths[n] + 1);
            depths[left[n]] = d;
            depths[right[n]] = d;
        }

        // Limit maximum depth to 11 bits (RFC 8878 §4.2.1)
        const int MaxHuffBits = 11;
        int kraft = 0;
        for (int i = 0; i < activeCount; i++)
        {
            byte len = depths[i];
            if (len > MaxHuffBits) len = MaxHuffBits;
            activeSlice[i].NumBits = len;
            kraft += 1 << (MaxHuffBits - len);
        }

        const int TargetKraft = 1 << MaxHuffBits;
        while (kraft > TargetKraft)
        {
            int pick = -1;
            byte bestLen = 0;
            for (int i = 0; i < activeCount; i++)
            {
                byte l = activeSlice[i].NumBits;
                if (l < MaxHuffBits && l > bestLen)
                {
                    bestLen = l;
                    pick = i;
                }
            }
            if (pick < 0) return -1;
            activeSlice[pick].NumBits++;
            kraft -= 1 << (MaxHuffBits - activeSlice[pick].NumBits);
        }

        while (kraft < TargetKraft)
        {
            int deficit = TargetKraft - kraft;
            int pick = -1;
            byte smallestLen = MaxHuffBits + 1;
            for (int i = 0; i < activeCount; i++)
            {
                byte l = activeSlice[i].NumBits;
                if (l > 1)
                {
                    int add = 1 << (MaxHuffBits - l);
                    if (add <= deficit && l < smallestLen)
                    {
                        smallestLen = l;
                        pick = i;
                    }
                }
            }
            if (pick < 0) return -1;
            int delta = 1 << (MaxHuffBits - activeSlice[pick].NumBits);
            activeSlice[pick].NumBits--;
            kraft += delta;
        }

        int maxBits = 0;
        for (int i = 0; i < activeCount; i++)
        {
            if (activeSlice[i].NumBits > maxBits) maxBits = activeSlice[i].NumBits;
        }

        Span<byte> weights = stackalloc byte[256];
        for (int i = 0; i < activeCount; i++)
        {
            byte w = (byte)(maxBits + 1 - activeSlice[i].NumBits);
            activeSlice[i].Weight = w;
            weights[activeSlice[i].Symbol] = w;
        }

        // Canonical code assignment matching HuffmanDecoder.BuildTable
        SortByWeight(activeSlice);

        Span<ushort> symCode = stackalloc ushort[256];
        Span<byte> symBits = stackalloc byte[256];
        int code = 0;
        int currentBits = activeSlice[0].NumBits;
        for (int i = 0; i < activeCount; i++)
        {
            int bits = activeSlice[i].NumBits;
            if (currentBits > bits)
            {
                code >>= (currentBits - bits);
                currentBits = bits;
            }
            ushort assigned = (ushort)code;
            byte sym = activeSlice[i].Symbol;
            symCode[sym] = assigned;
            symBits[sym] = (byte)bits;
            code++;
        }

        // Reserve worst-case 5-byte literals section header while encoding body into budgetDest
        bool use4Stream = litCount >= 256;
        int maxHeaderBytes = use4Stream ? 5 : 3;
        if (budgetDest.Length <= maxHeaderBytes + 8) return -1;

        Span<byte> bodyDest = budgetDest.Slice(maxHeaderBytes);
        int treeBytes = WriteHuffmanWeights(weights.Slice(0, lastNonZeroSym), bodyDest);
        if (treeBytes <= 0 || treeBytes >= bodyDest.Length) return -1;

        int streamsBytes;
        if (!use4Stream)
        {
            streamsBytes = EncodeHuffman1Stream(literals, symCode, symBits, bodyDest.Slice(treeBytes));
        }
        else
        {
            streamsBytes = EncodeHuffman4Streams(literals, symCode, symBits, bodyDest.Slice(treeBytes));
        }

        if (streamsBytes <= 0) return -1;

        int compSize = treeBytes + streamsBytes;
        int sizeFormat;
        int actualHeaderBytes;
        if (!use4Stream && litCount < 1024 && compSize < 1024)
        {
            sizeFormat = 0;
            actualHeaderBytes = 3;
        }
        else if (use4Stream && litCount < 1024 && compSize < 1024)
        {
            sizeFormat = 1;
            actualHeaderBytes = 3;
        }
        else if (use4Stream && litCount < 16384 && compSize < 16384)
        {
            sizeFormat = 2;
            actualHeaderBytes = 4;
        }
        else if (use4Stream && litCount < 262144 && compSize < 262144)
        {
            sizeFormat = 3;
            actualHeaderBytes = 5;
        }
        else
        {
            return -1;
        }

        int totalLen = actualHeaderBytes + compSize;
        if (totalLen >= budgetDest.Length) return -1;

        // Shift body left if actualHeaderBytes < maxHeaderBytes
        if (actualHeaderBytes < maxHeaderBytes)
        {
            bodyDest.Slice(0, compSize).CopyTo(budgetDest.Slice(actualHeaderBytes, compSize));
        }

        // Write Compressed_Literals_Block header (RFC 8878 §3.1.1.3.1.1)
        if (actualHeaderBytes == 3)
        {
            uint v = (uint)(ZstdConstants.LiteralsTypeCompressed | (sizeFormat << 2) | (litCount << 4) | (compSize << 14));
            budgetDest[0] = (byte)(v & 0xFF);
            budgetDest[1] = (byte)((v >> 8) & 0xFF);
            budgetDest[2] = (byte)((v >> 16) & 0xFF);
        }
        else if (actualHeaderBytes == 4)
        {
            uint v = (uint)(ZstdConstants.LiteralsTypeCompressed | (sizeFormat << 2) | (litCount << 4) | (compSize << 18));
            BinaryPrimitives.WriteUInt32LittleEndian(budgetDest.Slice(0, 4), v);
        }
        else
        {
            ulong v = (ulong)ZstdConstants.LiteralsTypeCompressed | ((ulong)sizeFormat << 2) | ((ulong)litCount << 4) | ((ulong)compSize << 22);
            budgetDest[0] = (byte)(v & 0xFF);
            budgetDest[1] = (byte)((v >> 8) & 0xFF);
            budgetDest[2] = (byte)((v >> 16) & 0xFF);
            budgetDest[3] = (byte)((v >> 24) & 0xFF);
            budgetDest[4] = (byte)((v >> 32) & 0xFF);
        }

        return totalLen;
    }

    private static int WriteHuffmanWeights(ReadOnlySpan<byte> weights, Span<byte> dest)
    {
        int numWeights = weights.Length;
        if (numWeights <= 128)
        {
            int weightBytes = (numWeights + 1) / 2;
            int total = 1 + weightBytes;
            if (total > dest.Length) return -1;

            dest[0] = (byte)(127 + numWeights);
            int idx = 1;
            for (int i = 0; i < numWeights; i += 2)
            {
                byte hi = weights[i];
                byte lo = (i + 1 < numWeights) ? weights[i + 1] : (byte)0;
                dest[idx++] = (byte)((hi << 4) | lo);
            }
            return total;
        }

        // FSE-compressed weights (accuracyLog = 5, tableSize = 32, maxSymbol = 11)
        Span<int> wFreq = stackalloc int[12];
        int distinct = 0;
        for (int i = 0; i < numWeights; i++)
        {
            byte w = weights[i];
            if (w > 11) return -1;
            if (wFreq[w] == 0) distinct++;
            wFreq[w]++;
        }

        if (distinct < 2) return -1;

        const int AccLog = 5;
        const int TableSize = 32;
        Span<short> norm = stackalloc short[12];
        int sum = 0;
        for (int s = 0; s < 12; s++)
        {
            if (wFreq[s] == 0) continue;
            int scaled = (wFreq[s] * TableSize + (numWeights / 2)) / numWeights;
            if (scaled == 0)
            {
                norm[s] = -1;
                sum += 1;
            }
            else
            {
                if (scaled > 16) scaled = 16; // Guarantees NumBits >= 1 on every state
                norm[s] = (short)scaled;
                sum += scaled;
            }
        }

        while (sum > TableSize)
        {
            int best = -1;
            int bestVal = 1;
            for (int s = 0; s < 12; s++)
            {
                if (norm[s] > bestVal)
                {
                    bestVal = norm[s];
                    best = s;
                }
            }
            if (best < 0) return -1;
            norm[best]--;
            sum--;
        }

        while (sum < TableSize)
        {
            int best = -1;
            int minGap = 17;
            for (int s = 0; s < 12; s++)
            {
                if (wFreq[s] > 0 && norm[s] > 0 && norm[s] < 16 && norm[s] < minGap)
                {
                    minGap = norm[s];
                    best = s;
                }
            }
            if (best >= 0)
            {
                norm[best]++;
                sum++;
                continue;
            }

            bool promoted = false;
            for (int s = 0; s < 12; s++)
            {
                if (norm[s] == -1)
                {
                    norm[s] = 1; // abs(-1) == 1, so sum is unchanged; next pass increments it
                    promoted = true;
                    break;
                }
            }
            if (!promoted) return -1;
        }

        if (dest.Length < 4) return -1;
        Span<byte> fseOut = dest.Slice(1);
        int headerBytes = WriteFseHeader(norm, 11, AccLog, fseOut);
        if (headerBytes <= 0 || headerBytes >= fseOut.Length) return -1;

        Span<FseTableEntry> decTable = stackalloc FseTableEntry[TableSize];
        FseDecoder.BuildTable(norm, 11, AccLog, decTable);

        Span<uint> encMap = stackalloc uint[12 * TableSize];
        Span<byte> firstState = stackalloc byte[12];
        firstState.Fill(0xFF);
        for (int u = 0; u < TableSize; u++)
        {
            var e = decTable[u];
            if (firstState[e.Symbol] == 0xFF) firstState[e.Symbol] = (byte)u;
            int span = 1 << e.NumBits;
            int baseIdx = e.Symbol * TableSize;
            for (int low = 0; low < span; low++)
            {
                encMap[baseIdx + e.NewState + low] = (uint)(u | (e.NumBits << 8) | (low << 16));
            }
        }

        var writer = new ZstdBitWriter(fseOut.Slice(headerBytes));
        int state1, state2;
        if ((numWeights & 1) == 0)
        {
            state2 = firstState[weights[numWeights - 1]];
            state1 = firstState[weights[numWeights - 2]];
            for (int i = numWeights - 3; i >= 0; i--)
            {
                byte sym = weights[i];
                if ((i & 1) != 0)
                {
                    uint p = encMap[sym * TableSize + state2];
                    if (!writer.TryAddBits(p >> 16, (int)((p >> 8) & 0xFF))) return -1;
                    state2 = (int)(p & 0xFF);
                }
                else
                {
                    uint p = encMap[sym * TableSize + state1];
                    if (!writer.TryAddBits(p >> 16, (int)((p >> 8) & 0xFF))) return -1;
                    state1 = (int)(p & 0xFF);
                }
            }
        }
        else
        {
            state1 = firstState[weights[numWeights - 1]];
            state2 = firstState[weights[numWeights - 2]];
            for (int i = numWeights - 3; i >= 0; i--)
            {
                byte sym = weights[i];
                if ((i & 1) == 0)
                {
                    uint p = encMap[sym * TableSize + state1];
                    if (!writer.TryAddBits(p >> 16, (int)((p >> 8) & 0xFF))) return -1;
                    state1 = (int)(p & 0xFF);
                }
                else
                {
                    uint p = encMap[sym * TableSize + state2];
                    if (!writer.TryAddBits(p >> 16, (int)((p >> 8) & 0xFF))) return -1;
                    state2 = (int)(p & 0xFF);
                }
            }
        }

        if (!writer.TryAddBits((uint)state2, AccLog) ||
            !writer.TryAddBits((uint)state1, AccLog) ||
            !writer.TryFinish(out int bitBytes))
        {
            return -1;
        }

        int fseStreamLen = headerBytes + bitBytes;
        if (fseStreamLen >= 128) return -1;
        dest[0] = (byte)fseStreamLen;
        return 1 + fseStreamLen;
    }

    private static int WriteFseHeader(ReadOnlySpan<short> norm, int maxSymbol, int accuracyLog, Span<byte> dest)
    {
        ulong bitBuf = (uint)(accuracyLog - 5);
        int bitCount = 4;
        int outPos = 0;

        int remaining = 1 << accuracyLog;
        int s = 0;

        int lastSym = maxSymbol;
        while (lastSym >= 0 && norm[lastSym] == 0) lastSym--;

        while (s <= lastSym && remaining > 0)
        {
            int prob = norm[s++];
            uint val = (uint)(prob + 1);

            int width = BitOperations.Log2((uint)(remaining + 1)) + 1;
            int threshold = (1 << width) - 1 - (remaining + 1);
            int countBits;
            uint encoded;

            if (val < (uint)threshold)
            {
                countBits = width - 1;
                encoded = val;
            }
            else
            {
                countBits = width;
                encoded = val >= (1u << (width - 1)) ? val + (uint)threshold : val;
            }

            bitBuf |= (ulong)encoded << bitCount;
            bitCount += countBits;
            while (bitCount >= 8)
            {
                if (outPos >= dest.Length) return -1;
                dest[outPos++] = (byte)bitBuf;
                bitBuf >>= 8;
                bitCount -= 8;
            }

            if (prob == -1)
            {
                remaining -= 1;
            }
            else if (prob > 0)
            {
                remaining -= prob;
            }
            else
            {
                int zeroRun = 0;
                while (s + zeroRun <= lastSym && norm[s + zeroRun] == 0) zeroRun++;
                s += zeroRun;
                while (zeroRun >= 3)
                {
                    bitBuf |= 3UL << bitCount;
                    bitCount += 2;
                    zeroRun -= 3;
                    while (bitCount >= 8)
                    {
                        if (outPos >= dest.Length) return -1;
                        dest[outPos++] = (byte)bitBuf;
                        bitBuf >>= 8;
                        bitCount -= 8;
                    }
                }
                bitBuf |= (ulong)(uint)zeroRun << bitCount;
                bitCount += 2;
                while (bitCount >= 8)
                {
                    if (outPos >= dest.Length) return -1;
                    dest[outPos++] = (byte)bitBuf;
                    bitBuf >>= 8;
                    bitCount -= 8;
                }
            }
        }

        if (remaining != 0) return -1;

        if (bitCount > 0)
        {
            if (outPos >= dest.Length) return -1;
            dest[outPos++] = (byte)bitBuf;
        }

        return outPos;
    }

    private static int EncodeHuffman1Stream(
        ReadOnlySpan<byte> literals,
        ReadOnlySpan<ushort> symCode,
        ReadOnlySpan<byte> symBits,
        Span<byte> dest)
    {
        var writer = new ZstdBitWriter(dest);
        for (int i = literals.Length - 1; i >= 0; i--)
        {
            byte b = literals[i];
            if (!writer.TryAddBits(symCode[b], symBits[b])) return -1;
        }
        return writer.TryFinish(out int written) ? written : -1;
    }

    private static int EncodeHuffman4Streams(
        ReadOnlySpan<byte> literals,
        ReadOnlySpan<ushort> symCode,
        ReadOnlySpan<byte> symBits,
        Span<byte> dest)
    {
        if (dest.Length < 10) return -1;
        int totalLits = literals.Length;
        int seg = (totalLits + 3) / 4;
        int reg1 = seg;
        int reg2 = seg;
        int reg3 = seg;
        int reg4 = totalLits - (3 * seg);

        int pos = 6;
        int s1 = EncodeHuffman1Stream(literals.Slice(0, reg1), symCode, symBits, dest.Slice(pos));
        if (s1 <= 0 || s1 > ushort.MaxValue) return -1;
        pos += s1;

        int s2 = EncodeHuffman1Stream(literals.Slice(reg1, reg2), symCode, symBits, dest.Slice(pos));
        if (s2 <= 0 || s2 > ushort.MaxValue) return -1;
        pos += s2;

        int s3 = EncodeHuffman1Stream(literals.Slice(reg1 + reg2, reg3), symCode, symBits, dest.Slice(pos));
        if (s3 <= 0 || s3 > ushort.MaxValue) return -1;
        pos += s3;

        int s4 = EncodeHuffman1Stream(literals.Slice(reg1 + reg2 + reg3, reg4), symCode, symBits, dest.Slice(pos));
        if (s4 <= 0) return -1;
        pos += s4;

        BinaryPrimitives.WriteUInt16LittleEndian(dest.Slice(0, 2), (ushort)s1);
        BinaryPrimitives.WriteUInt16LittleEndian(dest.Slice(2, 2), (ushort)s2);
        BinaryPrimitives.WriteUInt16LittleEndian(dest.Slice(4, 2), (ushort)s3);
        return pos;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static unsafe uint Hash4(byte* p, int shift)
    {
        uint v = Unsafe.ReadUnaligned<uint>(p);
        return (v * 2654435761U) >> shift;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GetLiteralLengthCode(int litLen, out byte code, out int extraBits, out uint extraVal)
    {
        if (litLen <= 15)
        {
            code = (byte)litLen;
            extraBits = 0;
            extraVal = 0;
            return;
        }

        int c = litLen >= 64 ? Math.Min(35, BitOperations.Log2((uint)litLen) + 19) : 24;
        while (litLen < ZstdConstants.Table16_Baseline[c]) c--;
        code = (byte)c;
        extraBits = ZstdConstants.Table16_Bits[c];
        extraVal = (uint)(litLen - ZstdConstants.Table16_Baseline[c]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GetMatchLengthCode(int matchLen, out byte code, out int extraBits, out uint extraVal)
    {
        if (matchLen <= 34)
        {
            code = (byte)(matchLen - 3);
            extraBits = 0;
            extraVal = 0;
            return;
        }

        int c = 52;
        while (matchLen < ZstdConstants.Table17_Baseline[c]) c--;
        code = (byte)c;
        extraBits = ZstdConstants.Table17_Bits[c];
        extraVal = (uint)(matchLen - ZstdConstants.Table17_Baseline[c]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GetOffsetCode(int offsetCode, out byte code, out int extraBits, out uint extraVal)
    {
        int n = BitOperations.Log2((uint)offsetCode);
        code = (byte)n;
        extraBits = n;
        extraVal = (uint)(offsetCode - (1 << n));
    }
}
