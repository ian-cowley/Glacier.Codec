namespace Glacier.Codec.Compression.Zstd;

using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;

/// <summary>
/// Sequence execution engine maintaining the 3-entry rolling repeat offset history (R1, R2, R3)
/// and reproducing decompressed literals and history matches per RFC 8878 Section 3.1.1.5.
/// </summary>
public struct SequenceExecutor
{
    private int _r1;
    private int _r2;
    private int _r3;

    public SequenceExecutor()
    {
        _r1 = 1;
        _r2 = 4;
        _r3 = 8;
    }

    /// <summary>R1 repeat offset.</summary>
    public int R1 => _r1;
    /// <summary>R2 repeat offset.</summary>
    public int R2 => _r2;
    /// <summary>R3 repeat offset.</summary>
    public int R3 => _r3;

    /// <summary>
    /// Resets the rolling repeat offset history to standard initial state (1, 4, 8).
    /// </summary>
    public void Reset()
    {
        _r1 = 1;
        _r2 = 4;
        _r3 = 8;
    }

    /// <summary>
    /// Resolves an offset code into a physical match distance and updates the rolling history stack.
    /// Implements RFC 8878 Section 3.1.1.1.1 rules and the LL == 0 shift exception.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int ResolveOffset(int offsetCode, int literalLength)
    {
        if (offsetCode <= 0)
        {
            throw new InvalidDataException($"Invalid Zstd offsetCode ({offsetCode}); must be greater than zero.");
        }
        int offset;
        if (literalLength > 0)
        {
            if (offsetCode == 1)
            {
                offset = _r1;
            }
            else if (offsetCode == 2)
            {
                offset = _r2;
                _r2 = _r1;
                _r1 = offset;
            }
            else if (offsetCode == 3)
            {
                offset = _r3;
                _r3 = _r2;
                _r2 = _r1;
                _r1 = offset;
            }
            else // offsetCode > 3
            {
                offset = offsetCode - 3;
                _r3 = _r2;
                _r2 = _r1;
                _r1 = offset;
            }
        }
        else // literalLength == 0 exception
        {
            if (offsetCode == 1)
            {
                offset = _r2;
                _r2 = _r1;
                _r1 = offset;
            }
            else if (offsetCode == 2)
            {
                offset = _r3;
                _r3 = _r2;
                _r2 = _r1;
                _r1 = offset;
            }
            else if (offsetCode == 3)
            {
                offset = _r1 - 1;
                if (offset <= 0)
                {
                    throw new InvalidDataException("Invalid repeat offset: offset resolved to zero or negative.");
                }
                _r3 = _r2;
                _r2 = _r1;
                _r1 = offset;
            }
            else // offsetCode > 3
            {
                offset = offsetCode - 3;
                _r3 = _r2;
                _r2 = _r1;
                _r1 = offset;
            }
        }

        return offset;
    }

    /// <summary>
    /// Executes a single sequence triplet (literalLength, matchLength, offset) into destination.
    /// Handles self-overlapping run-length encoding and SIMD wild-copy for non-overlapping offsets.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public unsafe void Execute(
        ReadOnlySpan<byte> literals,
        ref int litIdx,
        int literalLength,
        int matchLength,
        int offset,
        Span<byte> destination,
        ref int dstIdx,
        ulong windowSize = ulong.MaxValue)
    {
        // 1. Copy literals
        if (literalLength > 0)
        {
            if (literalLength > literals.Length - litIdx)
            {
                throw new InvalidDataException("Literals buffer underflow during sequence execution.");
            }
            if (literalLength > destination.Length - dstIdx)
            {
                throw new InvalidDataException("Destination buffer overflow during sequence literals copy.");
            }

            literals.Slice(litIdx, literalLength).CopyTo(destination.Slice(dstIdx, literalLength));
            litIdx += literalLength;
            dstIdx += literalLength;
        }

        // 2. Copy match
        if (matchLength > 0)
        {
            if (offset <= 0)
            {
                throw new InvalidDataException($"Invalid match offset ({offset}); must be greater than zero.");
            }
            if ((ulong)offset > windowSize)
            {
                throw new InvalidDataException($"Match offset ({offset}) exceeds Zstd frame Window_Size ({windowSize}).");
            }
            int matchSrc = dstIdx - offset;
            if (matchSrc < 0)
            {
                throw new InvalidDataException($"Match offset ({offset}) exceeds decoded history window boundary ({dstIdx}).");
            }
            if (matchLength > destination.Length - dstIdx)
            {
                throw new InvalidDataException("Destination buffer overflow during sequence match copy.");
            }

            if (offset == 1)
            {
                byte b = destination[matchSrc];
                destination.Slice(dstIdx, matchLength).Fill(b);
                dstIdx += matchLength;
            }
            else if (offset == 2)
            {
                fixed (byte* pDest = destination)
                {
                    byte* op = pDest + dstIdx;
                    byte* matchEnd = op + matchLength;
                    ushort pat = Unsafe.ReadUnaligned<ushort>(pDest + matchSrc);
                    while (op + 2 <= matchEnd)
                    {
                        Unsafe.WriteUnaligned(op, pat);
                        op += 2;
                    }
                    if (op < matchEnd) *op = (byte)pat;
                }
                dstIdx += matchLength;
            }
            else if (offset < 8)
            {
                fixed (byte* pDest = destination)
                {
                    byte* op = pDest + dstIdx;
                    byte* mSrc = pDest + matchSrc;
                    for (int m = 0; m < matchLength; m++)
                    {
                        op[m] = mSrc[m];
                    }
                }
                dstIdx += matchLength;
            }
            else
            {
                fixed (byte* pDest = destination)
                {
                    byte* op = pDest + dstIdx;
                    byte* mSrc = pDest + matchSrc;
                    byte* matchEnd = op + matchLength;

                    if (offset >= 32 && Vector256.IsHardwareAccelerated)
                    {
                        while (op + 32 <= matchEnd)
                        {
                            Vector256.Store(Vector256.Load(mSrc), op);
                            mSrc += 32;
                            op += 32;
                        }
                    }

                    if (offset >= 16 && Vector128.IsHardwareAccelerated)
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
                        Unsafe.WriteUnaligned(op, Unsafe.ReadUnaligned<ulong>(mSrc));
                        mSrc += 8;
                        op += 8;
                    }

                    while (op < matchEnd)
                    {
                        *op++ = *mSrc++;
                    }
                }
                dstIdx += matchLength;
            }
        }
    }
}
