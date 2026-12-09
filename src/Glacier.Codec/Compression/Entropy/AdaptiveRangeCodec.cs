namespace Glacier.Codec.Compression.Entropy;

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;

/// <summary>
/// Standalone pure C#, Native AOT, zero-allocation (pooled Order-1 / stack-allocated Order-0)
/// context-adaptive byte-level range codec implementing <see cref="ICompressionCodec"/>.
/// </summary>
public sealed class AdaptiveRangeCodec : ICompressionCodec
{
    /// <summary>Header size in bytes (1-byte magic/flags + 4-byte little-endian original length).</summary>
    public const int HeaderSize = 5;

    private const byte MagicMask = 0xF0;
    private const byte MagicValue = 0xE0;
    private const byte FlagStored = 0x01;
    private const byte FlagOrder1 = 0x02;

    private readonly AdaptiveByteOrder _order;

    /// <summary>Default shared Order-1 adaptive range codec instance.</summary>
    public static AdaptiveRangeCodec Default { get; } = new(AdaptiveByteOrder.Order1);

    /// <summary>Shared Order-0 adaptive range codec instance (stack-allocated model, ultra-low memory).</summary>
    public static AdaptiveRangeCodec Order0 { get; } = new(AdaptiveByteOrder.Order0);

    /// <summary>The context order used by this codec instance.</summary>
    public AdaptiveByteOrder Order => _order;

    /// <summary>Creates a new <see cref="AdaptiveRangeCodec"/> with the specified context order.</summary>
    public AdaptiveRangeCodec(AdaptiveByteOrder order = AdaptiveByteOrder.Order1)
    {
        if (order != AdaptiveByteOrder.Order0 && order != AdaptiveByteOrder.Order1)
        {
            throw new ArgumentOutOfRangeException(nameof(order), "Unsupported adaptive byte order.");
        }

        _order = order;
    }

    /// <inheritdoc />
    public int GetMaxCompressedSize(int sourceLength)
    {
        if (sourceLength < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sourceLength));
        }

        return checked(sourceLength + HeaderSize);
    }

    /// <summary>
    /// Computes the worst-case compressed size when forcing range coding without raw-store fallback
    /// (<see cref="CompressEntropyOnly"/>).
    /// </summary>
    public static int GetMaxEntropyOnlySize(int sourceLength)
    {
        if (sourceLength < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sourceLength));
        }

        // Worst-case symbol probability in AdaptiveByteModel is 1 / 16384 = 14 bits/byte (< 2 bytes/byte).
        return checked(HeaderSize + RangeEncoder.FlushOverheadBytes + (sourceLength * 2) + 16);
    }

    /// <inheritdoc />
    public int CompressBlock(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        return CompressCore(source, destination, _order, allowRawFallback: true);
    }

    /// <inheritdoc />
    public int DecompressBlock(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        return DecompressCore(source, destination);
    }

    /// <summary>
    /// Compresses <paramref name="source"/> strictly using adaptive range coding (never falls back to raw store).
    /// Useful for benchmarking and verifying entropy coding on random or tiny payloads.
    /// </summary>
    public int CompressEntropyOnly(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        return CompressCore(source, destination, _order, allowRawFallback: false);
    }

    /// <summary>
    /// Reads the uncompressed length from a compressed block header without decompressing.
    /// </summary>
    public static int GetDecompressedLength(ReadOnlySpan<byte> compressedBlock)
    {
        if (compressedBlock.Length < HeaderSize)
        {
            throw new InvalidDataException("Compressed block is shorter than the 5-byte header.");
        }

        if ((compressedBlock[0] & MagicMask) != MagicValue)
        {
            throw new InvalidDataException("Invalid AdaptiveRangeCodec header magic.");
        }

        uint len = BinaryPrimitives.ReadUInt32LittleEndian(compressedBlock.Slice(1, 4));
        if (len > int.MaxValue)
        {
            throw new InvalidDataException("Compressed block length exceeds Int32.MaxValue.");
        }

        return (int)len;
    }

    private static int CompressCore(
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        AdaptiveByteOrder order,
        bool allowRawFallback)
    {
        if (destination.Length < HeaderSize)
        {
            throw new ArgumentException("Destination buffer is too small for header.", nameof(destination));
        }

        byte orderFlag = order == AdaptiveByteOrder.Order1 ? FlagOrder1 : (byte)0;
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(1, 4), (uint)source.Length);

        if (source.Length == 0)
        {
            destination[0] = (byte)(MagicValue | orderFlag | (allowRawFallback ? FlagStored : 0));
            if (!allowRawFallback)
            {
                var emptyEnc = new RangeEncoder(destination.Slice(HeaderSize));
                int written = emptyEnc.Flush();
                return HeaderSize + written;
            }
            return HeaderSize;
        }

        if (allowRawFallback && source.Length <= RangeEncoder.FlushOverheadBytes)
        {
            if (destination.Length < HeaderSize + source.Length)
            {
                throw new ArgumentException("Destination buffer is too small.", nameof(destination));
            }

            destination[0] = (byte)(MagicValue | orderFlag | FlagStored);
            source.CopyTo(destination.Slice(HeaderSize));
            return HeaderSize + source.Length;
        }

        if (order == AdaptiveByteOrder.Order0)
        {
            Span<ushort> stackStorage = stackalloc ushort[AdaptiveByteModel.StridePerContext];
            return EncodeWithStorage(source, destination, stackStorage, order, orderFlag, allowRawFallback);
        }

        int required = AdaptiveByteModel.GetRequiredStorageLength(order);
        ushort[] rented = ArrayPool<ushort>.Shared.Rent(required);
        try
        {
            return EncodeWithStorage(source, destination, rented.AsSpan(0, required), order, orderFlag, allowRawFallback);
        }
        finally
        {
            ArrayPool<ushort>.Shared.Return(rented, clearArray: false);
        }
    }

    private static int EncodeWithStorage(
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        Span<ushort> modelStorage,
        AdaptiveByteOrder order,
        byte orderFlag,
        bool allowRawFallback)
    {
        var model = new AdaptiveByteModel(modelStorage, order);
        Span<byte> payloadDest = destination.Slice(HeaderSize);
        var encoder = new RangeEncoder(payloadDest);

        int context = 0;
        long rawBudget = source.Length;

        for (int i = 0; i < source.Length; i++)
        {
            byte sym = source[i];
            model.GetSymbolRange(context, sym, out uint cdfLow, out uint freq, out uint total);
            encoder.EncodeWithTotal(cdfLow, freq, total);
            model.Update(context, sym);
            context = sym;

            if (allowRawFallback &&
                encoder.BytesWritten + (long)encoder.PendingBytes + RangeEncoder.FlushOverheadBytes >= rawBudget)
            {
                if (destination.Length < HeaderSize + source.Length)
                {
                    throw new ArgumentException("Destination buffer is too small.", nameof(destination));
                }

                destination[0] = (byte)(MagicValue | orderFlag | FlagStored);
                source.CopyTo(payloadDest);
                return HeaderSize + source.Length;
            }
        }

        int encodedBytes = encoder.Flush();
        destination[0] = (byte)(MagicValue | orderFlag);
        return HeaderSize + encodedBytes;
    }

    private static int DecompressCore(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        int originalLength = GetDecompressedLength(source);
        if (destination.Length < originalLength)
        {
            throw new ArgumentException("Destination buffer is too small for decompressed payload.", nameof(destination));
        }

        byte flags = source[0];
        bool isStored = (flags & FlagStored) != 0;
        AdaptiveByteOrder order = (flags & FlagOrder1) != 0 ? AdaptiveByteOrder.Order1 : AdaptiveByteOrder.Order0;

        if (originalLength == 0)
        {
            return 0;
        }

        ReadOnlySpan<byte> payload = source.Slice(HeaderSize);
        if (isStored)
        {
            if (payload.Length < originalLength)
            {
                throw new InvalidDataException("Truncated stored payload in AdaptiveRangeCodec block.");
            }

            payload.Slice(0, originalLength).CopyTo(destination);
            return originalLength;
        }

        if (order == AdaptiveByteOrder.Order0)
        {
            Span<ushort> stackStorage = stackalloc ushort[AdaptiveByteModel.StridePerContext];
            DecodeWithStorage(payload, destination.Slice(0, originalLength), stackStorage, order);
            return originalLength;
        }

        int required = AdaptiveByteModel.GetRequiredStorageLength(order);
        ushort[] rented = ArrayPool<ushort>.Shared.Rent(required);
        try
        {
            DecodeWithStorage(payload, destination.Slice(0, originalLength), rented.AsSpan(0, required), order);
            return originalLength;
        }
        finally
        {
            ArrayPool<ushort>.Shared.Return(rented, clearArray: false);
        }
    }

    private static void DecodeWithStorage(
        ReadOnlySpan<byte> payload,
        Span<byte> destination,
        Span<ushort> modelStorage,
        AdaptiveByteOrder order)
    {
        var model = new AdaptiveByteModel(modelStorage, order);
        var decoder = new RangeDecoder(payload);

        int context = 0;
        for (int i = 0; i < destination.Length; i++)
        {
            uint total = model.GetTotal(context);
            uint target = decoder.GetTargetWithTotal(total);
            byte sym = model.FindSymbolAndRange(context, target, out uint cdfLow, out uint freq);
            decoder.UpdateWithTotal(cdfLow, freq, total);
            model.Update(context, sym);
            destination[i] = sym;
            context = sym;
        }
    }
}
