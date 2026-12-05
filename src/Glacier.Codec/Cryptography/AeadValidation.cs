namespace Glacier.Codec.Cryptography;

using System;
using System.Runtime.CompilerServices;

internal static class AeadValidation
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void ThrowIfPartialOverlap(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        if (!source.IsEmpty &&
            source.Overlaps(destination.Slice(0, source.Length), out int elementOffset) &&
            elementOffset != 0)
        {
            throw new ArgumentException("Source and destination buffers must not partially overlap.", nameof(destination));
        }
    }
}
