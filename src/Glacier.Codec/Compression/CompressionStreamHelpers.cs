namespace Glacier.Codec.Compression;

using System;
using System.IO;
using System.Numerics;
using System.Runtime.CompilerServices;
using Glacier.Codec.Hashing.XxHash32;

internal static class CompressionStreamHelpers
{
    public static int ReadAtLeastOrEof(Stream stream, Span<byte> buffer)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int n = stream.Read(buffer.Slice(totalRead));
            if (n == 0) break;
            totalRead += n;
        }
        return totalRead;
    }

    public static void ReadExact(Stream stream, Span<byte> buffer, string errorMessage)
    {
        int read = ReadAtLeastOrEof(stream, buffer);
        if (read < buffer.Length)
        {
            throw new InvalidDataException(errorMessage);
        }
    }

    public static void SkipExact(Stream stream, uint count, string errorMessage)
    {
        if (count == 0) return;
        Span<byte> scratch = stackalloc byte[4096];
        ulong remaining = count;
        while (remaining > 0)
        {
            int toRead = (int)Math.Min(remaining, (ulong)scratch.Length);
            int n = stream.Read(scratch.Slice(0, toRead));
            if (n == 0) throw new InvalidDataException(errorMessage);
            remaining -= (uint)n;
        }
    }
}

internal unsafe struct IncrementalXxh32
{
    private uint _seed;
    private uint _v1, _v2, _v3, _v4;
    private ulong _totalLen;
    private fixed byte _mem[16];
    private int _memSize;

    public void Reset(uint seed = 0)
    {
        _seed = seed;
        _v1 = seed + XxHash32.Prime32_1 + XxHash32.Prime32_2;
        _v2 = seed + XxHash32.Prime32_2;
        _v3 = seed;
        _v4 = seed - XxHash32.Prime32_1;
        _totalLen = 0;
        _memSize = 0;
    }

    public void Update(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return;
        _totalLen += (ulong)data.Length;

        int pos = 0;
        if (_memSize > 0)
        {
            int fill = Math.Min(16 - _memSize, data.Length);
            fixed (byte* pMem = _mem)
            {
                data.Slice(0, fill).CopyTo(new Span<byte>(pMem + _memSize, fill));
            }
            _memSize += fill;
            pos += fill;

            if (_memSize == 16)
            {
                fixed (byte* pMem = _mem)
                {
                    ProcessStripe(pMem);
                }
                _memSize = 0;
            }
        }

        if (pos + 16 <= data.Length)
        {
            fixed (byte* pData = data)
            {
                while (pos + 16 <= data.Length)
                {
                    ProcessStripe(pData + pos);
                    pos += 16;
                }
            }
        }

        int rem = data.Length - pos;
        if (rem > 0)
        {
            fixed (byte* pMem = _mem)
            {
                data.Slice(pos, rem).CopyTo(new Span<byte>(pMem, rem));
            }
            _memSize = rem;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ProcessStripe(byte* p)
    {
        _v1 = BitOperations.RotateLeft(_v1 + Unsafe.ReadUnaligned<uint>(p) * XxHash32.Prime32_2, 13) * XxHash32.Prime32_1;
        _v2 = BitOperations.RotateLeft(_v2 + Unsafe.ReadUnaligned<uint>(p + 4) * XxHash32.Prime32_2, 13) * XxHash32.Prime32_1;
        _v3 = BitOperations.RotateLeft(_v3 + Unsafe.ReadUnaligned<uint>(p + 8) * XxHash32.Prime32_2, 13) * XxHash32.Prime32_1;
        _v4 = BitOperations.RotateLeft(_v4 + Unsafe.ReadUnaligned<uint>(p + 12) * XxHash32.Prime32_2, 13) * XxHash32.Prime32_1;
    }

    public uint Digest()
    {
        uint h32 = _totalLen >= 16
            ? BitOperations.RotateLeft(_v1, 1) +
              BitOperations.RotateLeft(_v2, 7) +
              BitOperations.RotateLeft(_v3, 12) +
              BitOperations.RotateLeft(_v4, 18)
            : _seed + XxHash32.Prime32_5;

        h32 += (uint)_totalLen;

        int i = 0;
        fixed (byte* pMem = _mem)
        {
            while (i + 4 <= _memSize)
            {
                h32 = BitOperations.RotateLeft(h32 + Unsafe.ReadUnaligned<uint>(pMem + i) * XxHash32.Prime32_3, 17) * XxHash32.Prime32_4;
                i += 4;
            }
            while (i < _memSize)
            {
                h32 = BitOperations.RotateLeft(h32 + pMem[i] * XxHash32.Prime32_5, 11) * XxHash32.Prime32_1;
                i++;
            }
        }

        h32 ^= h32 >> 15;
        h32 *= XxHash32.Prime32_2;
        h32 ^= h32 >> 13;
        h32 *= XxHash32.Prime32_3;
        h32 ^= h32 >> 16;
        return h32;
    }
}

internal unsafe struct IncrementalXxh64
{
    private ulong _seed;
    private ulong _v1, _v2, _v3, _v4;
    private ulong _totalLen;
    private fixed byte _mem[32];
    private int _memSize;

    public void Reset(ulong seed = 0)
    {
        _seed = seed;
        _v1 = seed + XxHash32.Prime64_1 + XxHash32.Prime64_2;
        _v2 = seed + XxHash32.Prime64_2;
        _v3 = seed;
        _v4 = seed - XxHash32.Prime64_1;
        _totalLen = 0;
        _memSize = 0;
    }

    public void Update(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return;
        _totalLen += (ulong)data.Length;

        int pos = 0;
        if (_memSize > 0)
        {
            int fill = Math.Min(32 - _memSize, data.Length);
            fixed (byte* pMem = _mem)
            {
                data.Slice(0, fill).CopyTo(new Span<byte>(pMem + _memSize, fill));
            }
            _memSize += fill;
            pos += fill;

            if (_memSize == 32)
            {
                fixed (byte* pMem = _mem)
                {
                    ProcessStripe(pMem);
                }
                _memSize = 0;
            }
        }

        if (pos + 32 <= data.Length)
        {
            fixed (byte* pData = data)
            {
                while (pos + 32 <= data.Length)
                {
                    ProcessStripe(pData + pos);
                    pos += 32;
                }
            }
        }

        int rem = data.Length - pos;
        if (rem > 0)
        {
            fixed (byte* pMem = _mem)
            {
                data.Slice(pos, rem).CopyTo(new Span<byte>(pMem, rem));
            }
            _memSize = rem;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ProcessStripe(byte* p)
    {
        _v1 = BitOperations.RotateLeft(_v1 + Unsafe.ReadUnaligned<ulong>(p) * XxHash32.Prime64_2, 31) * XxHash32.Prime64_1;
        _v2 = BitOperations.RotateLeft(_v2 + Unsafe.ReadUnaligned<ulong>(p + 8) * XxHash32.Prime64_2, 31) * XxHash32.Prime64_1;
        _v3 = BitOperations.RotateLeft(_v3 + Unsafe.ReadUnaligned<ulong>(p + 16) * XxHash32.Prime64_2, 31) * XxHash32.Prime64_1;
        _v4 = BitOperations.RotateLeft(_v4 + Unsafe.ReadUnaligned<ulong>(p + 24) * XxHash32.Prime64_2, 31) * XxHash32.Prime64_1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong MergeRound64(ulong acc, ulong val)
    {
        val = BitOperations.RotateLeft(val * XxHash32.Prime64_2, 31) * XxHash32.Prime64_1;
        acc ^= val;
        acc = acc * XxHash32.Prime64_1 + XxHash32.Prime64_4;
        return acc;
    }

    public ulong Digest()
    {
        ulong h64;
        if (_totalLen >= 32)
        {
            h64 = BitOperations.RotateLeft(_v1, 1) +
                  BitOperations.RotateLeft(_v2, 7) +
                  BitOperations.RotateLeft(_v3, 12) +
                  BitOperations.RotateLeft(_v4, 18);
            h64 = MergeRound64(h64, _v1);
            h64 = MergeRound64(h64, _v2);
            h64 = MergeRound64(h64, _v3);
            h64 = MergeRound64(h64, _v4);
        }
        else
        {
            h64 = _seed + XxHash32.Prime64_5;
        }

        h64 += _totalLen;

        int i = 0;
        fixed (byte* pMem = _mem)
        {
            while (i + 8 <= _memSize)
            {
                ulong k1 = BitOperations.RotateLeft(Unsafe.ReadUnaligned<ulong>(pMem + i) * XxHash32.Prime64_2, 31) * XxHash32.Prime64_1;
                h64 = BitOperations.RotateLeft(h64 ^ k1, 27) * XxHash32.Prime64_1 + XxHash32.Prime64_4;
                i += 8;
            }
            if (i + 4 <= _memSize)
            {
                h64 = BitOperations.RotateLeft(h64 ^ ((ulong)Unsafe.ReadUnaligned<uint>(pMem + i) * XxHash32.Prime64_1), 23) * XxHash32.Prime64_2 + XxHash32.Prime64_3;
                i += 4;
            }
            while (i < _memSize)
            {
                h64 = BitOperations.RotateLeft(h64 ^ ((ulong)pMem[i] * XxHash32.Prime64_5), 11) * XxHash32.Prime64_1;
                i++;
            }
        }

        h64 ^= h64 >> 33;
        h64 *= XxHash32.Prime64_2;
        h64 ^= h64 >> 29;
        h64 *= XxHash32.Prime64_3;
        h64 ^= h64 >> 32;
        return h64;
    }
}
