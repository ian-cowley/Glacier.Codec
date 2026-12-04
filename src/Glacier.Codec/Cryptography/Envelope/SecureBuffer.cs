namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Buffers;
using Glacier.Codec.Memory;

/// <summary>
/// Zero-managed-heap-retention unmanaged <see cref="MemoryManager{T}"/> backed by <see cref="SecureMemory"/>
/// for asynchronous streaming operations where <see cref="SlabLease"/> (<c>ref struct</c>) cannot cross <c>await</c>.
/// Safely handles 0-byte lengths without invoking <see cref="SecureMemory"/> with length 0.
/// </summary>
internal sealed unsafe class SecureBuffer : MemoryManager<byte>
{
    private SecureMemory? _secure;
    private readonly int _length;
    private bool _disposed;

    public SecureBuffer(int byteLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(byteLength);
        _length = byteLength;
        _secure = byteLength > 0 ? new SecureMemory(byteLength) : null;
    }

    public int Length => _length;

    public Span<byte> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _secure is null ? Span<byte>.Empty : _secure.Span;
        }
    }

    public new Memory<byte> Memory
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _secure is null ? Memory<byte>.Empty : CreateMemory(_length);
        }
    }

    public override Span<byte> GetSpan() => Span;

    public override MemoryHandle Pin(int elementIndex = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if ((uint)elementIndex > (uint)_length)
        {
            throw new ArgumentOutOfRangeException(nameof(elementIndex));
        }

        if (_secure is null)
        {
            return default;
        }

        return new MemoryHandle((byte*)_secure.Pointer + elementIndex);
    }

    public override void Unpin()
    {
        // Unmanaged NativeMemory is already fixed in address space.
    }

    protected override void Dispose(bool disposing)
    {
        if (!_disposed)
        {
            _disposed = true;
            _secure?.Dispose();
            _secure = null;
        }
    }
}
