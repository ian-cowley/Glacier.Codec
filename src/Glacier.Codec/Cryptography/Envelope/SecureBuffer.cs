namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Buffers;
using System.Threading;
using Glacier.Codec.Memory;

/// <summary>
/// Zero-managed-heap-retention unmanaged <see cref="MemoryManager{T}"/> backed by <see cref="SecureMemory"/>
/// for asynchronous streaming operations where <see cref="SlabLease"/> (<c>ref struct</c>) cannot cross <c>await</c>.
/// Safely handles 0-byte lengths without invoking <see cref="SecureMemory"/> with length 0 and pins ref-counted
/// leases across async cancellation.
/// </summary>
internal sealed unsafe class SecureBuffer : MemoryManager<byte>
{
    private readonly SecureMemory? _secure;
    private readonly int _length;
    private int _disposed;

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
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _secure is null ? Span<byte>.Empty : _secure.Span;
        }
    }

    public new Memory<byte> Memory
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _secure is null ? Memory<byte>.Empty : CreateMemory(_length);
        }
    }

    public override Span<byte> GetSpan() => Span;

    public override MemoryHandle Pin(int elementIndex = 0)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if ((uint)elementIndex > (uint)_length)
        {
            throw new ArgumentOutOfRangeException(nameof(elementIndex));
        }

        if (_secure is null)
        {
            return default;
        }

        _secure.AcquirePin();
        try
        {
            return new MemoryHandle((byte*)_secure.Pointer + elementIndex, default, this);
        }
        catch
        {
            _secure.ReleasePin();
            throw;
        }
    }

    public override void Unpin()
    {
        _secure?.ReleasePin();
    }

    protected override void Dispose(bool disposing)
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _secure?.Dispose();
        }
    }
}
