namespace Glacier.Codec.Memory;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;

/// <summary>
/// Unmanaged memory container for sensitive cryptographic key material.
/// Enforces 64-byte alignment and scrubs physical RAM upon disposal via
/// <see cref="CryptographicOperations.ZeroMemory"/>.
/// </summary>
public sealed unsafe class SecureMemory : IDisposable
{
    private const int DisposedFlag = unchecked((int)0x8000_0000);
    private const int CountMask = 0x7FFF_FFFF;

    private void* _pointer;
    private readonly int _length;
    private int _state;
    private int _freed;

    /// <summary>
    /// Allocates unmanaged zeroed memory for cryptographic key material.
    /// </summary>
    /// <param name="byteLength">Length of key material in bytes.</param>
    public SecureMemory(int byteLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(byteLength);
        _length = byteLength;

        nuint allocSize = ((nuint)byteLength + 63) & ~(nuint)63;
        _pointer = NativeMemory.AlignedAlloc(allocSize, 64);
        NativeMemory.Clear(_pointer, allocSize);
    }

    /// <summary>
    /// Initializes secure memory with initial key material.
    /// </summary>
    public SecureMemory(ReadOnlySpan<byte> initialData) : this(initialData.Length)
    {
        if (initialData.Length > 0 && _pointer != null)
        {
            initialData.CopyTo(new Span<byte>(_pointer, _length));
        }
    }

    /// <summary>
    /// Factory creating secure memory pre-filled with secret bytes.
    /// </summary>
    public static SecureMemory Create(ReadOnlySpan<byte> secretKey)
    {
        return new SecureMemory(secretKey);
    }

    /// <summary>
    /// Factory copying secret bytes into secure memory and zero-wiping the source span.
    /// </summary>
    public static SecureMemory CreateAndWipeSource(Span<byte> secretKey)
    {
        var secure = new SecureMemory(secretKey);
        CryptographicOperations.ZeroMemory(secretKey);
        return secure;
    }

    /// <summary>Span view of the secure key material.</summary>
    public Span<byte> Span
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            ObjectDisposedException.ThrowIf((Volatile.Read(ref _state) & DisposedFlag) != 0, this);
            if (_length == 0 || _pointer == null)
            {
                return Span<byte>.Empty;
            }

            return new Span<byte>(_pointer, _length);
        }
    }

    /// <summary>ReadOnlySpan view of the secure key material.</summary>
    public ReadOnlySpan<byte> ReadOnlySpan
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => Span;
    }

    /// <summary>Raw unmanaged pointer to key material.</summary>
    public void* Pointer
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            ObjectDisposedException.ThrowIf((Volatile.Read(ref _state) & DisposedFlag) != 0, this);
            return _pointer;
        }
    }

    /// <summary>Length of key material in bytes.</summary>
    public int Length => _length;

    /// <summary>
    /// Acquires a stack-only reference-counted lease preventing GC finalization and concurrent
    /// <see cref="Dispose"/> from freeing unmanaged memory until the lease is disposed.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal SecureMemoryLease AcquireLease()
    {
        int cur = Volatile.Read(ref _state);
        while (true)
        {
            ObjectDisposedException.ThrowIf((cur & DisposedFlag) != 0, this);
            int count = cur & CountMask;
            if (count == CountMask)
            {
                throw new InvalidOperationException("SecureMemory active lease count overflow.");
            }

            int updated = (cur & DisposedFlag) | (count + 1);
            int prev = Interlocked.CompareExchange(ref _state, updated, cur);
            if (prev == cur)
            {
                return new SecureMemoryLease(this);
            }
            cur = prev;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void ReleaseLease()
    {
        int after = Interlocked.Decrement(ref _state);
        if (after == DisposedFlag)
        {
            FreeAndZeroCore();
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void AcquirePin()
    {
        int cur = Volatile.Read(ref _state);
        while (true)
        {
            ObjectDisposedException.ThrowIf((cur & DisposedFlag) != 0, this);
            int count = cur & CountMask;
            if (count == CountMask)
            {
                throw new InvalidOperationException("SecureMemory active pin count overflow.");
            }

            int updated = (cur & DisposedFlag) | (count + 1);
            int prev = Interlocked.CompareExchange(ref _state, updated, cur);
            if (prev == cur)
            {
                return;
            }
            cur = prev;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void ReleasePin() => ReleaseLease();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal Span<byte> GetSpanUnchecked()
        => _length == 0 || _pointer == null ? Span<byte>.Empty : new Span<byte>(_pointer, _length);

    /// <summary>
    /// Performs a constant-time comparison against an expected key or tag to prevent timing side channels.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool ConstantTimeEquals(ReadOnlySpan<byte> other)
    {
        using SecureMemoryLease lease = AcquireLease();
        return CryptographicOperations.FixedTimeEquals(lease.ReadOnlySpan, other);
    }

    /// <summary>
    /// Scrubs unmanaged memory via <see cref="CryptographicOperations.ZeroMemory"/> and frees memory
    /// once all active leases finish.
    /// </summary>
    public void Dispose()
    {
        int cur = Volatile.Read(ref _state);
        while ((cur & DisposedFlag) == 0)
        {
            int next = cur | DisposedFlag;
            int prev = Interlocked.CompareExchange(ref _state, next, cur);
            if (prev == cur)
            {
                GC.SuppressFinalize(this);
                if ((prev & CountMask) == 0)
                {
                    FreeAndZeroCore();
                }
                return;
            }
            cur = prev;
        }
    }

    private void FreeAndZeroCore()
    {
        if (Interlocked.Exchange(ref _freed, 1) == 0 && _pointer != null)
        {
            nuint allocSize = ((nuint)_length + 63) & ~(nuint)63;
            byte* ptr = (byte*)_pointer;
            while (allocSize > 0)
            {
                int chunk = allocSize > (nuint)int.MaxValue ? int.MaxValue : (int)allocSize;
                CryptographicOperations.ZeroMemory(new Span<byte>(ptr, chunk));
                ptr += chunk;
                allocSize -= (nuint)chunk;
            }
            NativeMemory.AlignedFree(_pointer);
            _pointer = null;
        }
    }

    ~SecureMemory()
    {
        int cur = Volatile.Read(ref _state);
        if ((cur & DisposedFlag) == 0)
        {
            int prev = Interlocked.CompareExchange(ref _state, cur | DisposedFlag, cur);
            if (prev == cur && (prev & CountMask) == 0)
            {
                FreeAndZeroCore();
                return;
            }
        }
        if ((Volatile.Read(ref _state) & CountMask) == 0)
        {
            FreeAndZeroCore();
        }
    }
}

/// <summary>
/// Stack-only reference-counted lease pinning a <see cref="SecureMemory"/> instance alive across an operation.
/// </summary>
internal ref struct SecureMemoryLease
{
    private SecureMemory? _owner;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal SecureMemoryLease(SecureMemory owner) => _owner = owner;

    public Span<byte> Span
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            SecureMemory? owner = _owner;
            ObjectDisposedException.ThrowIf(owner is null, nameof(SecureMemoryLease));
            return owner.GetSpanUnchecked();
        }
    }

    public ReadOnlySpan<byte> ReadOnlySpan
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => Span;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Dispose()
    {
        SecureMemory? owner = _owner;
        if (owner is not null)
        {
            _owner = null;
            owner.ReleaseLease();
        }
    }
}
