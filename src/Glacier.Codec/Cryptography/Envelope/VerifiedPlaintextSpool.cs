namespace Glacier.Codec.Cryptography.Envelope;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Memory;

/// <summary>
/// Bounded-memory, zero-managed-heap-retention plaintext staging buffer for <c>RequireSignatureBeforeRelease</c>.
/// Stages up to <see cref="DefaultInMemoryCapBytes"/> (4 MiB) in unmanaged zero-wiped <see cref="SecureBuffer"/>s,
/// and transparently spills larger payloads to an authenticated, ephemerally-encrypted temporary file
/// (<see cref="CommittingAeadAlgorithm.Aes256GcmSiv"/>) deleted on disposal so multi-GB envelopes execute cleanly
/// with O(ChunkSize) memory.
/// </summary>
internal sealed class VerifiedPlaintextSpool : IDisposable
{
    public const int DefaultInMemoryCapBytes = 4 * 1024 * 1024;

    private readonly int _chunkSize;
    private readonly int _inMemoryCapBytes;
    private readonly bool _isAsync;
    private readonly List<SecureBuffer> _memBlocks = new();
    private readonly List<int> _memBlockLengths = new();
    private long _totalBytes;
    private long _inMemoryBytes;

    // Encrypted spill state (initialized lazily only if payload exceeds _inMemoryCapBytes)
    private FileStream? _spillStream;
    private string? _spillPath;
    private SecureMemory? _spillKey;
    private CommittingAeadCipher? _spillCipher;
    private byte[]? _spillId;
    private ulong _spillChunkCount;
    private SecureBuffer? _spillCtBuffer;
    private SecureBuffer? _spillPtBuffer;
    private bool _disposed;

    public VerifiedPlaintextSpool(int chunkSize, bool isAsync, int inMemoryCapBytes = DefaultInMemoryCapBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(chunkSize);
        ArgumentOutOfRangeException.ThrowIfNegative(inMemoryCapBytes);
        _chunkSize = chunkSize;
        _isAsync = isAsync;
        _inMemoryCapBytes = inMemoryCapBytes;
    }

    public long Length => _totalBytes;

    public void Write(ReadOnlySpan<byte> plaintext)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (plaintext.IsEmpty)
            return;

        if (_spillStream is null && _inMemoryBytes + plaintext.Length <= _inMemoryCapBytes)
        {
            AppendInMemory(plaintext);
            _totalBytes += plaintext.Length;
            return;
        }

        EnsureSpillInitializedSync();
        WriteEncryptedSpillBlockSync(plaintext);
        _totalBytes += plaintext.Length;
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> plaintext, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (plaintext.IsEmpty)
            return;

        if (_spillStream is null && _inMemoryBytes + plaintext.Length <= _inMemoryCapBytes)
        {
            AppendInMemory(plaintext.Span);
            _totalBytes += plaintext.Length;
            return;
        }

        await EnsureSpillInitializedAsync(cancellationToken).ConfigureAwait(false);
        await WriteEncryptedSpillBlockAsync(plaintext, cancellationToken).ConfigureAwait(false);
        _totalBytes += plaintext.Length;
    }

    public void FlushTo(Stream destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_totalBytes == 0)
            return;

        if (_spillStream is null)
        {
            for (int i = 0; i < _memBlocks.Count; i++)
            {
                int len = _memBlockLengths[i];
                if (len > 0)
                {
                    destination.Write(_memBlocks[i].Span.Slice(0, len));
                }
            }
            return;
        }

        _spillStream.Position = 0;
        Span<byte> lenBuf = stackalloc byte[4];
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> aad = stackalloc byte[28];
        Span<byte> tag = stackalloc byte[CommittingAeadCipher.TagSize];

        try
        {
            for (ulong idx = 0; idx < _spillChunkCount; idx++)
            {
                _spillStream.ReadExactly(lenBuf);
                int len = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
                if (len <= 0 || len > _chunkSize)
                    throw EnvelopeConstants.CreateAuthException();

                EnsureSpillBuffers(len);
                _spillStream.ReadExactly(_spillCtBuffer!.Span.Slice(0, len));
                _spillStream.ReadExactly(tag);

                BuildSpillNonceAndAad(idx, (uint)len, nonce, aad);
                if (!_spillCipher!.Decrypt(_spillCtBuffer.Span.Slice(0, len), aad, nonce, tag, _spillPtBuffer!.Span.Slice(0, len)))
                    throw EnvelopeConstants.CreateAuthException();

                destination.Write(_spillPtBuffer.Span.Slice(0, len));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(aad);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    public async Task FlushToAsync(Stream destination, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_totalBytes == 0)
            return;

        if (_spillStream is null)
        {
            for (int i = 0; i < _memBlocks.Count; i++)
            {
                int len = _memBlockLengths[i];
                if (len > 0)
                {
                    await destination.WriteAsync(_memBlocks[i].Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                }
            }
            return;
        }

        _spillStream.Position = 0;
        byte[] lenBuf = new byte[4];
        byte[] tag = new byte[CommittingAeadCipher.TagSize];

        try
        {
            for (ulong idx = 0; idx < _spillChunkCount; idx++)
            {
                await _spillStream.ReadExactlyAsync(lenBuf, cancellationToken).ConfigureAwait(false);
                int len = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
                if (len <= 0 || len > _chunkSize)
                    throw EnvelopeConstants.CreateAuthException();

                EnsureSpillBuffers(len);
                await _spillStream.ReadExactlyAsync(_spillCtBuffer!.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                await _spillStream.ReadExactlyAsync(tag, cancellationToken).ConfigureAwait(false);

                DecryptSpillBlockSync(idx, len, tag);
                await destination.WriteAsync(_spillPtBuffer!.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    public async Task DrainAsync(Func<ReadOnlyMemory<byte>, ValueTask> consumer, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_totalBytes == 0)
            return;

        if (_spillStream is null)
        {
            for (int i = 0; i < _memBlocks.Count; i++)
            {
                int len = _memBlockLengths[i];
                if (len > 0)
                {
                    await consumer(_memBlocks[i].Memory.Slice(0, len)).ConfigureAwait(false);
                }
            }
            return;
        }

        _spillStream.Position = 0;
        byte[] lenBuf = new byte[4];
        byte[] tag = new byte[CommittingAeadCipher.TagSize];

        try
        {
            for (ulong idx = 0; idx < _spillChunkCount; idx++)
            {
                await _spillStream.ReadExactlyAsync(lenBuf, cancellationToken).ConfigureAwait(false);
                int len = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
                if (len <= 0 || len > _chunkSize)
                    throw EnvelopeConstants.CreateAuthException();

                EnsureSpillBuffers(len);
                await _spillStream.ReadExactlyAsync(_spillCtBuffer!.Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
                await _spillStream.ReadExactlyAsync(tag, cancellationToken).ConfigureAwait(false);

                DecryptSpillBlockSync(idx, len, tag);
                await consumer(_spillPtBuffer!.Memory.Slice(0, len)).ConfigureAwait(false);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    private void AppendInMemory(ReadOnlySpan<byte> plaintext)
    {
        var buf = new SecureBuffer(plaintext.Length);
        try
        {
            plaintext.CopyTo(buf.Span);
            _memBlocks.Add(buf);
            _memBlockLengths.Add(plaintext.Length);
            _inMemoryBytes += plaintext.Length;
            buf = null;
        }
        finally
        {
            ((IDisposable?)buf)?.Dispose();
        }
    }

    private void OpenSpillStreamAndCipher()
    {
        if (_spillStream is not null)
            return;

        _spillKey = new SecureMemory(CommittingAeadCipher.KeySize);
        RandomNumberGenerator.Fill(_spillKey.Span);
        _spillCipher = new CommittingAeadCipher(_spillKey.ReadOnlySpan, CommittingAeadAlgorithm.Aes256GcmSiv);
        _spillId = new byte[16];
        RandomNumberGenerator.Fill(_spillId);

        _spillPath = Path.Combine(Path.GetTempPath(), $"glacier_spool_{Guid.NewGuid():N}.tmp");
        FileOptions opts = FileOptions.DeleteOnClose | FileOptions.SequentialScan;
        if (_isAsync)
            opts |= FileOptions.Asynchronous;

        _spillStream = new FileStream(_spillPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65_536, opts);
    }

    private void EnsureSpillInitializedSync()
    {
        if (_spillStream is not null)
            return;

        OpenSpillStreamAndCipher();
        for (int i = 0; i < _memBlocks.Count; i++)
        {
            int len = _memBlockLengths[i];
            if (len > 0)
            {
                WriteEncryptedSpillBlockSync(_memBlocks[i].Span.Slice(0, len));
            }
            ((IDisposable)_memBlocks[i]).Dispose();
        }
        _memBlocks.Clear();
        _memBlockLengths.Clear();
        _inMemoryBytes = 0;
    }

    private async ValueTask EnsureSpillInitializedAsync(CancellationToken cancellationToken)
    {
        if (_spillStream is not null)
            return;

        OpenSpillStreamAndCipher();
        for (int i = 0; i < _memBlocks.Count; i++)
        {
            int len = _memBlockLengths[i];
            if (len > 0)
            {
                await WriteEncryptedSpillBlockAsync(_memBlocks[i].Memory.Slice(0, len), cancellationToken).ConfigureAwait(false);
            }
            ((IDisposable)_memBlocks[i]).Dispose();
        }
        _memBlocks.Clear();
        _memBlockLengths.Clear();
        _inMemoryBytes = 0;
    }

    private void EnsureSpillBuffers(int requiredLen)
    {
        int allocLen = Math.Max(_chunkSize, requiredLen);
        if (_spillCtBuffer is null || _spillCtBuffer.Length < allocLen)
        {
            ((IDisposable?)_spillCtBuffer)?.Dispose();
            _spillCtBuffer = new SecureBuffer(allocLen);
        }
        if (_spillPtBuffer is null || _spillPtBuffer.Length < allocLen)
        {
            ((IDisposable?)_spillPtBuffer)?.Dispose();
            _spillPtBuffer = new SecureBuffer(allocLen);
        }
    }

    private void WriteEncryptedSpillBlockSync(ReadOnlySpan<byte> plaintext)
    {
        int offset = 0;
        Span<byte> lenBuf = stackalloc byte[4];
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> aad = stackalloc byte[28];
        Span<byte> tag = stackalloc byte[CommittingAeadCipher.TagSize];

        try
        {
            while (offset < plaintext.Length)
            {
                int take = Math.Min(_chunkSize, plaintext.Length - offset);
                EnsureSpillBuffers(take);

                ulong idx = _spillChunkCount++;
                BinaryPrimitives.WriteInt32LittleEndian(lenBuf, take);
                BuildSpillNonceAndAad(idx, (uint)take, nonce, aad);
                _spillCipher!.Encrypt(plaintext.Slice(offset, take), aad, nonce, _spillCtBuffer!.Span.Slice(0, take), tag);

                _spillStream!.Write(lenBuf);
                _spillStream.Write(_spillCtBuffer.Span.Slice(0, take));
                _spillStream.Write(tag);

                offset += take;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(aad);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    private async ValueTask WriteEncryptedSpillBlockAsync(ReadOnlyMemory<byte> plaintext, CancellationToken cancellationToken)
    {
        int offset = 0;
        byte[] lenBuf = new byte[4];
        byte[] tag = new byte[CommittingAeadCipher.TagSize];

        try
        {
            while (offset < plaintext.Length)
            {
                int take = Math.Min(_chunkSize, plaintext.Length - offset);
                EnsureSpillBuffers(take);

                ulong idx = _spillChunkCount++;
                EncryptSpillBlockSync(idx, plaintext.Span.Slice(offset, take), lenBuf, tag);

                await _spillStream!.WriteAsync(lenBuf, cancellationToken).ConfigureAwait(false);
                await _spillStream.WriteAsync(_spillCtBuffer!.Memory.Slice(0, take), cancellationToken).ConfigureAwait(false);
                await _spillStream.WriteAsync(tag, cancellationToken).ConfigureAwait(false);

                offset += take;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    private void EncryptSpillBlockSync(ulong idx, ReadOnlySpan<byte> pt, Span<byte> lenBuf, Span<byte> tag)
    {
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> aad = stackalloc byte[28];
        try
        {
            BinaryPrimitives.WriteInt32LittleEndian(lenBuf, pt.Length);
            BuildSpillNonceAndAad(idx, (uint)pt.Length, nonce, aad);
            _spillCipher!.Encrypt(pt, aad, nonce, _spillCtBuffer!.Span.Slice(0, pt.Length), tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    private void DecryptSpillBlockSync(ulong idx, int len, ReadOnlySpan<byte> tag)
    {
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> aad = stackalloc byte[28];
        try
        {
            BuildSpillNonceAndAad(idx, (uint)len, nonce, aad);
            if (!_spillCipher!.Decrypt(_spillCtBuffer!.Span.Slice(0, len), aad, nonce, tag, _spillPtBuffer!.Span.Slice(0, len)))
                throw EnvelopeConstants.CreateAuthException();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    private void BuildSpillNonceAndAad(ulong chunkIndex, uint len, Span<byte> nonce12, Span<byte> aad28)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(nonce12.Slice(0, 8), chunkIndex);
        _spillId.AsSpan(0, 4).CopyTo(nonce12.Slice(8, 4));

        _spillId.AsSpan(0, 16).CopyTo(aad28.Slice(0, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(aad28.Slice(16, 8), chunkIndex);
        BinaryPrimitives.WriteUInt32LittleEndian(aad28.Slice(24, 4), len);
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            foreach (SecureBuffer buf in _memBlocks)
            {
                ((IDisposable)buf).Dispose();
            }
            _memBlocks.Clear();
            _memBlockLengths.Clear();

            ((IDisposable?)_spillCtBuffer)?.Dispose();
            ((IDisposable?)_spillPtBuffer)?.Dispose();
            _spillCipher?.Dispose();
            _spillKey?.Dispose();
            _spillStream?.Dispose();

            if (_spillId is not null)
            {
                CryptographicOperations.ZeroMemory(_spillId);
            }

            if (_spillPath is not null)
            {
                try
                {
                    if (File.Exists(_spillPath))
                        File.Delete(_spillPath);
                }
                catch
                {
                    // FileOptions.DeleteOnClose already unlinks/deletes on close.
                }
            }
        }
    }
}
