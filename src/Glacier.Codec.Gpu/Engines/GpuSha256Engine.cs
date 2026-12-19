using System;
using System.Threading;
using Glacier.Codec.Gpu.Compilation;
using Glacier.Codec.Gpu.Drivers;

namespace Glacier.Codec.Gpu.Engines;

/// <summary>
/// Hardware-accelerated SHA-256 GPU engine executing bare-metal PTX assembly.
/// Supports high-throughput parallel batch hashing and proof-of-work nonce discovery
/// with persistent pooled device buffers and non-blocking CUDA streams.
/// </summary>
public sealed class GpuSha256Engine : IDisposable
{
    private readonly Lock _execLock = new();
    private readonly GpuDevice _device;
    private IntPtr _module;
    private IntPtr _fnBatch;
    private IntPtr _fnNonceSearch;
    private IntPtr _stream;

    // Pooled batch buffers
    private IntPtr _dBatchIn;
    private nuint _dBatchInCap;
    private IntPtr _dBatchOut;
    private nuint _dBatchOutCap;

    // Pooled nonce search buffers
    private IntPtr _dTemplate;
    private IntPtr _dCount;
    private IntPtr _dResults;
    private uint _dResultsCap;

    private bool _disposed;

    public GpuDevice Device => _device;

    public GpuSha256Engine(GpuDevice device)
    {
        _device = device ?? throw new ArgumentNullException(nameof(device));
        _device.MakeCurrent();

        byte[] ptx = PtxSources.Sha256Ptx;
        try
        {
            CuDriver.Check(CuDriver.ModuleLoadData(out _module, ptx), "cuModuleLoadData(Sha256Ptx)");
            CuDriver.Check(CuDriver.ModuleGetFunction(out _fnBatch, _module, "sha256_batch_kernel"), "cuModuleGetFunction(sha256_batch_kernel)");
            CuDriver.Check(CuDriver.ModuleGetFunction(out _fnNonceSearch, _module, "sha256_nonce_search_kernel"), "cuModuleGetFunction(sha256_nonce_search_kernel)");
            CuDriver.Check(CuDriver.StreamCreate(out _stream, CuDriver.CU_STREAM_NON_BLOCKING), "cuStreamCreate");
        }
        catch
        {
            if (_stream != IntPtr.Zero)
            {
                CuDriver.StreamDestroy(_stream);
                _stream = IntPtr.Zero;
            }
            if (_module != IntPtr.Zero)
            {
                CuDriver.ModuleUnload(_module);
                _module = IntPtr.Zero;
            }
            throw;
        }
    }

    private void EnsureBatchCapacityLocked(nuint inBytes, nuint outBytes)
    {
        if (inBytes > _dBatchInCap)
        {
            IntPtr newIn = IntPtr.Zero;
            CuDriver.Check(CuDriver.MemAlloc(out newIn, inBytes), "cuMemAlloc(dInput)");
            if (_dBatchIn != IntPtr.Zero)
            {
                CuDriver.MemsetD8(_dBatchIn, 0, _dBatchInCap);
                CuDriver.MemFree(_dBatchIn);
            }
            _dBatchIn = newIn;
            _dBatchInCap = inBytes;
        }

        if (outBytes > _dBatchOutCap)
        {
            IntPtr newOut = IntPtr.Zero;
            CuDriver.Check(CuDriver.MemAlloc(out newOut, outBytes), "cuMemAlloc(dOutput)");
            if (_dBatchOut != IntPtr.Zero)
            {
                CuDriver.MemsetD8(_dBatchOut, 0, _dBatchOutCap);
                CuDriver.MemFree(_dBatchOut);
            }
            _dBatchOut = newOut;
            _dBatchOutCap = outBytes;
        }
    }

    private void EnsureSearchCapacityLocked(uint maxResults)
    {
        if (_dTemplate == IntPtr.Zero)
        {
            CuDriver.Check(CuDriver.MemAlloc(out _dTemplate, 64), "cuMemAlloc(dTemplate)");
        }
        if (_dCount == IntPtr.Zero)
        {
            CuDriver.Check(CuDriver.MemAlloc(out _dCount, sizeof(uint)), "cuMemAlloc(dCount)");
        }
        if (maxResults > _dResultsCap)
        {
            uint newCap = Math.Max(maxResults, Math.Max(64u, _dResultsCap * 2u));
            nuint newBytes = (nuint)newCap * sizeof(uint);
            IntPtr newResults = IntPtr.Zero;
            CuDriver.Check(CuDriver.MemAlloc(out newResults, newBytes), "cuMemAlloc(dResults)");
            if (_dResults != IntPtr.Zero)
            {
                CuDriver.MemsetD8(_dResults, 0, (nuint)_dResultsCap * sizeof(uint));
                CuDriver.MemFree(_dResults);
            }
            _dResults = newResults;
            _dResultsCap = newCap;
        }
    }

    /// <summary>
    /// Computes SHA-256 hashes for a batch of 64-byte blocks in parallel on the GPU.
    /// </summary>
    /// <param name="inputBlocks">Contiguous input blocks (must be a multiple of 64 bytes).</param>
    /// <param name="outputHashes">Output buffer for 32-byte digest per block.</param>
    public unsafe void HashBatch(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (inputBlocks.Length == 0) return;
        if (inputBlocks.Length % 64 != 0)
            throw new ArgumentException("Input length must be a multiple of 64 bytes.", nameof(inputBlocks));

        int blockCount = inputBlocks.Length / 64;
        int expectedOutputLen = blockCount * 32;
        if (outputHashes.Length < expectedOutputLen)
            throw new ArgumentException($"Output buffer too small: required {expectedOutputLen}, got {outputHashes.Length}", nameof(outputHashes));

        uint threadsPerBlock = 256;
        ulong blocks64 = ((ulong)(uint)blockCount + threadsPerBlock - 1) / threadsPerBlock;
        if (blocks64 > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(inputBlocks), "CUDA grid dimension exceeds UInt32.MaxValue.");
        }

        nuint inBytes = (nuint)inputBlocks.Length;
        nuint outBytes = (nuint)expectedOutputLen;

        lock (_execLock)
        lock (_device.LifecycleLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _device.MakeCurrent();
            EnsureBatchCapacityLocked(inBytes, outBytes);

            fixed (byte* pIn = inputBlocks)
            fixed (byte* pOut = outputHashes)
            {
                bool enqueued = false;
                try
                {
                    CuDriver.Check(CuDriver.MemcpyHtoDAsync(_dBatchIn, (IntPtr)pIn, inBytes, _stream), "cuMemcpyHtoDAsync(dInput)");
                    enqueued = true;

                    uint blocks = (uint)blocks64;
                    uint totalBlocks = (uint)blockCount;
                    IntPtr dIn = _dBatchIn;
                    IntPtr dOut = _dBatchOut;

                    void** pArgs = stackalloc void*[3];
                    pArgs[0] = &dIn;
                    pArgs[1] = &dOut;
                    pArgs[2] = &totalBlocks;

                    CuDriver.Check(CuDriver.LaunchKernel(
                        _fnBatch,
                        blocks, 1, 1,
                        threadsPerBlock, 1, 1,
                        0, _stream,
                        (IntPtr)pArgs, IntPtr.Zero), "cuLaunchKernel(sha256_batch)");

                    CuDriver.Check(CuDriver.MemcpyDtoHAsync((IntPtr)pOut, _dBatchOut, outBytes, _stream), "cuMemcpyDtoHAsync(dOutput)");
                    CuDriver.Check(CuDriver.StreamSynchronize(_stream), "cuStreamSynchronize");
                    enqueued = false;
                }
                finally
                {
                    if (enqueued)
                    {
                        CuDriver.StreamSynchronize(_stream);
                    }
                }
            }
        }
    }

    /// <summary>
    /// Searches for a 32-bit nonce that produces a SHA-256 hash satisfying the difficulty zeros mask.
    /// </summary>
    /// <param name="headerTemplate">60-byte fixed header prefix (the last 4 bytes are tested nonces).</param>
    /// <param name="baseNonce">Starting nonce offset.</param>
    /// <param name="targetZerosMask">Difficulty bitmask (e.g. 0xFFFF0000 requires leading 16 bits zero).</param>
    /// <param name="searchCount">Number of nonces to evaluate in parallel.</param>
    /// <param name="maxResults">Maximum number of winning nonces to record.</param>
    /// <returns>Array of matching nonces found on the GPU.</returns>
    public unsafe uint[] SearchNonce(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint maxResults = 16)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (headerTemplate.Length < 60)
            throw new ArgumentException("Header template must be at least 60 bytes.", nameof(headerTemplate));
        if (searchCount == 0 || maxResults == 0)
            return Array.Empty<uint>();

        Span<byte> blockTemplate = stackalloc byte[64];
        headerTemplate[..60].CopyTo(blockTemplate);

        try
        {
            lock (_execLock)
            lock (_device.LifecycleLock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _device.MakeCurrent();
                EnsureSearchCapacityLocked(maxResults);

                fixed (byte* pTmpl = blockTemplate)
                {
                    bool enqueued = false;
                    try
                    {
                        CuDriver.Check(CuDriver.MemcpyHtoDAsync(_dTemplate, (IntPtr)pTmpl, 64, _stream), "cuMemcpyHtoDAsync(dTemplate)");
                        enqueued = true;

                        CuDriver.Check(CuDriver.MemsetD8Async(_dCount, 0, sizeof(uint), _stream), "cuMemsetD8Async(dCount)");

                        uint threadsPerBlock = 256;
                        uint blocks = (uint)(((ulong)searchCount + threadsPerBlock - 1) / threadsPerBlock);
                        IntPtr dTmpl = _dTemplate;
                        IntPtr dCnt = _dCount;
                        IntPtr dRes = _dResults;

                        void** pArgs = stackalloc void*[7];
                        pArgs[0] = &dTmpl;
                        pArgs[1] = &baseNonce;
                        pArgs[2] = &targetZerosMask;
                        pArgs[3] = &searchCount;
                        pArgs[4] = &dCnt;
                        pArgs[5] = &dRes;
                        pArgs[6] = &maxResults;

                        CuDriver.Check(CuDriver.LaunchKernel(
                            _fnNonceSearch,
                            blocks, 1, 1,
                            threadsPerBlock, 1, 1,
                            0, _stream,
                            (IntPtr)pArgs, IntPtr.Zero), "cuLaunchKernel(sha256_nonce_search)");

                        uint foundCount = 0;
                        CuDriver.Check(CuDriver.MemcpyDtoHAsync((IntPtr)(&foundCount), _dCount, sizeof(uint), _stream), "cuMemcpyDtoHAsync(dCount)");
                        CuDriver.Check(CuDriver.StreamSynchronize(_stream), "cuStreamSynchronize(dCount)");
                        enqueued = false;

                        uint returnCount = Math.Min(foundCount, maxResults);
                        if (returnCount == 0) return Array.Empty<uint>();

                        uint[] results = new uint[returnCount];
                        fixed (uint* pRes = results)
                        {
                            bool resEnqueued = false;
                            try
                            {
                                CuDriver.Check(CuDriver.MemcpyDtoHAsync((IntPtr)pRes, _dResults, (nuint)returnCount * sizeof(uint), _stream), "cuMemcpyDtoHAsync(dResults)");
                                resEnqueued = true;
                                CuDriver.Check(CuDriver.StreamSynchronize(_stream), "cuStreamSynchronize(dResults)");
                                resEnqueued = false;
                            }
                            finally
                            {
                                if (resEnqueued)
                                {
                                    CuDriver.StreamSynchronize(_stream);
                                }
                            }
                        }

                        return results;
                    }
                    finally
                    {
                        if (enqueued)
                        {
                            CuDriver.StreamSynchronize(_stream);
                        }
                    }
                }
            }
        }
        finally
        {
            blockTemplate.Clear();
        }
    }

    public void Dispose()
    {
        lock (_execLock)
        lock (_device.LifecycleLock)
        {
            if (!_disposed)
            {
                _disposed = true;
                try
                {
                    if (!_device.IsDisposed)
                    {
                        _device.MakeCurrent();
                        if (_dBatchIn != IntPtr.Zero)
                        {
                            CuDriver.MemsetD8(_dBatchIn, 0, _dBatchInCap);
                            CuDriver.MemFree(_dBatchIn);
                            _dBatchIn = IntPtr.Zero;
                        }
                        if (_dBatchOut != IntPtr.Zero)
                        {
                            CuDriver.MemsetD8(_dBatchOut, 0, _dBatchOutCap);
                            CuDriver.MemFree(_dBatchOut);
                            _dBatchOut = IntPtr.Zero;
                        }
                        if (_dTemplate != IntPtr.Zero)
                        {
                            CuDriver.MemsetD8(_dTemplate, 0, 64);
                            CuDriver.MemFree(_dTemplate);
                            _dTemplate = IntPtr.Zero;
                        }
                        if (_dCount != IntPtr.Zero)
                        {
                            CuDriver.MemsetD8(_dCount, 0, sizeof(uint));
                            CuDriver.MemFree(_dCount);
                            _dCount = IntPtr.Zero;
                        }
                        if (_dResults != IntPtr.Zero)
                        {
                            CuDriver.MemsetD8(_dResults, 0, (nuint)_dResultsCap * sizeof(uint));
                            CuDriver.MemFree(_dResults);
                            _dResults = IntPtr.Zero;
                        }
                        if (_stream != IntPtr.Zero)
                        {
                            CuDriver.StreamDestroy(_stream);
                            _stream = IntPtr.Zero;
                        }
                        if (_module != IntPtr.Zero)
                        {
                            CuDriver.ModuleUnload(_module);
                            _module = IntPtr.Zero;
                        }
                    }
                }
                catch
                {
                    // Best-effort cleanup if device context was already torn down externally
                }
            }
        }
    }
}
