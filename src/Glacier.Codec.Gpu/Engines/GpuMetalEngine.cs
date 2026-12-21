using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading;
using Glacier.Codec.Gpu.Drivers;

namespace Glacier.Codec.Gpu.Engines;

/// <summary>
/// Zero-dependency Apple Silicon Metal 4 compute engine for single-block 64-byte BLAKE3 and SHA-256
/// batch hashing and parallel proof-of-work nonce search.
/// Compiles MSL kernels at runtime via <c>MTLDevice.newLibraryWithSource:options:error:</c> (no offline <c>xcrun metal</c> required)
/// and executes over zero-copy <c>MTLResourceStorageModeShared</c> Unified Memory buffers.
/// </summary>
public sealed unsafe class GpuMetalEngine : IDisposable
{
    private const uint DefaultResultsCapacity = 64;

    private const string MetalShaderSource = """
        #include <metal_stdlib>
        #include <metal_atomic>
        using namespace metal;

        #define ROTR(x, n) (((x) >> (n)) | ((x) << (32u - (n))))
        #define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
        #define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
        #define SIGMA0(x) (ROTR(x, 2u) ^ ROTR(x, 13u) ^ ROTR(x, 22u))
        #define SIGMA1(x) (ROTR(x, 6u) ^ ROTR(x, 11u) ^ ROTR(x, 25u))
        #define SIG0(x) (ROTR(x, 7u) ^ ROTR(x, 18u) ^ ((x) >> 3u))
        #define SIG1(x) (ROTR(x, 17u) ^ ROTR(x, 19u) ^ ((x) >> 10u))

        struct Blake3BatchParams {
            uint total_blocks;
            uint flags;
        };

        struct Sha256BatchParams {
            uint total_blocks;
        };

        struct NonceSearchParams {
            uint base_nonce;
            uint target_zeros_mask;
            uint max_evaluations;
            uint max_results;
            uint flags;
        };

        // ------------------------------------------------------------------
        // BLAKE3 (mirrors blake3_kernel.cu / blake3_compute.hlsl bit-for-bit)
        // ------------------------------------------------------------------

        inline void g_func(thread uint &a, thread uint &b, thread uint &c, thread uint &d, uint mx, uint my) {
            a = a + b + mx;
            d = ROTR(d ^ a, 16u);
            c = c + d;
            b = ROTR(b ^ c, 12u);
            a = a + b + my;
            d = ROTR(d ^ a, 8u);
            c = c + d;
            b = ROTR(b ^ c, 7u);
        }

        inline void blake3_round(thread uint v[16], thread const uint m[16]) {
            // Column round
            g_func(v[0], v[4], v[8],  v[12], m[0], m[1]);
            g_func(v[1], v[5], v[9],  v[13], m[2], m[3]);
            g_func(v[2], v[6], v[10], v[14], m[4], m[5]);
            g_func(v[3], v[7], v[11], v[15], m[6], m[7]);

            // Diagonal round
            g_func(v[0], v[5], v[10], v[15], m[8],  m[9]);
            g_func(v[1], v[6], v[11], v[12], m[10], m[11]);
            g_func(v[2], v[7], v[8],  v[13], m[12], m[13]);
            g_func(v[3], v[4], v[9],  v[14], m[14], m[15]);
        }

        inline void blake3_permute(thread uint m[16]) {
            uint t[16];
            for (int i = 0; i < 16; i++) t[i] = m[i];

            m[0]  = t[2];
            m[1]  = t[6];
            m[2]  = t[3];
            m[3]  = t[10];
            m[4]  = t[7];
            m[5]  = t[0];
            m[6]  = t[4];
            m[7]  = t[13];
            m[8]  = t[1];
            m[9]  = t[11];
            m[10] = t[12];
            m[11] = t[5];
            m[12] = t[9];
            m[13] = t[14];
            m[14] = t[15];
            m[15] = t[8];
        }

        inline void blake3_compress(thread const uint block[16], uint block_len, uint flags, thread uint out[8]) {
            uint v[16];
            v[0]  = 0x6A09E667u; v[1]  = 0xBB67AE85u;
            v[2]  = 0x3C6EF372u; v[3]  = 0xA54FF53Au;
            v[4]  = 0x510E527Fu; v[5]  = 0x9B05688Cu;
            v[6]  = 0x1F83D9ABu; v[7]  = 0x5BE0CD19u;
            v[8]  = 0x6A09E667u; v[9]  = 0xBB67AE85u;
            v[10] = 0x3C6EF372u; v[11] = 0xA54FF53Au;
            v[12] = 0u;          v[13] = 0u;
            v[14] = block_len;   v[15] = flags;

            uint m[16];
            for (int i = 0; i < 16; i++) m[i] = block[i];

            for (int r = 0; r < 7; r++) {
                blake3_round(v, m);
                if (r < 6) blake3_permute(m);
            }

            for (int i = 0; i < 8; i++) {
                out[i] = v[i] ^ v[i + 8];
            }
        }

        kernel void blake3_batch_kernel(
            device const uint* input_blocks [[buffer(0)]],
            device uint* output_hashes [[buffer(1)]],
            constant Blake3BatchParams& params [[buffer(2)]],
            uint tid [[thread_position_in_grid]])
        {
            if (tid >= params.total_blocks) return;

            uint block[16];
            device const uint* in_ptr = input_blocks + (tid * 16u);
            for (int i = 0; i < 16; i++) {
                block[i] = in_ptr[i];
            }

            uint out[8];
            blake3_compress(block, 64u, params.flags, out);

            device uint* out_ptr = output_hashes + (tid * 8u);
            for (int i = 0; i < 8; i++) {
                out_ptr[i] = out[i];
            }
        }

        kernel void blake3_nonce_search_kernel(
            device const uint* header_template [[buffer(0)]],
            constant NonceSearchParams& params [[buffer(1)]],
            device atomic_uint* found_count [[buffer(2)]],
            device uint* found_nonces [[buffer(3)]],
            uint tid [[thread_position_in_grid]])
        {
            if (tid >= params.max_evaluations) return;

            uint nonce = params.base_nonce + tid;

            uint v[16];
            v[0]  = 0x6A09E667u; v[1]  = 0xBB67AE85u;
            v[2]  = 0x3C6EF372u; v[3]  = 0xA54FF53Au;
            v[4]  = 0x510E527Fu; v[5]  = 0x9B05688Cu;
            v[6]  = 0x1F83D9ABu; v[7]  = 0x5BE0CD19u;
            v[8]  = 0x6A09E667u; v[9]  = 0xBB67AE85u;
            v[10] = 0x3C6EF372u; v[11] = 0xA54FF53Au;
            v[12] = 0u;          v[13] = 0u;
            v[14] = 64u;         v[15] = params.flags;

            uint m[16];
            for (int i = 0; i < 15; i++) {
                m[i] = header_template[i];
            }
            m[15] = nonce;

            for (int r = 0; r < 7; r++) {
                blake3_round(v, m);
                if (r < 6) blake3_permute(m);
            }

            uint out0 = v[0] ^ v[8];
            if ((out0 & params.target_zeros_mask) == 0u) {
                uint idx = atomic_fetch_add_explicit(found_count, 1u, memory_order_relaxed);
                if (idx < params.max_results) {
                    found_nonces[idx] = nonce;
                }
            }
        }

        // ------------------------------------------------------------------
        // SHA-256 (mirrors sha256_kernel.cu / sha256_compute.hlsl bit-for-bit)
        // ------------------------------------------------------------------

        constant uint K[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };

        inline uint bswap32(uint x) {
            return ((x & 0x000000FFu) << 24) |
                   ((x & 0x0000FF00u) << 8)  |
                   ((x & 0x00FF0000u) >> 8)  |
                   ((x & 0xFF000000u) >> 24);
        }

        inline void sha256_transform_le(thread uint state[8], thread const uint data[16]) {
            uint w[64];
            for (int i = 0; i < 16; i++) {
                w[i] = bswap32(data[i]);
            }
            for (int i = 16; i < 64; i++) {
                w[i] = SIG1(w[i - 2]) + w[i - 7] + SIG0(w[i - 15]) + w[i - 16];
            }

            uint a = state[0], b = state[1], c = state[2], d = state[3];
            uint e = state[4], f = state[5], g = state[6], h = state[7];

            for (int i = 0; i < 64; i++) {
                uint t1 = h + SIGMA1(e) + CH(e, f, g) + K[i] + w[i];
                uint t2 = SIGMA0(a) + MAJ(a, b, c);
                h = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            }

            state[0] += a; state[1] += b; state[2] += c; state[3] += d;
            state[4] += e; state[5] += f; state[6] += g; state[7] += h;
        }

        inline void sha256_transform_pad512(thread uint state[8]) {
            uint w[64];
            w[0] = 0x80000000u;
            for (int i = 1; i < 15; i++) w[i] = 0u;
            w[15] = 512u;

            for (int i = 16; i < 64; i++) {
                w[i] = SIG1(w[i - 2]) + w[i - 7] + SIG0(w[i - 15]) + w[i - 16];
            }

            uint a = state[0], b = state[1], c = state[2], d = state[3];
            uint e = state[4], f = state[5], g = state[6], h = state[7];

            for (int i = 0; i < 64; i++) {
                uint t1 = h + SIGMA1(e) + CH(e, f, g) + K[i] + w[i];
                uint t2 = SIGMA0(a) + MAJ(a, b, c);
                h = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            }

            state[0] += a; state[1] += b; state[2] += c; state[3] += d;
            state[4] += e; state[5] += f; state[6] += g; state[7] += h;
        }

        kernel void sha256_batch_kernel(
            device const uint* input_blocks [[buffer(0)]],
            device uint* output_hashes [[buffer(1)]],
            constant Sha256BatchParams& params [[buffer(2)]],
            uint tid [[thread_position_in_grid]])
        {
            if (tid >= params.total_blocks) return;

            uint state[8] = {
                0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
            };

            uint block0[16];
            device const uint* in_ptr = input_blocks + (tid * 16u);
            for (int i = 0; i < 16; i++) {
                block0[i] = in_ptr[i];
            }
            sha256_transform_le(state, block0);
            sha256_transform_pad512(state);

            device uint* out_ptr = output_hashes + (tid * 8u);
            for (int i = 0; i < 8; i++) {
                out_ptr[i] = bswap32(state[i]);
            }
        }

        kernel void sha256_nonce_search_kernel(
            device const uint* header_template [[buffer(0)]],
            constant NonceSearchParams& params [[buffer(1)]],
            device atomic_uint* found_count [[buffer(2)]],
            device uint* found_nonces [[buffer(3)]],
            uint tid [[thread_position_in_grid]])
        {
            if (tid >= params.max_evaluations) return;

            uint nonce = params.base_nonce + tid;

            uint state[8] = {
                0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
            };

            uint block0[16];
            for (int i = 0; i < 15; i++) {
                block0[i] = header_template[i];
            }
            block0[15] = nonce;
            sha256_transform_le(state, block0);
            sha256_transform_pad512(state);

            if ((state[0] & params.target_zeros_mask) == 0u) {
                uint idx = atomic_fetch_add_explicit(found_count, 1u, memory_order_relaxed);
                if (idx < params.max_results) {
                    found_nonces[idx] = nonce;
                }
            }
        }
        """;

    [StructLayout(LayoutKind.Sequential)]
    private struct Blake3BatchParams
    {
        public uint TotalBlocks;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Sha256BatchParams
    {
        public uint TotalBlocks;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NonceSearchParams
    {
        public uint BaseNonce;
        public uint TargetZerosMask;
        public uint MaxEvaluations;
        public uint MaxResults;
        public uint Flags;
    }

    private readonly Lock _execLock = new();

    private IntPtr _device;
    private IntPtr _queue;
    private IntPtr _library;
    private IntPtr _fnBlake3Batch;
    private IntPtr _fnBlake3NonceSearch;
    private IntPtr _fnSha256Batch;
    private IntPtr _fnSha256NonceSearch;
    private IntPtr _psoBlake3Batch;
    private IntPtr _psoBlake3NonceSearch;
    private IntPtr _psoSha256Batch;
    private IntPtr _psoSha256NonceSearch;

    // Pooled zero-copy MTLResourceStorageModeShared batch buffers
    private IntPtr _batchInBuf;
    private void* _batchInPtr;
    private nuint _batchInCap;
    private IntPtr _batchOutBuf;
    private void* _batchOutPtr;
    private nuint _batchOutCap;

    // Pooled zero-copy MTLResourceStorageModeShared nonce search buffers
    private IntPtr _templateBuf;
    private void* _templatePtr;
    private IntPtr _countBuf;
    private void* _countPtr;
    private IntPtr _resultsBuf;
    private void* _resultsPtr;
    private uint _resultsCap;

    private string _deviceName = string.Empty;
    private string _gpuFamily = string.Empty;
    private bool _supportsMetal4;
    private bool _hasUnifiedMemory;
    private ulong _recommendedMaxWorkingSetSize;
    private uint _maxThreadsBlake3Batch;
    private uint _maxThreadsBlake3Search;
    private uint _maxThreadsSha256Batch;
    private uint _maxThreadsSha256Search;
    private uint _threadExecutionWidth;
    private bool _disposed;

    public string DeviceName => _deviceName;
    public string GpuFamily => _gpuFamily;
    public bool SupportsMetal4 => _supportsMetal4;
    public bool HasUnifiedMemory => _hasUnifiedMemory;
    public ulong RecommendedMaxWorkingSetSize => _recommendedMaxWorkingSetSize;
    public uint ThreadExecutionWidth => _threadExecutionWidth;

    /// <summary>
    /// Gets whether an Apple Silicon Metal GPU device is available on this host.
    /// Returns <c>false</c> immediately on non-macOS hosts without touching Apple dynamic libraries.
    /// </summary>
    public static bool IsAvailable => OperatingSystem.IsMacOS() && IsAvailableCore();

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool IsAvailableCore() => MetalNative.TryProbeSystemDevice();

    public GpuMetalEngine()
    {
        if (!OperatingSystem.IsMacOS())
        {
            throw new PlatformNotSupportedException("Apple Metal compute engine is only supported on macOS.");
        }

        try
        {
            InitializeCore();
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void InitializeCore()
    {
        using var pool = MetalNative.PushAutoreleasePool();

        _device = MetalNative.CreateSystemDefaultDevice();
        if (_device == IntPtr.Zero)
        {
            throw new PlatformNotSupportedException("No Apple Metal GPU device is available on this macOS host.");
        }

        _deviceName = MetalNative.ReadNSString(MetalNative.MsgSend_IntPtr(_device, MetalNative.SelName));
        _hasUnifiedMemory = MetalNative.MsgSend_Byte(_device, MetalNative.SelHasUnifiedMemory) != 0;
        _recommendedMaxWorkingSetSize = MetalNative.MsgSend_ULong(_device, MetalNative.SelRecommendedMaxWorkingSetSize);
        _supportsMetal4 = MetalNative.SupportsFamily(_device, MetalNative.MTLGPUFamilyMetal4);

        if (MetalNative.SupportsFamily(_device, MetalNative.MTLGPUFamilyApple11))
            _gpuFamily = "Apple11";
        else if (MetalNative.SupportsFamily(_device, MetalNative.MTLGPUFamilyApple10))
            _gpuFamily = "Apple10";
        else if (_supportsMetal4)
            _gpuFamily = "Metal4";
        else if (MetalNative.SupportsFamily(_device, MetalNative.MTLGPUFamilyMetal3))
            _gpuFamily = "Metal3";
        else
            _gpuFamily = "Metal";

        _queue = MetalNative.MsgSend_IntPtr(_device, MetalNative.SelNewCommandQueue);
        if (_queue == IntPtr.Zero)
        {
            throw new InvalidOperationException($"Failed to create MTLCommandQueue on '{_deviceName}'.");
        }

        IntPtr nsSource = MetalNative.CreateNSString(MetalShaderSource);
        IntPtr nsError = IntPtr.Zero;
        _library = MetalNative.MsgSend_IntPtr_IntPtr_IntPtr_RefIntPtr(
            _device,
            MetalNative.SelNewLibraryWithSourceOptionsError,
            nsSource,
            IntPtr.Zero,
            ref nsError);

        if (_library == IntPtr.Zero)
        {
            throw new InvalidOperationException($"Metal MSL compilation failed: {MetalNative.DescribeError(nsError)}");
        }

        CreateKernelPipeline("blake3_batch_kernel", out _fnBlake3Batch, out _psoBlake3Batch, out _maxThreadsBlake3Batch, out uint tew);
        CreateKernelPipeline("blake3_nonce_search_kernel", out _fnBlake3NonceSearch, out _psoBlake3NonceSearch, out _maxThreadsBlake3Search, out _);
        CreateKernelPipeline("sha256_batch_kernel", out _fnSha256Batch, out _psoSha256Batch, out _maxThreadsSha256Batch, out _);
        CreateKernelPipeline("sha256_nonce_search_kernel", out _fnSha256NonceSearch, out _psoSha256NonceSearch, out _maxThreadsSha256Search, out _);
        _threadExecutionWidth = tew;
    }

    [SupportedOSPlatform("macos")]
    private void CreateKernelPipeline(string name, out IntPtr function, out IntPtr pso, out uint maxThreadsPerGroup, out uint threadExecutionWidth)
    {
        IntPtr nsName = MetalNative.CreateNSString(name);
        function = MetalNative.MsgSend_IntPtr_IntPtr(_library, MetalNative.SelNewFunctionWithName, nsName);
        if (function == IntPtr.Zero)
        {
            throw new InvalidOperationException($"Metal kernel function '{name}' was not found in compiled MSL library.");
        }

        IntPtr nsError = IntPtr.Zero;
        pso = MetalNative.MsgSend_IntPtr_IntPtr_RefIntPtr(
            _device,
            MetalNative.SelNewComputePipelineStateWithFunctionError,
            function,
            ref nsError);

        if (pso == IntPtr.Zero)
        {
            throw new InvalidOperationException($"Failed to create Metal compute pipeline state for '{name}': {MetalNative.DescribeError(nsError)}");
        }

        nuint maxTg = MetalNative.MsgSend_NUInt(pso, MetalNative.SelMaxTotalThreadsPerThreadgroup);
        nuint tew = MetalNative.MsgSend_NUInt(pso, MetalNative.SelThreadExecutionWidth);
        maxThreadsPerGroup = (uint)Math.Clamp(maxTg, 1, 256);
        threadExecutionWidth = (uint)Math.Max((nuint)1, tew);
    }

    [SupportedOSPlatform("macos")]
    private IntPtr AllocateSharedBuffer(nuint sizeBytes, out void* contents)
    {
        IntPtr buf = MetalNative.MsgSend_IntPtr_NUInt_NUInt(
            _device,
            MetalNative.SelNewBufferWithLengthOptions,
            sizeBytes,
            MetalNative.MTLResourceStorageModeShared);

        if (buf == IntPtr.Zero)
        {
            throw new OutOfMemoryException($"MTLDevice.newBufferWithLength({sizeBytes}) returned null.");
        }

        contents = (void*)MetalNative.MsgSend_IntPtr(buf, MetalNative.SelContents);
        if (contents == null)
        {
            MetalNative.Release(buf);
            throw new InvalidOperationException($"MTLBuffer.contents returned null for {sizeBytes}-byte shared buffer.");
        }

        return buf;
    }

    [SupportedOSPlatform("macos")]
    private void EnsureBatchCapacityLocked(nuint inBytes, nuint outBytes)
    {
        if (inBytes > _batchInCap)
        {
            IntPtr newBuf = AllocateSharedBuffer(inBytes, out void* newPtr);
            ReleaseAndZeroBuffer(ref _batchInBuf, ref _batchInPtr, ref _batchInCap);
            _batchInBuf = newBuf;
            _batchInPtr = newPtr;
            _batchInCap = inBytes;
        }

        if (outBytes > _batchOutCap)
        {
            IntPtr newBuf = AllocateSharedBuffer(outBytes, out void* newPtr);
            ReleaseAndZeroBuffer(ref _batchOutBuf, ref _batchOutPtr, ref _batchOutCap);
            _batchOutBuf = newBuf;
            _batchOutPtr = newPtr;
            _batchOutCap = outBytes;
        }
    }

    [SupportedOSPlatform("macos")]
    private void EnsureSearchCapacityLocked(uint maxResults)
    {
        if (_templateBuf == IntPtr.Zero)
        {
            _templateBuf = AllocateSharedBuffer(64, out _templatePtr);
        }

        if (_countBuf == IntPtr.Zero)
        {
            _countBuf = AllocateSharedBuffer(sizeof(uint), out _countPtr);
        }

        if (maxResults > _resultsCap)
        {
            uint newCap = Math.Max(maxResults, Math.Max(DefaultResultsCapacity, _resultsCap * 2u));
            IntPtr newBuf = AllocateSharedBuffer((nuint)newCap * sizeof(uint), out void* newPtr);
            if (_resultsBuf != IntPtr.Zero)
            {
                if (_resultsPtr != null && _resultsCap > 0)
                {
                    NativeMemory.Clear(_resultsPtr, (nuint)_resultsCap * sizeof(uint));
                }
                MetalNative.SafeRelease(ref _resultsBuf);
                _resultsPtr = null;
            }
            _resultsBuf = newBuf;
            _resultsPtr = newPtr;
            _resultsCap = newCap;
        }
    }

    [SupportedOSPlatform("macos")]
    private static void ReleaseAndZeroBuffer(ref IntPtr buf, ref void* ptr, ref nuint cap)
    {
        if (ptr != null && cap > 0)
        {
            NativeMemory.Clear(ptr, cap);
        }
        ptr = null;
        cap = 0;
        MetalNative.SafeRelease(ref buf);
    }

    /// <summary>
    /// Computes single-chunk BLAKE3 hashes for a batch of 64-byte blocks in parallel on Apple Silicon Metal.
    /// </summary>
    public void HashBatchBlake3(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes, uint flags = 0x0B)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("Apple Metal compute engine is only supported on macOS.");
        if (inputBlocks.Length == 0) return;
        if (inputBlocks.Length % 64 != 0)
            throw new ArgumentException("Input length must be a multiple of 64 bytes.", nameof(inputBlocks));

        int blockCount = inputBlocks.Length / 64;
        int expectedOutputLen = blockCount * 32;
        if (outputHashes.Length < expectedOutputLen)
            throw new ArgumentException($"Output buffer too small: required {expectedOutputLen}, got {outputHashes.Length}", nameof(outputHashes));

        var batchParams = new Blake3BatchParams { TotalBlocks = (uint)blockCount, Flags = flags };
        HashBatchCore(_psoBlake3Batch, _maxThreadsBlake3Batch, inputBlocks, outputHashes, blockCount, &batchParams, (nuint)sizeof(Blake3BatchParams));
    }

    /// <summary>
    /// Computes FIPS 180-4 SHA-256 hashes for a batch of 64-byte blocks in parallel on Apple Silicon Metal.
    /// </summary>
    public void HashBatchSha256(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("Apple Metal compute engine is only supported on macOS.");
        if (inputBlocks.Length == 0) return;
        if (inputBlocks.Length % 64 != 0)
            throw new ArgumentException("Input length must be a multiple of 64 bytes.", nameof(inputBlocks));

        int blockCount = inputBlocks.Length / 64;
        int expectedOutputLen = blockCount * 32;
        if (outputHashes.Length < expectedOutputLen)
            throw new ArgumentException($"Output buffer too small: required {expectedOutputLen}, got {outputHashes.Length}", nameof(outputHashes));

        var batchParams = new Sha256BatchParams { TotalBlocks = (uint)blockCount };
        HashBatchCore(_psoSha256Batch, _maxThreadsSha256Batch, inputBlocks, outputHashes, blockCount, &batchParams, (nuint)sizeof(Sha256BatchParams));
    }

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void HashBatchCore(
        IntPtr pso,
        uint threadsPerGroup,
        ReadOnlySpan<byte> inputBlocks,
        Span<byte> outputHashes,
        int blockCount,
        void* paramsPtr,
        nuint paramsSize)
    {
        nuint inBytes = (nuint)inputBlocks.Length;
        nuint outBytes = (nuint)blockCount * 32u;
        ulong groups = ((ulong)(uint)blockCount + threadsPerGroup - 1) / threadsPerGroup;
        if (groups > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(inputBlocks), "Metal dispatch grid dimension exceeds UInt32.MaxValue.");
        }

        lock (_execLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureBatchCapacityLocked(inBytes, outBytes);

            fixed (byte* pIn = inputBlocks)
            {
                Buffer.MemoryCopy(pIn, _batchInPtr, (long)_batchInCap, (long)inBytes);
            }

            using var pool = MetalNative.PushAutoreleasePool();
            IntPtr cmdBuf = MetalNative.MsgSend_IntPtr(_queue, MetalNative.SelCommandBuffer);
            if (cmdBuf == IntPtr.Zero)
                throw new InvalidOperationException("Failed to create MTLCommandBuffer.");

            IntPtr encoder = MetalNative.MsgSend_IntPtr(cmdBuf, MetalNative.SelComputeCommandEncoder);
            if (encoder == IntPtr.Zero)
                throw new InvalidOperationException("Failed to create MTLComputeCommandEncoder.");

            MetalNative.MsgSend_Void_IntPtr(encoder, MetalNative.SelSetComputePipelineState, pso);
            MetalNative.MsgSend_Void_IntPtr_NUInt_NUInt(encoder, MetalNative.SelSetBufferOffsetAtIndex, _batchInBuf, 0, 0);
            MetalNative.MsgSend_Void_IntPtr_NUInt_NUInt(encoder, MetalNative.SelSetBufferOffsetAtIndex, _batchOutBuf, 0, 1);
            MetalNative.MsgSend_Void_Ptr_NUInt_NUInt(encoder, MetalNative.SelSetBytesLengthAtIndex, paramsPtr, paramsSize, 2);

            var grid = new MetalNative.MTLSize((nuint)groups, 1, 1);
            var tg = new MetalNative.MTLSize(threadsPerGroup, 1, 1);
            MetalNative.MsgSend_Void_MTLSize_MTLSize(encoder, MetalNative.SelDispatchThreadgroupsThreadsPerThreadgroup, grid, tg);
            MetalNative.MsgSend_Void(encoder, MetalNative.SelEndEncoding);

            MetalNative.MsgSend_Void(cmdBuf, MetalNative.SelCommit);
            MetalNative.MsgSend_Void(cmdBuf, MetalNative.SelWaitUntilCompleted);

            nint status = MetalNative.MsgSend_NInt(cmdBuf, MetalNative.SelStatus);
            if (status == MetalNative.MTLCommandBufferStatusError)
            {
                IntPtr err = MetalNative.MsgSend_IntPtr(cmdBuf, MetalNative.SelError);
                throw new InvalidOperationException($"Metal batch hash dispatch failed: {MetalNative.DescribeError(err)}");
            }

            fixed (byte* pOut = outputHashes)
            {
                Buffer.MemoryCopy(_batchOutPtr, pOut, outputHashes.Length, (long)outBytes);
            }
        }
    }

    /// <summary>
    /// Searches for 32-bit nonces producing a BLAKE3 hash matching <paramref name="targetZerosMask"/> on Apple Silicon Metal.
    /// </summary>
    public uint[] SearchNonceBlake3(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint flags = 0x0B,
        uint maxResults = 16)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("Apple Metal compute engine is only supported on macOS.");
        return SearchNonceCore(_psoBlake3NonceSearch, _maxThreadsBlake3Search, headerTemplate, baseNonce, targetZerosMask, searchCount, flags, maxResults);
    }

    /// <summary>
    /// Searches for 32-bit nonces producing a SHA-256 hash matching <paramref name="targetZerosMask"/> on Apple Silicon Metal.
    /// </summary>
    public uint[] SearchNonceSha256(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint maxResults = 16)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("Apple Metal compute engine is only supported on macOS.");
        return SearchNonceCore(_psoSha256NonceSearch, _maxThreadsSha256Search, headerTemplate, baseNonce, targetZerosMask, searchCount, 0u, maxResults);
    }

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private uint[] SearchNonceCore(
        IntPtr pso,
        uint threadsPerGroup,
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint flags,
        uint maxResults)
    {
        if (headerTemplate.Length < 60)
            throw new ArgumentException("Header template must be at least 60 bytes.", nameof(headerTemplate));
        if (searchCount == 0 || maxResults == 0)
            return Array.Empty<uint>();

        Span<byte> blockTemplate = stackalloc byte[64];
        headerTemplate[..60].CopyTo(blockTemplate);

        ulong groups = ((ulong)searchCount + threadsPerGroup - 1) / threadsPerGroup;
        if (groups > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(searchCount), "Metal dispatch grid dimension exceeds UInt32.MaxValue.");
        }

        try
        {
            lock (_execLock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                EnsureSearchCapacityLocked(maxResults);

                fixed (byte* pTmpl = blockTemplate)
                {
                    Buffer.MemoryCopy(pTmpl, _templatePtr, 64, 64);
                }
                *(uint*)_countPtr = 0u;

                var searchParams = new NonceSearchParams
                {
                    BaseNonce = baseNonce,
                    TargetZerosMask = targetZerosMask,
                    MaxEvaluations = searchCount,
                    MaxResults = maxResults,
                    Flags = flags
                };

                using var pool = MetalNative.PushAutoreleasePool();
                IntPtr cmdBuf = MetalNative.MsgSend_IntPtr(_queue, MetalNative.SelCommandBuffer);
                if (cmdBuf == IntPtr.Zero)
                    throw new InvalidOperationException("Failed to create MTLCommandBuffer.");

                IntPtr encoder = MetalNative.MsgSend_IntPtr(cmdBuf, MetalNative.SelComputeCommandEncoder);
                if (encoder == IntPtr.Zero)
                    throw new InvalidOperationException("Failed to create MTLComputeCommandEncoder.");

                MetalNative.MsgSend_Void_IntPtr(encoder, MetalNative.SelSetComputePipelineState, pso);
                MetalNative.MsgSend_Void_IntPtr_NUInt_NUInt(encoder, MetalNative.SelSetBufferOffsetAtIndex, _templateBuf, 0, 0);
                MetalNative.MsgSend_Void_Ptr_NUInt_NUInt(encoder, MetalNative.SelSetBytesLengthAtIndex, &searchParams, (nuint)sizeof(NonceSearchParams), 1);
                MetalNative.MsgSend_Void_IntPtr_NUInt_NUInt(encoder, MetalNative.SelSetBufferOffsetAtIndex, _countBuf, 0, 2);
                MetalNative.MsgSend_Void_IntPtr_NUInt_NUInt(encoder, MetalNative.SelSetBufferOffsetAtIndex, _resultsBuf, 0, 3);

                var grid = new MetalNative.MTLSize((nuint)groups, 1, 1);
                var tg = new MetalNative.MTLSize(threadsPerGroup, 1, 1);
                MetalNative.MsgSend_Void_MTLSize_MTLSize(encoder, MetalNative.SelDispatchThreadgroupsThreadsPerThreadgroup, grid, tg);
                MetalNative.MsgSend_Void(encoder, MetalNative.SelEndEncoding);

                MetalNative.MsgSend_Void(cmdBuf, MetalNative.SelCommit);
                MetalNative.MsgSend_Void(cmdBuf, MetalNative.SelWaitUntilCompleted);

                nint status = MetalNative.MsgSend_NInt(cmdBuf, MetalNative.SelStatus);
                if (status == MetalNative.MTLCommandBufferStatusError)
                {
                    IntPtr err = MetalNative.MsgSend_IntPtr(cmdBuf, MetalNative.SelError);
                    throw new InvalidOperationException($"Metal nonce search dispatch failed: {MetalNative.DescribeError(err)}");
                }

                uint foundCount = *(uint*)_countPtr;
                uint returnCount = Math.Min(foundCount, maxResults);
                if (returnCount == 0)
                {
                    return Array.Empty<uint>();
                }

                uint[] results = new uint[returnCount];
                fixed (uint* pRes = results)
                {
                    ulong copyBytes = (ulong)returnCount * sizeof(uint);
                    Buffer.MemoryCopy(_resultsPtr, pRes, (long)copyBytes, (long)copyBytes);
                }

                return results;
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
        {
            if (_disposed) return;
            _disposed = true;

            if (OperatingSystem.IsMacOS())
            {
                DisposeCore();
            }
        }
    }

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void DisposeCore()
    {
        using var pool = MetalNative.PushAutoreleasePool();

        ReleaseAndZeroBuffer(ref _batchInBuf, ref _batchInPtr, ref _batchInCap);
        ReleaseAndZeroBuffer(ref _batchOutBuf, ref _batchOutPtr, ref _batchOutCap);

        if (_templatePtr != null) NativeMemory.Clear(_templatePtr, 64);
        _templatePtr = null;
        MetalNative.SafeRelease(ref _templateBuf);

        if (_countPtr != null) NativeMemory.Clear(_countPtr, sizeof(uint));
        _countPtr = null;
        MetalNative.SafeRelease(ref _countBuf);

        if (_resultsPtr != null && _resultsCap > 0)
            NativeMemory.Clear(_resultsPtr, (nuint)_resultsCap * sizeof(uint));
        _resultsPtr = null;
        _resultsCap = 0;
        MetalNative.SafeRelease(ref _resultsBuf);

        MetalNative.SafeRelease(ref _psoSha256NonceSearch);
        MetalNative.SafeRelease(ref _psoSha256Batch);
        MetalNative.SafeRelease(ref _psoBlake3NonceSearch);
        MetalNative.SafeRelease(ref _psoBlake3Batch);

        MetalNative.SafeRelease(ref _fnSha256NonceSearch);
        MetalNative.SafeRelease(ref _fnSha256Batch);
        MetalNative.SafeRelease(ref _fnBlake3NonceSearch);
        MetalNative.SafeRelease(ref _fnBlake3Batch);

        MetalNative.SafeRelease(ref _library);
        MetalNative.SafeRelease(ref _queue);
        MetalNative.SafeRelease(ref _device);
    }
}
