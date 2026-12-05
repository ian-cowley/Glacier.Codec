using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Glacier.Codec.Gpu.Drivers;

namespace Glacier.Codec.Gpu.Engines;

/// <summary>
/// Metadata describing a Direct3D 12 / DXGI compute adapter.
/// </summary>
public readonly record struct D3D12AdapterInfo(
    uint Index,
    string Description,
    uint VendorId,
    ulong DedicatedVideoMemory,
    ulong SharedSystemMemory,
    bool IsSoftware,
    bool IsAmdRadeon);

/// <summary>
/// Direct3D 12 DirectCompute engine for single-block 64-byte BLAKE3 and SHA-256 nonce search
/// across Windows DXGI adapters (AMD Radeon, Intel, and NVIDIA).
/// Uses Native AOT-safe direct COM vtable interop without reflection dependencies.
/// </summary>
public sealed unsafe class GpuD3D12Engine : IDisposable
{
    private const uint DefaultResultsCapacity = 64;
    private const uint MaxChunkEvaluations = 16_384u * 256u; // 4,194,304 nonces per 1D Dispatch (~<5ms per WDDM submission)
    private const int DxgiErrorDeviceRemoved = unchecked((int)0x887A0005);
    private const int DxgiErrorDeviceHung = unchecked((int)0x887A0006);
    private const int DxgiErrorDeviceReset = unchecked((int)0x887A0007);

    private readonly Lock _execLock = new();
    private IntPtr _factory;
    private IntPtr _adapter;
    private IntPtr _device;
    private IntPtr _queue;
    private IntPtr _cmdAlloc;
    private IntPtr _cmdList;
    private IntPtr _fence;
    private ulong _fenceValue;
    private AutoResetEvent? _fenceEvent;

    private IntPtr _rootSig;
    private IntPtr _psoBlake3;
    private IntPtr _psoSha256;

    // Persistent pooled D3D12 buffers
    private IntPtr _tmplUploadBuffer;
    private IntPtr _zeroUploadBuffer;
    private IntPtr _foundCountGpu;
    private IntPtr _readbackCount;
    private IntPtr _foundNoncesGpu;
    private IntPtr _readbackResults;
    private uint _resultsCapacity;

    private readonly string _adapterName = string.Empty;
    private readonly bool _isAmdRadeon;
    private bool _disposed;

    public string AdapterName => _adapterName;
    public bool IsAmdRadeon => _isAmdRadeon;

    /// <summary>
    /// Gets whether Direct3D 12 DirectCompute is supported and at least one hardware adapter is available.
    /// </summary>
    public static bool IsAvailable
    {
        get
        {
            if (!OperatingSystem.IsWindows() || !D3D12Native.LibrariesLoaded)
            {
                return false;
            }

            try
            {
                foreach (var adapter in EnumerateAdapters())
                {
                    if (!adapter.IsSoftware)
                    {
                        return true;
                    }
                }
                return false;
            }
            catch
            {
                return false;
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MiningParams
    {
        public uint BaseNonce;
        public uint TargetMask;
        public uint MaxEvaluations;
        public uint MaxResults;
        public uint Extra;
        public uint Pad0;
        public uint Pad1;
        public uint Pad2;
    }

    /// <summary>
    /// Enumerates all DXGI adapters visible to Direct3D 12 on Windows.
    /// </summary>
    public static D3D12AdapterInfo[] EnumerateAdapters()
    {
        if (!OperatingSystem.IsWindows() || !D3D12Native.LibrariesLoaded)
        {
            return Array.Empty<D3D12AdapterInfo>();
        }

        IntPtr factory = IntPtr.Zero;
        var list = new List<D3D12AdapterInfo>();
        try
        {
            D3D12Native.ThrowIfFailed(D3D12Native.CreateDXGIFactory4(out factory), "CreateDXGIFactory1");

            for (uint i = 0; ; i++)
            {
                int hr = D3D12Native.FactoryEnumAdapters1(factory, i, out IntPtr adapter);
                if (hr < 0) break;

                try
                {
                    D3D12Native.ThrowIfFailed(D3D12Native.AdapterGetDesc1(adapter, out var desc), "IDXGIAdapter1::GetDesc1");
                    string name = ExtractDescription(&desc);
                    bool isSoftware = (desc.Flags & D3D12Native.DXGI_ADAPTER_FLAG_SOFTWARE) != 0 ||
                                      name.Contains("Basic Render", StringComparison.OrdinalIgnoreCase);
                    bool isAmd = name.Contains("Radeon", StringComparison.OrdinalIgnoreCase) || desc.VendorId == 0x1002;
                    list.Add(new D3D12AdapterInfo(
                        i,
                        name,
                        desc.VendorId,
                        desc.DedicatedVideoMemory,
                        desc.SharedSystemMemory,
                        isSoftware,
                        isAmd));
                }
                finally
                {
                    D3D12Native.ComRelease(ref adapter);
                }
            }

            return list.ToArray();
        }
        finally
        {
            D3D12Native.ComRelease(ref factory);
        }
    }

    private static string ExtractDescription(D3D12Native.DXGI_ADAPTER_DESC1* desc)
    {
        int len = 0;
        while (len < 128 && desc->Description[len] != '\0')
        {
            len++;
        }
        return new string(desc->Description, 0, len);
    }

    public GpuD3D12Engine(string? preferredGpuName = null)
    {
        D3D12Native.EnsureLibrariesLoaded();

        byte[] blake3Bytecode = CompileShader("blake3_compute.hlsl");
        byte[] sha256Bytecode = CompileShader("sha256_compute.hlsl");

        const int maxAttempts = 3;
        for (int attempt = 0; attempt < maxAttempts; attempt++)
        {
            try
            {
                InitializeDeviceAndResources(preferredGpuName, blake3Bytecode, sha256Bytecode, out _adapterName, out _isAmdRadeon);
                return;
            }
            catch (InvalidOperationException ex) when (attempt + 1 < maxAttempts && IsTransientDeviceReset(ex.HResult))
            {
                ReleaseComResources(zeroBuffers: false);
                Thread.Sleep(250);
            }
            catch
            {
                Dispose();
                throw;
            }
        }
    }

    private static bool IsTransientDeviceReset(int hr)
        => hr is DxgiErrorDeviceRemoved or DxgiErrorDeviceHung or DxgiErrorDeviceReset;

    private void InitializeDeviceAndResources(
        string? preferredGpuName,
        byte[] blake3Bytecode,
        byte[] sha256Bytecode,
        out string adapterName,
        out bool isAmdRadeon)
    {
        D3D12Native.ThrowIfFailed(D3D12Native.CreateDXGIFactory4(out _factory), "CreateDXGIFactory1");

        IntPtr chosen = IntPtr.Zero;
        string chosenName = string.Empty;
        bool hasPreferred = !string.IsNullOrWhiteSpace(preferredGpuName);

        for (uint i = 0; D3D12Native.FactoryEnumAdapters1(_factory, i, out IntPtr a) >= 0; i++)
        {
            if (D3D12Native.AdapterGetDesc1(a, out var desc) < 0)
            {
                D3D12Native.ComRelease(ref a);
                continue;
            }

            string name = ExtractDescription(&desc);
            bool isSoftware = (desc.Flags & D3D12Native.DXGI_ADAPTER_FLAG_SOFTWARE) != 0 ||
                              name.Contains("Basic Render", StringComparison.OrdinalIgnoreCase);
            if (isSoftware)
            {
                D3D12Native.ComRelease(ref a);
                continue;
            }

            if (hasPreferred)
            {
                if (name.Contains(preferredGpuName!, StringComparison.OrdinalIgnoreCase))
                {
                    D3D12Native.ComRelease(ref chosen);
                    chosen = a;
                    chosenName = name;
                    break;
                }
                D3D12Native.ComRelease(ref a);
                continue;
            }

            // Strongly prefer AMD Radeon GPU when no explicit adapter name was requested
            if (name.Contains("Radeon", StringComparison.OrdinalIgnoreCase))
            {
                D3D12Native.ComRelease(ref chosen);
                chosen = a;
                chosenName = name;
                break;
            }

            if (chosen == IntPtr.Zero)
            {
                chosen = a;
                chosenName = name;
            }
            else
            {
                D3D12Native.ComRelease(ref a);
            }
        }

        if (chosen == IntPtr.Zero)
        {
            throw new InvalidOperationException(hasPreferred
                ? $"No suitable Direct3D 12 GPU adapter matching '{preferredGpuName}' found."
                : "No suitable Direct3D 12 GPU adapter found.");
        }

        _adapter = chosen;
        adapterName = chosenName;
        isAmdRadeon = chosenName.Contains("Radeon", StringComparison.OrdinalIgnoreCase);

        D3D12Native.ThrowIfFailed(D3D12Native.CreateDevice(_adapter, out _device), $"D3D12CreateDevice({adapterName})");

        var queueDesc = new D3D12Native.D3D12_COMMAND_QUEUE_DESC
        {
            Type = D3D12Native.D3D12_COMMAND_LIST_TYPE_COMPUTE,
            Priority = 0,
            Flags = 0,
            NodeMask = 0
        };
        D3D12Native.ThrowIfFailed(D3D12Native.DeviceCreateCommandQueue(_device, &queueDesc, out _queue), "CreateCommandQueue");
        D3D12Native.ThrowIfFailed(D3D12Native.DeviceCreateCommandAllocator(_device, D3D12Native.D3D12_COMMAND_LIST_TYPE_COMPUTE, out _cmdAlloc), "CreateCommandAllocator");
        D3D12Native.ThrowIfFailed(D3D12Native.DeviceCreateCommandList(_device, 0, D3D12Native.D3D12_COMMAND_LIST_TYPE_COMPUTE, _cmdAlloc, IntPtr.Zero, out _cmdList), "CreateCommandList");
        D3D12Native.ThrowIfFailed(D3D12Native.CmdListClose(_cmdList), "CommandList::Close");

        D3D12Native.ThrowIfFailed(D3D12Native.DeviceCreateFence(_device, 0, 0, out _fence), "CreateFence");
        _fenceValue = 0;
        _fenceEvent = new AutoResetEvent(false);

        // Root Signature:
        // Root Parameter 0: 32-bit constants (b0) -> 8 uints
        // Root Parameter 1: Shader Resource View (t0 SRV)
        // Root Parameter 2: Unordered Access View (u0 UAV)
        // Root Parameter 3: Unordered Access View (u1 UAV)
        D3D12Native.D3D12_ROOT_PARAMETER1* rootParams = stackalloc D3D12Native.D3D12_ROOT_PARAMETER1[4];
        rootParams[0] = new D3D12Native.D3D12_ROOT_PARAMETER1
        {
            ParameterType = D3D12Native.D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS,
            Constants = new D3D12Native.D3D12_ROOT_CONSTANTS { ShaderRegister = 0, RegisterSpace = 0, Num32BitValues = 8 },
            ShaderVisibility = D3D12Native.D3D12_SHADER_VISIBILITY_ALL
        };
        rootParams[1] = new D3D12Native.D3D12_ROOT_PARAMETER1
        {
            ParameterType = D3D12Native.D3D12_ROOT_PARAMETER_TYPE_SRV,
            Descriptor = new D3D12Native.D3D12_ROOT_DESCRIPTOR1 { ShaderRegister = 0, RegisterSpace = 0, Flags = 0 },
            ShaderVisibility = D3D12Native.D3D12_SHADER_VISIBILITY_ALL
        };
        rootParams[2] = new D3D12Native.D3D12_ROOT_PARAMETER1
        {
            ParameterType = D3D12Native.D3D12_ROOT_PARAMETER_TYPE_UAV,
            Descriptor = new D3D12Native.D3D12_ROOT_DESCRIPTOR1 { ShaderRegister = 0, RegisterSpace = 0, Flags = 0 },
            ShaderVisibility = D3D12Native.D3D12_SHADER_VISIBILITY_ALL
        };
        rootParams[3] = new D3D12Native.D3D12_ROOT_PARAMETER1
        {
            ParameterType = D3D12Native.D3D12_ROOT_PARAMETER_TYPE_UAV,
            Descriptor = new D3D12Native.D3D12_ROOT_DESCRIPTOR1 { ShaderRegister = 1, RegisterSpace = 0, Flags = 0 },
            ShaderVisibility = D3D12Native.D3D12_SHADER_VISIBILITY_ALL
        };

        var rootSigDesc = new D3D12Native.D3D12_VERSIONED_ROOT_SIGNATURE_DESC
        {
            Version = D3D12Native.D3D_ROOT_SIGNATURE_VERSION_1_1,
            Desc_1_1 = new D3D12Native.D3D12_ROOT_SIGNATURE_DESC1
            {
                NumParameters = 4,
                pParameters = rootParams,
                NumStaticSamplers = 0,
                pStaticSamplers = IntPtr.Zero,
                Flags = 0
            }
        };

        IntPtr rsBlob = IntPtr.Zero;
        IntPtr rsErrBlob = IntPtr.Zero;
        try
        {
            int serHr = D3D12Native.SerializeVersionedRootSignature(&rootSigDesc, out rsBlob, out rsErrBlob);
            if (serHr < 0)
            {
                string err = ReadBlobString(rsErrBlob);
                throw new InvalidOperationException($"D3D12SerializeVersionedRootSignature failed (0x{(uint)serHr:X8}): {err}") { HResult = serHr };
            }
            D3D12Native.ThrowIfFailed(
                D3D12Native.DeviceCreateRootSignature(
                    _device,
                    0,
                    D3D12Native.BlobGetBufferPointer(rsBlob),
                    D3D12Native.BlobGetBufferSize(rsBlob),
                    out _rootSig),
                "CreateRootSignature");
        }
        finally
        {
            D3D12Native.ComRelease(ref rsBlob);
            D3D12Native.ComRelease(ref rsErrBlob);
        }

        fixed (byte* pBlake3 = blake3Bytecode)
        {
            var psoDescBlake3 = new D3D12Native.D3D12_COMPUTE_PIPELINE_STATE_DESC
            {
                pRootSignature = _rootSig,
                CS = new D3D12Native.D3D12_SHADER_BYTECODE { pShaderBytecode = (IntPtr)pBlake3, BytecodeLength = (nuint)blake3Bytecode.Length },
                NodeMask = 0,
                CachedPSO = default,
                Flags = 0
            };
            D3D12Native.ThrowIfFailed(D3D12Native.DeviceCreateComputePipelineState(_device, &psoDescBlake3, out _psoBlake3), "CreateComputePipelineState(BLAKE3)");
        }

        fixed (byte* pSha256 = sha256Bytecode)
        {
            var psoDescSha256 = new D3D12Native.D3D12_COMPUTE_PIPELINE_STATE_DESC
            {
                pRootSignature = _rootSig,
                CS = new D3D12Native.D3D12_SHADER_BYTECODE { pShaderBytecode = (IntPtr)pSha256, BytecodeLength = (nuint)sha256Bytecode.Length },
                NodeMask = 0,
                CachedPSO = default,
                Flags = 0
            };
            D3D12Native.ThrowIfFailed(D3D12Native.DeviceCreateComputePipelineState(_device, &psoDescSha256, out _psoSha256), "CreateComputePipelineState(SHA-256)");
        }

        // Allocate persistent pooled resources
        _tmplUploadBuffer = CreateBuffer(_device, D3D12Native.D3D12_HEAP_TYPE_UPLOAD, 64, D3D12Native.D3D12_RESOURCE_FLAG_NONE, D3D12Native.D3D12_RESOURCE_STATE_GENERIC_READ);
        _zeroUploadBuffer = CreateBuffer(_device, D3D12Native.D3D12_HEAP_TYPE_UPLOAD, sizeof(uint), D3D12Native.D3D12_RESOURCE_FLAG_NONE, D3D12Native.D3D12_RESOURCE_STATE_GENERIC_READ);

        void* pZero = null;
        D3D12Native.ThrowIfFailed(D3D12Native.ResourceMap(_zeroUploadBuffer, 0, &pZero), "Map(zeroUploadBuffer)");
        try
        {
            *(uint*)pZero = 0u;
        }
        finally
        {
            D3D12Native.ResourceUnmap(_zeroUploadBuffer, 0);
        }

        _foundCountGpu = CreateBuffer(_device, D3D12Native.D3D12_HEAP_TYPE_DEFAULT, sizeof(uint), D3D12Native.D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12Native.D3D12_RESOURCE_STATE_COPY_DEST);
        _readbackCount = CreateBuffer(_device, D3D12Native.D3D12_HEAP_TYPE_READBACK, sizeof(uint), D3D12Native.D3D12_RESOURCE_FLAG_NONE, D3D12Native.D3D12_RESOURCE_STATE_COPY_DEST);

        _resultsCapacity = DefaultResultsCapacity;
        ulong initialResultsBytes = (ulong)_resultsCapacity * sizeof(uint);
        _foundNoncesGpu = CreateBuffer(_device, D3D12Native.D3D12_HEAP_TYPE_DEFAULT, initialResultsBytes, D3D12Native.D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12Native.D3D12_RESOURCE_STATE_UNORDERED_ACCESS);
        _readbackResults = CreateBuffer(_device, D3D12Native.D3D12_HEAP_TYPE_READBACK, initialResultsBytes, D3D12Native.D3D12_RESOURCE_FLAG_NONE, D3D12Native.D3D12_RESOURCE_STATE_COPY_DEST);
    }

    private static IntPtr CreateBuffer(IntPtr device, uint heapType, ulong sizeBytes, uint resourceFlags, uint initialState)
    {
        var heapProps = new D3D12Native.D3D12_HEAP_PROPERTIES { Type = heapType };
        var resDesc = D3D12Native.D3D12_RESOURCE_DESC.Buffer(sizeBytes, resourceFlags);
        D3D12Native.ThrowIfFailed(
            D3D12Native.DeviceCreateCommittedResource(device, &heapProps, 0, &resDesc, initialState, out IntPtr resource),
            "CreateCommittedResource");
        return resource;
    }

    private static string ReadBlobString(IntPtr blob)
    {
        if (blob == IntPtr.Zero) return string.Empty;
        IntPtr ptr = D3D12Native.BlobGetBufferPointer(blob);
        nuint size = D3D12Native.BlobGetBufferSize(blob);
        if (ptr == IntPtr.Zero || size == 0) return string.Empty;
        return Encoding.UTF8.GetString((byte*)ptr, (int)Math.Min(size, 4096));
    }

    private static byte[] CompileShader(string fileName)
    {
        string hlsl = LoadShaderSource(fileName);
        byte[] srcBytes = Encoding.UTF8.GetBytes(hlsl);
        byte[] nameBytes = Encoding.ASCII.GetBytes(fileName + "\0");
        byte[] entryBytes = Encoding.ASCII.GetBytes("CSMain\0");
        byte[] targetBytes = Encoding.ASCII.GetBytes("cs_5_0\0");

        IntPtr codeBlob = IntPtr.Zero;
        IntPtr errBlob = IntPtr.Zero;
        try
        {
            fixed (byte* pSrc = srcBytes)
            fixed (byte* pName = nameBytes)
            fixed (byte* pEntry = entryBytes)
            fixed (byte* pTarget = targetBytes)
            {
                int hr = D3D12Native.CompileShader(
                    pSrc,
                    (nuint)srcBytes.Length,
                    pName,
                    pEntry,
                    pTarget,
                    D3D12Native.D3DCOMPILE_OPTIMIZATION_LEVEL3,
                    out codeBlob,
                    out errBlob);
                if (hr < 0)
                {
                    string err = ReadBlobString(errBlob);
                    throw new InvalidOperationException($"HLSL Compilation failed for {fileName} (0x{(uint)hr:X8}): {err}");
                }
            }

            IntPtr ptr = D3D12Native.BlobGetBufferPointer(codeBlob);
            nuint size = D3D12Native.BlobGetBufferSize(codeBlob);
            if (ptr == IntPtr.Zero || size == 0)
            {
                throw new InvalidOperationException($"HLSL Compilation failed for {fileName}: empty bytecode returned.");
            }

            byte[] bytecode = new byte[(int)size];
            Marshal.Copy(ptr, bytecode, 0, bytecode.Length);
            return bytecode;
        }
        finally
        {
            D3D12Native.ComRelease(ref codeBlob);
            D3D12Native.ComRelease(ref errBlob);
        }
    }

    private static string LoadShaderSource(string fileName)
    {
        var assembly = typeof(GpuD3D12Engine).Assembly;
        foreach (var name in assembly.GetManifestResourceNames())
        {
            if (name.EndsWith(fileName, StringComparison.OrdinalIgnoreCase))
            {
                using var stream = assembly.GetManifestResourceStream(name)!;
                using var reader = new StreamReader(stream, Encoding.UTF8);
                return reader.ReadToEnd();
            }
        }

        string localPath = Path.Combine(AppContext.BaseDirectory, "Shaders", fileName);
        if (File.Exists(localPath)) return File.ReadAllText(localPath);

        throw new FileNotFoundException($"HLSL Shader '{fileName}' not found.");
    }

    public uint[] SearchNonceBlake3(
        ReadOnlySpan<byte> template,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint flags = 0x0B,
        uint maxResults = 16)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return ExecuteCompute(
            _psoBlake3,
            template,
            baseNonce,
            targetZerosMask,
            searchCount,
            flags,
            maxResults);
    }

    public uint[] SearchNonceSha256(
        ReadOnlySpan<byte> template,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint maxResults = 16)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return ExecuteCompute(
            _psoSha256,
            template,
            baseNonce,
            targetZerosMask,
            searchCount,
            0,
            maxResults);
    }

    private void EnsureResultsCapacity(uint requiredResults)
    {
        if (requiredResults <= _resultsCapacity) return;

        uint newCapacity = Math.Max(requiredResults, _resultsCapacity * 2);
        ulong newBytes = (ulong)newCapacity * sizeof(uint);

        IntPtr newFoundNonces = CreateBuffer(
            _device,
            D3D12Native.D3D12_HEAP_TYPE_DEFAULT,
            newBytes,
            D3D12Native.D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS,
            D3D12Native.D3D12_RESOURCE_STATE_UNORDERED_ACCESS);

        try
        {
            IntPtr newReadback = CreateBuffer(
                _device,
                D3D12Native.D3D12_HEAP_TYPE_READBACK,
                newBytes,
                D3D12Native.D3D12_RESOURCE_FLAG_NONE,
                D3D12Native.D3D12_RESOURCE_STATE_COPY_DEST);

            D3D12Native.ComRelease(ref _foundNoncesGpu);
            D3D12Native.ComRelease(ref _readbackResults);
            _foundNoncesGpu = newFoundNonces;
            _readbackResults = newReadback;
            _resultsCapacity = newCapacity;
        }
        catch
        {
            D3D12Native.ComRelease(ref newFoundNonces);
            throw;
        }
    }

    private uint[] ExecuteCompute(
        IntPtr pso,
        ReadOnlySpan<byte> template,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint extra,
        uint maxResults)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (template.Length < 60)
            throw new ArgumentException("Header template must be at least 60 bytes.", nameof(template));
        if (searchCount == 0 || maxResults == 0)
            return Array.Empty<uint>();

        Span<byte> blockTemplate = stackalloc byte[64];
        template[..60].CopyTo(blockTemplate);

        try
        {
            lock (_execLock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                EnsureResultsCapacity(maxResults);

                // Upload template once for all chunks
                void* pData = null;
                D3D12Native.ThrowIfFailed(D3D12Native.ResourceMap(_tmplUploadBuffer, 0, &pData), "Map(tmplUploadBuffer)");
                try
                {
                    fixed (byte* pTmpl = blockTemplate)
                    {
                        Buffer.MemoryCopy(pTmpl, pData, 64, 64);
                    }
                }
                finally
                {
                    D3D12Native.ResourceUnmap(_tmplUploadBuffer, 0);
                }

                // Single-chunk fast path for <= 16,776,960 nonces; multi-chunk loop for > 65,535 threadgroups
                List<uint>? multiChunkResults = searchCount > MaxChunkEvaluations ? new List<uint>((int)Math.Min(maxResults, 256u)) : null;
                ulong remaining = searchCount;
                uint currentBase = baseNonce;
                uint needed = maxResults;

                while (remaining > 0 && needed > 0)
                {
                    uint chunkCount = remaining > MaxChunkEvaluations ? MaxChunkEvaluations : (uint)remaining;
                    uint[] chunkMatches = ExecuteSingleChunkLocked(pso, currentBase, targetZerosMask, chunkCount, extra, needed);

                    if (multiChunkResults is null)
                    {
                        return chunkMatches;
                    }

                    for (int i = 0; i < chunkMatches.Length && multiChunkResults.Count < maxResults; i++)
                    {
                        multiChunkResults.Add(chunkMatches[i]);
                    }

                    remaining -= chunkCount;
                    unchecked { currentBase += chunkCount; }
                    needed = maxResults - (uint)multiChunkResults.Count;
                }

                return multiChunkResults is null || multiChunkResults.Count == 0
                    ? Array.Empty<uint>()
                    : multiChunkResults.ToArray();
            }
        }
        finally
        {
            blockTemplate.Clear();
        }
    }

    private uint[] ExecuteSingleChunkLocked(
        IntPtr pso,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint extra,
        uint maxResults)
    {
        D3D12Native.ThrowIfFailed(D3D12Native.AllocatorReset(_cmdAlloc), "CommandAllocator::Reset");
        D3D12Native.ThrowIfFailed(D3D12Native.CmdListReset(_cmdList, _cmdAlloc, pso), "CommandList::Reset");

        D3D12Native.CmdListCopyBufferRegion(_cmdList, _foundCountGpu, 0, _zeroUploadBuffer, 0, sizeof(uint));

        var barrier = new D3D12Native.D3D12_RESOURCE_BARRIER
        {
            Type = 0,
            Flags = 0,
            Transition = new D3D12Native.D3D12_RESOURCE_TRANSITION_BARRIER
            {
                pResource = _foundCountGpu,
                Subresource = D3D12Native.D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                StateBefore = D3D12Native.D3D12_RESOURCE_STATE_COPY_DEST,
                StateAfter = D3D12Native.D3D12_RESOURCE_STATE_UNORDERED_ACCESS
            }
        };
        D3D12Native.CmdListResourceBarrier(_cmdList, 1, &barrier);

        D3D12Native.CmdListSetComputeRootSignature(_cmdList, _rootSig);
        D3D12Native.CmdListSetPipelineState(_cmdList, pso);

        var param = new MiningParams
        {
            BaseNonce = baseNonce,
            TargetMask = targetZerosMask,
            MaxEvaluations = searchCount,
            MaxResults = maxResults,
            Extra = extra
        };

        D3D12Native.CmdListSetComputeRoot32BitConstants(_cmdList, 0, (uint)(sizeof(MiningParams) / sizeof(uint)), (IntPtr)(&param), 0);
        D3D12Native.CmdListSetComputeRootShaderResourceView(_cmdList, 1, D3D12Native.ResourceGetGPUVirtualAddress(_tmplUploadBuffer));
        D3D12Native.CmdListSetComputeRootUnorderedAccessView(_cmdList, 2, D3D12Native.ResourceGetGPUVirtualAddress(_foundCountGpu));
        D3D12Native.CmdListSetComputeRootUnorderedAccessView(_cmdList, 3, D3D12Native.ResourceGetGPUVirtualAddress(_foundNoncesGpu));

        const ulong threadsPerGroup = 256;
        uint groups = (uint)(((ulong)searchCount + threadsPerGroup - 1) / threadsPerGroup);
        D3D12Native.CmdListDispatch(_cmdList, groups, 1, 1);

        D3D12Native.D3D12_RESOURCE_BARRIER* postBarriers = stackalloc D3D12Native.D3D12_RESOURCE_BARRIER[2];
        postBarriers[0] = new D3D12Native.D3D12_RESOURCE_BARRIER
        {
            Type = 0,
            Flags = 0,
            Transition = new D3D12Native.D3D12_RESOURCE_TRANSITION_BARRIER
            {
                pResource = _foundCountGpu,
                Subresource = D3D12Native.D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                StateBefore = D3D12Native.D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
                StateAfter = D3D12Native.D3D12_RESOURCE_STATE_COPY_SOURCE
            }
        };
        postBarriers[1] = new D3D12Native.D3D12_RESOURCE_BARRIER
        {
            Type = 0,
            Flags = 0,
            Transition = new D3D12Native.D3D12_RESOURCE_TRANSITION_BARRIER
            {
                pResource = _foundNoncesGpu,
                Subresource = D3D12Native.D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                StateBefore = D3D12Native.D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
                StateAfter = D3D12Native.D3D12_RESOURCE_STATE_COPY_SOURCE
            }
        };
        D3D12Native.CmdListResourceBarrier(_cmdList, 2, postBarriers);

        ulong copyResultsBytes = (ulong)maxResults * sizeof(uint);
        D3D12Native.CmdListCopyBufferRegion(_cmdList, _readbackCount, 0, _foundCountGpu, 0, sizeof(uint));
        D3D12Native.CmdListCopyBufferRegion(_cmdList, _readbackResults, 0, _foundNoncesGpu, 0, copyResultsBytes);

        // Restore pooled resource states
        postBarriers[0].Transition.StateBefore = D3D12Native.D3D12_RESOURCE_STATE_COPY_SOURCE;
        postBarriers[0].Transition.StateAfter = D3D12Native.D3D12_RESOURCE_STATE_COPY_DEST;
        postBarriers[1].Transition.StateBefore = D3D12Native.D3D12_RESOURCE_STATE_COPY_SOURCE;
        postBarriers[1].Transition.StateAfter = D3D12Native.D3D12_RESOURCE_STATE_UNORDERED_ACCESS;
        D3D12Native.CmdListResourceBarrier(_cmdList, 2, postBarriers);

        D3D12Native.ThrowIfFailed(D3D12Native.CmdListClose(_cmdList), "CommandList::Close");

        IntPtr listPtr = _cmdList;
        D3D12Native.QueueExecuteCommandLists(_queue, 1, &listPtr);
        WaitForGpu();

        void* pData = null;
        uint count = 0;
        D3D12Native.ThrowIfFailed(D3D12Native.ResourceMap(_readbackCount, 0, &pData), "Map(readbackCount)");
        try
        {
            count = *(uint*)pData;
        }
        finally
        {
            D3D12Native.ResourceUnmap(_readbackCount, 0);
        }

        uint returnCount = Math.Min(count, maxResults);
        if (returnCount == 0) return Array.Empty<uint>();

        uint[] results = new uint[returnCount];
        D3D12Native.ThrowIfFailed(D3D12Native.ResourceMap(_readbackResults, 0, &pData), "Map(readbackResults)");
        try
        {
            fixed (uint* pRes = results)
            {
                ulong copyBytes = (ulong)returnCount * sizeof(uint);
                Buffer.MemoryCopy(pData, pRes, copyBytes, copyBytes);
            }
        }
        finally
        {
            D3D12Native.ResourceUnmap(_readbackResults, 0);
        }

        return results;
    }

    private void WaitForGpu()
    {
        _fenceValue++;
        D3D12Native.ThrowIfFailed(D3D12Native.QueueSignal(_queue, _fence, _fenceValue), "CommandQueue::Signal");
        ulong completed = D3D12Native.FenceGetCompletedValue(_fence);
        if (completed == ulong.MaxValue)
        {
            throw new InvalidOperationException("D3D12 device was removed or reset while waiting for GPU fence.") { HResult = DxgiErrorDeviceRemoved };
        }
        if (completed < _fenceValue)
        {
            D3D12Native.ThrowIfFailed(
                D3D12Native.FenceSetEventOnCompletion(_fence, _fenceValue, _fenceEvent!.SafeWaitHandle.DangerousGetHandle()),
                "Fence::SetEventOnCompletion");
            if (!_fenceEvent.WaitOne(TimeSpan.FromSeconds(15)))
            {
                throw new TimeoutException("D3D12 GPU fence wait timed out.");
            }
            if (D3D12Native.FenceGetCompletedValue(_fence) == ulong.MaxValue)
            {
                throw new InvalidOperationException("D3D12 device was removed or reset while executing compute work.") { HResult = DxgiErrorDeviceRemoved };
            }
        }
    }

    private static void ZeroMappedBuffer(IntPtr resource, ulong sizeBytes)
    {
        if (resource == IntPtr.Zero || sizeBytes == 0) return;
        void* pData = null;
        if (D3D12Native.ResourceMap(resource, 0, &pData) >= 0 && pData != null)
        {
            try
            {
                NativeMemory.Clear(pData, (nuint)sizeBytes);
            }
            finally
            {
                D3D12Native.ResourceUnmap(resource, 0);
            }
        }
    }

    private void ReleaseComResources(bool zeroBuffers)
    {
        if (zeroBuffers)
        {
            bool deviceHealthy = _fence == IntPtr.Zero || D3D12Native.FenceGetCompletedValue(_fence) != ulong.MaxValue;
            if (deviceHealthy)
            {
                ZeroMappedBuffer(_tmplUploadBuffer, 64);
                ZeroMappedBuffer(_readbackCount, sizeof(uint));
                ZeroMappedBuffer(_readbackResults, (ulong)_resultsCapacity * sizeof(uint));
            }
        }

        D3D12Native.ComRelease(ref _readbackResults);
        D3D12Native.ComRelease(ref _foundNoncesGpu);
        D3D12Native.ComRelease(ref _readbackCount);
        D3D12Native.ComRelease(ref _foundCountGpu);
        D3D12Native.ComRelease(ref _zeroUploadBuffer);
        D3D12Native.ComRelease(ref _tmplUploadBuffer);
        _fenceEvent?.Dispose();
        _fenceEvent = null;
        D3D12Native.ComRelease(ref _psoBlake3);
        D3D12Native.ComRelease(ref _psoSha256);
        D3D12Native.ComRelease(ref _rootSig);
        D3D12Native.ComRelease(ref _fence);
        D3D12Native.ComRelease(ref _cmdList);
        D3D12Native.ComRelease(ref _cmdAlloc);
        D3D12Native.ComRelease(ref _queue);
        D3D12Native.ComRelease(ref _device);
        D3D12Native.ComRelease(ref _adapter);
        D3D12Native.ComRelease(ref _factory);
        _fenceValue = 0;
        _resultsCapacity = 0;
    }

    public void Dispose()
    {
        lock (_execLock)
        {
            if (!_disposed)
            {
                _disposed = true;
                ReleaseComResources(zeroBuffers: true);
            }
        }
    }
}
