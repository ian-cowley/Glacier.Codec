using System;
using System.Runtime.InteropServices;

namespace Glacier.Codec.Gpu.Drivers;

/// <summary>
/// Native AOT-safe direct COM vtable and P/Invoke bindings for Windows Direct3D 12, DXGI, and D3DCompiler
/// (<c>d3d12.dll</c>, <c>dxgi.dll</c>, <c>d3dcompiler_47.dll</c>), eliminating reflection/SharpGen trim dependencies.
/// </summary>
internal static unsafe class D3D12Native
{
    public const uint D3D_FEATURE_LEVEL_11_0 = 0xB000;
    public const uint D3D12_COMMAND_LIST_TYPE_COMPUTE = 2;
    public const uint D3D_ROOT_SIGNATURE_VERSION_1_1 = 0x2;
    public const uint D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS = 1;
    public const uint D3D12_ROOT_PARAMETER_TYPE_SRV = 3;
    public const uint D3D12_ROOT_PARAMETER_TYPE_UAV = 4;
    public const uint D3D12_SHADER_VISIBILITY_ALL = 0;

    public const uint D3D12_HEAP_TYPE_DEFAULT = 1;
    public const uint D3D12_HEAP_TYPE_UPLOAD = 2;
    public const uint D3D12_HEAP_TYPE_READBACK = 3;

    public const uint D3D12_RESOURCE_DIMENSION_BUFFER = 1;
    public const uint D3D12_TEXTURE_LAYOUT_ROW_MAJOR = 1;
    public const uint D3D12_RESOURCE_FLAG_NONE = 0;
    public const uint D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS = 0x4;

    public const uint D3D12_RESOURCE_STATE_COMMON = 0;
    public const uint D3D12_RESOURCE_STATE_UNORDERED_ACCESS = 0x8;
    public const uint D3D12_RESOURCE_STATE_COPY_DEST = 0x400;
    public const uint D3D12_RESOURCE_STATE_COPY_SOURCE = 0x800;
    public const uint D3D12_RESOURCE_STATE_GENERIC_READ = 0xAC3; // 0x1 | 0x2 | 0x40 | 0x80 | 0x200 | 0x800
    public const uint D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES = 0xFFFFFFFF;

    public const uint DXGI_ADAPTER_FLAG_SOFTWARE = 2;
    public const uint D3DCOMPILE_OPTIMIZATION_LEVEL3 = 1u << 15;

    public static readonly Guid IID_ID3D10Blob = new("8BA5FB08-5195-40E2-AC58-0D989C3A0102");
    public static readonly Guid IID_IDXGIFactory4 = new("1BC6EA02-EF36-464F-BF0C-21CA39E5168A");
    public static readonly Guid IID_IDXGIAdapter1 = new("29038F61-3839-4626-91FD-086879011A05");
    public static readonly Guid IID_ID3D12Device = new("189819F1-1DB6-4B57-BE54-1821339B85F7");
    public static readonly Guid IID_ID3D12CommandQueue = new("0EC870A6-5D7E-4C22-8CFC-5BAAE07616ED");
    public static readonly Guid IID_ID3D12CommandAllocator = new("6102DEE4-AF59-4B09-B999-B44D73F09B24");
    public static readonly Guid IID_ID3D12GraphicsCommandList = new("5B160D0F-AC1B-4185-8BA8-B3AE42A5A455");
    public static readonly Guid IID_ID3D12Fence = new("0A753DCF-C4D8-4B91-ADF6-BE5A60D95A76");
    public static readonly Guid IID_ID3D12RootSignature = new("C54A6B66-72DF-4EE8-8BE5-A946A1429214");
    public static readonly Guid IID_ID3D12PipelineState = new("765A30F3-F624-4C6F-A828-ACE948622445");
    public static readonly Guid IID_ID3D12Resource = new("696442BE-A72E-4059-BC79-5B5C98040FAD");

    [StructLayout(LayoutKind.Sequential)]
    public struct DXGI_ADAPTER_DESC1
    {
        public fixed char Description[128];
        public uint VendorId;
        public uint DeviceId;
        public uint SubSysId;
        public uint Revision;
        public nuint DedicatedVideoMemory;
        public nuint DedicatedSystemMemory;
        public nuint SharedSystemMemory;
        public long AdapterLuid;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_COMMAND_QUEUE_DESC
    {
        public uint Type;
        public int Priority;
        public uint Flags;
        public uint NodeMask;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_ROOT_CONSTANTS
    {
        public uint ShaderRegister;
        public uint RegisterSpace;
        public uint Num32BitValues;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_ROOT_DESCRIPTOR1
    {
        public uint ShaderRegister;
        public uint RegisterSpace;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Explicit, Size = 32)]
    public struct D3D12_ROOT_PARAMETER1
    {
        [FieldOffset(0)] public uint ParameterType;
        [FieldOffset(8)] public D3D12_ROOT_CONSTANTS Constants;
        [FieldOffset(8)] public D3D12_ROOT_DESCRIPTOR1 Descriptor;
        [FieldOffset(24)] public uint ShaderVisibility;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_ROOT_SIGNATURE_DESC1
    {
        public uint NumParameters;
        public D3D12_ROOT_PARAMETER1* pParameters;
        public uint NumStaticSamplers;
        public IntPtr pStaticSamplers;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Explicit, Size = 48)]
    public struct D3D12_VERSIONED_ROOT_SIGNATURE_DESC
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(8)] public D3D12_ROOT_SIGNATURE_DESC1 Desc_1_1;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_SHADER_BYTECODE
    {
        public IntPtr pShaderBytecode;
        public nuint BytecodeLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_COMPUTE_PIPELINE_STATE_DESC
    {
        public IntPtr pRootSignature;
        public D3D12_SHADER_BYTECODE CS;
        public uint NodeMask;
        public D3D12_SHADER_BYTECODE CachedPSO;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_HEAP_PROPERTIES
    {
        public uint Type;
        public uint CPUPageProperty;
        public uint MemoryPoolPreference;
        public uint CreationNodeMask;
        public uint VisibleNodeMask;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_RESOURCE_DESC
    {
        public uint Dimension;
        public ulong Alignment;
        public ulong Width;
        public uint Height;
        public ushort DepthOrArraySize;
        public ushort MipLevels;
        public uint Format;
        public uint SampleCount;
        public uint SampleQuality;
        public uint Layout;
        public uint Flags;

        public static D3D12_RESOURCE_DESC Buffer(ulong width, uint flags = D3D12_RESOURCE_FLAG_NONE) => new()
        {
            Dimension = D3D12_RESOURCE_DIMENSION_BUFFER,
            Alignment = 0,
            Width = width,
            Height = 1,
            DepthOrArraySize = 1,
            MipLevels = 1,
            Format = 0,
            SampleCount = 1,
            SampleQuality = 0,
            Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
            Flags = flags
        };
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct D3D12_RESOURCE_TRANSITION_BARRIER
    {
        public IntPtr pResource;
        public uint Subresource;
        public uint StateBefore;
        public uint StateAfter;
    }

    [StructLayout(LayoutKind.Explicit, Size = 32)]
    public struct D3D12_RESOURCE_BARRIER
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(4)] public uint Flags;
        [FieldOffset(8)] public D3D12_RESOURCE_TRANSITION_BARRIER Transition;
    }

    private static readonly IntPtr s_dxgiHandle;
    private static readonly IntPtr s_d3d12Handle;
    private static readonly IntPtr s_d3dCompilerHandle;

    private static readonly delegate* unmanaged[Stdcall]<Guid*, IntPtr*, int> s_createDXGIFactory1;
    private static readonly delegate* unmanaged[Stdcall]<IntPtr, uint, Guid*, IntPtr*, int> s_d3d12CreateDevice;
    private static readonly delegate* unmanaged[Stdcall]<D3D12_VERSIONED_ROOT_SIGNATURE_DESC*, IntPtr*, IntPtr*, int> s_d3d12SerializeVersionedRootSignature;
    private static readonly delegate* unmanaged[Stdcall]<byte*, nuint, byte*, IntPtr, IntPtr, byte*, byte*, uint, uint, IntPtr*, IntPtr*, int> s_d3dCompile;

    static D3D12Native()
    {
        if (!OperatingSystem.IsWindows()) return;

        if (NativeLibrary.TryLoad("dxgi.dll", typeof(D3D12Native).Assembly, DllImportSearchPath.System32, out s_dxgiHandle))
        {
            if (NativeLibrary.TryGetExport(s_dxgiHandle, "CreateDXGIFactory1", out IntPtr pCreateFactory))
            {
                s_createDXGIFactory1 = (delegate* unmanaged[Stdcall]<Guid*, IntPtr*, int>)pCreateFactory;
            }
        }

        if (NativeLibrary.TryLoad("d3d12.dll", typeof(D3D12Native).Assembly, DllImportSearchPath.System32, out s_d3d12Handle))
        {
            if (NativeLibrary.TryGetExport(s_d3d12Handle, "D3D12CreateDevice", out IntPtr pCreateDev))
            {
                s_d3d12CreateDevice = (delegate* unmanaged[Stdcall]<IntPtr, uint, Guid*, IntPtr*, int>)pCreateDev;
            }
            if (NativeLibrary.TryGetExport(s_d3d12Handle, "D3D12SerializeVersionedRootSignature", out IntPtr pSerialize))
            {
                s_d3d12SerializeVersionedRootSignature = (delegate* unmanaged[Stdcall]<D3D12_VERSIONED_ROOT_SIGNATURE_DESC*, IntPtr*, IntPtr*, int>)pSerialize;
            }
        }

        if (NativeLibrary.TryLoad("d3dcompiler_47.dll", typeof(D3D12Native).Assembly, DllImportSearchPath.System32, out s_d3dCompilerHandle))
        {
            if (NativeLibrary.TryGetExport(s_d3dCompilerHandle, "D3DCompile", out IntPtr pCompile))
            {
                s_d3dCompile = (delegate* unmanaged[Stdcall]<byte*, nuint, byte*, IntPtr, IntPtr, byte*, byte*, uint, uint, IntPtr*, IntPtr*, int>)pCompile;
            }
        }
    }

    public static bool LibrariesLoaded =>
        OperatingSystem.IsWindows() &&
        s_createDXGIFactory1 != null &&
        s_d3d12CreateDevice != null &&
        s_d3d12SerializeVersionedRootSignature != null &&
        s_d3dCompile != null;

    public static void EnsureLibrariesLoaded()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Direct3D 12 Compute is only supported on Windows.");
        if (s_createDXGIFactory1 == null)
            throw new PlatformNotSupportedException("DXGI (dxgi.dll) is not available on this system.");
        if (s_d3d12CreateDevice == null || s_d3d12SerializeVersionedRootSignature == null)
            throw new PlatformNotSupportedException("Direct3D 12 (d3d12.dll) is not available on this system.");
        if (s_d3dCompile == null)
            throw new PlatformNotSupportedException("Direct3D HLSL Compiler (d3dcompiler_47.dll) is not available on this system.");
    }

    public static void ComRelease(ref IntPtr ptr)
    {
        if (ptr != IntPtr.Zero)
        {
            IntPtr p = ptr;
            ptr = IntPtr.Zero;
            ((delegate* unmanaged[Stdcall]<IntPtr, uint>)(*(IntPtr**)p)[2])(p);
        }
    }

    public static void ThrowIfFailed(int hr, string op)
    {
        if (hr < 0)
        {
            throw new InvalidOperationException($"{op} failed with HRESULT 0x{(uint)hr:X8}.") { HResult = hr };
        }
    }

    public static int CreateDXGIFactory4(out IntPtr factory)
    {
        EnsureLibrariesLoaded();
        Guid iid = IID_IDXGIFactory4;
        IntPtr f = IntPtr.Zero;
        int hr = s_createDXGIFactory1(&iid, &f);
        factory = f;
        return hr;
    }

    public static int FactoryEnumAdapters1(IntPtr factory, uint index, out IntPtr adapter)
    {
        IntPtr a = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr*, int>)(*(IntPtr**)factory)[12])(factory, index, &a);
        adapter = a;
        return hr;
    }

    public static int AdapterGetDesc1(IntPtr adapter, out DXGI_ADAPTER_DESC1 desc)
    {
        DXGI_ADAPTER_DESC1 d = default;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, DXGI_ADAPTER_DESC1*, int>)(*(IntPtr**)adapter)[10])(adapter, &d);
        desc = d;
        return hr;
    }

    public static int CreateDevice(IntPtr adapter, out IntPtr device)
    {
        EnsureLibrariesLoaded();
        Guid iid = IID_ID3D12Device;
        IntPtr d = IntPtr.Zero;
        int hr = s_d3d12CreateDevice(adapter, D3D_FEATURE_LEVEL_11_0, &iid, &d);
        device = d;
        return hr;
    }

    public static int SerializeVersionedRootSignature(D3D12_VERSIONED_ROOT_SIGNATURE_DESC* desc, out IntPtr blob, out IntPtr errorBlob)
    {
        EnsureLibrariesLoaded();
        IntPtr b = IntPtr.Zero;
        IntPtr e = IntPtr.Zero;
        int hr = s_d3d12SerializeVersionedRootSignature(desc, &b, &e);
        blob = b;
        errorBlob = e;
        return hr;
    }

    public static int CompileShader(byte* src, nuint srcLen, byte* sourceName, byte* entryPoint, byte* target, uint flags1, out IntPtr codeBlob, out IntPtr errorBlob)
    {
        EnsureLibrariesLoaded();
        IntPtr c = IntPtr.Zero;
        IntPtr e = IntPtr.Zero;
        int hr = s_d3dCompile(src, srcLen, sourceName, IntPtr.Zero, IntPtr.Zero, entryPoint, target, flags1, 0, &c, &e);
        codeBlob = c;
        errorBlob = e;
        return hr;
    }

    public static IntPtr BlobGetBufferPointer(IntPtr blob)
        => ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr>)(*(IntPtr**)blob)[3])(blob);

    public static nuint BlobGetBufferSize(IntPtr blob)
        => ((delegate* unmanaged[Stdcall]<IntPtr, nuint>)(*(IntPtr**)blob)[4])(blob);

    public static int DeviceCreateCommandQueue(IntPtr device, D3D12_COMMAND_QUEUE_DESC* desc, out IntPtr queue)
    {
        Guid iid = IID_ID3D12CommandQueue;
        IntPtr q = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, D3D12_COMMAND_QUEUE_DESC*, Guid*, IntPtr*, int>)(*(IntPtr**)device)[8])(device, desc, &iid, &q);
        queue = q;
        return hr;
    }

    public static int DeviceCreateCommandAllocator(IntPtr device, uint type, out IntPtr allocator)
    {
        Guid iid = IID_ID3D12CommandAllocator;
        IntPtr a = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, Guid*, IntPtr*, int>)(*(IntPtr**)device)[9])(device, type, &iid, &a);
        allocator = a;
        return hr;
    }

    public static int DeviceCreateComputePipelineState(IntPtr device, D3D12_COMPUTE_PIPELINE_STATE_DESC* desc, out IntPtr pso)
    {
        Guid iid = IID_ID3D12PipelineState;
        IntPtr p = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, D3D12_COMPUTE_PIPELINE_STATE_DESC*, Guid*, IntPtr*, int>)(*(IntPtr**)device)[11])(device, desc, &iid, &p);
        pso = p;
        return hr;
    }

    public static int DeviceCreateCommandList(IntPtr device, uint nodeMask, uint type, IntPtr allocator, IntPtr initialPso, out IntPtr cmdList)
    {
        Guid iid = IID_ID3D12GraphicsCommandList;
        IntPtr cl = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, IntPtr, Guid*, IntPtr*, int>)(*(IntPtr**)device)[12])(device, nodeMask, type, allocator, initialPso, &iid, &cl);
        cmdList = cl;
        return hr;
    }

    public static int DeviceCreateRootSignature(IntPtr device, uint nodeMask, IntPtr blobPtr, nuint blobSize, out IntPtr rootSig)
    {
        Guid iid = IID_ID3D12RootSignature;
        IntPtr rs = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, nuint, Guid*, IntPtr*, int>)(*(IntPtr**)device)[16])(device, nodeMask, blobPtr, blobSize, &iid, &rs);
        rootSig = rs;
        return hr;
    }

    public static int DeviceCreateCommittedResource(IntPtr device, D3D12_HEAP_PROPERTIES* heapProps, uint heapFlags, D3D12_RESOURCE_DESC* desc, uint initialState, out IntPtr resource)
    {
        Guid iid = IID_ID3D12Resource;
        IntPtr r = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, D3D12_HEAP_PROPERTIES*, uint, D3D12_RESOURCE_DESC*, uint, IntPtr, Guid*, IntPtr*, int>)(*(IntPtr**)device)[27])(
            device, heapProps, heapFlags, desc, initialState, IntPtr.Zero, &iid, &r);
        resource = r;
        return hr;
    }

    public static int DeviceCreateFence(IntPtr device, ulong initialValue, uint flags, out IntPtr fence)
    {
        Guid iid = IID_ID3D12Fence;
        IntPtr f = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, ulong, uint, Guid*, IntPtr*, int>)(*(IntPtr**)device)[36])(device, initialValue, flags, &iid, &f);
        fence = f;
        return hr;
    }

    public static void QueueExecuteCommandLists(IntPtr queue, uint count, IntPtr* lists)
        => ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr*, void>)(*(IntPtr**)queue)[10])(queue, count, lists);

    public static int QueueSignal(IntPtr queue, IntPtr fence, ulong value)
        => ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, ulong, int>)(*(IntPtr**)queue)[14])(queue, fence, value);

    public static int AllocatorReset(IntPtr allocator)
        => ((delegate* unmanaged[Stdcall]<IntPtr, int>)(*(IntPtr**)allocator)[8])(allocator);

    public static int CmdListClose(IntPtr cmdList)
        => ((delegate* unmanaged[Stdcall]<IntPtr, int>)(*(IntPtr**)cmdList)[9])(cmdList);

    public static int CmdListReset(IntPtr cmdList, IntPtr allocator, IntPtr pso)
        => ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, int>)(*(IntPtr**)cmdList)[10])(cmdList, allocator, pso);

    public static void CmdListDispatch(IntPtr cmdList, uint x, uint y, uint z)
        => ((delegate* unmanaged[Stdcall]<IntPtr, uint, uint, uint, void>)(*(IntPtr**)cmdList)[14])(cmdList, x, y, z);

    public static void CmdListCopyBufferRegion(IntPtr cmdList, IntPtr dst, ulong dstOffset, IntPtr src, ulong srcOffset, ulong numBytes)
        => ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, ulong, IntPtr, ulong, ulong, void>)(*(IntPtr**)cmdList)[15])(cmdList, dst, dstOffset, src, srcOffset, numBytes);

    public static void CmdListSetPipelineState(IntPtr cmdList, IntPtr pso)
        => ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, void>)(*(IntPtr**)cmdList)[25])(cmdList, pso);

    public static void CmdListResourceBarrier(IntPtr cmdList, uint numBarriers, D3D12_RESOURCE_BARRIER* barriers)
        => ((delegate* unmanaged[Stdcall]<IntPtr, uint, D3D12_RESOURCE_BARRIER*, void>)(*(IntPtr**)cmdList)[26])(cmdList, numBarriers, barriers);

    public static void CmdListSetComputeRootSignature(IntPtr cmdList, IntPtr rootSig)
        => ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, void>)(*(IntPtr**)cmdList)[29])(cmdList, rootSig);

    public static void CmdListSetComputeRoot32BitConstants(IntPtr cmdList, uint paramIdx, uint numValues, IntPtr srcData, uint destOffset)
        => ((delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, uint, void>)(*(IntPtr**)cmdList)[35])(cmdList, paramIdx, numValues, srcData, destOffset);

    public static void CmdListSetComputeRootShaderResourceView(IntPtr cmdList, uint paramIdx, ulong gpuAddr)
        => ((delegate* unmanaged[Stdcall]<IntPtr, uint, ulong, void>)(*(IntPtr**)cmdList)[39])(cmdList, paramIdx, gpuAddr);

    public static void CmdListSetComputeRootUnorderedAccessView(IntPtr cmdList, uint paramIdx, ulong gpuAddr)
        => ((delegate* unmanaged[Stdcall]<IntPtr, uint, ulong, void>)(*(IntPtr**)cmdList)[41])(cmdList, paramIdx, gpuAddr);

    public static ulong FenceGetCompletedValue(IntPtr fence)
        => ((delegate* unmanaged[Stdcall]<IntPtr, ulong>)(*(IntPtr**)fence)[8])(fence);

    public static int FenceSetEventOnCompletion(IntPtr fence, ulong value, IntPtr hEvent)
        => ((delegate* unmanaged[Stdcall]<IntPtr, ulong, IntPtr, int>)(*(IntPtr**)fence)[9])(fence, value, hEvent);

    public static int ResourceMap(IntPtr resource, uint subresource, void** ppData)
        => ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, void**, int>)(*(IntPtr**)resource)[8])(resource, subresource, IntPtr.Zero, ppData);

    public static void ResourceUnmap(IntPtr resource, uint subresource)
        => ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, void>)(*(IntPtr**)resource)[9])(resource, subresource, IntPtr.Zero);

    public static ulong ResourceGetGPUVirtualAddress(IntPtr resource)
        => ((delegate* unmanaged[Stdcall]<IntPtr, ulong>)(*(IntPtr**)resource)[11])(resource);
}
