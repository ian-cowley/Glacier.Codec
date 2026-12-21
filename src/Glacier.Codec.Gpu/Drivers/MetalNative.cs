using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Glacier.Codec.Gpu.Drivers;

/// <summary>
/// Zero-dependency, Native AOT-safe Objective-C runtime and Apple Metal 4 bindings
/// (<c>/usr/lib/libobjc.A.dylib</c> and <c>/System/Library/Frameworks/Metal.framework/Metal</c>).
/// Strictly isolated to macOS via <see cref="SupportedOSPlatformAttribute"/> and non-variadic typed <c>objc_msgSend</c> trampolines.
/// </summary>
[SupportedOSPlatform("macos")]
internal static unsafe partial class MetalNative
{
    public const string ObjCLib = "/usr/lib/libobjc.A.dylib";
    public const string MetalFramework = "/System/Library/Frameworks/Metal.framework/Metal";

    // MTLResourceOptions
    public const nuint MTLResourceStorageModeShared = 0;

    // MTLGPUFamily (NSInteger)
    public const nint MTLGPUFamilyApple10 = 1010;
    public const nint MTLGPUFamilyApple11 = 1011;
    public const nint MTLGPUFamilyMetal3 = 5001;
    public const nint MTLGPUFamilyMetal4 = 5002;

    // MTLCommandBufferStatus (NSUInteger)
    public const nint MTLCommandBufferStatusCompleted = 4;
    public const nint MTLCommandBufferStatusError = 5;

    [StructLayout(LayoutKind.Sequential)]
    public readonly struct MTLSize
    {
        public readonly nuint Width;
        public readonly nuint Height;
        public readonly nuint Depth;

        public MTLSize(nuint width, nuint height, nuint depth)
        {
            Width = width;
            Height = height;
            Depth = depth;
        }
    }

    /// <summary>
    /// RAII wrapper around <c>objc_autoreleasePoolPush</c> / <c>objc_autoreleasePoolPop</c>
    /// so .NET worker threads do not leak autoreleased Metal completion or descriptor objects.
    /// </summary>
    public readonly struct AutoreleasePoolScope : IDisposable
    {
        private readonly IntPtr _pool;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public AutoreleasePoolScope(IntPtr pool) => _pool = pool;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Dispose()
        {
            if (_pool != IntPtr.Zero)
            {
                AutoreleasePoolPop(_pool);
            }
        }
    }

    // Objective-C Runtime Imports
    [LibraryImport(ObjCLib, EntryPoint = "objc_getClass")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr ObjCGetClass(byte* name);

    [LibraryImport(ObjCLib, EntryPoint = "sel_registerName")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr SelRegisterName(byte* name);

    [LibraryImport(ObjCLib, EntryPoint = "objc_retain")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial IntPtr Retain(IntPtr obj);

    [LibraryImport(ObjCLib, EntryPoint = "objc_release")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void Release(IntPtr obj);

    [LibraryImport(ObjCLib, EntryPoint = "objc_autoreleasePoolPush")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr AutoreleasePoolPush();

    [LibraryImport(ObjCLib, EntryPoint = "objc_autoreleasePoolPop")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial void AutoreleasePoolPop(IntPtr pool);

    // Metal Framework Entry Point
    [LibraryImport(MetalFramework, EntryPoint = "MTLCreateSystemDefaultDevice")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial IntPtr CreateSystemDefaultDevice();

    // Non-variadic typed objc_msgSend trampolines (REQUIRED on AAPCS64 ARM64)
    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial IntPtr MsgSend_IntPtr(IntPtr receiver, IntPtr selector);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial byte MsgSend_Byte(IntPtr receiver, IntPtr selector);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial byte MsgSend_Byte_NInt(IntPtr receiver, IntPtr selector, nint arg0);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial ulong MsgSend_ULong(IntPtr receiver, IntPtr selector);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial nuint MsgSend_NUInt(IntPtr receiver, IntPtr selector);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial nint MsgSend_NInt(IntPtr receiver, IntPtr selector);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial byte* MsgSend_Ptr(IntPtr receiver, IntPtr selector);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial IntPtr MsgSend_IntPtr_Ptr(IntPtr receiver, IntPtr selector, byte* arg0);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial IntPtr MsgSend_IntPtr_IntPtr(IntPtr receiver, IntPtr selector, IntPtr arg0);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial IntPtr MsgSend_IntPtr_NUInt_NUInt(IntPtr receiver, IntPtr selector, nuint arg0, nuint arg1);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial IntPtr MsgSend_IntPtr_IntPtr_RefIntPtr(IntPtr receiver, IntPtr selector, IntPtr arg0, ref IntPtr error);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial IntPtr MsgSend_IntPtr_IntPtr_IntPtr_RefIntPtr(IntPtr receiver, IntPtr selector, IntPtr arg0, IntPtr arg1, ref IntPtr error);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void MsgSend_Void(IntPtr receiver, IntPtr selector);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void MsgSend_Void_IntPtr(IntPtr receiver, IntPtr selector, IntPtr arg0);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void MsgSend_Void_IntPtr_NUInt_NUInt(IntPtr receiver, IntPtr selector, IntPtr arg0, nuint arg1, nuint arg2);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void MsgSend_Void_Ptr_NUInt_NUInt(IntPtr receiver, IntPtr selector, void* arg0, nuint arg1, nuint arg2);

    [LibraryImport(ObjCLib, EntryPoint = "objc_msgSend")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void MsgSend_Void_MTLSize_MTLSize(IntPtr receiver, IntPtr selector, MTLSize arg0, MTLSize arg1);

    // Cached Classes & Selectors
    public static readonly IntPtr ClsNSString = GetClass("NSString\0"u8);

    public static readonly IntPtr SelStringWithUTF8String = RegisterSelector("stringWithUTF8String:\0"u8);
    public static readonly IntPtr SelUTF8String = RegisterSelector("UTF8String\0"u8);
    public static readonly IntPtr SelLocalizedDescription = RegisterSelector("localizedDescription\0"u8);
    public static readonly IntPtr SelName = RegisterSelector("name\0"u8);
    public static readonly IntPtr SelHasUnifiedMemory = RegisterSelector("hasUnifiedMemory\0"u8);
    public static readonly IntPtr SelRecommendedMaxWorkingSetSize = RegisterSelector("recommendedMaxWorkingSetSize\0"u8);
    public static readonly IntPtr SelSupportsFamily = RegisterSelector("supportsFamily:\0"u8);
    public static readonly IntPtr SelNewCommandQueue = RegisterSelector("newCommandQueue\0"u8);
    public static readonly IntPtr SelNewLibraryWithSourceOptionsError = RegisterSelector("newLibraryWithSource:options:error:\0"u8);
    public static readonly IntPtr SelNewFunctionWithName = RegisterSelector("newFunctionWithName:\0"u8);
    public static readonly IntPtr SelNewComputePipelineStateWithFunctionError = RegisterSelector("newComputePipelineStateWithFunction:error:\0"u8);
    public static readonly IntPtr SelMaxTotalThreadsPerThreadgroup = RegisterSelector("maxTotalThreadsPerThreadgroup\0"u8);
    public static readonly IntPtr SelThreadExecutionWidth = RegisterSelector("threadExecutionWidth\0"u8);
    public static readonly IntPtr SelNewBufferWithLengthOptions = RegisterSelector("newBufferWithLength:options:\0"u8);
    public static readonly IntPtr SelContents = RegisterSelector("contents\0"u8);
    public static readonly IntPtr SelCommandBuffer = RegisterSelector("commandBuffer\0"u8);
    public static readonly IntPtr SelComputeCommandEncoder = RegisterSelector("computeCommandEncoder\0"u8);
    public static readonly IntPtr SelSetComputePipelineState = RegisterSelector("setComputePipelineState:\0"u8);
    public static readonly IntPtr SelSetBufferOffsetAtIndex = RegisterSelector("setBuffer:offset:atIndex:\0"u8);
    public static readonly IntPtr SelSetBytesLengthAtIndex = RegisterSelector("setBytes:length:atIndex:\0"u8);
    public static readonly IntPtr SelDispatchThreadgroupsThreadsPerThreadgroup = RegisterSelector("dispatchThreadgroups:threadsPerThreadgroup:\0"u8);
    public static readonly IntPtr SelEndEncoding = RegisterSelector("endEncoding\0"u8);
    public static readonly IntPtr SelCommit = RegisterSelector("commit\0"u8);
    public static readonly IntPtr SelWaitUntilCompleted = RegisterSelector("waitUntilCompleted\0"u8);
    public static readonly IntPtr SelStatus = RegisterSelector("status\0"u8);
    public static readonly IntPtr SelError = RegisterSelector("error\0"u8);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static AutoreleasePoolScope PushAutoreleasePool() => new(AutoreleasePoolPush());

    private static IntPtr GetClass(ReadOnlySpan<byte> nullTerminatedUtf8)
    {
        fixed (byte* p = nullTerminatedUtf8)
        {
            return ObjCGetClass(p);
        }
    }

    private static IntPtr RegisterSelector(ReadOnlySpan<byte> nullTerminatedUtf8)
    {
        fixed (byte* p = nullTerminatedUtf8)
        {
            return SelRegisterName(p);
        }
    }

    /// <summary>
    /// Probes whether the Apple Metal framework and a default system GPU device are available.
    /// Uses <c>NativeLibrary.TryLoad</c> rather than <c>File.Exists</c> because macOS hosts
    /// <c>/usr/lib/libobjc.A.dylib</c> in the dyld shared cache.
    /// </summary>
    public static bool TryProbeSystemDevice()
    {
        try
        {
            if (!NativeLibrary.TryLoad(ObjCLib, out _) || !NativeLibrary.TryLoad(MetalFramework, out _))
            {
                return false;
            }

            using var pool = PushAutoreleasePool();
            IntPtr device = CreateSystemDefaultDevice();
            if (device == IntPtr.Zero)
            {
                return false;
            }

            Release(device);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static void SafeRelease(ref IntPtr obj)
    {
        if (obj != IntPtr.Zero)
        {
            IntPtr p = obj;
            obj = IntPtr.Zero;
            Release(p);
        }
    }

    /// <summary>
    /// Creates an autoreleased <c>NSString*</c> from a managed UTF-8 string.
    /// Must be called inside an active <see cref="AutoreleasePoolScope"/>.
    /// </summary>
    public static IntPtr CreateNSString(string value)
    {
        int byteCount = Encoding.UTF8.GetByteCount(value);
        byte[] utf8 = new byte[byteCount + 1];
        Encoding.UTF8.GetBytes(value, utf8.AsSpan(0, byteCount));
        utf8[byteCount] = 0;

        fixed (byte* p = utf8)
        {
            return MsgSend_IntPtr_Ptr(ClsNSString, SelStringWithUTF8String, p);
        }
    }

    public static string ReadNSString(IntPtr nsString)
    {
        if (nsString == IntPtr.Zero) return string.Empty;
        byte* utf8 = MsgSend_Ptr(nsString, SelUTF8String);
        return utf8 == null ? string.Empty : (Marshal.PtrToStringUTF8((IntPtr)utf8) ?? string.Empty);
    }

    public static string DescribeError(IntPtr nsError)
    {
        if (nsError == IntPtr.Zero) return "Unknown Metal error.";
        IntPtr desc = MsgSend_IntPtr(nsError, SelLocalizedDescription);
        string text = ReadNSString(desc);
        return string.IsNullOrWhiteSpace(text) ? "Unknown Metal error." : text;
    }

    public static bool SupportsFamily(IntPtr device, nint family)
        => MsgSend_Byte_NInt(device, SelSupportsFamily, family) != 0;
}
