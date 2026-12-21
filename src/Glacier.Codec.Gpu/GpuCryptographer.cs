using System;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using Glacier.Codec.Gpu.Engines;

namespace Glacier.Codec.Gpu;

/// <summary>
/// High-level entry point for hardware-accelerated GPU cryptographic operations.
/// Auto-detects Apple Silicon Metal (macOS), NVIDIA CUDA, and Windows Direct3D 12 GPUs
/// without cross-platform driver probing.
/// </summary>
public static class GpuCryptographer
{
    /// <summary>
    /// Gets whether an Apple Silicon Metal compute GPU is available (macOS only).
    /// </summary>
    public static bool IsMetalAvailable => OperatingSystem.IsMacOS() && IsMetalAvailableCore();

    /// <summary>
    /// Gets whether a compatible NVIDIA CUDA GPU is available (never probes <c>nvcuda</c> on macOS).
    /// </summary>
    public static bool IsCudaAvailable => !OperatingSystem.IsMacOS() && GpuDevice.GetDeviceCount() > 0;

    /// <summary>
    /// Gets whether a compatible Windows Direct3D 12 compute GPU is available (Windows only).
    /// </summary>
    public static bool IsD3D12Available => OperatingSystem.IsWindows() && IsD3D12AvailableCore();

    /// <summary>
    /// Gets whether a compatible GPU (Apple Silicon Metal, NVIDIA CUDA, or Windows Direct3D 12) is available for hardware acceleration.
    /// </summary>
    public static bool IsHardwareAccelerated => IsMetalAvailable || IsCudaAvailable || IsD3D12Available;

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool IsMetalAvailableCore() => GpuMetalEngine.IsAvailable;

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool IsD3D12AvailableCore() => GpuD3D12Engine.IsAvailable;

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Sha256BatchMetal(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes)
    {
        using var engine = new GpuMetalEngine();
        engine.HashBatchSha256(inputBlocks, outputHashes);
    }

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Blake3BatchMetal(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes, uint flags)
    {
        using var engine = new GpuMetalEngine();
        engine.HashBatchBlake3(inputBlocks, outputHashes, flags);
    }

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static uint[] SearchSha256NonceMetal(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint maxResults)
    {
        using var engine = new GpuMetalEngine();
        return engine.SearchNonceSha256(headerTemplate, baseNonce, targetZerosMask, searchCount, maxResults);
    }

    [SupportedOSPlatform("macos")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static uint[] SearchBlake3NonceMetal(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint flags,
        uint maxResults)
    {
        using var engine = new GpuMetalEngine();
        return engine.SearchNonceBlake3(headerTemplate, baseNonce, targetZerosMask, searchCount, flags, maxResults);
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static uint[] SearchSha256NonceD3D12(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint maxResults)
    {
        using var d3dEngine = new GpuD3D12Engine();
        return d3dEngine.SearchNonceSha256(headerTemplate, baseNonce, targetZerosMask, searchCount, maxResults);
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static uint[] SearchBlake3NonceD3D12(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint flags,
        uint maxResults)
    {
        using var d3dEngine = new GpuD3D12Engine();
        return d3dEngine.SearchNonceBlake3(headerTemplate, baseNonce, targetZerosMask, searchCount, flags, maxResults);
    }

    /// <summary>
    /// Hashes an array of 64-byte blocks using SHA-256 on Apple Silicon Metal (macOS) or NVIDIA CUDA.
    /// </summary>
    public static void Sha256Batch(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes, int deviceOrdinal = 0)
    {
        if (OperatingSystem.IsMacOS() && IsMetalAvailableCore())
        {
            Sha256BatchMetal(inputBlocks, outputHashes);
            return;
        }

        if (IsCudaAvailable)
        {
            using var device = GpuDevice.Create(deviceOrdinal);
            using var engine = new GpuSha256Engine(device);
            engine.HashBatch(inputBlocks, outputHashes);
            return;
        }

        throw new PlatformNotSupportedException("No Metal or CUDA GPU compute device is available.");
    }

    /// <summary>
    /// Hashes an array of 64-byte blocks using BLAKE3 on Apple Silicon Metal (macOS) or NVIDIA CUDA.
    /// </summary>
    public static void Blake3Batch(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes, uint flags = 0x0B, int deviceOrdinal = 0)
    {
        if (OperatingSystem.IsMacOS() && IsMetalAvailableCore())
        {
            Blake3BatchMetal(inputBlocks, outputHashes, flags);
            return;
        }

        if (IsCudaAvailable)
        {
            using var device = GpuDevice.Create(deviceOrdinal);
            using var engine = new GpuBlake3Engine(device);
            engine.HashBatch(inputBlocks, outputHashes, flags);
            return;
        }

        throw new PlatformNotSupportedException("No Metal or CUDA GPU compute device is available.");
    }

    /// <summary>
    /// Searches for valid proof-of-work nonces matching difficulty mask using GPU SHA-256 (Metal on macOS, CUDA preferred, Direct3D 12 fallback on Windows).
    /// </summary>
    public static uint[] SearchSha256Nonce(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint maxResults = 16,
        int deviceOrdinal = 0)
    {
        if (OperatingSystem.IsMacOS() && IsMetalAvailableCore())
        {
            return SearchSha256NonceMetal(headerTemplate, baseNonce, targetZerosMask, searchCount, maxResults);
        }

        if (IsCudaAvailable)
        {
            using var device = GpuDevice.Create(deviceOrdinal);
            using var engine = new GpuSha256Engine(device);
            return engine.SearchNonce(headerTemplate, baseNonce, targetZerosMask, searchCount, maxResults);
        }

        if (OperatingSystem.IsWindows() && IsD3D12AvailableCore())
        {
            return SearchSha256NonceD3D12(headerTemplate, baseNonce, targetZerosMask, searchCount, maxResults);
        }

        throw new PlatformNotSupportedException("No Metal, CUDA, or Direct3D 12 GPU compute device is available.");
    }

    /// <summary>
    /// Searches for valid proof-of-work nonces matching difficulty mask using GPU BLAKE3 (Metal on macOS, CUDA preferred, Direct3D 12 fallback on Windows).
    /// </summary>
    public static uint[] SearchBlake3Nonce(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint flags = 0x0B,
        uint maxResults = 16,
        int deviceOrdinal = 0)
    {
        if (OperatingSystem.IsMacOS() && IsMetalAvailableCore())
        {
            return SearchBlake3NonceMetal(headerTemplate, baseNonce, targetZerosMask, searchCount, flags, maxResults);
        }

        if (IsCudaAvailable)
        {
            using var device = GpuDevice.Create(deviceOrdinal);
            using var engine = new GpuBlake3Engine(device);
            return engine.SearchNonce(headerTemplate, baseNonce, targetZerosMask, searchCount, flags, maxResults);
        }

        if (OperatingSystem.IsWindows() && IsD3D12AvailableCore())
        {
            return SearchBlake3NonceD3D12(headerTemplate, baseNonce, targetZerosMask, searchCount, flags, maxResults);
        }

        throw new PlatformNotSupportedException("No Metal, CUDA, or Direct3D 12 GPU compute device is available.");
    }
}
