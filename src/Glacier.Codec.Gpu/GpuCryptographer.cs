using System;
using Glacier.Codec.Gpu.Engines;

namespace Glacier.Codec.Gpu;

/// <summary>
/// High-level entry point for hardware-accelerated GPU cryptographic operations.
/// Auto-detects NVIDIA CUDA and Windows Direct3D 12 GPUs and manages execution contexts.
/// </summary>
public static class GpuCryptographer
{
    /// <summary>
    /// Gets whether a compatible NVIDIA CUDA GPU is available.
    /// </summary>
    public static bool IsCudaAvailable => GpuDevice.GetDeviceCount() > 0;

    /// <summary>
    /// Gets whether a compatible Windows Direct3D 12 compute GPU is available.
    /// </summary>
    public static bool IsD3D12Available => OperatingSystem.IsWindows() && GpuD3D12Engine.IsAvailable;

    /// <summary>
    /// Gets whether a compatible GPU (NVIDIA CUDA or Windows Direct3D 12) is available for hardware acceleration.
    /// </summary>
    public static bool IsHardwareAccelerated => IsCudaAvailable || IsD3D12Available;

    /// <summary>
    /// Hashes an array of 64-byte blocks using SHA-256 on a CUDA GPU.
    /// </summary>
    public static void Sha256Batch(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes, int deviceOrdinal = 0)
    {
        using var device = GpuDevice.Create(deviceOrdinal);
        using var engine = new GpuSha256Engine(device);
        engine.HashBatch(inputBlocks, outputHashes);
    }

    /// <summary>
    /// Hashes an array of 64-byte blocks using BLAKE3 on a CUDA GPU.
    /// </summary>
    public static void Blake3Batch(ReadOnlySpan<byte> inputBlocks, Span<byte> outputHashes, uint flags = 0x0B, int deviceOrdinal = 0)
    {
        using var device = GpuDevice.Create(deviceOrdinal);
        using var engine = new GpuBlake3Engine(device);
        engine.HashBatch(inputBlocks, outputHashes, flags);
    }

    /// <summary>
    /// Searches for valid proof-of-work nonces matching difficulty mask using GPU SHA-256 (CUDA preferred, Direct3D 12 fallback on Windows).
    /// </summary>
    public static uint[] SearchSha256Nonce(
        ReadOnlySpan<byte> headerTemplate,
        uint baseNonce,
        uint targetZerosMask,
        uint searchCount,
        uint maxResults = 16,
        int deviceOrdinal = 0)
    {
        if (IsCudaAvailable)
        {
            using var device = GpuDevice.Create(deviceOrdinal);
            using var engine = new GpuSha256Engine(device);
            return engine.SearchNonce(headerTemplate, baseNonce, targetZerosMask, searchCount, maxResults);
        }

        if (IsD3D12Available)
        {
            using var d3dEngine = new GpuD3D12Engine();
            return d3dEngine.SearchNonceSha256(headerTemplate, baseNonce, targetZerosMask, searchCount, maxResults);
        }

        throw new PlatformNotSupportedException("No CUDA or Direct3D 12 GPU compute device is available.");
    }

    /// <summary>
    /// Searches for valid proof-of-work nonces matching difficulty mask using GPU BLAKE3 (CUDA preferred, Direct3D 12 fallback on Windows).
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
        if (IsCudaAvailable)
        {
            using var device = GpuDevice.Create(deviceOrdinal);
            using var engine = new GpuBlake3Engine(device);
            return engine.SearchNonce(headerTemplate, baseNonce, targetZerosMask, searchCount, flags, maxResults);
        }

        if (IsD3D12Available)
        {
            using var d3dEngine = new GpuD3D12Engine();
            return d3dEngine.SearchNonceBlake3(headerTemplate, baseNonce, targetZerosMask, searchCount, flags, maxResults);
        }

        throw new PlatformNotSupportedException("No CUDA or Direct3D 12 GPU compute device is available.");
    }
}
