using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Glacier.Codec.Gpu;
using Glacier.Codec.Gpu.Drivers;
using Glacier.Codec.Gpu.Engines;
using Glacier.Codec.Hashing.Blake3;
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Glacier.Codec.Gpu.Tests;

/// <summary>
/// Adversarial GPU audit tests covering edge cases, graceful non-GPU fallbacks,
/// adapter selection, multi-chunk (>16.77M) D3D12 dispatch, nonce wraparound,
/// buffer pool growth/isolation, and bit-exact GPU vs CPU parity.
/// </summary>
public sealed class AdversarialGpuAuditTests
{
    [Fact]
    public void NonGpuFallback_And_ValidationContracts_AlwaysSafe()
    {
        bool cuda = GpuCryptographer.IsCudaAvailable;
        bool d3d12 = GpuCryptographer.IsD3D12Available;
        bool metal = GpuCryptographer.IsMetalAvailable;
        Assert.Equal(cuda || d3d12 || metal, GpuCryptographer.IsHardwareAccelerated);

        if (!cuda)
        {
            Assert.Equal(0, GpuDevice.GetDeviceCount());
            Assert.Throws<PlatformNotSupportedException>(() => GpuDevice.Create(0));
            if (!metal)
            {
                byte[] block64 = new byte[64];
                byte[] out32 = new byte[32];
                Assert.Throws<PlatformNotSupportedException>(() => GpuCryptographer.Sha256Batch(block64, out32));
                Assert.Throws<PlatformNotSupportedException>(() => GpuCryptographer.Blake3Batch(block64, out32));
            }
        }

        if (!GpuCryptographer.IsHardwareAccelerated)
        {
            byte[] tmpl = new byte[60];
            Assert.Throws<PlatformNotSupportedException>(() =>
                GpuCryptographer.SearchBlake3Nonce(tmpl, 0, 0x0000FFFFu, 1024));
            Assert.Throws<PlatformNotSupportedException>(() =>
                GpuCryptographer.SearchSha256Nonce(tmpl, 0, 0xFFFF0000u, 1024));
        }

        // Verify CPU BLAKE3 & SHA-256 reference edge cases across lengths 0..64
        Span<byte> b3 = stackalloc byte[32];
        Span<byte> s2 = stackalloc byte[32];
        for (int len = 0; len <= 64; len++)
        {
            byte[] msg = new byte[len];
            for (int i = 0; i < len; i++) msg[i] = (byte)(i * 13 + 7);
            Blake3Hasher.Hash(msg, b3);
            Assert.True(SHA256.TryHashData(msg, s2, out int written) && written == 32);
        }
    }

    [Fact]
    [Trait("Category", "Gpu")]
    public void Cuda_BatchBoundaries_BufferReuse_And_Validation()
    {
        if (!CuDriver.IsAvailable || GpuDevice.GetDeviceCount() == 0) return;

        using var device = GpuDevice.Create(0);
        using var blake3 = new GpuBlake3Engine(device);
        using var sha256 = new GpuSha256Engine(device);

        // Input validation checks
        Assert.Throws<ArgumentException>(() => blake3.HashBatch(new byte[63], new byte[32]));
        Assert.Throws<ArgumentException>(() => sha256.HashBatch(new byte[65], new byte[64]));
        Assert.Throws<ArgumentException>(() => blake3.HashBatch(new byte[128], new byte[32]));
        Assert.Throws<ArgumentException>(() => sha256.HashBatch(new byte[128], new byte[32]));
        Assert.Throws<ArgumentException>(() => blake3.SearchNonce(new byte[59], 0, 0x0000FFFFu, 1024));
        Assert.Throws<ArgumentException>(() => sha256.SearchNonce(new byte[59], 0, 0xFFFF0000u, 1024));

        // Sequential batches across non-power-of-two block counts (1 -> 257 -> 4097 -> 3)
        // exercises pooled buffer growth, shrinking reuse, and multi-threadblock boundaries
        int[] blockCounts = [1, 255, 256, 257, 4097, 3];
        Span<byte> cpuB3 = stackalloc byte[32];
        Span<byte> cpuS2 = stackalloc byte[32];

        foreach (int count in blockCounts)
        {
            byte[] input = new byte[count * 64];
            for (int b = 0; b < count; b++)
            {
                if (b == 0)
                {
                    Array.Clear(input, 0, 64); // All zeros
                }
                else if (b == 1 && count > 1)
                {
                    Array.Fill(input, (byte)0xFF, 64, 64); // All 0xFF
                }
                else
                {
                    new Random(b ^ 0x5A5A).NextBytes(input.AsSpan(b * 64, 64));
                }
            }

            byte[] gpuB3 = new byte[count * 32];
            byte[] gpuS2 = new byte[count * 32];

            blake3.HashBatch(input, gpuB3, flags: 0x0B);
            sha256.HashBatch(input, gpuS2);

            for (int b = 0; b < count; b++)
            {
                ReadOnlySpan<byte> blk = input.AsSpan(b * 64, 64);
                Blake3Hasher.Hash(blk, cpuB3);
                Assert.True(cpuB3.SequenceEqual(gpuB3.AsSpan(b * 32, 32)), $"BLAKE3 mismatch at count={count}, block={b}");

                Assert.True(SHA256.TryHashData(blk, cpuS2, out _));
                Assert.True(cpuS2.SequenceEqual(gpuS2.AsSpan(b * 32, 32)), $"SHA-256 mismatch at count={count}, block={b}");
            }
        }

        // Verify SearchNonce returns empty after impossible mask following a match
        byte[] tmpl = new byte[60];
        new Random(101).NextBytes(tmpl);
        uint[] hit = blake3.SearchNonce(tmpl, 0, 0x0000FFFFu, 500_000, maxResults: 4);
        Assert.NotEmpty(hit);
        Assert.Empty(blake3.SearchNonce(tmpl, 0, 0xFFFFFFFFu, 10_000, maxResults: 4));

        // Verify Dispose() safely unloads even if device was disposed first
        device.Dispose();
        blake3.Dispose();
        sha256.Dispose();
        Assert.Throws<ObjectDisposedException>(() => blake3.HashBatch(new byte[64], new byte[32]));
        Assert.Throws<ObjectDisposedException>(() => sha256.HashBatch(new byte[64], new byte[32]));
    }

    [Fact]
    [Trait("Category", "Gpu")]
    public void Cuda_And_D3D12_NonceWraparound_MatchesCpuEndianness()
    {
        byte[] tmpl = new byte[60];
        new Random(7788).NextBytes(tmpl);

        // Wrap around 0xFFFFFFFF -> 0x00000000 with easy 8-bit difficulty
        uint baseNonce = 0xFFFFF800u;
        uint count = 4096;

        if (CuDriver.IsAvailable && GpuDevice.GetDeviceCount() > 0)
        {
            using var dev = GpuDevice.Create(0);
            using var b3 = new GpuBlake3Engine(dev);
            using var s2 = new GpuSha256Engine(dev);

            VerifyBlake3Matches(tmpl, b3.SearchNonce(tmpl, baseNonce, 0x000000FFu, count, maxResults: 16));
            VerifySha256Matches(tmpl, s2.SearchNonce(tmpl, baseNonce, 0xFF000000u, count, maxResults: 16));
        }

        if (OperatingSystem.IsWindows() && GpuD3D12Engine.IsAvailable)
        {
            using var d3d = new GpuD3D12Engine();
            VerifyBlake3Matches(tmpl, d3d.SearchNonceBlake3(tmpl, baseNonce, 0x000000FFu, count, maxResults: 16));
            VerifySha256Matches(tmpl, d3d.SearchNonceSha256(tmpl, baseNonce, 0xFF000000u, count, maxResults: 16));
        }
    }

    [Fact]
    [Trait("Category", "Gpu")]
    public void D3D12_PreferredAdapterSelection_Validation_And_MultiChunkOver16M()
    {
        if (!OperatingSystem.IsWindows() || !GpuD3D12Engine.IsAvailable) return;

        var adapters = GpuD3D12Engine.EnumerateAdapters();
        Assert.Contains(adapters, a => !a.IsSoftware);

        // Non-existent preferred adapter must throw
        Assert.Throws<InvalidOperationException>(() => new GpuD3D12Engine("__NON_EXISTENT_GPU_9999__"));

        // Every hardware adapter must be selectable by name (including NVIDIA when Radeon is also present)
        foreach (var adapter in adapters)
        {
            if (adapter.IsSoftware || string.IsNullOrWhiteSpace(adapter.Description)) continue;
            using var specific = new GpuD3D12Engine(adapter.Description);
            Assert.Equal(adapter.Description, specific.AdapterName);
        }

        using var engine = new GpuD3D12Engine();
        Assert.Throws<ArgumentException>(() => engine.SearchNonceBlake3(new byte[59], 0, 0x0000FFFFu, 1024));
        Assert.Throws<ArgumentException>(() => engine.SearchNonceSha256(new byte[59], 0, 0xFFFF0000u, 1024));

        // > 65,535 * 256 (= 16,776,960) evaluations triggers multi-chunk D3D12 dispatch
        byte[] tmpl = new byte[60];
        new Random(20260).NextBytes(tmpl);
        uint[] b3Matches = engine.SearchNonceBlake3(tmpl, 0, 0x0000FFFFu, 18_000_000u, maxResults: 8);
        Assert.NotEmpty(b3Matches);
        VerifyBlake3Matches(tmpl, b3Matches);

        uint[] s2Matches = engine.SearchNonceSha256(tmpl, 0, 0xFFFF0000u, 18_000_000u, maxResults: 8);
        Assert.NotEmpty(s2Matches);
        VerifySha256Matches(tmpl, s2Matches);
    }

    private static void VerifyBlake3Matches(byte[] tmpl60, uint[] nonces)
    {
        Span<byte> block = stackalloc byte[64];
        Span<byte> hash = stackalloc byte[32];
        tmpl60.AsSpan(0, 60).CopyTo(block);

        foreach (uint nonce in nonces)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(60, 4), nonce);
            Blake3Hasher.Hash(block, hash);
            Assert.Equal(0, hash[0]);
        }
    }

    private static void VerifySha256Matches(byte[] tmpl60, uint[] nonces)
    {
        Span<byte> block = stackalloc byte[64];
        Span<byte> hash = stackalloc byte[32];
        tmpl60.AsSpan(0, 60).CopyTo(block);

        foreach (uint nonce in nonces)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(60, 4), nonce);
            Assert.True(SHA256.TryHashData(block, hash, out _));
            Assert.Equal(0, hash[0]);
        }
    }
}
