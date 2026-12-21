using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using Glacier.Codec.Gpu;
using Glacier.Codec.Gpu.Engines;
using Glacier.Codec.Hashing.Blake3;
using Xunit;
using Xunit.Abstractions;

namespace Glacier.Codec.Gpu.Tests;

public sealed class MetalCodecGpuTests
{
    private readonly ITestOutputHelper _output;

    public MetalCodecGpuTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public void NonApple_MetalEngine_IsIsolatedAndUnavailable()
    {
        if (OperatingSystem.IsMacOS())
        {
            _output.WriteLine($"[INFO] Running on macOS; IsMetalAvailable={GpuCryptographer.IsMetalAvailable}, DeviceIsMetalAvailable={GpuDevice.IsMetalAvailable}");
            Assert.Equal(GpuMetalEngine.IsAvailable, GpuCryptographer.IsMetalAvailable);
            Assert.Equal(GpuMetalEngine.IsAvailable, GpuDevice.IsMetalAvailable);
            Assert.False(GpuCryptographer.IsCudaAvailable);
            Assert.False(GpuCryptographer.IsD3D12Available);
            Assert.Equal(0, GpuDevice.GetDeviceCount());
            Assert.Throws<PlatformNotSupportedException>(() => GpuDevice.Create(0));
            return;
        }

        Assert.False(GpuMetalEngine.IsAvailable);
        Assert.False(GpuCryptographer.IsMetalAvailable);
        Assert.False(GpuDevice.IsMetalAvailable);
        Assert.Throws<PlatformNotSupportedException>(() => new GpuMetalEngine());
    }

    [Fact]
    [Trait("Hardware", "Metal")]
    public void MetalHardware_Blake3AndSha256Batch_ExactByteParityVsCpu()
    {
        if (!OperatingSystem.IsMacOS() || !GpuMetalEngine.IsAvailable)
        {
            return;
        }

        using var engine = new GpuMetalEngine();
        _output.WriteLine(
            $"[METAL] Device='{engine.DeviceName}' Family={engine.GpuFamily} Metal4={engine.SupportsMetal4} UMA={engine.HasUnifiedMemory} " +
            $"MaxWorkingSet={engine.RecommendedMaxWorkingSetSize / (1024.0 * 1024.0 * 1024.0):F2} GiB SimdWidth={engine.ThreadExecutionWidth}");

        Assert.False(string.IsNullOrWhiteSpace(engine.DeviceName));
        Assert.True(engine.HasUnifiedMemory);

        // Input validation contracts
        Assert.Throws<ArgumentException>(() => engine.HashBatchBlake3(new byte[63], new byte[32]));
        Assert.Throws<ArgumentException>(() => engine.HashBatchSha256(new byte[65], new byte[64]));
        Assert.Throws<ArgumentException>(() => engine.HashBatchBlake3(new byte[128], new byte[32]));
        Assert.Throws<ArgumentException>(() => engine.HashBatchSha256(new byte[128], new byte[32]));

        // Empty batch no-op
        engine.HashBatchBlake3(ReadOnlySpan<byte>.Empty, Span<byte>.Empty);
        engine.HashBatchSha256(ReadOnlySpan<byte>.Empty, Span<byte>.Empty);

        // Exercise zero, all-0xFF, single block, non-power-of-two, multi-threadgroup, and pooled buffer growth/reuse
        int[] blockCounts = [1, 255, 256, 257, 4097, 3];
        Span<byte> cpuB3 = stackalloc byte[32];
        Span<byte> cpuS2 = stackalloc byte[32];
        long totalBlocks = 0;

        foreach (int count in blockCounts)
        {
            byte[] input = new byte[count * 64];
            for (int b = 0; b < count; b++)
            {
                if (b == 0)
                {
                    Array.Clear(input, 0, 64);
                }
                else if (b == 1 && count > 1)
                {
                    Array.Fill(input, (byte)0xFF, 64, 64);
                }
                else
                {
                    new Random(b ^ 0x5A5A).NextBytes(input.AsSpan(b * 64, 64));
                }
            }

            byte[] metalB3 = new byte[count * 32];
            byte[] metalS2 = new byte[count * 32];

            engine.HashBatchBlake3(input, metalB3, flags: 0x0B);
            engine.HashBatchSha256(input, metalS2);

            for (int b = 0; b < count; b++)
            {
                ReadOnlySpan<byte> blk = input.AsSpan(b * 64, 64);
                Blake3Hasher.Hash(blk, cpuB3);
                Assert.True(
                    cpuB3.SequenceEqual(metalB3.AsSpan(b * 32, 32)),
                    $"BLAKE3 mismatch at count={count}, block={b}");

                Assert.True(SHA256.TryHashData(blk, cpuS2, out int written) && written == 32);
                Assert.True(
                    cpuS2.SequenceEqual(metalS2.AsSpan(b * 32, 32)),
                    $"SHA-256 mismatch at count={count}, block={b}");
            }

            totalBlocks += count;
        }

        // Verify high-level GpuCryptographer auto-routing on macOS
        byte[] singleBlock = new byte[64];
        new Random(202612).NextBytes(singleBlock);
        byte[] routedB3 = new byte[32];
        byte[] routedS2 = new byte[32];
        GpuCryptographer.Blake3Batch(singleBlock, routedB3);
        GpuCryptographer.Sha256Batch(singleBlock, routedS2);
        Blake3Hasher.Hash(singleBlock, cpuB3);
        Assert.True(SHA256.TryHashData(singleBlock, cpuS2, out _));
        Assert.True(cpuB3.SequenceEqual(routedB3));
        Assert.True(cpuS2.SequenceEqual(routedS2));

        _output.WriteLine(
            $"[PARITY] Metal BLAKE3 & SHA-256 Batch: {totalBlocks} blocks across [{string.Join(",", blockCounts)}] + GpuCryptographer routed batch = 0 byte mismatches (exact bit-for-bit)");
    }

    [Fact]
    [Trait("Hardware", "Metal")]
    public void MetalHardware_Blake3AndSha256NonceSearch_ExactParityAndWraparound()
    {
        if (!OperatingSystem.IsMacOS() || !GpuMetalEngine.IsAvailable)
        {
            return;
        }

        using var engine = new GpuMetalEngine();

        Assert.Throws<ArgumentException>(() => engine.SearchNonceBlake3(new byte[59], 0, 0x0000FFFFu, 1024));
        Assert.Throws<ArgumentException>(() => engine.SearchNonceSha256(new byte[59], 0, 0xFFFF0000u, 1024));

        byte[] tmpl = new byte[64];
        new Random(777).NextBytes(tmpl.AsSpan(0, 60));

        // 1. BLAKE3 16-bit & 12-bit leading-zero masks (little-endian word 0)
        uint[] b3Matches16 = engine.SearchNonceBlake3(tmpl, 0, 0x0000FFFFu, 500_000, flags: 0x0B, maxResults: 8);
        Assert.NotEmpty(b3Matches16);

        Span<byte> block = stackalloc byte[64];
        Span<byte> hash = stackalloc byte[32];
        tmpl.AsSpan(0, 60).CopyTo(block);

        foreach (uint nonce in b3Matches16)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(60, 4), nonce);
            Blake3Hasher.Hash(block, hash);
            Assert.Equal(0, hash[0]);
            Assert.Equal(0, hash[1]);
        }

        uint[] b3Matches12 = engine.SearchNonceBlake3(tmpl, 0, 0x0000F0FFu, 100_000, flags: 0x0B, maxResults: 8);
        Assert.NotEmpty(b3Matches12);
        foreach (uint nonce in b3Matches12)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(60, 4), nonce);
            Blake3Hasher.Hash(block, hash);
            Assert.Equal(0, hash[0]);
            Assert.Equal(0, hash[1] & 0xF0);
        }

        // 2. SHA-256 16-bit leading-zero mask (big-endian word 0)
        uint[] s2Matches16 = engine.SearchNonceSha256(tmpl, 0, 0xFFFF0000u, 500_000, maxResults: 8);
        Assert.NotEmpty(s2Matches16);
        foreach (uint nonce in s2Matches16)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(60, 4), nonce);
            Assert.True(SHA256.TryHashData(block, hash, out _));
            uint firstWord = BinaryPrimitives.ReadUInt32BigEndian(hash);
            Assert.Equal(0u, firstWord & 0xFFFF0000u);
        }

        // 3. Impossible mask verifies atomic found_count is zeroed between runs
        Assert.Empty(engine.SearchNonceBlake3(tmpl, 0, 0xFFFFFFFFu, 10_000, flags: 0x0B, maxResults: 4));
        Assert.Empty(engine.SearchNonceSha256(tmpl, 0, 0xFFFFFFFFu, 10_000, maxResults: 4));

        // 4. Buffer growth past initial 64 capacity
        uint[] grown = engine.SearchNonceBlake3(tmpl, 0, 0x000000FFu, 200_000, flags: 0x0B, maxResults: 96);
        Assert.InRange(grown.Length, 65, 96);
        foreach (uint nonce in grown)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(60, 4), nonce);
            Blake3Hasher.Hash(block, hash);
            Assert.Equal(0, hash[0]);
        }

        // 5. 32-bit unsigned nonce wraparound across 0xFFFFFFFF -> 0x00000000
        uint[] wrapB3 = GpuCryptographer.SearchBlake3Nonce(tmpl, 0xFFFFF800u, 0x000000FFu, 4096, flags: 0x0B, maxResults: 16);
        Assert.NotEmpty(wrapB3);
        foreach (uint nonce in wrapB3)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(60, 4), nonce);
            Blake3Hasher.Hash(block, hash);
            Assert.Equal(0, hash[0]);
        }

        uint[] wrapS2 = GpuCryptographer.SearchSha256Nonce(tmpl, 0xFFFFF800u, 0xFF000000u, 4096, maxResults: 16);
        Assert.NotEmpty(wrapS2);
        foreach (uint nonce in wrapS2)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(60, 4), nonce);
            Assert.True(SHA256.TryHashData(block, hash, out _));
            Assert.Equal(0, hash[0]);
        }

        // 6. Quick throughput telemetry
        const uint benchCount = 2_000_000;
        var sw = Stopwatch.StartNew();
        engine.SearchNonceBlake3(tmpl, 0, 0xFFFFFFFFu, benchCount, flags: 0x0B, maxResults: 1);
        sw.Stop();
        double b3Mh = (benchCount / sw.Elapsed.TotalSeconds) / 1_000_000.0;

        sw.Restart();
        engine.SearchNonceSha256(tmpl, 0, 0xFFFFFFFFu, benchCount, maxResults: 1);
        sw.Stop();
        double s2Mh = (benchCount / sw.Elapsed.TotalSeconds) / 1_000_000.0;

        _output.WriteLine(
            $"[PARITY] Metal Nonce Search ({engine.DeviceName}): BLAKE3={b3Matches16.Length}/{b3Matches12.Length}/{grown.Length}/{wrapB3.Length} verified, " +
            $"SHA256={s2Matches16.Length}/{wrapS2.Length} verified, 0 mismatches | Throughput: BLAKE3={b3Mh:F2} MH/s, SHA256={s2Mh:F2} MH/s");
    }
}
