using System;
using System.IO;
using Glacier.Codec.Compression.Entropy;
using Glacier.Codec.Compression.Zstd;
using Glacier.Codec.Hashing.Blake3;
using Xunit;

namespace Glacier.Codec.Tests;

public sealed class Wave2HardeningTests
{
    [Fact]
    public void SequenceExecutor_RejectsNonPositiveOffsetCodeAndOffset()
    {
        var exec = new SequenceExecutor();
        Assert.Throws<InvalidDataException>(() => exec.ResolveOffset(0, literalLength: 1));
        Assert.Throws<InvalidDataException>(() => exec.ResolveOffset(-1, literalLength: 0));

        byte[] lit = [1, 2, 3];
        byte[] dst = new byte[16];
        int litIdx = 0;
        int dstIdx = 4;
        Assert.Throws<InvalidDataException>(() => exec.Execute(lit, ref litIdx, literalLength: 0, matchLength: 2, offset: 0, dst, ref dstIdx));
        Assert.Throws<InvalidDataException>(() => exec.Execute(lit, ref litIdx, literalLength: 0, matchLength: 2, offset: -3, dst, ref dstIdx));
    }

    [Fact]
    public void RangeEncoderAndDecoder_ValidateBoundsAtRuntime()
    {
        static void AssertEncThrows(Action action) => Assert.Throws<ArgumentOutOfRangeException>(action);

        AssertEncThrows(() => { byte[] b = new byte[64]; var e = new RangeEncoder(b); e.Encode(0, 0, 8); });
        AssertEncThrows(() => { byte[] b = new byte[64]; var e = new RangeEncoder(b); e.Encode(0, 1, 0); });
        AssertEncThrows(() => { byte[] b = new byte[64]; var e = new RangeEncoder(b); e.EncodeWithTotal(0, 1, 0); });
        AssertEncThrows(() => { byte[] b = new byte[64]; var e = new RangeEncoder(b); e.EncodeWithTotal(0, 0, 10); });

        AssertEncThrows(() => { byte[] b = new byte[64]; var d = new RangeDecoder(b); d.GetTarget(0); });
        AssertEncThrows(() => { byte[] b = new byte[64]; var d = new RangeDecoder(b); d.GetTargetWithTotal(0); });
        AssertEncThrows(() => { byte[] b = new byte[64]; var d = new RangeDecoder(b); d.Update(0, 0, 8); });
        AssertEncThrows(() => { byte[] b = new byte[64]; var d = new RangeDecoder(b); d.UpdateWithTotal(0, 0, 10); });
    }

    [Fact]
    public void Blake3_ParallelPath_Over4MB_HashKeyedAndDeriveKey_MatchIncremental()
    {
        // 4 MiB + 1234 bytes (> 4096 chunks) exercises Blake3ParallelEngine across multiple workers.
        byte[] payload = new byte[4 * 1024 * 1024 + 1234];
        new Random(42).NextBytes(payload);

        byte[] hashOneShot = new byte[32];
        Blake3Hasher.Hash(payload, hashOneShot);
        byte[] hashStream = new byte[32];
        using (var h = new Blake3Hasher())
        {
            h.Append(payload.AsSpan(0, payload.Length / 2));
            h.Append(payload.AsSpan(payload.Length / 2));
            h.Finalize(hashStream);
        }
        Assert.Equal(hashStream, hashOneShot);

        byte[] key = new byte[32];
        new Random(7).NextBytes(key);
        byte[] keyedOneShot = new byte[32];
        Blake3Hasher.HashKeyed(payload, key, keyedOneShot);
        byte[] keyedStream = new byte[32];
        using (var h = new Blake3Hasher(key))
        {
            h.Append(payload.AsSpan(0, 100_000));
            h.Append(payload.AsSpan(100_000));
            h.Finalize(keyedStream);
        }
        Assert.Equal(keyedStream, keyedOneShot);

        // DeriveKey context mode over >= 4 MB payload
        byte[] dkStream1 = new byte[32];
        using (var h = Blake3Hasher.CreateKeyDerivation("Glacier.Codec Wave2 Test Context"))
        {
            h.Append(payload);
            h.Finalize(dkStream1);
        }
        byte[] dkStream2 = new byte[32];
        using (var h = Blake3Hasher.CreateKeyDerivation("Glacier.Codec Wave2 Test Context"))
        {
            h.Append(payload.AsSpan(0, 2_000_000));
            h.Append(payload.AsSpan(2_000_000));
            h.Finalize(dkStream2);
        }
        Assert.Equal(dkStream1, dkStream2);
    }
}
