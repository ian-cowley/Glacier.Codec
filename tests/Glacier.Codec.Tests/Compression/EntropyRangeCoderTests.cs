namespace Glacier.Codec.Tests.Compression;

using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using Glacier.Codec.Compression;
using Glacier.Codec.Compression.Entropy;
using Xunit;
using Xunit.Abstractions;

public sealed class EntropyRangeCoderTests
{
    private readonly ITestOutputHelper _output;

    public EntropyRangeCoderTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public void RangeCoder_EmptySequence_RoundTripsCleanly()
    {
        Span<byte> buf = stackalloc byte[32];
        var enc = new RangeEncoder(buf);
        int written = enc.Flush();

        Assert.Equal(RangeEncoder.FlushOverheadBytes, written);
        var dec = new RangeDecoder(buf.Slice(0, written));
        Assert.Equal(RangeEncoder.FlushOverheadBytes, dec.BytesConsumed);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(12)]
    [InlineData(16)]
    [InlineData(20)]
    [InlineData(24)]
    [InlineData(28)]
    [InlineData(30)]
    [InlineData(31)]
    public void RangeCoder_AllTotalBitsPrecisions_BitExactRoundTrip(int totalBits)
    {
        uint total = 1U << totalBits;
        // 2-symbol or 4-symbol CDF depending on totalBits
        uint[] cdf = totalBits == 1
            ? [0U, 1U, 2U]
            : [0U, 1U, total / 3, total - 1, total];
        int vocab = cdf.Length - 1;

        var rng = new Random(12345 + totalBits);
        int[] symbols = new int[512];
        for (int i = 0; i < symbols.Length; i++)
        {
            symbols[i] = rng.Next(vocab);
        }

        byte[] encoded = new byte[symbols.Length * 4 + 64];
        var enc = new RangeEncoder(encoded);
        var qcdf = new QuantizedCdf(cdf, totalBits);
        for (int i = 0; i < symbols.Length; i++)
        {
            enc.Encode(symbols[i], qcdf);
        }
        int written = enc.Flush();

        var dec = new RangeDecoder(encoded.AsSpan(0, written));
        for (int i = 0; i < symbols.Length; i++)
        {
            int decoded = dec.Decode(qcdf);
            Assert.Equal(symbols[i], decoded);
        }
    }

    [Fact]
    public void RangeCoder_CarryPropagationStress_BitExactRoundTrip()
    {
        // Force deep 0xFF carry chains by repeatedly encoding symbols at the very top of [0, Total)
        // followed by symbols that trigger a carry out of bit 56.
        const int totalBits = 16;
        uint total = 1U << totalBits;
        uint[] cdf = [0U, total - 2, total - 1, total]; // sym 0: huge low, sym 1 & 2: tiny at very top

        int[] pattern = new int[4096];
        var rng = new Random(999);
        for (int i = 0; i < pattern.Length; i++)
        {
            // Clusters of top-edge symbols interleaved with carries
            pattern[i] = (i % 17 < 12) ? 2 : (rng.Next(3));
        }

        byte[] encoded = new byte[pattern.Length * 4 + 64];
        var enc = new RangeEncoder(encoded);
        for (int i = 0; i < pattern.Length; i++)
        {
            enc.Encode(pattern[i], cdf, totalBits);
        }
        int written = enc.Flush();

        var dec = new RangeDecoder(encoded.AsSpan(0, written));
        for (int i = 0; i < pattern.Length; i++)
        {
            Assert.Equal(pattern[i], dec.Decode(cdf, totalBits));
        }
    }

    [Fact]
    public void RangeCoder_UniformAndArbitraryTotals_BitExactRoundTrip()
    {
        var rng = new Random(77);
        uint[] alphabets = [2, 3, 7, 13, 255, 257, 1000, 65537, 152064];
        uint[] values = new uint[2048];
        uint[] sizes = new uint[2048];

        for (int i = 0; i < values.Length; i++)
        {
            uint sz = alphabets[i % alphabets.Length];
            sizes[i] = sz;
            values[i] = (uint)rng.Next((int)sz);
        }

        byte[] encoded = new byte[values.Length * 4 + 64];
        var enc = new RangeEncoder(encoded);
        for (int i = 0; i < values.Length; i++)
        {
            enc.EncodeUniform(values[i], sizes[i]);
        }
        int written = enc.Flush();

        var dec = new RangeDecoder(encoded.AsSpan(0, written));
        for (int i = 0; i < values.Length; i++)
        {
            Assert.Equal(values[i], dec.DecodeUniform(sizes[i]));
        }
    }

    [Fact]
    public void QuantizedCdf_DeterminismAndEdgeCases_ValidatesStrictly()
    {
        float[] logits = [-100f, -5f, 0f, 2.5f, 10.25f, float.NaN, float.NegativeInfinity, 3.14f];
        uint[] cdf1 = new uint[logits.Length + 1];
        uint[] cdf2 = new uint[logits.Length + 1];

        QuantizedCdf.QuantizeLogits(logits, cdf1, totalBits: 16);
        QuantizedCdf.QuantizeLogits(logits, cdf2, totalBits: 16);

        Assert.True(QuantizedCdf.IsValid(cdf1, 16));
        Assert.Equal(cdf1, cdf2);

        // All-zero / non-finite fallback produces valid uniform CDF
        float[] zeros = [0f, 0f, -1f, float.NaN];
        uint[] uniformCdf = new uint[zeros.Length + 1];
        QuantizedCdf.QuantizeProbabilities(zeros, uniformCdf, totalBits: 16);
        Assert.True(QuantizedCdf.IsValid(uniformCdf, 16));

        // Vocab > 2^totalBits must throw
        float[] tooBig = new float[10];
        uint[] dest = new uint[11];
        Assert.Throws<ArgumentException>(() => QuantizedCdf.QuantizeProbabilities(tooBig, dest, totalBits: 3));
    }

    [Theory]
    [InlineData(32_000, 28, 1.35)]
    [InlineData(152_000, 28, 1.35)]
    [InlineData(152_000, 30, 1.50)]
    public void RangeCoder_HighVocabNeuralZipf_BitExactAndMatchesShannonEntropyWithin01Percent(
        int vocabSize,
        int totalBits,
        double zipfExponent)
    {
        // Build a Zipfian neural-like next-token probability distribution over vocabSize tokens.
        float[] probs = new float[vocabSize];
        double sum = 0.0;
        for (int i = 0; i < vocabSize; i++)
        {
            double w = 1.0 / Math.Pow(i + 1.0, zipfExponent);
            probs[i] = (float)w;
            sum += w;
        }

        uint[] cdf = new uint[vocabSize + 1];
        QuantizedCdf.QuantizeProbabilities(probs, cdf, totalBits);
        Assert.True(QuantizedCdf.IsValid(cdf, totalBits));

        // Sample 20,000 tokens from the exact quantized distribution (simulating autoregressive token stream).
        const int numTokens = 20_000;
        int[] tokens = new int[numTokens];
        var rng = new Random(42 + vocabSize);
        ulong total = 1UL << totalBits;
        double theoreticalShannonBits = 0.0;
        double trueModelShannonBits = 0.0;

        for (int i = 0; i < numTokens; i++)
        {
            uint u = (uint)(rng.NextInt64(0, (long)total));
            int tok = QuantizedCdf.FindSymbol(cdf, u);
            tokens[i] = tok;
            theoreticalShannonBits += QuantizedCdf.ComputeSurprisalBits(cdf, tok, totalBits);
            trueModelShannonBits += -Math.Log2(probs[tok] / sum);
        }

        byte[] compressed = new byte[numTokens * 4 + 64];
        var enc = new RangeEncoder(compressed);
        var qcdf = new QuantizedCdf(cdf, totalBits, validate: false);
        for (int i = 0; i < numTokens; i++)
        {
            enc.Encode(tokens[i], qcdf);
        }
        int compressedBytes = enc.Flush();

        // Decode and verify 100% bit-exact token recovery
        var dec = new RangeDecoder(compressed.AsSpan(0, compressedBytes));
        for (int i = 0; i < numTokens; i++)
        {
            int decoded = dec.Decode(qcdf);
            Assert.Equal(tokens[i], decoded);
        }

        // Verify compressed bit-length matches theoretical Shannon entropy within < 0.1%
        double actualBits = compressedBytes * 8.0;
        double codingOverheadPct = Math.Abs(actualBits - theoreticalShannonBits) / theoreticalShannonBits * 100.0;
        double totalOverheadVsTruePct = Math.Abs(actualBits - trueModelShannonBits) / trueModelShannonBits * 100.0;

        _output.WriteLine(
            $"[Vocab={vocabSize:N0}, TotalBits={totalBits}] Tokens={numTokens:N0}, " +
            $"Actual={actualBits:F1} bits ({actualBits / numTokens:F4} bits/tok), " +
            $"QuantizedShannon={theoreticalShannonBits:F1} bits (overhead={codingOverheadPct:F4}%), " +
            $"TrueShannon={trueModelShannonBits:F1} bits (overhead={totalOverheadVsTruePct:F4}%)");

        Assert.True(codingOverheadPct < 0.1, $"Coding overhead {codingOverheadPct:F4}% exceeded 0.1% limit.");
        Assert.True(totalOverheadVsTruePct < 0.25, $"Total overhead vs continuous Shannon {totalOverheadVsTruePct:F4}% too high.");
    }

    [Theory]
    [InlineData(AdaptiveByteOrder.Order0)]
    [InlineData(AdaptiveByteOrder.Order1)]
    public void AdaptiveRangeCodec_AllPayloadShapes_BitExactRoundTrip(AdaptiveByteOrder order)
    {
        var codec = new AdaptiveRangeCodec(order);
        var rng = new Random(2026);

        byte[][] payloads =
        [
            [],
            [0x42],
            [0x00, 0xFF, 0x00, 0xFF, 0xAA, 0x55, 0x7F],
            BuildRepetitive(16_384, (byte)'A'),
            BuildSkewed(16_384, rng),
            BuildRandom(16_384, rng),
            BuildStructuredText(65_536)
        ];

        foreach (byte[] input in payloads)
        {
            // 1. Standard ICompressionCodec path (with raw fallback for incompressible blocks)
            byte[] comp = new byte[codec.GetMaxCompressedSize(input.Length)];
            int compLen = codec.CompressBlock(input, comp);
            Assert.Equal(input.Length, AdaptiveRangeCodec.GetDecompressedLength(comp.AsSpan(0, compLen)));

            byte[] decomp = new byte[input.Length];
            int decompLen = codec.DecompressBlock(comp.AsSpan(0, compLen), decomp);
            Assert.Equal(input.Length, decompLen);
            Assert.Equal(input, decomp);

            // 2. Strict entropy-only path (never falls back to raw, exercises range coder even on random & 1-byte)
            byte[] compEntropy = new byte[AdaptiveRangeCodec.GetMaxEntropyOnlySize(input.Length)];
            int compEntropyLen = codec.CompressEntropyOnly(input, compEntropy);

            byte[] decompEntropy = new byte[input.Length];
            int decompEntropyLen = codec.DecompressBlock(compEntropy.AsSpan(0, compEntropyLen), decompEntropy);
            Assert.Equal(input.Length, decompEntropyLen);
            Assert.Equal(input, decompEntropy);
        }
    }

    [Fact]
    public void AdaptiveRangeCodec_Order1BeatsOrder0OnStructuredText()
    {
        byte[] text = BuildStructuredText(65_536);

        byte[] comp0 = new byte[AdaptiveRangeCodec.Order0.GetMaxCompressedSize(text.Length)];
        int len0 = AdaptiveRangeCodec.Order0.CompressBlock(text, comp0);

        byte[] comp1 = new byte[AdaptiveRangeCodec.Default.GetMaxCompressedSize(text.Length)];
        int len1 = AdaptiveRangeCodec.Default.CompressBlock(text, comp1);

        double bpb0 = len0 * 8.0 / text.Length;
        double bpb1 = len1 * 8.0 / text.Length;
        _output.WriteLine($"Structured 64 KB text: Order-0 = {len0:N0} B ({bpb0:F3} bpb), Order-1 = {len1:N0} B ({bpb1:F3} bpb)");

        Assert.True(len0 < text.Length * 0.70, $"Order-0 should compress structured text well (got {bpb0:F3} bpb).");
        Assert.True(len1 < len0 * 0.65, $"Order-1 ({bpb1:F3} bpb) should significantly beat Order-0 ({bpb0:F3} bpb).");
    }

    [Fact]
    public void AdaptiveRangeCodec_InvalidHeader_ThrowsInvalidDataException()
    {
        byte[] badMagic = [0x00, 0x01, 0x00, 0x00, 0x00, 0xAA];
        byte[] dest = new byte[16];
        Assert.Throws<InvalidDataException>(() => AdaptiveRangeCodec.Default.DecompressBlock(badMagic, dest));
        Assert.Throws<InvalidDataException>(() => AdaptiveRangeCodec.GetDecompressedLength(new byte[3]));
    }

    [Fact]
    public void Benchmark_RangeCoderAndAdaptiveCodec_ThroughputAndEntropyOverhead()
    {
        // 1. Raw static 256-symbol CDF throughput (totalBits = 16) on 1 MB skewed payload
        const int staticSize = 1_048_576;
        var rng = new Random(1337);
        byte[] skewed = BuildSkewed(staticSize, rng);

        float[] freqs = new float[256];
        for (int i = 0; i < skewed.Length; i++) freqs[skewed[i]]++;
        uint[] cdf256 = new uint[257];
        QuantizedCdf.QuantizeProbabilities(freqs, cdf256, totalBits: 16);

        double shannonBits = 0.0;
        for (int i = 0; i < skewed.Length; i++)
        {
            shannonBits += QuantizedCdf.ComputeSurprisalBits(cdf256, skewed[i], 16);
        }

        byte[] compBuf = new byte[staticSize + 64];
        byte[] decBuf = new byte[staticSize];

        // Warmup
        int warmLen = EncodeStaticBytes(skewed.AsSpan(0, 65536), cdf256, 16, compBuf);
        DecodeStaticBytes(compBuf.AsSpan(0, warmLen), cdf256, 16, decBuf.AsSpan(0, 65536));

        var sw = Stopwatch.StartNew();
        int compLen = EncodeStaticBytes(skewed, cdf256, 16, compBuf);
        sw.Stop();
        double encMbps = staticSize / (1024.0 * 1024.0) / sw.Elapsed.TotalSeconds;

        sw.Restart();
        DecodeStaticBytes(compBuf.AsSpan(0, compLen), cdf256, 16, decBuf);
        sw.Stop();
        double decMbps = staticSize / (1024.0 * 1024.0) / sw.Elapsed.TotalSeconds;

        Assert.Equal(skewed, decBuf);

        double actualBits = compLen * 8.0;
        double overheadBitsPerSym = (actualBits - shannonBits) / staticSize;
        double overheadPct = (actualBits - shannonBits) / shannonBits * 100.0;

        _output.WriteLine(
            $"[BENCH Static 256-sym 1MB] Encode={encMbps:F1} MB/s, Decode={decMbps:F1} MB/s, " +
            $"Ratio={staticSize / (double)compLen:F2}x, Overhead={overheadBitsPerSym:F6} bits/sym ({overheadPct:F4}%)");

        // 2. High-vocab neural-style 152,000-symbol Zipf CDF throughput (totalBits = 28) on 100K tokens
        const int neuralVocab = 152_000;
        const int neuralTokens = 100_000;
        float[] zipfProbs = new float[neuralVocab];
        for (int i = 0; i < neuralVocab; i++) zipfProbs[i] = (float)(1.0 / Math.Pow(i + 1.0, 1.35));
        uint[] cdf152k = new uint[neuralVocab + 1];
        QuantizedCdf.QuantizeProbabilities(zipfProbs, cdf152k, totalBits: 28);
        int[] tokStream = new int[neuralTokens];
        double neuralShannon = 0.0;
        ulong total28 = 1UL << 28;
        for (int i = 0; i < neuralTokens; i++)
        {
            int tok = QuantizedCdf.FindSymbol(cdf152k, (uint)rng.NextInt64(0, (long)total28));
            tokStream[i] = tok;
            neuralShannon += QuantizedCdf.ComputeSurprisalBits(cdf152k, tok, 28);
        }
        byte[] nComp = new byte[neuralTokens * 4 + 64];
        int[] nDec = new int[neuralTokens];
        var qcdf152k = new QuantizedCdf(cdf152k, 28, validate: false);

        sw.Restart();
        var nEnc = new RangeEncoder(nComp);
        for (int i = 0; i < neuralTokens; i++) nEnc.Encode(tokStream[i], qcdf152k);
        int nCompLen = nEnc.Flush();
        sw.Stop();
        double nEncMtok = neuralTokens / 1_000_000.0 / sw.Elapsed.TotalSeconds;

        sw.Restart();
        var nDecCoder = new RangeDecoder(nComp.AsSpan(0, nCompLen));
        for (int i = 0; i < neuralTokens; i++) nDec[i] = nDecCoder.Decode(qcdf152k);
        sw.Stop();
        double nDecMtok = neuralTokens / 1_000_000.0 / sw.Elapsed.TotalSeconds;
        Assert.Equal(tokStream, nDec);

        double nActualBits = nCompLen * 8.0;
        double nOverheadPct = (nActualBits - neuralShannon) / neuralShannon * 100.0;
        _output.WriteLine(
            $"[BENCH Neural 152K-vocab 100K tok] Encode={nEncMtok:F2} Mtok/s, Decode={nDecMtok:F2} Mtok/s, " +
            $"Avg={nActualBits / neuralTokens:F4} bits/tok, Overhead={nOverheadPct:F4}%");

        // 3. AdaptiveRangeCodec Order-0 & Order-1 on 256 KB structured payload
        byte[] text = BuildStructuredText(262_144);
        byte[] aComp = new byte[AdaptiveRangeCodec.Default.GetMaxCompressedSize(text.Length)];
        byte[] aDec = new byte[text.Length];

        foreach (AdaptiveByteOrder order in new[] { AdaptiveByteOrder.Order0, AdaptiveByteOrder.Order1 })
        {
            var codec = new AdaptiveRangeCodec(order);
            // Warmup
            int wl = codec.CompressBlock(text.AsSpan(0, 16384), aComp);
            codec.DecompressBlock(aComp.AsSpan(0, wl), aDec.AsSpan(0, 16384));

            sw.Restart();
            int cl = codec.CompressBlock(text, aComp);
            sw.Stop();
            double aEncMbps = text.Length / (1024.0 * 1024.0) / sw.Elapsed.TotalSeconds;

            sw.Restart();
            int dl = codec.DecompressBlock(aComp.AsSpan(0, cl), aDec);
            sw.Stop();
            double aDecMbps = text.Length / (1024.0 * 1024.0) / sw.Elapsed.TotalSeconds;

            Assert.Equal(text.Length, dl);
            Assert.Equal(text, aDec);

            _output.WriteLine(
                $"[BENCH Adaptive {order} 256KB] Encode={aEncMbps:F1} MB/s, Decode={aDecMbps:F1} MB/s, " +
                $"Size={cl:N0} B ({cl * 8.0 / text.Length:F3} bpb, {text.Length / (double)cl:F2}x)");
        }

        Assert.True(Math.Abs(overheadPct) < 0.05, $"Static range coder overhead {overheadPct:F4}% should be < 0.05%.");
    }

    private static int EncodeStaticBytes(ReadOnlySpan<byte> input, ReadOnlySpan<uint> cdf, int totalBits, Span<byte> output)
    {
        var enc = new RangeEncoder(output);
        for (int i = 0; i < input.Length; i++)
        {
            enc.Encode(input[i], cdf, totalBits);
        }
        return enc.Flush();
    }

    private static void DecodeStaticBytes(ReadOnlySpan<byte> compressed, ReadOnlySpan<uint> cdf, int totalBits, Span<byte> output)
    {
        var dec = new RangeDecoder(compressed);
        for (int i = 0; i < output.Length; i++)
        {
            output[i] = (byte)dec.Decode(cdf, totalBits);
        }
    }

    private static byte[] BuildRepetitive(int length, byte value)
    {
        byte[] data = new byte[length];
        Array.Fill(data, value);
        return data;
    }

    private static byte[] BuildSkewed(int length, Random rng)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++)
        {
            int r = rng.Next(1000);
            if (r < 700) data[i] = (byte)'a';
            else if (r < 900) data[i] = (byte)'b';
            else if (r < 980) data[i] = (byte)'c';
            else data[i] = (byte)rng.Next(256);
        }
        return data;
    }

    private static byte[] BuildRandom(int length, Random rng)
    {
        byte[] data = new byte[length];
        rng.NextBytes(data);
        return data;
    }

    private static byte[] BuildStructuredText(int targetLength)
    {
        const string sample =
            "{\"engine\":\"Glacier.Codec\",\"mode\":\"NativeAOT\",\"algorithm\":\"FixedPointRangeCoder\"," +
            "\"precision_bits\":28,\"vocab_size\":152064,\"zero_allocation\":true," +
            "\"metrics\":{\"shannon_overhead_pct\":0.002,\"deterministic\":true,\"status\":\"ok\"}}\n";
        byte[] chunk = Encoding.UTF8.GetBytes(sample);
        byte[] result = new byte[targetLength];
        int pos = 0;
        while (pos < targetLength)
        {
            int copy = Math.Min(chunk.Length, targetLength - pos);
            Buffer.BlockCopy(chunk, 0, result, pos, copy);
            pos += copy;
        }
        return result;
    }
}
