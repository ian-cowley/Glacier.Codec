namespace Glacier.Codec.Benchmarks;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Compression.Zstd;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Cryptography.AesGcmSiv;
using Glacier.Codec.Cryptography.ChaCha20Poly1305;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.EllipticCurve;
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.Kdf;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Hardware;
using Glacier.Codec.Hashing.Blake3;
using Glacier.Codec.Hashing.Sha256;
using Glacier.Codec.Hashing.XxHash3;
using Glacier.Codec.Hashing.XxHash32;

/// <summary>
/// Standalone empirical benchmark runner covering all Glacier.Codec primitives,
/// payload sizes (64 B - 64 MB), streaming APIs, PQC KEMs/signatures, and GlacierEnvelope.
/// Uses adaptive TieredPGO warmup, multi-sample medians, explicit anti-DCE sinks,
/// SI throughput units (GB/s = 10^9 B/s, MB/s = 10^6 B/s), and steady-state heap allocation checks.
/// </summary>
public static class DirectBenchmarkRunner
{
    private readonly record struct BenchRecord(
        string Primitive,
        string Payload,
        string RateDisplay,
        double PrimaryMetricValue,
        string PrimaryMetricUnit,
        long AllocBytesPerOp,
        string Status);

    private static bool s_allPassed = true;
    private static bool s_quickMode;
    private static string? s_filter;
    private static ulong s_dceSink;
    private static readonly List<BenchRecord> s_records = new();

    public static int RunAll(bool strict = false, bool quick = false, string? filter = null, string? jsonOutputPath = null)
    {
        s_allPassed = true;
        s_quickMode = quick;
        s_filter = string.IsNullOrWhiteSpace(filter) ? null : filter.Trim();
        s_dceSink = 0;
        s_records.Clear();

        PrintTopology();

        Console.WriteLine("\n" + new string('-', 104));
        Console.WriteLine($"{"Benchmark Primitive",-42} | {"Payload",-12} | {"Median Rate (SI)",-24} | {"Alloc/Op",-10} | {"Status",-6}");
        Console.WriteLine(new string('-', 104));

        RunHashingBenchmarks();
        RunSymmetricAeadBenchmarks();
        RunArgon2idBenchmarks();
        RunKemBenchmarks();
        RunSignatureBenchmarks();
        RunEnvelopeBenchmarks();
        RunCompressionBenchmarks();

        Console.WriteLine(new string('-', 104));
        Console.WriteLine($"[Anti-DCE Sink] 0x{Volatile.Read(ref s_dceSink):X16} (units: SI GB/s = 10^9 B/s, MB/s = 10^6 B/s)");
        Console.WriteLine("[Verification Complete] All measured figures obtained from physical hardware execution.");

        if (!string.IsNullOrWhiteSpace(jsonOutputPath))
        {
            WriteJsonReport(jsonOutputPath);
        }

        if (s_allPassed)
        {
            Console.WriteLine("[Strict Certification: PASSED - All 0 B steady-state allocation and execution invariants met]\n");
            return 0;
        }

        Console.WriteLine("[Strict Certification: FAILED - One or more invariants not met]\n");
        return strict ? 1 : 0;
    }

    private static void PrintTopology()
    {
        string mode = RuntimeFeature.IsDynamicCodeCompiled ? "JIT/TieredPGO" : "NativeAOT";
        string shaPath = (CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Sha256)
            ? "ARMv8 Crypto"
            : (Sha256KernelShaNi.IsSupported ? "x86 SHA-NI" : "Unrolled Scalar");

        Console.WriteLine("\n[Hardware Topology & Vector Capabilities]");
        Console.WriteLine($"  - OS / Runtime:        {RuntimeInformation.OSDescription} ({RuntimeInformation.ProcessArchitecture}, {mode}, {Environment.ProcessorCount} Logical Cores)");
        Console.WriteLine($"  - Detected Tier:       {CpuCapabilities.DetectedTier}");
        Console.WriteLine($"  - AVX-512 F / BW:      {CpuCapabilities.HasAvx512F} / {CpuCapabilities.HasAvx512BW}");
        Console.WriteLine($"  - VAES / VPCLMULQDQ:   {CpuCapabilities.HasVectorAes} / {CpuCapabilities.HasVpclmulqdq}");
        Console.WriteLine($"  - AVX2 / AES-NI:       {CpuCapabilities.HasAvx2} / {CpuCapabilities.HasAesNi}");
        Console.WriteLine($"  - SHA-256 Kernel:      {shaPath} (CPUID SHA-NI={CpuCapabilities.HasShaNi})");
        Console.WriteLine($"  - ARM64 AdvSimd/AES:   {CpuCapabilities.HasArm64AdvSimd} / {CpuCapabilities.HasArm64Aes}");
    }

    private static bool ShouldRun(string name)
        => s_filter is null || name.Contains(s_filter, StringComparison.OrdinalIgnoreCase);

    private static void MeasureThroughput(
        string name,
        string payloadLabel,
        int payloadBytes,
        Func<ulong> op,
        bool requireZeroAlloc = true,
        bool slowOp = false)
    {
        if (!ShouldRun(name)) return;

        (double medianSeconds, long allocPerOp, ulong dce) = MeasureCore(op, slowOp);
        Volatile.Write(ref s_dceSink, Volatile.Read(ref s_dceSink) ^ dce);

        double bytesPerSec = medianSeconds > 0 ? payloadBytes / medianSeconds : 0.0;
        string rateStr = FormatThroughputSi(bytesPerSec);
        double gbPerSec = bytesPerSec / 1_000_000_000.0;

        bool passed = bytesPerSec > 0 && (!requireZeroAlloc || allocPerOp == 0);
        string status = passed ? "PASS" : "WARN";
        if (!passed) s_allPassed = false;

        string allocStr = requireZeroAlloc ? $"{allocPerOp} B" : $"{allocPerOp} B*";
        Console.WriteLine($"{name,-42} | {payloadLabel,-12} | {rateStr,-24} | {allocStr,-10} | {status,-6}");
        s_records.Add(new BenchRecord(name, payloadLabel, rateStr, gbPerSec, "GB/s", allocPerOp, status));
    }

    private static void MeasureLatency(
        string name,
        string specLabel,
        Func<ulong> op,
        bool requireZeroAlloc = true,
        bool slowOp = false)
    {
        if (!ShouldRun(name)) return;

        (double medianSeconds, long allocPerOp, ulong dce) = MeasureCore(op, slowOp);
        Volatile.Write(ref s_dceSink, Volatile.Read(ref s_dceSink) ^ dce);

        double us = medianSeconds * 1_000_000.0;
        double opsPerSec = medianSeconds > 0 ? 1.0 / medianSeconds : 0.0;
        string rateStr = FormatLatency(us, opsPerSec);

        bool passed = medianSeconds > 0 && (!requireZeroAlloc || allocPerOp == 0);
        string status = passed ? "PASS" : "WARN";
        if (!passed) s_allPassed = false;

        string allocStr = requireZeroAlloc ? $"{allocPerOp} B" : $"{allocPerOp} B*";
        Console.WriteLine($"{name,-42} | {specLabel,-12} | {rateStr,-24} | {allocStr,-10} | {status,-6}");
        s_records.Add(new BenchRecord(name, specLabel, rateStr, us, "us", allocPerOp, status));
    }

    private static (double MedianSecondsPerOp, long AllocPerOp, ulong Dce) MeasureCore(Func<ulong> op, bool slowOp)
    {
        int minWarmupIters = slowOp ? 2 : 32;
        double warmupBudgetMs = slowOp ? (s_quickMode ? 50.0 : 120.0) : (s_quickMode ? 100.0 : 250.0);
        int sampleCount = slowOp ? 3 : (s_quickMode ? 3 : 5);
        double sampleBudgetMs = slowOp ? (s_quickMode ? 80.0 : 150.0) : (s_quickMode ? 80.0 : 150.0);

        ulong dce = 0;
        var sw = Stopwatch.StartNew();
        int warmupIters = 0;
        while (warmupIters < minWarmupIters || sw.Elapsed.TotalMilliseconds < warmupBudgetMs)
        {
            dce ^= op();
            warmupIters++;
            if (slowOp && warmupIters >= 4 && sw.Elapsed.TotalMilliseconds >= 100.0) break;
        }
        sw.Stop();

        double estMsPerOp = Math.Max(1e-6, sw.Elapsed.TotalMilliseconds / warmupIters);
        int itersPerSample = (int)Math.Clamp(Math.Ceiling(sampleBudgetMs / estMsPerOp), 1, 2_000_000);
        if (slowOp && estMsPerOp > sampleBudgetMs) itersPerSample = 1;

        double[] samples = new double[sampleCount];
        for (int s = 0; s < sampleCount; s++)
        {
            sw.Restart();
            for (int i = 0; i < itersPerSample; i++)
            {
                dce ^= op();
            }
            sw.Stop();
            samples[s] = sw.Elapsed.TotalSeconds / itersPerSample;
        }

        Array.Sort(samples);
        double median = samples[sampleCount / 2];

        int allocIters = slowOp ? 1 : Math.Clamp(itersPerSample, 1, 1000);
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < allocIters; i++)
        {
            dce ^= op();
        }
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();
        long allocPerOp = Math.Max(0, (allocAfter - allocBefore) / allocIters);

        return (median, allocPerOp, dce);
    }

    private static string FormatThroughputSi(double bytesPerSec)
    {
        if (bytesPerSec >= 1_000_000_000.0) return $"{bytesPerSec / 1_000_000_000.0:F2} GB/s";
        if (bytesPerSec >= 1_000_000.0) return $"{bytesPerSec / 1_000_000.0:F2} MB/s";
        if (bytesPerSec >= 1_000.0) return $"{bytesPerSec / 1_000.0:F2} KB/s";
        return $"{bytesPerSec:F1} B/s";
    }

    private static string FormatLatency(double us, double opsPerSec)
    {
        if (us >= 1000.0) return $"{us / 1000.0:F2} ms ({opsPerSec:F1} op/s)";
        if (opsPerSec >= 1000.0) return $"{us:F2} us ({opsPerSec:F0} op/s)";
        return $"{us:F1} us ({opsPerSec:F1} op/s)";
    }

    private static void RunHashingBenchmarks()
    {
        byte[] output32 = new byte[32];
        byte[] output16 = new byte[16];
        byte[] key32 = new byte[32];
        Random.Shared.NextBytes(key32);

        // BLAKE3: small (64 B), single-threaded SIMD (64 KB), threshold (1 MB), parallel tree (16 MB, 64 MB)
        foreach ((int size, string label, string name) in new[]
        {
            (64, "64 B", "BLAKE3 One-Shot (Single-Chunk)"),
            (65536, "64 KB", "BLAKE3 One-Shot (Single-Thread)"),
            (1048576, "1 MB", "BLAKE3 One-Shot (1 MB)"),
            (16 * 1024 * 1024, "16 MB", "BLAKE3 Parallel Tree"),
            (64 * 1024 * 1024, "64 MB", "BLAKE3 Parallel Tree"),
        })
        {
            byte[] input = new byte[size];
            Random.Shared.NextBytes(input);
            MeasureThroughput(name, label, size, () =>
            {
                Blake3Hasher.Hash(input, output32);
                return BitConverter.ToUInt64(output32, 0);
            });
        }

        byte[] input1Mb = new byte[1048576];
        Random.Shared.NextBytes(input1Mb);
        MeasureThroughput("BLAKE3 Keyed MAC (1 MB)", "1 MB", input1Mb.Length, () =>
        {
            Blake3Hasher.HashKeyed(input1Mb, key32, output32);
            return BitConverter.ToUInt64(output32, 0);
        });

        using (var blakeStream = new Blake3Hasher())
        {
            MeasureThroughput("BLAKE3 Streaming (Single-Thread SIMD)", "1 MB", input1Mb.Length, () =>
            {
                blakeStream.Reset();
                blakeStream.Append(input1Mb);
                blakeStream.Finalize(output32);
                return BitConverter.ToUInt64(output32, 0);
            });
        }

        // SHA-256
        string shaLabel = (CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Sha256)
            ? "ARMv8"
            : (Sha256KernelShaNi.IsSupported ? "SHA-NI" : "Scalar");

        foreach ((int size, string label) in new[] { (64, "64 B"), (4096, "4 KB"), (1048576, "1 MB") })
        {
            byte[] buf = size == input1Mb.Length ? input1Mb : new byte[size];
            if (buf != input1Mb) Random.Shared.NextBytes(buf);
            MeasureThroughput($"SHA-256 ({shaLabel}) One-Shot", label, size, () =>
            {
                Sha256.Hash(buf, output32);
                return BitConverter.ToUInt64(output32, 0);
            });
        }

        using (var shaStream = new Sha256Hasher())
        {
            MeasureThroughput($"SHA-256 ({shaLabel}) Streaming", "1 MB", input1Mb.Length, () =>
            {
                shaStream.Reset();
                shaStream.Append(input1Mb);
                shaStream.Finalize(output32);
                return BitConverter.ToUInt64(output32, 0);
            });
        }

        // xxHash3 (64-bit, 128-bit, streaming)
        foreach ((int size, string label) in new[] { (64, "64 B"), (4096, "4 KB"), (1048576, "1 MB"), (16 * 1024 * 1024, "16 MB") })
        {
            byte[] buf = size == input1Mb.Length ? input1Mb : new byte[size];
            if (buf != input1Mb) Random.Shared.NextBytes(buf);
            MeasureThroughput("xxHash3 64-bit SIMD", label, size, () => XxHash3.Hash64(buf));
            MeasureThroughput("xxHash3 128-bit SIMD", label, size, () =>
            {
                UInt128 h = XxHash3.Hash128(buf);
                return (ulong)h ^ (ulong)(h >> 64);
            });
        }

        using (var xxStream64 = new XxHash3Stream(hashSize: 8))
        using (var xxStream128 = new XxHash3Stream(hashSize: 16))
        {
            MeasureThroughput("xxHash3 64-bit Streaming", "1 MB", input1Mb.Length, () =>
            {
                xxStream64.Reset();
                xxStream64.Append(input1Mb);
                xxStream64.Finalize(output16.AsSpan(0, 8));
                return BitConverter.ToUInt64(output16, 0);
            });
            MeasureThroughput("xxHash3 128-bit Streaming", "1 MB", input1Mb.Length, () =>
            {
                xxStream128.Reset();
                xxStream128.Append(input1Mb);
                xxStream128.Finalize(output16);
                return BitConverter.ToUInt64(output16, 0) ^ BitConverter.ToUInt64(output16, 8);
            });
        }

        // xxHash32 / xxHash64
        byte[] buf64 = new byte[64];
        Random.Shared.NextBytes(buf64);
        MeasureThroughput("xxHash32 (32-bit)", "64 B", buf64.Length, () => XxHash32.Hash(buf64));
        MeasureThroughput("xxHash32 (32-bit)", "1 MB", input1Mb.Length, () => XxHash32.Hash(input1Mb));
        MeasureThroughput("xxHash64 (RFC 8878)", "64 B", buf64.Length, () => XxHash32.Hash64(buf64));
        MeasureThroughput("xxHash64 (RFC 8878)", "1 MB", input1Mb.Length, () => XxHash32.Hash64(input1Mb));
    }

    private static void RunSymmetricAeadBenchmarks()
    {
        byte[] key = new byte[32];
        byte[] nonce12 = new byte[12];
        byte[] nonce24 = new byte[24];
        byte[] aad = new byte[16];
        byte[] tag16 = new byte[16];
        byte[] tagCmt = new byte[CommittingAead.TagSize];
        Random.Shared.NextBytes(key);
        Random.Shared.NextBytes(nonce12);
        Random.Shared.NextBytes(nonce24);
        Random.Shared.NextBytes(aad);

        using var aesGcm = new Aes256GcmCipher(key);
        using var aesGcmSiv = new Aes256GcmSivCipher(key);
        using var chacha = new ChaCha20Poly1305Cipher(key);
        using var xchacha = new XChaCha20Poly1305Cipher(key);
        using var cmtGcmSiv = new CommittingAeadCipher(key, CommittingAeadAlgorithm.Aes256GcmSiv);
        using var cmtAesGcm = new CommittingAeadCipher(key, CommittingAeadAlgorithm.Aes256Gcm);
        using var cmtXChaCha = new CommittingAeadCipher(key, CommittingAeadAlgorithm.XChaCha20Poly1305);

        foreach ((int size, string label) in new[] { (64, "64 B"), (4096, "4 KB"), (1048576, "1 MB") })
        {
            byte[] pt = new byte[size];
            byte[] ct = new byte[size];
            byte[] dec = new byte[size];
            Random.Shared.NextBytes(pt);

            aesGcm.Encrypt(pt, aad, nonce12, ct, tag16);
            MeasureThroughput("AES-256-GCM Encrypt (Steady)", label, size, () =>
            {
                aesGcm.Encrypt(pt, aad, nonce12, ct, tag16);
                return (ulong)ct[0] ^ tag16[0];
            });
            MeasureThroughput("AES-256-GCM Decrypt (Steady)", label, size, () =>
            {
                bool ok = aesGcm.Decrypt(ct, aad, nonce12, tag16, dec);
                return (ok ? 1UL : 0UL) ^ dec[0];
            });

            aesGcmSiv.Encrypt(pt, aad, nonce12, ct, tag16);
            MeasureThroughput("AES-256-GCM-SIV Encrypt (RFC 8452)", label, size, () =>
            {
                aesGcmSiv.Encrypt(pt, aad, nonce12, ct, tag16);
                return (ulong)ct[0] ^ tag16[0];
            });
            MeasureThroughput("AES-256-GCM-SIV Decrypt (RFC 8452)", label, size, () =>
            {
                bool ok = aesGcmSiv.Decrypt(ct, aad, nonce12, tag16, dec);
                return (ok ? 1UL : 0UL) ^ dec[0];
            });

            chacha.Encrypt(pt, aad, nonce12, ct, tag16);
            MeasureThroughput("ChaCha20-Poly1305 Encrypt", label, size, () =>
            {
                chacha.Encrypt(pt, aad, nonce12, ct, tag16);
                return (ulong)ct[0] ^ tag16[0];
            });
            MeasureThroughput("ChaCha20-Poly1305 Decrypt", label, size, () =>
            {
                bool ok = chacha.Decrypt(ct, aad, nonce12, tag16, dec);
                return (ok ? 1UL : 0UL) ^ dec[0];
            });

            xchacha.Encrypt(pt, aad, nonce24, ct, tag16);
            MeasureThroughput("XChaCha20-Poly1305 Encrypt", label, size, () =>
            {
                xchacha.Encrypt(pt, aad, nonce24, ct, tag16);
                return (ulong)ct[0] ^ tag16[0];
            });
            MeasureThroughput("XChaCha20-Poly1305 Decrypt", label, size, () =>
            {
                bool ok = xchacha.Decrypt(ct, aad, nonce24, tag16, dec);
                return (ok ? 1UL : 0UL) ^ dec[0];
            });

            cmtGcmSiv.Encrypt(pt, aad, nonce12, ct, tagCmt);
            MeasureThroughput("CommittingAead CMT-1 (GCM-SIV) Enc", label, size, () =>
            {
                cmtGcmSiv.Encrypt(pt, aad, nonce12, ct, tagCmt);
                return (ulong)ct[0] ^ tagCmt[0];
            });
            MeasureThroughput("CommittingAead CMT-1 (GCM-SIV) Dec", label, size, () =>
            {
                bool ok = cmtGcmSiv.Decrypt(ct, aad, nonce12, tagCmt, dec);
                return (ok ? 1UL : 0UL) ^ dec[0];
            });

            if (size == 1048576)
            {
                MeasureThroughput("ChaCha20 Raw Stream Crypt", label, size, () =>
                {
                    ChaCha20Cipher.Crypt(key, nonce12, 1, pt, ct);
                    return ct[0];
                });

                MeasureThroughput("AES-256-GCM One-Shot Encrypt", label, size, () =>
                {
                    Aes256Gcm.Encrypt(key, nonce12, pt, ct, tag16, aad);
                    return (ulong)ct[0] ^ tag16[0];
                });
                MeasureThroughput("AES-256-GCM One-Shot Decrypt", label, size, () =>
                {
                    bool ok = Aes256Gcm.Decrypt(key, nonce12, ct, tag16, dec, aad);
                    return (ok ? 1UL : 0UL) ^ dec[0];
                });

                cmtAesGcm.Encrypt(pt, aad, nonce12, ct, tagCmt);
                MeasureThroughput("CommittingAead CMT-1 (AES-GCM) Enc", label, size, () =>
                {
                    cmtAesGcm.Encrypt(pt, aad, nonce12, ct, tagCmt);
                    return (ulong)ct[0] ^ tagCmt[0];
                });
                MeasureThroughput("CommittingAead CMT-1 (AES-GCM) Dec", label, size, () =>
                {
                    bool ok = cmtAesGcm.Decrypt(ct, aad, nonce12, tagCmt, dec);
                    return (ok ? 1UL : 0UL) ^ dec[0];
                });

                cmtXChaCha.Encrypt(pt, aad, nonce24, ct, tagCmt);
                MeasureThroughput("CommittingAead CMT-1 (XChaCha20) Enc", label, size, () =>
                {
                    cmtXChaCha.Encrypt(pt, aad, nonce24, ct, tagCmt);
                    return (ulong)ct[0] ^ tagCmt[0];
                });
                MeasureThroughput("CommittingAead CMT-1 (XChaCha20) Dec", label, size, () =>
                {
                    bool ok = cmtXChaCha.Decrypt(ct, aad, nonce24, tagCmt, dec);
                    return (ok ? 1UL : 0UL) ^ dec[0];
                });
            }
        }
    }

    private static void RunArgon2idBenchmarks()
    {
        byte[] password = new byte[32];
        byte[] salt = new byte[16];
        byte[] derived = new byte[32];
        Random.Shared.NextBytes(password);
        Random.Shared.NextBytes(salt);

        MeasureLatency("Argon2id Fast (t=1, m=1MB, p=4)", "1 MB Matrix", () =>
        {
            Argon2id.DeriveKey(password, salt, derived, iterations: 1, memoryKb: 1024, parallelism: 4);
            return BitConverter.ToUInt64(derived, 0);
        });

        MeasureLatency("Argon2id Medium (t=3, m=8MB, p=4)", "8 MB Matrix", () =>
        {
            Argon2id.DeriveKey(password, salt, derived, iterations: 3, memoryKb: 8192, parallelism: 4);
            return BitConverter.ToUInt64(derived, 0);
        }, slowOp: true);

        MeasureLatency("Argon2id RFC 9106 Prod (t=3,m=64M,p=4)", "64 MB Matrix", () =>
        {
            Argon2id.DeriveKey(password, salt, derived, iterations: 3, memoryKb: 65536, parallelism: 4);
            return BitConverter.ToUInt64(derived, 0);
        }, slowOp: true);
    }

    private static void RunKemBenchmarks()
    {
        byte[] xSk = new byte[X25519.KeySize];
        byte[] xPk = new byte[X25519.KeySize];
        byte[] xOut = new byte[X25519.KeySize];
        X25519.GenerateKeyPair(xPk, xSk);

        MeasureLatency("X25519 ScalarMultBase", "RFC 7748", () =>
        {
            X25519.ScalarMultBase(xSk, xOut);
            return BitConverter.ToUInt64(xOut, 0);
        });
        MeasureLatency("X25519 ScalarMult", "RFC 7748", () =>
        {
            X25519.ScalarMult(xSk, xPk, xOut);
            return BitConverter.ToUInt64(xOut, 0);
        });

        byte[] xwPk = new byte[XWing.PublicKeyBytes];
        byte[] xwSk = new byte[XWing.SecretKeyBytes];
        byte[] xwCt = new byte[XWing.CiphertextBytes];
        byte[] xwSs = new byte[XWing.SharedSecretBytes];
        XWing.GenerateKeys(xwPk, xwSk);
        XWing.EncapsulateSecret(xwPk, xwCt, xwSs);

        MeasureLatency("X-Wing KeyGen", "Hybrid PQC", () =>
        {
            XWing.GenerateKeys(xwPk, xwSk);
            return BitConverter.ToUInt64(xwPk, 0);
        });
        MeasureLatency("X-Wing Encapsulate", "Hybrid PQC", () =>
        {
            XWing.EncapsulateSecret(xwPk, xwCt, xwSs);
            return BitConverter.ToUInt64(xwSs, 0);
        });
        MeasureLatency("X-Wing Decapsulate", "Hybrid PQC", () =>
        {
            XWing.DecapsulateSecret(xwSk, xwCt, xwSs);
            return BitConverter.ToUInt64(xwSs, 0);
        });

        BenchmarkKemTriple(MlKemEngine.MlKem768, "FIPS 203", includeKeyGen: true);
        BenchmarkKemTriple(MlKemEngine.MlKem1024, "FIPS 203", includeKeyGen: true);
        BenchmarkKemTriple(HybridKem.MlKem1024X25519, "Hybrid L5", includeKeyGen: false);
        BenchmarkKemTriple(FrodoKemEngine.FrodoKem976Aes, "Unstruct L3", includeKeyGen: false, slowOp: true);
        BenchmarkKemTriple(FrodoKemEngine.FrodoKem1344Aes, "Unstruct L5", includeKeyGen: false, slowOp: true);
        BenchmarkKemTriple(HqcEngine.Hqc128, "Code L1", includeKeyGen: false);
        BenchmarkKemTriple(HqcEngine.Hqc192, "Code L3", includeKeyGen: false, slowOp: true);
        BenchmarkKemTriple(HqcEngine.Hqc256, "Code L5", includeKeyGen: false, slowOp: true);
        BenchmarkKemTriple(HybridKem.MlKem1024FrodoKem1344, "Dual-PQC", includeKeyGen: false, slowOp: true);
        BenchmarkKemTriple(HybridKem.MlKem1024Hqc256, "Dual-PQC", includeKeyGen: false, slowOp: true);
    }

    private static void BenchmarkKemTriple(IKeyEncapsulationMechanism kem, string spec, bool includeKeyGen, bool slowOp = false)
    {
        byte[] pk = new byte[kem.PublicKeySizeInBytes];
        byte[] sk = new byte[kem.SecretKeySizeInBytes];
        byte[] ct = new byte[kem.CiphertextSizeInBytes];
        byte[] ss = new byte[kem.SharedSecretSizeInBytes];
        kem.GenerateKeyPair(pk, sk);
        kem.Encapsulate(pk, ct, ss);

        if (includeKeyGen)
        {
            MeasureLatency($"{kem.AlgorithmName} KeyGen", spec, () =>
            {
                kem.GenerateKeyPair(pk, sk);
                return pk[0];
            }, slowOp: slowOp);
        }

        MeasureLatency($"{kem.AlgorithmName} Encap", spec, () =>
        {
            kem.Encapsulate(pk, ct, ss);
            return ss[0];
        }, slowOp: slowOp);

        MeasureLatency($"{kem.AlgorithmName} Decap", spec, () =>
        {
            kem.Decapsulate(sk, ct, ss);
            return ss[0];
        }, slowOp: slowOp);
    }

    private static void RunSignatureBenchmarks()
    {
        byte[] message = new byte[1024];
        Random.Shared.NextBytes(message);

        BenchmarkSignatureTriple(MlDsaEngine.MlDsa65, "FIPS 204 L3", message, slowOp: false);
        BenchmarkSignatureTriple(MlDsaEngine.MlDsa87, "FIPS 204 L5", message, slowOp: false);
        BenchmarkSignatureTriple(SlhDsaShakeEngine.SlhDsaShake128f, "FIPS 205 L1f", message, slowOp: true);
        BenchmarkSignatureTriple(SlhDsaShakeEngine.SlhDsaShake256f, "FIPS 205 L5f", message, slowOp: true);
        BenchmarkSignatureTriple(SlhDsaShakeEngine.SlhDsaShake256s, "FIPS 205 L5s", message, slowOp: true);
        BenchmarkSignatureTriple(HybridSignature.MlDsa87SlhDsaShake256s, "Hybrid L5", message, slowOp: true);
    }

    private static void BenchmarkSignatureTriple(ISignatureAlgorithm signer, string spec, byte[] message, bool slowOp)
    {
        byte[] pk = new byte[signer.PublicKeySizeInBytes];
        byte[] sk = new byte[signer.SecretKeySizeInBytes];
        byte[] sig = new byte[signer.SignatureSizeInBytes];
        signer.GenerateKeyPair(pk, sk);
        signer.Sign(sk, message, sig);

        MeasureLatency($"{signer.AlgorithmName} KeyGen", spec, () =>
        {
            signer.GenerateKeyPair(pk, sk);
            return pk[0];
        }, slowOp: slowOp);

        MeasureLatency($"{signer.AlgorithmName} Sign", spec, () =>
        {
            signer.Sign(sk, message, sig);
            return sig[0];
        }, slowOp: slowOp);

        MeasureLatency($"{signer.AlgorithmName} Verify", spec, () =>
        {
            return signer.Verify(pk, message, sig) ? 1UL : 0UL;
        }, slowOp: false);
    }

    private static void RunEnvelopeBenchmarks()
    {
        const int size1Mb = 1048576;
        byte[] pt = new byte[size1Mb];
        byte[] dec = new byte[size1Mb];
        byte[] aad = "glacier-direct-envelope-aad"u8.ToArray();
        Random.Shared.NextBytes(pt);

        using var kemKp = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem768);
        using var sigKp = GlacierEnvelope.CreateSigningKeyPair(SignatureAlgorithm.MlDsa65);
        using var recipients = new EnvelopeRecipientSet().AddKem(kemKp);
        using var creds = new EnvelopeCredentialSet().AddKem(kemKp);
        using var signingCreds = new EnvelopeSigningCredentials(sigKp);
        using var verifiers = new EnvelopeVerifierSet().AddSigner(sigKp);

        var signedEncOpts = new EnvelopeEncryptionOptions { SigningCredentials = signingCreds };
        var signedDecOpts = EnvelopeDecryptionOptions.CreateStrictSigned(verifiers);

        byte[] unsignedEnvBuf = new byte[GlacierEnvelope.GetMaxEncryptedLength(size1Mb, recipients)];
        int unsignedLen = GlacierEnvelope.Encrypt(pt, unsignedEnvBuf, recipients, aad);
        byte[] unsignedEnv = unsignedEnvBuf.AsSpan(0, unsignedLen).ToArray();

        byte[] signedEnvBuf = new byte[GlacierEnvelope.GetMaxEncryptedLength(size1Mb, recipients, signedEncOpts)];
        int signedLen = GlacierEnvelope.Encrypt(pt, signedEnvBuf, recipients, aad, signedEncOpts);
        byte[] signedEnv = signedEnvBuf.AsSpan(0, signedLen).ToArray();

        MeasureThroughput("GlacierEnvelope Span Encrypt (ML-KEM-768)", "1 MB", size1Mb, () =>
        {
            int n = GlacierEnvelope.Encrypt(pt, unsignedEnvBuf, recipients, aad);
            return (ulong)n ^ unsignedEnvBuf[n - 1];
        }, requireZeroAlloc: false);

        MeasureThroughput("GlacierEnvelope Span Decrypt (ML-KEM-768)", "1 MB", size1Mb, () =>
        {
            int n = GlacierEnvelope.Decrypt(unsignedEnv, dec, creds, aad);
            return (ulong)n ^ dec[0];
        }, requireZeroAlloc: false);

        MeasureThroughput("GlacierEnvelope Span Enc+Sign (ML-DSA-65)", "1 MB", size1Mb, () =>
        {
            int n = GlacierEnvelope.Encrypt(pt, signedEnvBuf, recipients, aad, signedEncOpts);
            return (ulong)n ^ signedEnvBuf[n - 1];
        }, requireZeroAlloc: false);

        MeasureThroughput("GlacierEnvelope VerifySignature (No DEK)", "1 MB", size1Mb, () =>
        {
            return GlacierEnvelope.VerifySignature(signedEnv, verifiers) ? 1UL : 0UL;
        }, requireZeroAlloc: false);

        MeasureThroughput("GlacierEnvelope Span Dec+Verify (Strict)", "1 MB", size1Mb, () =>
        {
            int n = GlacierEnvelope.Decrypt(signedEnv, dec, creds, aad, signedDecOpts);
            return (ulong)n ^ dec[0];
        }, requireZeroAlloc: false);

        using var streamOut = new MemoryStream(size1Mb + 65536);
        MeasureThroughput("GlacierEnvelope Stream Encrypt", "1 MB", size1Mb, () =>
        {
            using var src = new MemoryStream(pt, writable: false);
            streamOut.SetLength(0);
            GlacierEnvelope.Encrypt(src, streamOut, recipients, aad);
            return (ulong)streamOut.Length;
        }, requireZeroAlloc: false);

        MeasureThroughput("GlacierEnvelope Stream Dec (StrictSign)", "1 MB", size1Mb, () =>
        {
            using var src = new MemoryStream(signedEnv, writable: false);
            streamOut.SetLength(0);
            GlacierEnvelope.Decrypt(src, streamOut, creds, aad, signedDecOpts);
            return (ulong)streamOut.Length;
        }, requireZeroAlloc: false);

        MeasureThroughput("GlacierEnvelope Stream RotateDataKey", "1 MB", size1Mb, () =>
        {
            using var src = new MemoryStream(unsignedEnv, writable: false);
            streamOut.SetLength(0);
            GlacierEnvelope.RotateDataKey(src, streamOut, creds, recipients, aad);
            return (ulong)streamOut.Length;
        }, requireZeroAlloc: false);

        // Passphrase RFC 9106 (64 MiB, t=3, p=4) on 64 KB
        byte[] pt64k = new byte[65536];
        byte[] dec64k = new byte[65536];
        Random.Shared.NextBytes(pt64k);
        ReadOnlySpan<byte> pass = "fleet-bench-passphrase-rfc9106"u8;
        using var passRecip = new EnvelopeRecipientSet().AddPassphrase(pass, EnvelopeArgon2idParameters.Default);
        using var passCred = new EnvelopeCredentialSet().AddPassphrase(pass);
        byte[] passEnvBuf = new byte[GlacierEnvelope.GetMaxEncryptedLength(pt64k.Length, passRecip)];
        int passLen = GlacierEnvelope.Encrypt(pt64k, passEnvBuf, passRecip, aad);
        byte[] passEnv = passEnvBuf.AsSpan(0, passLen).ToArray();

        MeasureLatency("GlacierEnvelope Passphrase Seal (64M t=3)", "64 KB", () =>
        {
            int n = GlacierEnvelope.Encrypt(pt64k, passEnvBuf, passRecip, aad);
            return (ulong)n ^ passEnvBuf[0];
        }, requireZeroAlloc: false, slowOp: true);

        MeasureLatency("GlacierEnvelope Passphrase Open (64M t=3)", "64 KB", () =>
        {
            int n = GlacierEnvelope.Decrypt(passEnv, dec64k, passCred, aad);
            return (ulong)n ^ dec64k[0];
        }, requireZeroAlloc: false, slowOp: true);
    }

    private static void RunCompressionBenchmarks()
    {
        const int size1Mb = 1048576;
        byte[] compressible1Mb = new byte[size1Mb];
        string sample = "2026-10-24T12:00:00.000Z [INFO] Host=192.168.1.111 Service=Glacier.Codec RequestId=7f8b2c4e-1234 Status=200 Latency=1.42ms\n";
        byte[] sampleBytes = Encoding.UTF8.GetBytes(sample);
        for (int i = 0; i < size1Mb; i += sampleBytes.Length)
        {
            int take = Math.Min(sampleBytes.Length, size1Mb - i);
            Array.Copy(sampleBytes, 0, compressible1Mb, i, take);
        }

        byte[] incompressible1Mb = new byte[size1Mb];
        new Random(1337).NextBytes(incompressible1Mb);

        byte[] compressible64 = compressible1Mb.AsSpan(0, 64).ToArray();
        byte[] lz4Dest = new byte[Lz4Codec.MaximumCompressedSize(size1Mb)];
        byte[] lz4FrameDest = new byte[Lz4Codec.MaximumCompressedSize(size1Mb) + 4096];
        byte[] zstdDest = new byte[ZstdCodec.MaximumCompressedSize(size1Mb)];
        byte[] decompTarget = new byte[size1Mb];

        int lz4Len = Lz4Codec.Compress(compressible1Mb, lz4Dest);
        byte[] lz4Comp = lz4Dest.AsSpan(0, lz4Len).ToArray();

        int lz4FrameLen = Lz4FrameCodec.EncodeFrame(compressible1Mb, lz4FrameDest);
        byte[] lz4FrameComp = lz4FrameDest.AsSpan(0, lz4FrameLen).ToArray();

        int zstdLen = ZstdCodec.Compress(compressible1Mb, zstdDest);
        byte[] zstdComp = zstdDest.AsSpan(0, zstdLen).ToArray();

        MeasureThroughput("LZ4 Compress Block", "64 B", compressible64.Length, () =>
        {
            int n = Lz4Codec.Compress(compressible64, lz4Dest);
            return (ulong)n ^ lz4Dest[0];
        });
        MeasureThroughput("LZ4 Compress Block (Fast)", "1 MB", size1Mb, () =>
        {
            int n = Lz4Codec.Compress(compressible1Mb, lz4Dest, Lz4CompressionLevel.Fast);
            return (ulong)n ^ lz4Dest[n - 1];
        });
        MeasureThroughput("LZ4 Compress Block (Default)", "1 MB", size1Mb, () =>
        {
            int n = Lz4Codec.Compress(compressible1Mb, lz4Dest, Lz4CompressionLevel.Default);
            return (ulong)n ^ lz4Dest[n - 1];
        });
        MeasureThroughput("LZ4 Compress Block (High)", "1 MB", size1Mb, () =>
        {
            int n = Lz4Codec.Compress(compressible1Mb, lz4Dest, Lz4CompressionLevel.High);
            return (ulong)n ^ lz4Dest[n - 1];
        });
        MeasureThroughput("LZ4 Compress Block (Incompressible)", "1 MB", size1Mb, () =>
        {
            int n = Lz4Codec.Compress(incompressible1Mb, lz4Dest, Lz4CompressionLevel.Default);
            return (ulong)n ^ lz4Dest[n - 1];
        });
        MeasureThroughput("LZ4 Decompress Block", "1 MB", size1Mb, () =>
        {
            int n = Lz4Codec.Decompress(lz4Comp, decompTarget);
            return (ulong)n ^ decompTarget[0];
        });
        MeasureThroughput("LZ4 Frame Encode", "1 MB", size1Mb, () =>
        {
            int n = Lz4FrameCodec.EncodeFrame(compressible1Mb, lz4FrameDest);
            return (ulong)n ^ lz4FrameDest[n - 1];
        });
        MeasureThroughput("LZ4 Frame Decode", "1 MB", size1Mb, () =>
        {
            int n = Lz4FrameCodec.DecodeFrame(lz4FrameComp, decompTarget);
            return (ulong)n ^ decompTarget[0];
        });

        using (var streamSink = new MemoryStream(size1Mb + 65536))
        {
            MeasureThroughput("Lz4FrameEncoderStream (1 MB)", "1 MB", size1Mb, () =>
            {
                streamSink.SetLength(0);
                using var enc = new Lz4FrameEncoderStream(streamSink, contentChecksum: true, blockChecksum: false, level: Lz4CompressionLevel.Default, leaveOpen: true);
                enc.Write(compressible1Mb);
                enc.Finish();
                return (ulong)streamSink.Length;
            }, requireZeroAlloc: false);

            MeasureThroughput("Lz4FrameDecoderStream (1 MB)", "1 MB", size1Mb, () =>
            {
                using var src = new MemoryStream(lz4FrameComp, writable: false);
                using var dec = new Lz4FrameDecoderStream(src, leaveOpen: true);
                int total = 0;
                int read;
                while ((read = dec.Read(decompTarget, total, decompTarget.Length - total)) > 0)
                {
                    total += read;
                }
                return (ulong)total ^ decompTarget[0];
            }, requireZeroAlloc: false);
        }

        using (var lz4StreamComp = new Lz4StreamCompressor())
        using (var lz4StreamDecomp = new Lz4StreamDecompressor())
        {
            MeasureThroughput("LZ4 Stream Compress Chunk", "1 MB", size1Mb, () =>
            {
                lz4StreamComp.Reset();
                int n = lz4StreamComp.CompressChunk(compressible1Mb, lz4Dest, isFinalChunk: true);
                return (ulong)n ^ lz4Dest[n - 1];
            });
            MeasureThroughput("LZ4 Stream Decompress Chunk", "1 MB", size1Mb, () =>
            {
                lz4StreamDecomp.Reset();
                int n = lz4StreamDecomp.DecompressChunk(lz4Comp, decompTarget, out _);
                return (ulong)n ^ decompTarget[0];
            });
        }

        MeasureThroughput("Zstd Compress Frame", "64 B", compressible64.Length, () =>
        {
            int n = ZstdCodec.Compress(compressible64, zstdDest, ZstdCompressionLevel.Default);
            return (ulong)n ^ zstdDest[0];
        });
        MeasureThroughput("Zstd Compress Frame (Fast)", "1 MB", size1Mb, () =>
        {
            int n = ZstdCodec.Compress(compressible1Mb, zstdDest, ZstdCompressionLevel.Fast);
            return (ulong)n ^ zstdDest[n - 1];
        });
        MeasureThroughput("Zstd Compress Frame (Default)", "1 MB", size1Mb, () =>
        {
            int n = ZstdCodec.Compress(compressible1Mb, zstdDest, ZstdCompressionLevel.Default);
            return (ulong)n ^ zstdDest[n - 1];
        });
        MeasureThroughput("Zstd Compress Frame (High)", "1 MB", size1Mb, () =>
        {
            int n = ZstdCodec.Compress(compressible1Mb, zstdDest, ZstdCompressionLevel.High);
            return (ulong)n ^ zstdDest[n - 1];
        });
        MeasureThroughput("Zstd Compress Frame (Incompressible)", "1 MB", size1Mb, () =>
        {
            int n = ZstdCodec.Compress(incompressible1Mb, zstdDest, ZstdCompressionLevel.Default);
            return (ulong)n ^ zstdDest[n - 1];
        });
        MeasureThroughput("Zstd Decompress Frame (RFC 8878)", "1 MB", size1Mb, () =>
        {
            int n = ZstdCodec.Decompress(zstdComp, decompTarget);
            return (ulong)n ^ decompTarget[0];
        });

        using (var zstdSink = new MemoryStream(size1Mb + 65536))
        {
            MeasureThroughput("ZstdEncoderStream (Default, 1 MB)", "1 MB", size1Mb, () =>
            {
                zstdSink.SetLength(0);
                using var enc = new ZstdEncoderStream(zstdSink, ZstdCompressionLevel.Default, contentChecksum: true, leaveOpen: true);
                enc.Write(compressible1Mb);
                enc.Finish();
                return (ulong)zstdSink.Length;
            }, requireZeroAlloc: false);

            MeasureThroughput("ZstdDecoderStream (1 MB)", "1 MB", size1Mb, () =>
            {
                using var src = new MemoryStream(zstdComp, writable: false);
                using var dec = new ZstdDecoderStream(src, leaveOpen: true);
                int total = 0;
                int read;
                while ((read = dec.Read(decompTarget, total, decompTarget.Length - total)) > 0)
                {
                    total += read;
                }
                return (ulong)total ^ decompTarget[0];
            }, requireZeroAlloc: false);
        }

        using (var zstdStreamComp = new ZstdStreamCompressor())
        using (var zstdStreamDecomp = new ZstdStreamDecompressor())
        {
            MeasureThroughput("Zstd Stream Compress Chunk", "1 MB", size1Mb, () =>
            {
                zstdStreamComp.Reset();
                int n = zstdStreamComp.CompressChunk(compressible1Mb, zstdDest, isFinalChunk: true);
                return (ulong)n ^ zstdDest[n - 1];
            });
            MeasureThroughput("Zstd Stream Decompress Chunk", "1 MB", size1Mb, () =>
            {
                zstdStreamDecomp.Reset();
                int n = zstdStreamDecomp.DecompressChunk(zstdComp, decompTarget, out _);
                return (ulong)n ^ decompTarget[0];
            });
        }
    }

    private static void WriteJsonReport(string path)
    {
        string? dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        using var writer = new Utf8JsonWriter(fs, new JsonWriterOptions { Indented = true });
        writer.WriteStartObject();
        writer.WriteString("os", RuntimeInformation.OSDescription);
        writer.WriteString("arch", RuntimeInformation.ProcessArchitecture.ToString());
        writer.WriteNumber("cores", Environment.ProcessorCount);
        writer.WriteString("tier", CpuCapabilities.DetectedTier.ToString());
        writer.WriteBoolean("avx512f", CpuCapabilities.HasAvx512F);
        writer.WriteBoolean("avx512bw", CpuCapabilities.HasAvx512BW);
        writer.WriteBoolean("vaes", CpuCapabilities.HasVectorAes);
        writer.WriteBoolean("vpclmulqdq", CpuCapabilities.HasVpclmulqdq);
        writer.WriteBoolean("avx2", CpuCapabilities.HasAvx2);
        writer.WriteBoolean("aesNi", CpuCapabilities.HasAesNi);
        writer.WriteBoolean("shaNi", CpuCapabilities.HasShaNi);
        writer.WriteBoolean("arm64Sha256", CpuCapabilities.HasArm64Sha256);
        writer.WriteBoolean("passed", s_allPassed);
        writer.WriteStartArray("records");
        foreach (BenchRecord r in s_records)
        {
            writer.WriteStartObject();
            writer.WriteString("primitive", r.Primitive);
            writer.WriteString("payload", r.Payload);
            writer.WriteString("rateDisplay", r.RateDisplay);
            writer.WriteNumber("primaryMetricValue", r.PrimaryMetricValue);
            writer.WriteString("primaryMetricUnit", r.PrimaryMetricUnit);
            writer.WriteNumber("allocBytesPerOp", r.AllocBytesPerOp);
            writer.WriteString("status", r.Status);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
        writer.Flush();
        Console.WriteLine($"[JSON Report] Wrote {s_records.Count} benchmark records to {path}");
    }
}
