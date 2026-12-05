namespace Glacier.Codec.Tests;

using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Cryptography.EllipticCurve;
using Glacier.Codec.Cryptography.PostQuantum;
using Xunit;

/// <summary>
/// Statistical constant-time side-channel verification suite based on paired randomized dudect:
/// measures interleaved randomized pairs (Class 0 vs Class 1 back-to-back) to cancel VM drift,
/// applies 95th-percentile |diff| outlier cropping, and evaluates the paired t-statistic.
/// </summary>
[Trait("Category", "ConstantTime")]
public sealed class ConstantTimeTests
{
    private const double ConstantTimeThreshold = 10.0;

    private static double MeasurePairedT(
        Action class0,
        Action class1,
        int warmupRounds = 400,
        int pairsPerRun = 1500)
    {
        var warmupClock = Stopwatch.StartNew();
        for (int i = 0; i < warmupRounds; i++)
        {
            class0();
            class1();
        }
        for (int extra = 0; extra < 4096 && warmupClock.ElapsedMilliseconds < 60; extra++)
        {
            class0();
            class1();
        }

        long[] diffs = new long[pairsPerRun];
        long[] absDiffs = new long[pairsPerRun];
        var rng = new Random(0x5EED_D0DE);

        for (int i = 0; i < pairsPerRun; i++)
        {
            long d0, d1;
            if ((rng.Next() & 1) == 0)
            {
                long a0 = Stopwatch.GetTimestamp();
                class0();
                long a1 = Stopwatch.GetTimestamp();
                long b0 = Stopwatch.GetTimestamp();
                class1();
                long b1 = Stopwatch.GetTimestamp();
                d0 = a1 - a0;
                d1 = b1 - b0;
            }
            else
            {
                long b0 = Stopwatch.GetTimestamp();
                class1();
                long b1 = Stopwatch.GetTimestamp();
                long a0 = Stopwatch.GetTimestamp();
                class0();
                long a1 = Stopwatch.GetTimestamp();
                d0 = a1 - a0;
                d1 = b1 - b0;
            }

            long diff = d0 - d1;
            diffs[i] = diff;
            absDiffs[i] = diff < 0 ? -diff : diff;
        }

        return ComputeTrimmedPairedT(diffs, absDiffs);
    }

    private static double ComputeTrimmedPairedT(long[] diffs, long[] absDiffs)
    {
        // Crop upper 5% largest |diff| outliers to filter OS preemption spikes
        Array.Sort(absDiffs);
        long cutoff = absDiffs[(int)(diffs.Length * 0.95)];

        long n = 0;
        double mean = 0;
        double m2 = 0;

        for (int i = 0; i < diffs.Length; i++)
        {
            long d = diffs[i];
            long absD = d < 0 ? -d : d;
            if (absD > cutoff)
            {
                continue;
            }

            n++;
            double delta = d - mean;
            mean += delta / n;
            m2 += delta * (d - mean);
        }

        if (n < 30)
        {
            return 0.0;
        }

        double variance = m2 / (n - 1);
        double se = Math.Sqrt(variance / n);
        return se <= 1e-12 ? 0.0 : mean / se;
    }

    private static void AssertConstantTime(Action class0, Action class1, int pairs = 1500)
    {
        double minAbsT = double.MaxValue;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            double t = Math.Abs(MeasurePairedT(class0, class1, warmupRounds: 400, pairsPerRun: pairs));
            if (t < minAbsT)
            {
                minAbsT = t;
            }
            if (t < ConstantTimeThreshold)
            {
                return;
            }
        }

        Assert.Fail($"Potential timing side-channel detected: minimum |t| = {minAbsT:F2} >= {ConstantTimeThreshold:F1} across 3 trials.");
    }

    private static double MeasurePairedTPrepared(
        Action prep0,
        Action prep1,
        Action target,
        int warmupRounds = 400,
        int pairsPerRun = 1200)
    {
        var warmupClock = Stopwatch.StartNew();
        for (int i = 0; i < warmupRounds; i++)
        {
            prep0(); target();
            prep1(); target();
        }
        for (int extra = 0; extra < 4096 && warmupClock.ElapsedMilliseconds < 60; extra++)
        {
            prep0(); target();
            prep1(); target();
        }

        long[] diffs = new long[pairsPerRun];
        long[] absDiffs = new long[pairsPerRun];
        var rng = new Random(0x5EED_D0DE);

        for (int i = 0; i < pairsPerRun; i++)
        {
            long d0, d1;
            if ((rng.Next() & 1) == 0)
            {
                prep0();
                long a0 = Stopwatch.GetTimestamp();
                target();
                long a1 = Stopwatch.GetTimestamp();
                prep1();
                long b0 = Stopwatch.GetTimestamp();
                target();
                long b1 = Stopwatch.GetTimestamp();
                d0 = a1 - a0;
                d1 = b1 - b0;
            }
            else
            {
                prep1();
                long b0 = Stopwatch.GetTimestamp();
                target();
                long b1 = Stopwatch.GetTimestamp();
                prep0();
                long a0 = Stopwatch.GetTimestamp();
                target();
                long a1 = Stopwatch.GetTimestamp();
                d0 = a1 - a0;
                d1 = b1 - b0;
            }

            long diff = d0 - d1;
            diffs[i] = diff;
            absDiffs[i] = diff < 0 ? -diff : diff;
        }

        return ComputeTrimmedPairedT(diffs, absDiffs);
    }

    private static void AssertConstantTimePrepared(Action prep0, Action prep1, Action target, int pairs = 1200)
    {
        double minAbsT = double.MaxValue;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            double t = Math.Abs(MeasurePairedTPrepared(prep0, prep1, target, warmupRounds: 400, pairsPerRun: pairs));
            if (t < minAbsT)
            {
                minAbsT = t;
            }
            if (t < ConstantTimeThreshold)
            {
                return;
            }
        }

        Assert.Fail($"Potential timing side-channel detected: minimum |t| = {minAbsT:F2} >= {ConstantTimeThreshold:F1} across 3 trials.");
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void RunAesGcmDecryptBatch(
        Aes256GcmCipher cipher,
        byte[] ct,
        byte[] nonce,
        byte[] tag,
        byte[] outPt)
    {
        int ok = 0;
        for (int r = 0; r < 32; r++)
        {
            ok += cipher.Decrypt(ct, default, nonce, tag, outPt) ? 1 : 0;
        }
        s_sink = ok;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void RunSamplePolyCbd2Batch(byte[] seed, short[] poly)
    {
        int acc = 0;
        for (int r = 0; r < 64; r++)
        {
            KeccakSponge.SamplePolyCBD_2(seed, poly);
            acc += poly[0];
        }
        s_sink = acc;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool LeakyByteEquals(byte[] a, byte[] b)
    {
        for (int i = 0; i < a.Length; i++)
        {
            if (a[i] != b[i])
            {
                return false;
            }
        }
        return true;
    }

    private static volatile int s_sink;

    [Fact]
    public void Dudect_DetectsDeliberateEarlyExitLeak()
    {
        byte[] baseline = new byte[16384];
        byte[] match = new byte[16384];
        byte[] earlyDiff = new byte[16384];
        earlyDiff[0] = 0xFF;

        double t = MeasurePairedT(
            () =>
            {
                int acc = 0;
                for (int i = 0; i < 8; i++) acc += LeakyByteEquals(baseline, earlyDiff) ? 1 : 0;
                s_sink = acc;
            },
            () =>
            {
                int acc = 0;
                for (int i = 0; i < 8; i++) acc += LeakyByteEquals(baseline, match) ? 1 : 0;
                s_sink = acc;
            },
            warmupRounds: 300,
            pairsPerRun: 1000);

        Assert.True(Math.Abs(t) > ConstantTimeThreshold,
            $"Expected dudect harness to detect deliberate early-exit leak (|t|={Math.Abs(t):F2}).");
    }

    [Fact]
    public void Dudect_MlKem768_Decapsulate_ValidVsTampered_IsConstantTime()
    {
        var kem = MlKemEngine.MlKem768;
        byte[] pk = new byte[MlKem768.PublicKeyBytes];
        byte[] sk = new byte[MlKem768.SecretKeyBytes];
        kem.GenerateKeyPair(pk, sk);

        byte[] ctValid = new byte[MlKem768.CiphertextBytes];
        byte[] ssOut = new byte[MlKem768.SharedSecretBytes];
        kem.Encapsulate(pk, ctValid, ssOut);

        byte[] ctTampered = (byte[])ctValid.Clone();
        ctTampered[0] ^= 0xFF;
        ctTampered[500] ^= 0x55;

        AssertConstantTime(
            () =>
            {
                kem.Decapsulate(sk, ctValid, ssOut);
                s_sink = ssOut[0];
            },
            () =>
            {
                kem.Decapsulate(sk, ctTampered, ssOut);
                s_sink = ssOut[0];
            },
            pairs: 1000);
    }

    [Fact]
    public void Dudect_X25519_ScalarMult_LowVsHighHammingWeight_IsConstantTime()
    {
        byte[] lowWeightScalar = new byte[32];
        byte[] highWeightScalar = new byte[32];
        Array.Fill(highWeightScalar, (byte)0xFF);

        byte[] uCoord = new byte[32];
        uCoord[0] = 9;
        byte[] outBuf = new byte[32];

        AssertConstantTime(
            () =>
            {
                X25519.ScalarMult(lowWeightScalar, uCoord, outBuf);
                s_sink = outBuf[0];
            },
            () =>
            {
                X25519.ScalarMult(highWeightScalar, uCoord, outBuf);
                s_sink = outBuf[0];
            },
            pairs: 800);
    }

    [Fact]
    public void Dudect_KeccakSponge_SamplePolyCBD2_ZeroVsNegativeHeavy_IsConstantTime()
    {
        // Equal Hamming weight (4 bits/byte): 0x33 -> +2 (never wraps) vs 0xCC -> -2 (always wraps +3329)
        byte[] positiveSeed = new byte[128];
        Array.Fill(positiveSeed, (byte)0x33);
        byte[] negativeHeavySeed = new byte[128];
        Array.Fill(negativeHeavySeed, (byte)0xCC);
        byte[] workingSeed = new byte[128];
        short[] poly = new short[256];

        // Single target delegate + shared workingSeed address prevents dual-closure and
        // distinct cache-line alignment bias on Zen 3/3+ CPUs (e.g., Ryzen 9 6900HX).
        AssertConstantTimePrepared(
            () => Buffer.BlockCopy(positiveSeed, 0, workingSeed, 0, 128),
            () => Buffer.BlockCopy(negativeHeavySeed, 0, workingSeed, 0, 128),
            () => RunSamplePolyCbd2Batch(workingSeed, poly),
            pairs: 1200);
    }

    [Fact]
    public void Dudect_Aes256Gcm_Decrypt_TagMismatchFirstVsLastByte_IsConstantTime()
    {
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        byte[] pt = new byte[256];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(nonce);
        RandomNumberGenerator.Fill(pt);

        byte[] ct = new byte[256];
        byte[] tag = new byte[16];
        using var cipher = new Aes256GcmCipher(key);
        cipher.Encrypt(pt, default, nonce, ct, tag);

        byte[] badTagFirst = (byte[])tag.Clone();
        badTagFirst[0] ^= 0x01;
        byte[] badTagLast = (byte[])tag.Clone();
        badTagLast[15] ^= 0x01;
        byte[] workingTag = new byte[16];
        byte[] outPt = new byte[256];

        // Use a single target delegate + shared workingTag address so both classes execute
        // identical instruction/cache-line layouts on every CPU (including Zen 3 op-cache).
        AssertConstantTimePrepared(
            () => Buffer.BlockCopy(badTagFirst, 0, workingTag, 0, 16),
            () => Buffer.BlockCopy(badTagLast, 0, workingTag, 0, 16),
            () => RunAesGcmDecryptBatch(cipher, ct, nonce, workingTag, outPt),
            pairs: 1200);
    }

    [Fact]
    public void Dudect_AesGcmKernelScalar_BitslicedEncryptBlock_ZeroVsHighEntropy_IsConstantTime()
    {
        byte[] rkZero = new byte[240];
        byte[] rkRandom = new byte[240];
        RandomNumberGenerator.Fill(rkRandom);

        byte[] zeroBlock = new byte[16];
        byte[] randomBlock = new byte[16];
        RandomNumberGenerator.Fill(randomBlock);

        byte[] dst = new byte[16];

        AssertConstantTime(
            () =>
            {
                int acc = 0;
                for (int r = 0; r < 8; r++)
                {
                    AesGcmKernelScalar.EncryptBlock(rkZero, zeroBlock, dst);
                    acc += dst[0];
                }
                s_sink = acc;
            },
            () =>
            {
                int acc = 0;
                for (int r = 0; r < 8; r++)
                {
                    AesGcmKernelScalar.EncryptBlock(rkRandom, randomBlock, dst);
                    acc += dst[0];
                }
                s_sink = acc;
            },
            pairs: 1000);
    }

    [Fact]
    public void Dudect_FrodoKem976_Decapsulate_ValidVsTamperedCiphertext_IsConstantTime()
    {
        FrodoKem976Aes kem = FrodoKemEngine.FrodoKem976Aes;
        byte[] pk = new byte[kem.PublicKeySizeInBytes];
        byte[] sk = new byte[kem.SecretKeySizeInBytes];
        kem.GenerateKeyPair(pk, sk);

        byte[] validCt = new byte[kem.CiphertextSizeInBytes];
        byte[] ssValid = new byte[kem.SharedSecretSizeInBytes];
        kem.Encapsulate(pk, validCt, ssValid);

        byte[] tamperedCt = (byte[])validCt.Clone();
        tamperedCt[0] ^= 0xFF;
        tamperedCt[kem.CiphertextSizeInBytes - 1] ^= 0x01;
        byte[] ssOut = new byte[kem.SharedSecretSizeInBytes];

        AssertConstantTime(
            () =>
            {
                kem.Decapsulate(sk, validCt, ssOut);
                s_sink = ssOut[0];
            },
            () =>
            {
                kem.Decapsulate(sk, tamperedCt, ssOut);
                s_sink = ssOut[0];
            },
            pairs: 120);
    }

    [Fact]
    public void Dudect_Hqc128_Decapsulate_ValidVsTamperedCiphertext_IsConstantTime()
    {
        Hqc128 kem = HqcEngine.Hqc128;
        byte[] pk = new byte[Hqc128.PublicKeyBytes];
        byte[] sk = new byte[Hqc128.SecretKeyBytes];
        kem.GenerateKeyPair(pk, sk);

        byte[] validCt = new byte[Hqc128.CiphertextBytes];
        byte[] ssValid = new byte[Hqc128.SharedSecretBytes];
        kem.Encapsulate(pk, validCt, ssValid);

        byte[] tamperedCt = (byte[])validCt.Clone();
        tamperedCt[0] ^= 0xFF;
        tamperedCt[Hqc128.CiphertextBytes - 1] ^= 0x01;
        byte[] ssOut = new byte[Hqc128.SharedSecretBytes];

        AssertConstantTime(
            () =>
            {
                kem.Decapsulate(sk, validCt, ssOut);
                s_sink = ssOut[0];
            },
            () =>
            {
                kem.Decapsulate(sk, tamperedCt, ssOut);
                s_sink = ssOut[0];
            },
            pairs: 250);
    }
}
