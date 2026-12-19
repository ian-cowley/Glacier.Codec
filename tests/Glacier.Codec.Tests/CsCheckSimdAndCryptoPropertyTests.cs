namespace Glacier.Codec.Tests;

using System;
using System.Security.Cryptography;
using CsCheck;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Compression.Zstd;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Hashing;
using Glacier.Codec.Hashing.Blake3;
using Xunit;

/// <summary>
/// Deterministic CsCheck property-based SIMD == scalar equivalence, algebraic NTT,
/// and compression/crypto round-trip shrinking suite (Phase 2).
/// </summary>
public sealed unsafe class CsCheckSimdAndCryptoPropertyTests
{
    private static readonly int[] PrimeLengths = [0, 1, 2, 3, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 257, 1021];

    private static int CanonicalMod(int v, int q)
    {
        int r = v % q;
        return r < 0 ? r + q : r;
    }

    private static int[] SchoolbookNegacyclicMul(ReadOnlySpan<short> f, ReadOnlySpan<short> g, int q)
    {
        int n = f.Length;
        int[] res = new int[n];
        for (int i = 0; i < n; i++)
        {
            for (int j = 0; j < n; j++)
            {
                int prod = (f[i] * g[j]) % q;
                int k = i + j;
                if (k < n) res[k] = (res[k] + prod) % q;
                else res[k - n] = (res[k - n] - prod + q) % q;
            }
        }
        return res;
    }

    [Fact]
    public void MlKemNtt_SimdMatchesScalar_Involution_And_NegacyclicSchoolbookConvolution()
    {
        var polyGen = Gen.Short[0, NttTransform.Q - 1].Array[256];
        Gen.Select(polyGen, polyGen).Sample((f, g) =>
        {
            short[] fScalar = (short[])f.Clone();
            short[] fDisp = (short[])f.Clone();
            NttTransformScalar.ForwardNtt(fScalar, NttTransform.Zetas);
            NttTransform.ForwardNtt(fDisp);

            for (int i = 0; i < 256; i++)
            {
                Assert.Equal(CanonicalMod(fScalar[i], NttTransform.Q), CanonicalMod(fDisp[i], NttTransform.Q));
            }

            if (Glacier.Codec.Hardware.CpuCapabilities.HasAvx2)
            {
                short[] fAvx2 = (short[])f.Clone();
                NttTransformAvx2.ForwardNtt(fAvx2, NttTransform.ZetasMont);
                for (int i = 0; i < 256; i++)
                    Assert.Equal(CanonicalMod(fScalar[i], NttTransform.Q), CanonicalMod(fAvx2[i], NttTransform.Q));
            }

            if (Glacier.Codec.Hardware.CpuCapabilities.HasAvx512BW && Glacier.Codec.Hardware.CpuCapabilities.HasVector512)
            {
                short[] fAvx512 = (short[])f.Clone();
                NttTransformAvx512.ForwardNtt(fAvx512, NttTransform.ZetasMont);
                for (int i = 0; i < 256; i++)
                    Assert.Equal(CanonicalMod(fScalar[i], NttTransform.Q), CanonicalMod(fAvx512[i], NttTransform.Q));
            }

            // Involution: InverseNtt(ForwardNtt(f)) == f (mod q)
            NttTransform.InverseNtt(fDisp);
            for (int i = 0; i < 256; i++)
                Assert.Equal(CanonicalMod(f[i], NttTransform.Q), CanonicalMod(fDisp[i], NttTransform.Q));

            // Negacyclic convolution homomorphism
            short[] fHat = (short[])f.Clone();
            short[] gHat = (short[])g.Clone();
            short[] hHat = new short[256];
            NttTransform.ForwardNtt(fHat);
            NttTransform.ForwardNtt(gHat);
            NttTransform.MultiplyNTTs(fHat, gHat, hHat);
            NttTransform.InverseNtt(hHat);

            int[] schoolbook = SchoolbookNegacyclicMul(f, g, NttTransform.Q);
            for (int i = 0; i < 256; i++)
                Assert.Equal(schoolbook[i], CanonicalMod(hHat[i], NttTransform.Q));
        }, seed: "000000000011", iter: 100);
    }

    private static int[] SchoolbookNegacyclicMulLong(ReadOnlySpan<int> f, ReadOnlySpan<int> g, int q)
    {
        int n = f.Length;
        long[] res = new long[n];
        for (int i = 0; i < n; i++)
        {
            long fi = f[i];
            for (int j = 0; j < n; j++)
            {
                long prod = (fi * g[j]) % q;
                int k = i + j;
                if (k < n) res[k] = (res[k] + prod) % q;
                else res[k - n] = (res[k - n] - prod + q) % q;
            }
        }
        int[] outArr = new int[n];
        for (int i = 0; i < n; i++) outArr[i] = CanonicalMod((int)(res[i] % q), q);
        return outArr;
    }

    [Fact]
    public void MlDsaNtt_Involution_Linearity_And_NegacyclicSchoolbookConvolution()
    {
        var polyGen = Gen.Int[0, MlDsaEngine.Q - 1].Array[MlDsaEngine.N];
        Gen.Select(polyGen, polyGen).Sample((a, b) =>
        {
            int[] aNtt = (int[])a.Clone();
            MlDsaEngine.PolyNtt(aNtt);

            int[] aRt = (int[])aNtt.Clone();
            MlDsaEngine.PolyInvNtt(aRt);
            for (int i = 0; i < MlDsaEngine.N; i++)
                Assert.Equal(a[i], CanonicalMod(aRt[i], MlDsaEngine.Q));

            int[] bNtt = (int[])b.Clone();
            MlDsaEngine.PolyNtt(bNtt);

            int[] sum = new int[MlDsaEngine.N];
            for (int i = 0; i < MlDsaEngine.N; i++)
                sum[i] = (a[i] + b[i]) % MlDsaEngine.Q;
            MlDsaEngine.PolyNtt(sum);

            for (int i = 0; i < MlDsaEngine.N; i++)
            {
                Assert.Equal(CanonicalMod(aNtt[i] + bNtt[i], MlDsaEngine.Q), CanonicalMod(sum[i], MlDsaEngine.Q));
            }

            // Negacyclic convolution homomorphism: InvNtt(Ntt(a) .* Ntt(b)) == schoolbook(a, b) mod (X^256 + 1, Q)
            int[] prodHat = new int[MlDsaEngine.N];
            for (int i = 0; i < MlDsaEngine.N; i++)
                prodHat[i] = CanonicalMod((int)(((long)CanonicalMod(aNtt[i], MlDsaEngine.Q) * CanonicalMod(bNtt[i], MlDsaEngine.Q)) % MlDsaEngine.Q), MlDsaEngine.Q);

            if (MlDsaNtt.IsAvx2Supported)
            {
                int[] avx2Prod = new int[MlDsaEngine.N];
                MlDsaNtt.PolyPointwiseMulAvx2(aNtt, bNtt, avx2Prod);
                for (int i = 0; i < MlDsaEngine.N; i++)
                    Assert.Equal(prodHat[i], CanonicalMod(avx2Prod[i], MlDsaEngine.Q));
            }
            if (MlDsaNtt.IsAvx512Supported)
            {
                int[] avx512Prod = new int[MlDsaEngine.N];
                MlDsaNtt.PolyPointwiseMulAvx512(aNtt, bNtt, avx512Prod);
                for (int i = 0; i < MlDsaEngine.N; i++)
                    Assert.Equal(prodHat[i], CanonicalMod(avx512Prod[i], MlDsaEngine.Q));
            }

            MlDsaEngine.PolyInvNtt(prodHat);
            int[] expected = SchoolbookNegacyclicMulLong(a, b, MlDsaEngine.Q);
            for (int i = 0; i < MlDsaEngine.N; i++)
                Assert.Equal(expected[i], CanonicalMod(prodHat[i], MlDsaEngine.Q));
        }, seed: "000000000012", iter: 60);
    }

    [Fact]
    public void Aes256Gcm_HardwareMatchesScalarKernel_And_TamperZeroesPlaintext()
    {
        var gen = Gen.Select(
            Gen.Byte.Array[32],
            Gen.Byte.Array[12],
            Gen.OneOf(PrimeLengths).SelectMany(len => Gen.Byte.Array[len]),
            Gen.OneOf([0, 1, 2, 3, 7, 15, 16, 17, 31, 63, 127, 128, 257]).SelectMany(len => Gen.Byte.Array[len]),
            Gen.Int[0, 15],
            Gen.Int[0, 7]);

        gen.Sample((key, nonce, pt, aad, tagByte, tagBit) =>
        {
            byte[] ct = new byte[pt.Length];
            byte[] tag = new byte[16];
            byte[] dec = new byte[pt.Length];

            using var cipher = new Aes256GcmCipher(key);
            cipher.Encrypt(pt, aad, nonce, ct, tag);
            Assert.True(cipher.Decrypt(ct, aad, nonce, tag, dec));
            Assert.Equal(pt, dec);

            // Cross-check full ciphertext + tag against independent BCL System.Security.Cryptography.AesGcm oracle.
            if (System.Security.Cryptography.AesGcm.IsSupported)
            {
                byte[] bclCt = new byte[pt.Length];
                byte[] bclTag = new byte[16];
                using var bcl = new System.Security.Cryptography.AesGcm(key, tagSizeInBytes: 16);
                bcl.Encrypt(nonce, pt, bclCt, bclTag, aad);
                Assert.Equal(bclCt, ct);
                Assert.Equal(bclTag, tag);
            }

            // Verify single-block scalar kernel parity against dispatched EncryptSingleBlock
            byte[] rk = new byte[240];
            AesGcmKernelScalar.ExpandKey(key, rk);
            byte[] blockIn = new byte[16];
            nonce.CopyTo(blockIn, 0);
            byte[] blockHw = new byte[16];
            byte[] blockSc = new byte[16];
            AesGcmKernel.EncryptSingleBlock(rk, blockIn, blockHw);
            AesGcmKernelScalar.EncryptBlock(rk, blockIn, blockSc);
            Assert.Equal(blockSc, blockHw);

            // Verify tag, ciphertext, and AAD 1-bit tamper all fail and zero destination plaintext
            byte[] badTag = (byte[])tag.Clone();
            badTag[tagByte] ^= (byte)(1 << tagBit);
            Array.Fill(dec, (byte)0xCC);
            Assert.False(cipher.Decrypt(ct, aad, nonce, badTag, dec));
            foreach (byte b in dec) Assert.Equal(0, b);

            if (ct.Length > 0)
            {
                byte[] badCt = (byte[])ct.Clone();
                badCt[tagByte % ct.Length] ^= (byte)(1 << tagBit);
                Array.Fill(dec, (byte)0xCC);
                Assert.False(cipher.Decrypt(badCt, aad, nonce, tag, dec));
                foreach (byte b in dec) Assert.Equal(0, b);
            }

            if (aad.Length > 0)
            {
                byte[] badAad = (byte[])aad.Clone();
                badAad[tagByte % aad.Length] ^= (byte)(1 << tagBit);
                Array.Fill(dec, (byte)0xCC);
                Assert.False(cipher.Decrypt(ct, badAad, nonce, tag, dec));
                foreach (byte b in dec) Assert.Equal(0, b);
            }
        }, seed: "000000000013", iter: 120);
    }

    [Fact]
    public void Blake3_OneShotMatchesPrimeChunkedStreaming_KeyedMac_And_XofSeek()
    {
        var lenGen = Gen.OneOf([0, 1, 2, 3, 7, 15, 16, 17, 31, 33, 63, 64, 65, 127, 257, 1021, 1024, 1025, 8192, 8209]);
        var gen = Gen.Select(
            lenGen.SelectMany(len => Gen.Byte.Array[len]),
            Gen.Byte.Array[32],
            Gen.OneOf([1, 2, 3, 7, 17, 63, 64, 65, 257, 1021]),
            Gen.Int[0, 63],
            Gen.Bool);

        gen.Sample((msg, key, chunkStep, seekOffset, keyed) =>
        {
            byte[] oneShot = new byte[96];
            byte[] streamed = new byte[96];
            byte[] seeked = new byte[32];

            using var h1 = new Blake3Hasher();
            if (keyed) h1.SetKey(key);
            h1.Append(msg);
            // FinalizeSeek does not reset state; Finalize does — call FinalizeSeek first.
            h1.FinalizeSeek((ulong)seekOffset, seeked);
            h1.Finalize(oneShot);
            Assert.Equal(oneShot.AsSpan(seekOffset, 32).ToArray(), seeked);

            using var h2 = new Blake3Hasher();
            if (keyed) h2.SetKey(key);
            for (int off = 0; off < msg.Length; off += chunkStep)
            {
                h2.Append(msg.AsSpan(off, Math.Min(chunkStep, msg.Length - off)));
            }
            h2.Finalize(streamed);
            Assert.Equal(oneShot, streamed);
        }, seed: "000000000014", iter: 100);
    }

    [Fact]
    public void Blake3_SimdChunkKernels_MatchScalarCompressBlockOnRandomInputs()
    {
        var gen = Gen.Select(
            Gen.Byte.Array[16 * Blake3Constants.ChunkSize],
            Gen.Byte.Array[32]);

        gen.Sample((input, keyBytes) =>
        {
            uint[] keyWords = new uint[8];
            Buffer.BlockCopy(keyBytes, 0, keyWords, 0, 32);

            fixed (byte* pInput = input)
            fixed (uint* pKey = keyWords)
            {
                if (Blake3KernelAvx2.IsSupported)
                {
                    byte[] avx2Out = new byte[8 * 32];
                    byte[] scalarOut = new byte[8 * 32];
                    fixed (byte* pAvx2 = avx2Out)
                    fixed (byte* pScalar = scalarOut)
                    {
                        Blake3KernelAvx2.Hash8Chunks(pInput, 0, pKey, (uint)Blake3Flags.KeyedHash, pAvx2);
                        ComputeScalarChunks(pInput, pKey, (uint)Blake3Flags.KeyedHash, 8, pScalar);
                    }
                    Assert.Equal(scalarOut, avx2Out);
                }

                if (Blake3KernelAvx512.IsSupported)
                {
                    byte[] avx512Out = new byte[16 * 32];
                    byte[] scalarOut = new byte[16 * 32];
                    fixed (byte* pAvx512 = avx512Out)
                    fixed (byte* pScalar = scalarOut)
                    {
                        Blake3KernelAvx512.Hash16Chunks(pInput, 0, pKey, (uint)Blake3Flags.KeyedHash, pAvx512);
                        ComputeScalarChunks(pInput, pKey, (uint)Blake3Flags.KeyedHash, 16, pScalar);
                    }
                    Assert.Equal(scalarOut, avx512Out);
                }
            }
        }, seed: "000000000015", iter: 20);
    }

    private static void ComputeScalarChunks(byte* pInput, uint* pKey, uint flags, int numChunks, byte* pScalar)
    {
        Span<uint> runCv = stackalloc uint[8];
        fixed (uint* pCv = runCv)
        {
            for (int c = 0; c < numChunks; c++)
            {
                byte* chunk = pInput + (c * Blake3Constants.ChunkSize);
                for (int i = 0; i < 8; i++) runCv[i] = pKey[i];
                uint* dstCv = (uint*)(pScalar + (c * 32));
                for (int b = 0; b < 16; b++)
                {
                    uint bFlags = flags;
                    if (b == 0) bFlags |= (uint)Blake3Flags.ChunkStart;
                    if (b == 15) bFlags |= (uint)Blake3Flags.ChunkEnd;
                    Blake3KernelScalar.CompressBlock(pCv, chunk + (b * 64), (ulong)c, 64, bFlags, b == 15 ? dstCv : pCv);
                }
            }
        }
    }

    [Fact]
    public void Lz4_And_Zstd_RoundTripArbitraryPayloads()
    {
        Gen<byte> payloadByte = Gen.Frequency(
            (3, Gen.Byte),
            (2, Gen.Byte[(byte)0, (byte)3]));

        var lenGen = Gen.OneOf([0, 1, 2, 3, 7, 15, 16, 17, 31, 33, 63, 65, 127, 257, 1021, 4097]);
        var gen = lenGen.SelectMany(len => payloadByte.Array[len]);

        gen.Sample(data =>
        {
            byte[] lz4Buf = new byte[Math.Max(64, data.Length + (data.Length / 255) + 32)];
            int lz4Len = Lz4Codec.Compress(data, lz4Buf);
            byte[] lz4Out = new byte[data.Length];
            Assert.Equal(data.Length, Lz4Codec.Decompress(lz4Buf.AsSpan(0, lz4Len), lz4Out));
            Assert.Equal(data, lz4Out);

            byte[] zstdBuf = new byte[Math.Max(128, data.Length + (data.Length / 16) + 128)];
            int zstdLen = ZstdCodec.Compress(data, zstdBuf);
            byte[] zstdOut = new byte[data.Length];
            Assert.Equal(data.Length, ZstdCodec.Decompress(zstdBuf.AsSpan(0, zstdLen), zstdOut));
            Assert.Equal(data, zstdOut);
        }, seed: "000000000016", iter: 120);
    }
}
