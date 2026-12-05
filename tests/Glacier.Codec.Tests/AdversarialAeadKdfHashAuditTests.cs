namespace Glacier.Codec.Tests;

using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Hashing;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Codec.Cryptography;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Cryptography.AesGcmSiv;
using Glacier.Codec.Cryptography.ChaCha20Poly1305;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.Kdf;
using Glacier.Codec.Hardware;
using Glacier.Codec.Hashing;
using Glacier.Codec.Hashing.Blake3;
using Glacier.Codec.Hashing.Sha256;
using Glacier.Codec.Hashing.XxHash3;
using Glacier.Codec.Memory;
using Xunit;
using GlacierChaCha20Poly1305 = Glacier.Codec.Cryptography.ChaCha20Poly1305.ChaCha20Poly1305;
using GlacierXxHash3 = Glacier.Codec.Hashing.XxHash3.XxHash3;
using SysAesGcm = System.Security.Cryptography.AesGcm;
using SysChaCha20Poly1305 = System.Security.Cryptography.ChaCha20Poly1305;
using SysXxHash3 = System.IO.Hashing.XxHash3;
using SysXxHash128 = System.IO.Hashing.XxHash128;

public class AdversarialAeadKdfHashAuditTests
{
    private static byte[] MakePattern(int length, byte seed = 0)
    {
        byte[] buf = new byte[length];
        for (int i = 0; i < length; i++)
        {
            buf[i] = (byte)((i * 31 + seed) % 251);
        }
        return buf;
    }

    // =========================================================================
    // 1. AEAD Correctness, Stitched/Parallel Paths & Reference Parity
    // =========================================================================

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 0)]
    [InlineData(15, 7)]
    [InlineData(127, 19)]
    [InlineData(128, 0)]
    [InlineData(129, 33)]
    [InlineData(1024 + 17, 65)]
    [InlineData(1024 * 1024 + 13, 45)]       // Single-threaded stitched V512 (> 1 MB, < 8 MB)
    [InlineData(8 * 1024 * 1024 + 37, 29)]   // AesGcmParallelEngine (>= 8 MB)
    public void Aes256Gcm_MatchesBclAndRoundTrips_OutOfPlaceAndInPlace(int ptLen, int aadLen)
    {
        if (!SysAesGcm.IsSupported) return;

        byte[] key = MakePattern(32, 11);
        byte[] nonce = MakePattern(12, 22);
        byte[] pt = MakePattern(ptLen, 33);
        byte[] aad = MakePattern(aadLen, 44);

        byte[] expectedCt = new byte[ptLen];
        byte[] expectedTag = new byte[16];
        using (var sys = new SysAesGcm(key, 16))
        {
            sys.Encrypt(nonce, pt, expectedCt, expectedTag, aad);
        }

        byte[] ct = new byte[ptLen];
        byte[] tag = new byte[16];
        using var cipher = new Aes256GcmCipher(key);
        cipher.Encrypt(pt, aad, nonce, ct, tag);

        Assert.Equal(expectedCt, ct);
        Assert.Equal(expectedTag, tag);

        byte[] dec = new byte[ptLen];
        Assert.True(cipher.Decrypt(ct, aad, nonce, tag, dec));
        Assert.Equal(pt, dec);

        // In-place encrypt & decrypt
        byte[] inPlace = (byte[])pt.Clone();
        byte[] inPlaceTag = new byte[16];
        cipher.Encrypt(inPlace, aad, nonce, inPlace, inPlaceTag);
        Assert.Equal(expectedCt, inPlace);
        Assert.Equal(expectedTag, inPlaceTag);
        Assert.True(cipher.Decrypt(inPlace, aad, nonce, inPlaceTag, inPlace));
        Assert.Equal(pt, inPlace);

        // Tampered tag zeroes destination even on parallel decrypt
        byte[] badTag = (byte[])tag.Clone();
        badTag[15] ^= 0x01;
        Array.Fill(dec, (byte)0xA5);
        Assert.False(cipher.Decrypt(ct, aad, nonce, badTag, dec));
        Assert.All(dec, b => Assert.Equal((byte)0, b));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(511)]
    [InlineData(512)]
    [InlineData(513)]
    [InlineData(1023)]
    [InlineData(1024)]
    [InlineData(1025)]
    [InlineData(1536 + 17)]
    [InlineData(65536 + 29)]
    [InlineData(1024 * 1024 + 7)]
    public void ChaCha20AndPoly1305_Avx512AndAvx2_MatchScalarAndBcl(int length)
    {
        byte[] key = MakePattern(32, 5);
        byte[] nonce = MakePattern(12, 9);
        byte[] aad = MakePattern(41, 13);
        byte[] pt = MakePattern(length, 17);

        byte[] ct = new byte[length];
        byte[] tag = new byte[16];
        GlacierChaCha20Poly1305.Encrypt(key, nonce, pt, ct, tag, aad);

        // Cross-check scalar ChaCha20 keystream byte-for-byte
        byte[] scalarCt = new byte[length];
        uint ctr = 1;
        int off = 0;
        Span<byte> blk = stackalloc byte[64];
        while (off < length)
        {
            ChaCha20KernelScalar.GenerateBlock(key, ctr++, nonce, blk);
            int take = Math.Min(64, length - off);
            for (int k = 0; k < take; k++)
            {
                scalarCt[off + k] = (byte)(pt[off + k] ^ blk[k]);
            }
            off += take;
        }
        Assert.Equal(scalarCt, ct);

        if (SysChaCha20Poly1305.IsSupported)
        {
            byte[] bclCt = new byte[length];
            byte[] bclTag = new byte[16];
            using var sys = new SysChaCha20Poly1305(key);
            sys.Encrypt(nonce, pt, bclCt, bclTag, aad);
            Assert.Equal(bclCt, ct);
            Assert.Equal(bclTag, tag);
        }

        byte[] dec = new byte[length];
        Assert.True(GlacierChaCha20Poly1305.Decrypt(key, nonce, ct, tag, dec, aad));
        Assert.Equal(pt, dec);
    }

    // =========================================================================
    // 2. Nonce/Counter Wrap & Partial Overlap & TryEncrypt Contracts
    // =========================================================================

    [Fact]
    public void ChaCha20_CounterWrapBoundaries_Enforced()
    {
        byte[] key = MakePattern(32, 1);
        byte[] nonce = MakePattern(12, 2);

        // Exactly 1 block at uint.MaxValue succeeds
        byte[] src64 = MakePattern(64, 3);
        byte[] dst64 = new byte[64];
        ChaCha20Cipher.Crypt(key, nonce, uint.MaxValue, src64, dst64);

        // 65 bytes at uint.MaxValue wraps 32-bit counter -> must throw
        byte[] src65 = MakePattern(65, 3);
        byte[] dst65 = new byte[65];
        Assert.Throws<ArgumentOutOfRangeException>(() => ChaCha20Cipher.Crypt(key, nonce, uint.MaxValue, src65, dst65));

        // Exactly 16 blocks (AVX-512 path) ending at uint.MaxValue succeeds
        byte[] src1024 = MakePattern(1024, 4);
        byte[] dst1024 = new byte[1024];
        ChaCha20Cipher.Crypt(key, nonce, uint.MaxValue - 15u, src1024, dst1024);

        // 17 blocks from uint.MaxValue - 15 overflows -> must throw
        byte[] src1025 = MakePattern(1025, 4);
        byte[] dst1025 = new byte[1025];
        Assert.Throws<ArgumentOutOfRangeException>(() => ChaCha20Cipher.Crypt(key, nonce, uint.MaxValue - 15u, src1025, dst1025));
    }

    [Fact]
    public void AllAeads_RejectPartialOverlap_And_TryEncryptReturnsFalse()
    {
        byte[] key = MakePattern(32, 7);
        byte[] nonce12 = MakePattern(12, 8);
        byte[] nonce24 = MakePattern(24, 9);
        byte[] shared = MakePattern(128, 10);
        byte[] tag16 = new byte[16];
        byte[] tag48 = new byte[CommittingAead.TagSize];

        using var gcm = new Aes256GcmCipher(key);
        using var siv = new Aes256GcmSivCipher(key);
        using var chacha = new ChaCha20Poly1305Cipher(key);
        using var xchacha = new XChaCha20Poly1305Cipher(key);
        using var cmt = new CommittingAeadCipher(key);

        // Positive and negative partial offsets must throw on Encrypt and Decrypt
        Assert.Throws<ArgumentException>(() => gcm.Encrypt(shared.AsSpan(0, 64), default, nonce12, shared.AsSpan(1, 64), tag16));
        Assert.Throws<ArgumentException>(() => gcm.Decrypt(shared.AsSpan(1, 64), default, nonce12, tag16, shared.AsSpan(0, 64)));
        Assert.Throws<ArgumentException>(() => siv.Encrypt(shared.AsSpan(0, 64), default, nonce12, shared.AsSpan(4, 64), tag16));
        Assert.Throws<ArgumentException>(() => siv.Decrypt(shared.AsSpan(4, 64), default, nonce12, tag16, shared.AsSpan(0, 64)));
        Assert.Throws<ArgumentException>(() => chacha.Encrypt(shared.AsSpan(0, 64), default, nonce12, shared.AsSpan(8, 64), tag16));
        Assert.Throws<ArgumentException>(() => chacha.Decrypt(shared.AsSpan(8, 64), default, nonce12, tag16, shared.AsSpan(0, 64)));
        Assert.Throws<ArgumentException>(() => xchacha.Encrypt(shared.AsSpan(0, 64), default, nonce24, shared.AsSpan(16, 64), tag16));
        Assert.Throws<ArgumentException>(() => xchacha.Decrypt(shared.AsSpan(16, 64), default, nonce24, tag16, shared.AsSpan(0, 64)));
        Assert.Throws<ArgumentException>(() => cmt.Encrypt(shared.AsSpan(0, 64), default, nonce12, shared.AsSpan(3, 64), tag48));
        Assert.Throws<ArgumentException>(() => cmt.Decrypt(shared.AsSpan(3, 64), default, nonce12, tag48, shared.AsSpan(0, 64)));

        // TryEncrypt across all 4 static facades must return false on partial overlap instead of throwing
        Assert.False(Aes256Gcm.TryEncrypt(key, nonce12, shared.AsSpan(0, 64), shared.AsSpan(1, 64), tag16, out int w1));
        Assert.Equal(0, w1);
        Assert.False(Aes256GcmSiv.TryEncrypt(key, nonce12, shared.AsSpan(0, 64), shared.AsSpan(1, 64), tag16, out int w2));
        Assert.Equal(0, w2);
        Assert.False(GlacierChaCha20Poly1305.TryEncrypt(key, nonce12, shared.AsSpan(0, 64), shared.AsSpan(1, 64), tag16, out int w3));
        Assert.Equal(0, w3);
        Assert.False(XChaCha20Poly1305.TryEncrypt(key, nonce24, shared.AsSpan(0, 64), shared.AsSpan(1, 64), tag16, out int w4));
        Assert.Equal(0, w4);
    }

    // =========================================================================
    // 3. CommittingAead CMT-1 Properties & Known-Key AAD Non-Commitment
    // =========================================================================

    [Fact]
    public void CommittingAead_Cmt1_BindsKeyNonceAlgorithm_AndDemonstratesKnownKeyAadLinearity()
    {
        byte[] key1 = MakePattern(32, 1);
        byte[] key2 = MakePattern(32, 2);
        byte[] nonce1 = MakePattern(12, 3);
        byte[] nonce2 = MakePattern(12, 4);
        byte[] pt1 = MakePattern(32, 5);
        byte[] pt2 = MakePattern(32, 6);

        byte[] ct1 = new byte[32];
        byte[] ct2 = new byte[32];
        byte[] tag1 = new byte[CommittingAead.TagSize];
        byte[] tag2 = new byte[CommittingAead.TagSize];

        // Same key+nonce+algorithm -> identical 32-byte CMT-1 prefix regardless of plaintext/AAD
        CommittingAead.Encrypt(key1, nonce1, pt1, ct1, tag1, "aad-1"u8, CommittingAeadAlgorithm.Aes256Gcm);
        CommittingAead.Encrypt(key1, nonce1, pt2, ct2, tag2, "aad-2"u8, CommittingAeadAlgorithm.Aes256Gcm);
        Assert.Equal(tag1.AsSpan(0, 32).ToArray(), tag2.AsSpan(0, 32).ToArray());

        // Different key or nonce or algorithm -> distinct 32-byte CMT-1 commitment
        byte[] tagOtherKey = new byte[CommittingAead.TagSize];
        byte[] tagOtherNonce = new byte[CommittingAead.TagSize];
        byte[] tagOtherAlg = new byte[CommittingAead.TagSize];
        CommittingAead.Encrypt(key2, nonce1, pt1, ct2, tagOtherKey, "aad-1"u8, CommittingAeadAlgorithm.Aes256Gcm);
        CommittingAead.Encrypt(key1, nonce2, pt1, ct2, tagOtherNonce, "aad-1"u8, CommittingAeadAlgorithm.Aes256Gcm);
        CommittingAead.Encrypt(key1, nonce1, pt1, ct2, tagOtherAlg, "aad-1"u8, CommittingAeadAlgorithm.Aes256GcmSiv);
        Assert.NotEqual(tag1.AsSpan(0, 32).ToArray(), tagOtherKey.AsSpan(0, 32).ToArray());
        Assert.NotEqual(tag1.AsSpan(0, 32).ToArray(), tagOtherNonce.AsSpan(0, 32).ToArray());
        Assert.NotEqual(tag1.AsSpan(0, 32).ToArray(), tagOtherAlg.AsSpan(0, 32).ToArray());

        // Decryption under wrong key fails fail-securely
        byte[] outPt = new byte[32];
        Array.Fill(outPt, (byte)0xCC);
        Assert.False(CommittingAead.Decrypt(key2, nonce1, ct1, tag1, outPt, "aad-1"u8, CommittingAeadAlgorithm.Aes256Gcm));
        Assert.All(outPt, b => Assert.Equal((byte)0, b));

        // CMT-1 vs CMT-4 proof: under known key1, two distinct AADs of identical 32-byte length
        // can collide on GHASH whenever A0*H^3 + A1*H^2 + L = (A0'*H^3 + A1'*H^2 + L) -> (A0^A0')*H = A1^A1'.
        Span<byte> derived = stackalloc byte[64];
        Span<byte> context = stackalloc byte[32 + 1 + 12];
        "Glacier.Codec.CommittingAead.v1:"u8.CopyTo(context);
        context[32] = (byte)CommittingAeadAlgorithm.Aes256Gcm;
        nonce1.CopyTo(context.Slice(33));
        Blake3Hasher.HashKeyed(context, key1, derived);
        ReadOnlySpan<byte> subKey = derived.Slice(0, 32);

        byte[] rk = new byte[Aes256GcmCipher.ExpandedKeyBytes];
        byte[] hTable = new byte[Aes256GcmCipher.HTableBytes];
        AesGcmKernel.ExpandKey(subKey, rk);
        AesGcmKernel.PrecomputeHTable(rk, hTable);

        byte[] aadA = new byte[32];
        byte[] aadB = new byte[32];
        aadB[0] = 0x01; // delta A0 = (0x01 << 120) in BE GF(2^128)

        // Compute deltaA1 = deltaA0 * H in GF(2^128) so (aadA[0..16]^aadB[0..16])*H ^ (aadA[16..32]^aadB[16..32]) == 0
        ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.AsSpan(0, 8));
        ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.AsSpan(8, 8));
        ulong dHi = 0, dLo = 0;
        AesGcmKernelScalar.GhashMultiply(ref dHi, ref dLo, 0x0100_0000_0000_0000UL, 0UL, hHi, hLo);
        BinaryPrimitives.WriteUInt64BigEndian(aadB.AsSpan(16, 8), dHi);
        BinaryPrimitives.WriteUInt64BigEndian(aadB.AsSpan(24, 8), dLo);

        byte[] ctA = new byte[32];
        byte[] tagA = new byte[CommittingAead.TagSize];
        CommittingAead.Encrypt(key1, nonce1, pt1, ctA, tagA, aadA, CommittingAeadAlgorithm.Aes256Gcm);

        // Exact same (ctA, tagA) decrypts cleanly under aadB != aadA (confirming CMT-1, not CMT-4)
        Assert.True(CommittingAead.Decrypt(key1, nonce1, ctA, tagA, outPt, aadB, CommittingAeadAlgorithm.Aes256Gcm));
        Assert.Equal(pt1, outPt);
    }

    // =========================================================================
    // 4. BLAKE3 Multi-Chunk > 8 KiB, Parallel, XOF & Streaming Parity
    // =========================================================================

    [Theory]
    [InlineData(16384)]
    [InlineData(32768)]
    [InlineData(102400)]
    [InlineData(1048576)]
    [InlineData(4 * 1024 * 1024 + 777)]
    [InlineData(8 * 1024 * 1024 + 123)]
    public unsafe void Blake3_MultiChunkAndParallel_MatchIndependentScalarReference(int length)
    {
        byte[] input = new byte[length];
        for (int i = 0; i < length; i++) input[i] = (byte)(i % 251);

        byte[] oneShot = new byte[32];
        Blake3Hasher.Hash(input, oneShot);

        // Streaming with prime-sized chunks
        byte[] streamed = new byte[32];
        using (var hasher = new Blake3Hasher())
        {
            int pos = 0;
            int step = 337;
            while (pos < length)
            {
                int take = Math.Min(step, length - pos);
                hasher.Append(input.AsSpan(pos, take));
                pos += take;
                step = (step * 5 + 17) % 13001 + 1;
            }
            hasher.Finalize(streamed);
        }
        Assert.Equal(oneShot, streamed);

        // Independent scalar chunk-by-chunk reference oracle
        byte[] scalarRef = ComputeBlake3ScalarReference(input);
        Assert.Equal(scalarRef, oneShot);

        // Keyed MAC parity across parallel/multi-chunk path
        byte[] key = MakePattern(32, 77);
        byte[] keyedOneShot = new byte[32];
        Blake3Hasher.HashKeyed(input, key, keyedOneShot);

        byte[] keyedStream = new byte[32];
        using (var kh = new Blake3Hasher(key))
        {
            kh.Append(input);
            kh.Finalize(keyedStream);
        }
        Assert.Equal(keyedStream, keyedOneShot);
    }

    private static unsafe byte[] ComputeBlake3ScalarReference(ReadOnlySpan<byte> input)
    {
        int totalChunks = Math.Max(1, (input.Length + 1023) / 1024);
        Span<uint> cvStack = stackalloc uint[Blake3Constants.MaxTreeDepth * 8];
        Span<uint> curCv = stackalloc uint[8];
        Span<byte> parentBlock = stackalloc byte[64];
        Span<byte> blockBuf = stackalloc byte[64];
        Span<byte> out64 = stackalloc byte[64];
        byte[] outDigest = new byte[32];

        fixed (uint* pIv = Blake3Constants.IV, pStack = cvStack, pCur = curCv)
        fixed (byte* pInput = input, pParent = parentBlock, pBuf = blockBuf, pOut = outDigest)
        {
            if (totalChunks == 1)
            {
                for (int i = 0; i < 8; i++) pCur[i] = pIv[i];
                int numBlocks = Math.Max(1, (input.Length + 63) / 64);
                for (int b = 0; b < numBlocks; b++)
                {
                    int bo = b * 64;
                    int bl = Math.Min(64, input.Length - bo);
                    uint fl = (b == 0 ? (uint)Blake3Flags.ChunkStart : 0u) |
                              (b == numBlocks - 1 ? (uint)(Blake3Flags.ChunkEnd | Blake3Flags.Root) : 0u);
                    byte* bp = bl == 64 ? pInput + bo : pBuf;
                    if (bl < 64)
                    {
                        blockBuf.Clear();
                        if (bl > 0) input.Slice(bo, bl).CopyTo(blockBuf);
                    }
                    if (b == numBlocks - 1)
                    {
                        Blake3KernelScalar.CompressBlock64(pCur, bp, 0, (uint)bl, fl, pOut);
                        return outDigest;
                    }
                    Blake3KernelScalar.CompressBlock(pCur, bp, 0, (uint)bl, fl, pCur);
                }
            }

            int depth = 0;
            for (int c = 0; c < totalChunks; c++)
            {
                int co = c * 1024;
                int cl = Math.Min(1024, input.Length - co);
                for (int i = 0; i < 8; i++) pCur[i] = pIv[i];
                int numBlocks = Math.Max(1, (cl + 63) / 64);
                for (int b = 0; b < numBlocks; b++)
                {
                    int bo = co + b * 64;
                    int bl = Math.Min(64, co + cl - bo);
                    uint fl = (b == 0 ? (uint)Blake3Flags.ChunkStart : 0u) |
                              (b == numBlocks - 1 ? (uint)Blake3Flags.ChunkEnd : 0u);
                    byte* bp = bl == 64 ? pInput + bo : pBuf;
                    if (bl < 64)
                    {
                        blockBuf.Clear();
                        input.Slice(bo, bl).CopyTo(blockBuf);
                    }
                    Blake3KernelScalar.CompressBlock(pCur, bp, (ulong)c, (uint)bl, fl, pCur);
                }

                if (c < totalChunks - 1)
                {
                    ulong total = (ulong)(c + 1);
                    while ((total & 1) == 0 && depth > 0)
                    {
                        depth--;
                        Blake3Hasher.WriteCvBytes(pStack + depth * 8, pParent);
                        Blake3Hasher.WriteCvBytes(pCur, pParent + 32);
                        Blake3KernelScalar.CompressBlock(pIv, pParent, 0, 64, (uint)Blake3Flags.Parent, pCur);
                        total >>= 1;
                    }
                    Buffer.MemoryCopy(pCur, pStack + depth * 8, 32, 32);
                    depth++;
                }
            }

            for (int i = depth - 1; i >= 0; i--)
            {
                bool isRoot = i == 0;
                uint fl = (uint)Blake3Flags.Parent | (isRoot ? (uint)Blake3Flags.Root : 0u);
                Blake3Hasher.WriteCvBytes(pStack + i * 8, pParent);
                Blake3Hasher.WriteCvBytes(pCur, pParent + 32);
                if (isRoot)
                {
                    fixed (byte* pOut64 = out64)
                    {
                        Blake3KernelScalar.CompressBlock64(pIv, pParent, 0, 64, fl, pOut64);
                    }
                    out64.Slice(0, 32).CopyTo(outDigest);
                    return outDigest;
                }
                Blake3KernelScalar.CompressBlock(pIv, pParent, 0, 64, fl, pCur);
            }
        }
        return outDigest;
    }

    // =========================================================================
    // 5. SHA-256 & xxHash3 Parity (Unrolled Scalar + AVX-512/AVX2 Register Accs)
    // =========================================================================

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(55)]
    [InlineData(56)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(128)]
    [InlineData(65536 + 19)]
    [InlineData(1048576 + 17)]
    public void Sha256_UnrolledKernelAndStreaming_MatchBcl(int length)
    {
        byte[] input = MakePattern(length, 21);
        byte[] expected = SHA256.HashData(input);

        byte[] actual = new byte[32];
        Sha256.Hash(input, actual);
        Assert.Equal(expected, actual);

        using var hasher = new Sha256Hasher();
        int pos = 0;
        while (pos < length)
        {
            int take = Math.Min(73, length - pos);
            hasher.Append(input.AsSpan(pos, take));
            pos += take;
        }
        byte[] mid = new byte[32];
        hasher.GetCurrentHash(mid);
        Assert.Equal(expected, mid);

        byte[] fin = new byte[32];
        hasher.Finalize(fin);
        Assert.Equal(expected, fin);
        Assert.True(Sha256.VerifyHash(input, expected));
    }

    [Theory]
    [InlineData(0, 0UL)]
    [InlineData(241, 0UL)]
    [InlineData(1024, 0x123456789ABCDEF0UL)]
    [InlineData(65536 + 33, 0UL)]
    [InlineData(1048576 + 19, 0xCAFEBABEDEADBEEFUL)]
    [InlineData(4194304 + 7, 0UL)]
    public void XxHash3_64And128_MatchSystemIoHashing(int length, ulong seed)
    {
        byte[] input = MakePattern(length, 42);
        ulong expected64 = SysXxHash3.HashToUInt64(input, unchecked((long)seed));
        Assert.Equal(expected64, GlacierXxHash3.Hash64(input, seed));

        UInt128 expected128 = SysXxHash128.HashToUInt128(input, unchecked((long)seed));
        UInt128 actual128 = GlacierXxHash3.Hash128(input, seed);
        Assert.Equal(expected128, actual128);

        using var stream64 = new XxHash3Stream(8, seed);
        stream64.Append(input);
        byte[] s64 = new byte[8];
        stream64.Finalize(s64);
        Assert.Equal(expected64, BinaryPrimitives.ReadUInt64LittleEndian(s64));
    }

    // =========================================================================
    // 6. Argon2id AVX2 Column Pass Parity & Matrix Geometry
    // =========================================================================

    [Fact]
    public unsafe void Argon2id_Avx2ColumnPass_MatchesScalarBitForBit()
    {
        if (!CpuCapabilities.HasAvx2 || !BitConverter.IsLittleEndian) return;

        ulong* x = stackalloc ulong[128];
        ulong* y = stackalloc ulong[128];
        ulong* outScalar = stackalloc ulong[128];
        ulong* outAvx2 = stackalloc ulong[128];

        for (int i = 0; i < 128; i++)
        {
            x[i] = 0x9E3779B97F4A7C15UL * (ulong)(i + 1);
            y[i] = 0xBF58476D1CE4E5B9UL * (ulong)(i + 17);
            outScalar[i] = 0x94D049BB133111EBUL ^ (ulong)i;
            outAvx2[i] = outScalar[i];
        }

        Argon2idKernelScalar.MixBlock(outScalar, x, y);
        Argon2idKernelAvx2.MixBlock(outAvx2, x, y);
        Assert.True(new ReadOnlySpan<ulong>(outScalar, 128).SequenceEqual(new ReadOnlySpan<ulong>(outAvx2, 128)));

        Argon2idKernelScalar.MixBlockXor(outScalar, x, y);
        Argon2idKernelAvx2.MixBlockXor(outAvx2, x, y);
        Assert.True(new ReadOnlySpan<ulong>(outScalar, 128).SequenceEqual(new ReadOnlySpan<ulong>(outAvx2, 128)));
    }

    [Fact]
    public void Argon2id_Sequential1MBAndParallel8MB_AreDeterministicAndRejectInvalidParams()
    {
        byte[] pw = "audit-password"u8.ToArray();
        byte[] salt = "audit-salt-16b!!"u8.ToArray();

        Assert.Throws<ArgumentException>(() => Argon2id.DeriveKey(pw, "short"u8, new byte[32], 1, 64, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2id(1, 64, 0x0100_0000));

        byte[] tag1 = new byte[32];
        byte[] tag2 = new byte[32];
        Argon2id.DeriveKey(pw, salt, tag1, iterations: 1, memoryKb: 1024, parallelism: 4);
        Argon2id.DeriveKey(pw, salt, tag2, iterations: 1, memoryKb: 1024, parallelism: 4);
        Assert.Equal(tag1, tag2);

        // m = 8192 KiB, p = 4 -> s = 512 >= ParallelSliceThreshold (512) -> exercises parallel pass
        byte[] tag8a = new byte[32];
        byte[] tag8b = new byte[32];
        Argon2id.DeriveKey(pw, salt, tag8a, iterations: 1, memoryKb: 8192, parallelism: 4);
        Argon2id.DeriveKey(pw, salt, tag8b, iterations: 1, memoryKb: 8192, parallelism: 4);
        Assert.Equal(tag8a, tag8b);
    }

    // =========================================================================
    // 7. Concurrent Dispose & Slab Contention Torture Tests
    // =========================================================================

    [Fact]
    public async Task ConcurrentDispose_AllCiphersHashersKdf_NeverCorruptOrCrash()
    {
        byte[] key = MakePattern(32, 1);
        byte[] nonce12 = MakePattern(12, 2);
        byte[] nonce24 = MakePattern(24, 3);
        byte[] data = MakePattern(256, 4);

        for (int round = 0; round < 20; round++)
        {
            var gcm = new Aes256GcmCipher(key);
            var siv = new Aes256GcmSivCipher(key);
            var chacha = new ChaCha20Poly1305Cipher(key);
            var xchacha = new XChaCha20Poly1305Cipher(key);
            var cmt = new CommittingAeadCipher(key);
            var sha = new Sha256Hasher();
            var b3 = new Blake3Hasher(key);
            var xxh = new XxHash3Stream();
            var arg = new Argon2id(1, 32, 2);

            using var barrier = new Barrier(2);
            Task worker = Task.Run(() =>
            {
                barrier.SignalAndWait();
                Span<byte> ct = stackalloc byte[256];
                Span<byte> tag = stackalloc byte[48];
                Span<byte> digest = stackalloc byte[32];
                for (int i = 0; i < 20; i++)
                {
                    try { gcm.Encrypt(data, default, nonce12, ct, tag.Slice(0, 16)); } catch (ObjectDisposedException) { }
                    try { siv.Encrypt(data, default, nonce12, ct, tag.Slice(0, 16)); } catch (ObjectDisposedException) { }
                    try { chacha.Encrypt(data, default, nonce12, ct, tag.Slice(0, 16)); } catch (ObjectDisposedException) { }
                    try { xchacha.Encrypt(data, default, nonce24, ct, tag.Slice(0, 16)); } catch (ObjectDisposedException) { }
                    try { cmt.Encrypt(data, default, nonce12, ct, tag); } catch (ObjectDisposedException) { }
                    try { sha.Append(data); } catch (ObjectDisposedException) { }
                    try { b3.Append(data); } catch (ObjectDisposedException) { }
                    try { xxh.Append(data); } catch (ObjectDisposedException) { }
                    try { arg.DeriveKey(data, nonce12, digest); } catch (ObjectDisposedException) { }
                }
            });

            barrier.SignalAndWait();
            gcm.Dispose();
            siv.Dispose();
            chacha.Dispose();
            xchacha.Dispose();
            cmt.Dispose();
            sha.Dispose();
            b3.Dispose();
            xxh.Dispose();
            arg.Dispose();
            await worker;
        }
    }

    [Fact]
    public void UnmanagedSlabPool_OversizedAndDoubleDispose_SafeUnderContention()
    {
        Parallel.For(0, 16, _ =>
        {
            using var oversized = UnmanagedSlabPool.Shared.Rent(UnmanagedSlabPool.HugeSlabSize + 4096);
            oversized.Span.Slice(0, 64).Fill(0x5A);
            oversized.Dispose();
            oversized.Dispose(); // Must be strictly idempotent
        });
    }
}

/// <summary>
/// Paired dudect statistical constant-time tests for AEADs and Argon2id not yet covered in ConstantTimeTests.cs.
/// </summary>
[Trait("Category", "ConstantTime")]
public sealed unsafe class AdversarialConstantTimeAuditTests
{
    private const double Threshold = 10.0;

    private static double MeasurePairedT(Action class0, Action class1, int warmup = 400, int pairs = 1500)
    {
        var warmupClock = Stopwatch.StartNew();
        for (int i = 0; i < warmup; i++)
        {
            class0();
            class1();
        }
        for (int extra = 0; extra < 4096 && warmupClock.ElapsedMilliseconds < 60; extra++)
        {
            class0();
            class1();
        }

        long[] diffs = new long[pairs];
        long[] absDiffs = new long[pairs];
        var rng = new Random(0xA11CE_01);

        for (int i = 0; i < pairs; i++)
        {
            long d0, d1;
            if ((rng.Next() & 1) == 0)
            {
                long a0 = Stopwatch.GetTimestamp(); class0(); long a1 = Stopwatch.GetTimestamp();
                long b0 = Stopwatch.GetTimestamp(); class1(); long b1 = Stopwatch.GetTimestamp();
                d0 = a1 - a0; d1 = b1 - b0;
            }
            else
            {
                long b0 = Stopwatch.GetTimestamp(); class1(); long b1 = Stopwatch.GetTimestamp();
                long a0 = Stopwatch.GetTimestamp(); class0(); long a1 = Stopwatch.GetTimestamp();
                d0 = a1 - a0; d1 = b1 - b0;
            }

            long diff = d0 - d1;
            diffs[i] = diff;
            absDiffs[i] = diff < 0 ? -diff : diff;
        }

        Array.Sort(absDiffs);
        long cutoff = absDiffs[(int)(pairs * 0.95)];

        long n = 0;
        double mean = 0, m2 = 0;
        for (int i = 0; i < pairs; i++)
        {
            long d = diffs[i];
            if ((d < 0 ? -d : d) > cutoff) continue;
            n++;
            double delta = d - mean;
            mean += delta / n;
            m2 += delta * (d - mean);
        }

        if (n < 30) return 0.0;
        double se = Math.Sqrt((m2 / (n - 1)) / n);
        return se <= 1e-12 ? 0.0 : mean / se;
    }

    private static void AssertConstantTime(Action class0, Action class1)
    {
        double minT = double.MaxValue;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            double t = Math.Abs(MeasurePairedT(class0, class1));
            if (t < minT) minT = t;
            if (t < Threshold) return;
        }
        Assert.Fail($"Timing side-channel detected: min |t| = {minT:F2} >= {Threshold:F1}");
    }

    [Fact]
    public void ChaCha20Poly1305_KeyAndTagVerification_IsConstantTime()
    {
        byte[] k0 = new byte[32];
        byte[] k1 = new byte[32];
        Array.Fill(k1, (byte)0xFF);
        byte[] nonce = new byte[12];
        byte[] pt = new byte[256];
        byte[] ct = new byte[256];
        byte[] tag = new byte[16];
        RandomNumberGenerator.Fill(pt);

        using var c0 = new ChaCha20Poly1305Cipher(k0);
        using var c1 = new ChaCha20Poly1305Cipher(k1);
        AssertConstantTime(
            () => c0.Encrypt(pt, default, nonce, ct, tag),
            () => c1.Encrypt(pt, default, nonce, ct, tag));

        c0.Encrypt(pt, default, nonce, ct, tag);
        byte[] badTag0 = (byte[])tag.Clone(); badTag0[0] ^= 0x80;
        byte[] badTag15 = (byte[])tag.Clone(); badTag15[15] ^= 0x01;
        byte[] dec = new byte[256];
        AssertConstantTime(
            () => c0.Decrypt(ct, default, nonce, badTag0, dec),
            () => c0.Decrypt(ct, default, nonce, badTag15, dec));
    }

    [Fact]
    public void XChaCha20Poly1305_KeyAndTagVerification_IsConstantTime()
    {
        byte[] k0 = new byte[32];
        byte[] k1 = new byte[32];
        Array.Fill(k1, (byte)0xFF);
        byte[] nonce = new byte[24];
        byte[] pt = new byte[256];
        byte[] ct = new byte[256];
        byte[] tag = new byte[16];
        RandomNumberGenerator.Fill(pt);

        using var c0 = new XChaCha20Poly1305Cipher(k0);
        using var c1 = new XChaCha20Poly1305Cipher(k1);
        AssertConstantTime(
            () => c0.Encrypt(pt, default, nonce, ct, tag),
            () => c1.Encrypt(pt, default, nonce, ct, tag));

        c0.Encrypt(pt, default, nonce, ct, tag);
        byte[] badTag0 = (byte[])tag.Clone(); badTag0[0] ^= 0x80;
        byte[] badTag15 = (byte[])tag.Clone(); badTag15[15] ^= 0x01;
        byte[] dec = new byte[256];
        AssertConstantTime(
            () => c0.Decrypt(ct, default, nonce, badTag0, dec),
            () => c0.Decrypt(ct, default, nonce, badTag15, dec));
    }

    [Fact]
    public void Aes256GcmSiv_KeyAndTagVerification_IsConstantTime()
    {
        byte[] k0 = new byte[32];
        byte[] k1 = new byte[32];
        Array.Fill(k1, (byte)0xFF);
        byte[] nonce = new byte[12];
        byte[] pt = new byte[256];
        byte[] ct = new byte[256];
        byte[] tag = new byte[16];
        RandomNumberGenerator.Fill(pt);

        using var c0 = new Aes256GcmSivCipher(k0);
        using var c1 = new Aes256GcmSivCipher(k1);
        AssertConstantTime(
            () => c0.Encrypt(pt, default, nonce, ct, tag),
            () => c1.Encrypt(pt, default, nonce, ct, tag));

        c0.Encrypt(pt, default, nonce, ct, tag);
        byte[] badTag0 = (byte[])tag.Clone(); badTag0[0] ^= 0x80;
        byte[] badTag15 = (byte[])tag.Clone(); badTag15[15] ^= 0x01;
        byte[] dec = new byte[256];
        AssertConstantTime(
            () => c0.Decrypt(ct, default, nonce, badTag0, dec),
            () => c0.Decrypt(ct, default, nonce, badTag15, dec));
    }

    [Fact]
    public void CommittingAead_KeyAndCommitmentCheck_IsConstantTime()
    {
        byte[] k0 = new byte[32];
        byte[] k1 = new byte[32];
        Array.Fill(k1, (byte)0xFF);
        byte[] nonce = new byte[12];
        byte[] pt = new byte[128];
        byte[] ct = new byte[128];
        byte[] tag = new byte[CommittingAead.TagSize];
        RandomNumberGenerator.Fill(pt);

        using var c0 = new CommittingAeadCipher(k0, CommittingAeadAlgorithm.Aes256GcmSiv);
        using var c1 = new CommittingAeadCipher(k1, CommittingAeadAlgorithm.Aes256GcmSiv);
        AssertConstantTime(
            () => c0.Encrypt(pt, default, nonce, ct, tag),
            () => c1.Encrypt(pt, default, nonce, ct, tag));

        c0.Encrypt(pt, default, nonce, ct, tag);
        byte[] bad0 = (byte[])tag.Clone(); bad0[0] ^= 0x80;
        byte[] bad31 = (byte[])tag.Clone(); bad31[31] ^= 0x01;
        byte[] dec = new byte[128];
        AssertConstantTime(
            () => c0.Decrypt(ct, default, nonce, bad0, dec),
            () => c0.Decrypt(ct, default, nonce, bad31, dec));
    }

    [Fact]
    public void Argon2id_CompressionKernel_IsConstantTime()
    {
        IntPtr zeroPtr = (IntPtr)NativeMemory.AlignedAlloc(1024, 64);
        IntPtr densePtr = (IntPtr)NativeMemory.AlignedAlloc(1024, 64);
        IntPtr dstPtr = (IntPtr)NativeMemory.AlignedAlloc(1024, 64);
        try
        {
            new Span<byte>((void*)zeroPtr, 1024).Clear();
            ulong* d = (ulong*)densePtr;
            for (int i = 0; i < 128; i++) d[i] = ulong.MaxValue ^ (ulong)i;

            AssertConstantTime(
                () => Argon2idKernel.MixBlock((ulong*)dstPtr, (ulong*)zeroPtr, (ulong*)zeroPtr),
                () => Argon2idKernel.MixBlock((ulong*)dstPtr, (ulong*)densePtr, (ulong*)densePtr));
        }
        finally
        {
            NativeMemory.AlignedFree((void*)zeroPtr);
            NativeMemory.AlignedFree((void*)densePtr);
            NativeMemory.AlignedFree((void*)dstPtr);
        }
    }
}
