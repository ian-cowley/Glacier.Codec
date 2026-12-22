namespace Glacier.Codec.Cryptography.AesGcm;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using System.Threading;
using Glacier.Codec.Hardware;

/// <summary>
/// Hardware dispatcher and coordinator for AES-256-GCM AEAD encryption and decryption.
/// Automatically dispatches to AES-NI, ARM64 Crypto, or Scalar kernel.
/// </summary>
internal static unsafe class AesGcmKernel
{
    // Bounded 16-slot cache-line-isolated (128 B stride) unmanaged scratch pool for single-core ARM64 stitched Decrypt
    // (128 B .. 256 KiB). Guarantees 0 B GC heap allocations, zero thread-exit native leaks, and zero unauthenticated
    // writes to caller plaintext prior to FixedTimeEquals tag verification.
    private const int DecryptScratchSlotCount = 16;
    private const int DecryptScratchCacheStrideInts = 32; // 32 * 4B = 128B (Apple Silicon cache line)
    internal const int DecryptScratchMaxBytes = 256 * 1024;

    private static readonly int[] s_decryptScratchStates = new int[DecryptScratchSlotCount * DecryptScratchCacheStrideInts];
    private static readonly IntPtr[] s_decryptScratchPtrs = new IntPtr[DecryptScratchSlotCount];
    private static volatile bool s_scratchShutdown;

    static AesGcmKernel()
    {
        AppDomain.CurrentDomain.ProcessExit += static (_, _) =>
        {
            s_scratchShutdown = true;
            Thread.MemoryBarrier();
            for (int i = 0; i < DecryptScratchSlotCount; i++)
            {
                int stateIdx = i * DecryptScratchCacheStrideInts;
                if (Interlocked.CompareExchange(ref s_decryptScratchStates[stateIdx], 2, 0) == 0)
                {
                    IntPtr ptr = s_decryptScratchPtrs[i];
                    if (ptr != IntPtr.Zero)
                    {
                        s_decryptScratchPtrs[i] = IntPtr.Zero;
                        CryptographicOperations.ZeroMemory(new Span<byte>((void*)ptr, DecryptScratchMaxBytes));
                        NativeMemory.AlignedFree((void*)ptr);
                    }
                }
            }
        };
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static byte* TryRentDecryptScratch(out int slotIndex)
    {
        if (!s_scratchShutdown)
        {
            int start = Environment.CurrentManagedThreadId & (DecryptScratchSlotCount - 1);
            for (int probe = 0; probe < DecryptScratchSlotCount; probe++)
            {
                int idx = (start + probe) & (DecryptScratchSlotCount - 1);
                int stateIdx = idx * DecryptScratchCacheStrideInts;
                if (Volatile.Read(ref s_decryptScratchStates[stateIdx]) == 0 &&
                    Interlocked.CompareExchange(ref s_decryptScratchStates[stateIdx], 1, 0) == 0)
                {
                    if (s_scratchShutdown)
                    {
                        Volatile.Write(ref s_decryptScratchStates[stateIdx], 2);
                        break;
                    }

                    IntPtr ptr = s_decryptScratchPtrs[idx];
                    if (ptr == IntPtr.Zero)
                    {
                        ptr = (IntPtr)NativeMemory.AlignedAlloc(DecryptScratchMaxBytes, 64);
                        s_decryptScratchPtrs[idx] = ptr;
                    }
                    slotIndex = idx;
                    return (byte*)ptr;
                }
            }
        }

        slotIndex = -1;
        return null;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ReturnDecryptScratch(int slotIndex, byte* scratchPtr, int usedBytes)
    {
        if (slotIndex < 0 || scratchPtr == null) return;

        if (usedBytes > 0)
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(scratchPtr, usedBytes));
        }

        int stateIdx = slotIndex * DecryptScratchCacheStrideInts;
        Volatile.Write(ref s_decryptScratchStates[stateIdx], 0);

        if (s_scratchShutdown &&
            Interlocked.CompareExchange(ref s_decryptScratchStates[stateIdx], 2, 0) == 0)
        {
            IntPtr ptr = s_decryptScratchPtrs[slotIndex];
            if (ptr != IntPtr.Zero)
            {
                s_decryptScratchPtrs[slotIndex] = IntPtr.Zero;
                CryptographicOperations.ZeroMemory(new Span<byte>((void*)ptr, DecryptScratchMaxBytes));
                NativeMemory.AlignedFree((void*)ptr);
            }
        }
    }

    public static void ExpandKey(ReadOnlySpan<byte> key, Span<byte> roundKeys)
    {
        AesGcmKernelScalar.ExpandKey(key, roundKeys);
    }

    public static void PrecomputeHTable(ReadOnlySpan<byte> roundKeys, Span<byte> hTable)
    {
        Span<byte> zeroBlock = stackalloc byte[16];
        EncryptSingleBlock(roundKeys, zeroBlock, hTable.Slice(0, 16));

        if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasPclmulqdq && hTable.Length >= 64)
        {
            ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(0, 8));
            ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(8, 8));
            var h1 = Vector128.Create(hLo, hHi);
            var h2 = AesGcmKernelPclmul.MulOne(h1, h1);
            var h3 = AesGcmKernelPclmul.MulOne(h1, h2);
            var h4 = AesGcmKernelPclmul.MulOne(h2, h2);

            StorePower(h2, hTable.Slice(16, 16));
            StorePower(h3, hTable.Slice(32, 16));
            StorePower(h4, hTable.Slice(48, 16));

            if (hTable.Length >= 128)
            {
                var h5 = AesGcmKernelPclmul.MulOne(h1, h4);
                var h6 = AesGcmKernelPclmul.MulOne(h2, h4);
                var h7 = AesGcmKernelPclmul.MulOne(h3, h4);
                var h8 = AesGcmKernelPclmul.MulOne(h4, h4);

                StorePower(h5, hTable.Slice(64, 16));
                StorePower(h6, hTable.Slice(80, 16));
                StorePower(h7, hTable.Slice(96, 16));
                StorePower(h8, hTable.Slice(112, 16));
            }
        }
        else if (CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes && CpuCapabilities.HasArm64AdvSimd && hTable.Length >= 64)
        {
            ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(0, 8));
            ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(8, 8));
            var h1 = Vector128.Create(hLo, hHi);
            var h2 = AesGcmKernelArm64.MulOne(h1, h1);
            var h3 = AesGcmKernelArm64.MulOne(h1, h2);
            var h4 = AesGcmKernelArm64.MulOne(h2, h2);

            StorePower(h2, hTable.Slice(16, 16));
            StorePower(h3, hTable.Slice(32, 16));
            StorePower(h4, hTable.Slice(48, 16));

            if (hTable.Length >= 128)
            {
                var h5 = AesGcmKernelArm64.MulOne(h1, h4);
                var h6 = AesGcmKernelArm64.MulOne(h2, h4);
                var h7 = AesGcmKernelArm64.MulOne(h3, h4);
                var h8 = AesGcmKernelArm64.MulOne(h4, h4);

                StorePower(h5, hTable.Slice(64, 16));
                StorePower(h6, hTable.Slice(80, 16));
                StorePower(h7, hTable.Slice(96, 16));
                StorePower(h8, hTable.Slice(112, 16));
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void StorePower(Vector128<ulong> h, Span<byte> dest)
    {
        BinaryPrimitives.WriteUInt64BigEndian(dest.Slice(0, 8), h.GetElement(1));
        BinaryPrimitives.WriteUInt64BigEndian(dest.Slice(8, 8), h.GetElement(0));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Vector128<ulong> LoadPower(ReadOnlySpan<byte> src)
    {
        ulong hi = BinaryPrimitives.ReadUInt64BigEndian(src.Slice(0, 8));
        ulong lo = BinaryPrimitives.ReadUInt64BigEndian(src.Slice(8, 8));
        return Vector128.Create(lo, hi);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void EncryptSingleBlock(ReadOnlySpan<byte> roundKeys, ReadOnlySpan<byte> block, Span<byte> destination)
    {
        fixed (byte* rkPtr = roundKeys)
        {
            Vector128<byte>* rkVec = (Vector128<byte>*)rkPtr;

            if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAesNi)
            {
                Vector128<byte> b = Vector128.Create(block);
                Vector128<byte> encrypted = AesGcmKernelAesNi.EncryptBlock(rkVec, b);
                encrypted.CopyTo(destination);
                return;
            }

            if (CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes)
            {
                Vector128<byte> b = Vector128.Create(block);
                Vector128<byte> encrypted = AesGcmKernelArm64.EncryptBlock(rkVec, b);
                encrypted.CopyTo(destination);
                return;
            }
        }

        AesGcmKernelScalar.EncryptBlock(roundKeys, block, destination);
    }

    public static void Encrypt(
        ReadOnlySpan<byte> roundKeys,
        ReadOnlySpan<byte> hTable,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData)
    {
        Span<byte> j0 = stackalloc byte[16];
        Span<byte> tagMask = stackalloc byte[16];
        Span<byte> counter = stackalloc byte[16];
        Span<byte> computedTag = stackalloc byte[16];
        try
        {
            // 1. Compute initial counter J0
            ComputeJ0(nonce, hTable, j0);

            // 2. Encrypt J0 to obtain tag mask
            EncryptSingleBlock(roundKeys, j0, tagMask);

            // 3. GCTR encryption + GHASH (stitched 8-way AES-NI + VPCLMULQDQ or ARMv8 AES + PMULL when available)
            j0.CopyTo(counter);
            IncrementCounter32(counter);

            if (plaintext.Length >= 128 &&
                CpuCapabilities.IsX86_64 &&
                CpuCapabilities.HasAesNi &&
                CpuCapabilities.HasVpclmulqdq &&
                AesGcmKernelPclmul512.IsSupported &&
                hTable.Length >= 128)
            {
                EncryptStitchedV512(roundKeys, hTable, counter, associatedData, plaintext, ciphertext, tagMask, computedTag);
            }
            else if (plaintext.Length >= 128 &&
                CpuCapabilities.IsArm64 &&
                CpuCapabilities.HasArm64Aes &&
                CpuCapabilities.HasArm64AdvSimd &&
                hTable.Length >= 128)
            {
                EncryptStitchedArm64(roundKeys, hTable, counter, associatedData, plaintext, ciphertext, tagMask, computedTag);
            }
            else
            {
                GctrCrypt(roundKeys, counter, plaintext, ciphertext);

                // 4. GHASH over AAD and Ciphertext
                ComputeGhash(hTable, associatedData, ciphertext.Slice(0, plaintext.Length), tagMask, computedTag);
            }

            computedTag.CopyTo(tag.Slice(0, 16));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(j0);
            CryptographicOperations.ZeroMemory(tagMask);
            CryptographicOperations.ZeroMemory(counter);
            CryptographicOperations.ZeroMemory(computedTag);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void EncryptChunkStitchedV512(
        Vector128<byte>* rkVec,
        Span<byte> counter,
        byte* pSrc,
        byte* pDst,
        int length,
        ref ulong yHi,
        ref ulong yLo,
        Vector512<ulong> h8to5,
        Vector512<ulong> h4to1,
        Vector128<ulong> h1,
        Vector128<ulong> h2,
        Vector128<ulong> h3,
        Vector128<ulong> h4)
    {
        int offset = 0;
        uint c0 = BinaryPrimitives.ReadUInt32BigEndian(counter.Slice(12, 4));
        Vector128<uint> baseU32 = Vector128.LoadUnsafe(ref counter[0]).AsUInt32();

        while (offset + 128 <= length)
        {
            Vector128<byte> b0 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 0)).AsByte();
            Vector128<byte> b1 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 1)).AsByte();
            Vector128<byte> b2 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 2)).AsByte();
            Vector128<byte> b3 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 3)).AsByte();
            Vector128<byte> b4 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 4)).AsByte();
            Vector128<byte> b5 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 5)).AsByte();
            Vector128<byte> b6 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 6)).AsByte();
            Vector128<byte> b7 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 7)).AsByte();

            AesGcmKernelAesNi.Encrypt8Blocks(rkVec, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);

            Vector128<byte> ct0 = Vector128.Load(pSrc + offset + 0)   ^ b0;
            Vector128<byte> ct1 = Vector128.Load(pSrc + offset + 16)  ^ b1;
            Vector128<byte> ct2 = Vector128.Load(pSrc + offset + 32)  ^ b2;
            Vector128<byte> ct3 = Vector128.Load(pSrc + offset + 48)  ^ b3;
            Vector128<byte> ct4 = Vector128.Load(pSrc + offset + 64)  ^ b4;
            Vector128<byte> ct5 = Vector128.Load(pSrc + offset + 80)  ^ b5;
            Vector128<byte> ct6 = Vector128.Load(pSrc + offset + 96)  ^ b6;
            Vector128<byte> ct7 = Vector128.Load(pSrc + offset + 112) ^ b7;

            ct0.Store(pDst + offset + 0);
            ct1.Store(pDst + offset + 16);
            ct2.Store(pDst + offset + 32);
            ct3.Store(pDst + offset + 48);
            ct4.Store(pDst + offset + 64);
            ct5.Store(pDst + offset + 80);
            ct6.Store(pDst + offset + 96);
            ct7.Store(pDst + offset + 112);

            Vector512<byte> rawA = Vector512.Create(Vector256.Create(ct0, ct1), Vector256.Create(ct2, ct3));
            Vector512<byte> rawB = Vector512.Create(Vector256.Create(ct4, ct5), Vector256.Create(ct6, ct7));
            AesGcmKernelPclmul512.Ghash8BlocksFromVectors(ref yHi, ref yLo, rawA, rawB, h8to5, h4to1);

            c0 += 8;
            offset += 128;
        }

        BinaryPrimitives.WriteUInt32BigEndian(counter.Slice(12, 4), c0);

        if (offset < length)
        {
            GctrCryptDirect(rkVec, counter, pSrc + offset, pDst + offset, length - offset);
            AesGcmKernelPclmul512.ProcessBlocks(ref yHi, ref yLo, new ReadOnlySpan<byte>(pDst + offset, length - offset), h8to5, h4to1, h1, h2, h3, h4);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void EncryptStitchedV512(
        ReadOnlySpan<byte> roundKeys,
        ReadOnlySpan<byte> hTable,
        Span<byte> counter,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        ReadOnlySpan<byte> tagMask,
        Span<byte> computedTag)
    {
        ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(0, 8));
        ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(8, 8));
        var h1 = Vector128.Create(hLo, hHi);
        var h2 = LoadPower(hTable.Slice(16, 16));
        var h3 = LoadPower(hTable.Slice(32, 16));
        var h4 = LoadPower(hTable.Slice(48, 16));
        var h5 = LoadPower(hTable.Slice(64, 16));
        var h6 = LoadPower(hTable.Slice(80, 16));
        var h7 = LoadPower(hTable.Slice(96, 16));
        var h8 = LoadPower(hTable.Slice(112, 16));
        var h8to5 = Vector512.Create(Vector256.Create(h8, h7), Vector256.Create(h6, h5));
        var h4to1 = Vector512.Create(Vector256.Create(h4, h3), Vector256.Create(h2, h1));

        ulong yHi = 0, yLo = 0;
        if (associatedData.Length > 0)
        {
            AesGcmKernelPclmul512.ProcessBlocks(ref yHi, ref yLo, associatedData, h8to5, h4to1, h1, h2, h3, h4);
        }

        fixed (byte* rkPtr = roundKeys, pSrc = plaintext, pDst = ciphertext)
        {
            EncryptChunkStitchedV512(
                (Vector128<byte>*)rkPtr, counter, pSrc, pDst, plaintext.Length,
                ref yHi, ref yLo, h8to5, h4to1, h1, h2, h3, h4);
        }

        Span<byte> lenBlock = stackalloc byte[16];
        try
        {
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)associatedData.Length * 8UL);
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)plaintext.Length * 8UL);
            AesGcmKernelPclmul.GhashBlock(ref yHi, ref yLo, lenBlock, h1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(lenBlock);
        }

        ulong maskHi = BinaryPrimitives.ReadUInt64BigEndian(tagMask.Slice(0, 8));
        ulong maskLo = BinaryPrimitives.ReadUInt64BigEndian(tagMask.Slice(8, 8));
        BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(0, 8), yHi ^ maskHi);
        BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(8, 8), yLo ^ maskLo);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void EncryptStitchedArm64(
        ReadOnlySpan<byte> roundKeys,
        ReadOnlySpan<byte> hTable,
        Span<byte> counter,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        ReadOnlySpan<byte> tagMask,
        Span<byte> computedTag)
    {
        ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(0, 8));
        ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(8, 8));
        var h1 = Vector128.Create(hLo, hHi);
        var h2 = LoadPower(hTable.Slice(16, 16));
        var h3 = LoadPower(hTable.Slice(32, 16));
        var h4 = LoadPower(hTable.Slice(48, 16));
        var h5 = LoadPower(hTable.Slice(64, 16));
        var h6 = LoadPower(hTable.Slice(80, 16));
        var h7 = LoadPower(hTable.Slice(96, 16));
        var h8 = LoadPower(hTable.Slice(112, 16));

        ulong yHi = 0, yLo = 0;
        if (associatedData.Length > 0)
        {
            AesGcmKernelArm64.ProcessBlocks(ref yHi, ref yLo, associatedData, h1, h2, h3, h4, h5, h6, h7, h8);
        }

        fixed (byte* rkPtr = roundKeys, pSrc = plaintext, pDst = ciphertext)
        {
            AesGcmKernelArm64.EncryptChunkStitched(
                (Vector128<byte>*)rkPtr, counter, pSrc, pDst, plaintext.Length,
                ref yHi, ref yLo, h1, h2, h3, h4, h5, h6, h7, h8);
        }

        Span<byte> lenBlock = stackalloc byte[16];
        try
        {
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)associatedData.Length * 8UL);
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)plaintext.Length * 8UL);
            AesGcmKernelArm64.GhashBlock(ref yHi, ref yLo, lenBlock, h1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(lenBlock);
        }

        ulong maskHi = BinaryPrimitives.ReadUInt64BigEndian(tagMask.Slice(0, 8));
        ulong maskLo = BinaryPrimitives.ReadUInt64BigEndian(tagMask.Slice(8, 8));
        BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(0, 8), yHi ^ maskHi);
        BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(8, 8), yLo ^ maskLo);
    }

    public static bool Decrypt(
        ReadOnlySpan<byte> roundKeys,
        ReadOnlySpan<byte> hTable,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> expectedTag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData)
    {
        Span<byte> j0 = stackalloc byte[16];
        Span<byte> tagMask = stackalloc byte[16];
        Span<byte> computedTag = stackalloc byte[16];
        Span<byte> counter = stackalloc byte[16];
        try
        {
            // 1. Compute initial counter J0
            ComputeJ0(nonce, hTable, j0);

            // 2. Encrypt J0 to obtain tag mask
            EncryptSingleBlock(roundKeys, j0, tagMask);

            // Fast single-core ARM64 stitched path using isolated unmanaged scratch memory:
            // caller plaintext is NEVER touched until FixedTimeEquals tag check succeeds, and scratch is wiped in finally.
            if (ciphertext.Length >= 128 &&
                ciphertext.Length <= DecryptScratchMaxBytes &&
                CpuCapabilities.IsArm64 &&
                CpuCapabilities.HasArm64Aes &&
                CpuCapabilities.HasArm64AdvSimd &&
                hTable.Length >= 128)
            {
                byte* scratchPtr = TryRentDecryptScratch(out int scratchSlot);
                if (scratchPtr != null)
                {
                    try
                    {
                        j0.CopyTo(counter);
                        IncrementCounter32(counter);
                        return DecryptStitchedArm64WithScratch(
                            roundKeys, hTable, counter, associatedData, ciphertext,
                            expectedTag, tagMask, computedTag, scratchPtr, plaintext);
                    }
                    finally
                    {
                        ReturnDecryptScratch(scratchSlot, scratchPtr, ciphertext.Length);
                    }
                }
            }

            // 3. Compute GHASH over AAD and Ciphertext to verify tag
            ComputeGhash(hTable, associatedData, ciphertext, tagMask, computedTag);

            // Constant-time tag check
            bool isValid = CryptographicOperations.FixedTimeEquals(computedTag, expectedTag.Slice(0, 16));
            if (!isValid)
            {
                CryptographicOperations.ZeroMemory(plaintext.Slice(0, ciphertext.Length));
                return false;
            }

            // 4. GCTR decrypt starting from J1 = inc32(J0)
            j0.CopyTo(counter);
            IncrementCounter32(counter);

            GctrCrypt(roundKeys, counter, ciphertext, plaintext);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(j0);
            CryptographicOperations.ZeroMemory(tagMask);
            CryptographicOperations.ZeroMemory(computedTag);
            CryptographicOperations.ZeroMemory(counter);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static bool DecryptStitchedArm64WithScratch(
        ReadOnlySpan<byte> roundKeys,
        ReadOnlySpan<byte> hTable,
        Span<byte> counter,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> expectedTag,
        ReadOnlySpan<byte> tagMask,
        Span<byte> computedTag,
        byte* scratchPtr,
        Span<byte> plaintext)
    {
        ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(0, 8));
        ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(8, 8));
        var h1 = Vector128.Create(hLo, hHi);
        var h2 = LoadPower(hTable.Slice(16, 16));
        var h3 = LoadPower(hTable.Slice(32, 16));
        var h4 = LoadPower(hTable.Slice(48, 16));
        var h5 = LoadPower(hTable.Slice(64, 16));
        var h6 = LoadPower(hTable.Slice(80, 16));
        var h7 = LoadPower(hTable.Slice(96, 16));
        var h8 = LoadPower(hTable.Slice(112, 16));

        ulong yHi = 0, yLo = 0;
        if (associatedData.Length > 0)
        {
            AesGcmKernelArm64.ProcessBlocks(ref yHi, ref yLo, associatedData, h1, h2, h3, h4, h5, h6, h7, h8);
        }

        int len = ciphertext.Length;
        fixed (byte* rkPtr = roundKeys, pCipher = ciphertext)
        {
            AesGcmKernelArm64.DecryptChunkStitchedToScratch(
                (Vector128<byte>*)rkPtr, counter, pCipher, scratchPtr, len,
                ref yHi, ref yLo, h1, h2, h3, h4, h5, h6, h7, h8);
        }

        Span<byte> lenBlock = stackalloc byte[16];
        try
        {
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)associatedData.Length * 8UL);
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)len * 8UL);
            AesGcmKernelArm64.GhashBlock(ref yHi, ref yLo, lenBlock, h1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(lenBlock);
        }

        ulong maskHi = BinaryPrimitives.ReadUInt64BigEndian(tagMask.Slice(0, 8));
        ulong maskLo = BinaryPrimitives.ReadUInt64BigEndian(tagMask.Slice(8, 8));
        BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(0, 8), yHi ^ maskHi);
        BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(8, 8), yLo ^ maskLo);

        if (!CryptographicOperations.FixedTimeEquals(computedTag, expectedTag.Slice(0, 16)))
        {
            CryptographicOperations.ZeroMemory(plaintext.Slice(0, len));
            return false;
        }

        fixed (byte* pPlain = plaintext)
        {
            Buffer.MemoryCopy(scratchPtr, pPlain, len, len);
        }
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void ComputeJ0(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> hTable, Span<byte> j0)
    {
        _ = hTable;
        if (nonce.Length != 12)
        {
            throw new ArgumentException($"Nonce must be exactly 12 bytes (received {nonce.Length}).", nameof(nonce));
        }

        // Standard 96-bit IV: J0 = IV || 0^31 || 1
        nonce.CopyTo(j0.Slice(0, 12));
        j0[12] = 0;
        j0[13] = 0;
        j0[14] = 0;
        j0[15] = 1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void IncrementCounter32(Span<byte> counter)
    {
        uint val = BinaryPrimitives.ReadUInt32BigEndian(counter.Slice(12, 4));
        BinaryPrimitives.WriteUInt32BigEndian(counter.Slice(12, 4), val + 1);
    }

    private static void GctrCrypt(
        ReadOnlySpan<byte> roundKeys,
        Span<byte> counter,
        ReadOnlySpan<byte> source,
        Span<byte> destination)
    {
        fixed (byte* rkPtr = roundKeys, pSrc = source, pDst = destination)
        {
            GctrCryptDirect((Vector128<byte>*)rkPtr, counter, pSrc, pDst, source.Length);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void GctrCryptDirect(
        Vector128<byte>* rkVec,
        Span<byte> counter,
        byte* pSrc,
        byte* pDst,
        int length)
    {
        if (CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes)
        {
            AesGcmKernelArm64.GctrCryptDirect(rkVec, counter, pSrc, pDst, length);
            return;
        }

        int offset = 0;

        if (CpuCapabilities.IsX86_64 && (CpuCapabilities.HasVectorAes || CpuCapabilities.HasAesNi))
        {
            Vector128<uint> baseU32 = Vector128.LoadUnsafe(ref counter[0]).AsUInt32();
            uint c0 = BinaryPrimitives.ReadUInt32BigEndian(counter.Slice(12, 4));

            // 8-way pipelined execution (128 bytes per iteration, fits in XMM registers without spills)
            while (offset + 128 <= length)
            {
                Vector128<byte> b0 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 0)).AsByte();
                Vector128<byte> b1 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 1)).AsByte();
                Vector128<byte> b2 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 2)).AsByte();
                Vector128<byte> b3 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 3)).AsByte();
                Vector128<byte> b4 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 4)).AsByte();
                Vector128<byte> b5 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 5)).AsByte();
                Vector128<byte> b6 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 6)).AsByte();
                Vector128<byte> b7 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 7)).AsByte();

                AesGcmKernelAesNi.Encrypt8Blocks(rkVec, ref b0, ref b1, ref b2, ref b3, ref b4, ref b5, ref b6, ref b7);

                (Vector128.Load(pSrc + offset + 0)   ^ b0).Store(pDst + offset + 0);
                (Vector128.Load(pSrc + offset + 16)  ^ b1).Store(pDst + offset + 16);
                (Vector128.Load(pSrc + offset + 32)  ^ b2).Store(pDst + offset + 32);
                (Vector128.Load(pSrc + offset + 48)  ^ b3).Store(pDst + offset + 48);
                (Vector128.Load(pSrc + offset + 64)  ^ b4).Store(pDst + offset + 64);
                (Vector128.Load(pSrc + offset + 80)  ^ b5).Store(pDst + offset + 80);
                (Vector128.Load(pSrc + offset + 96)  ^ b6).Store(pDst + offset + 96);
                (Vector128.Load(pSrc + offset + 112) ^ b7).Store(pDst + offset + 112);

                c0 += 8;
                offset += 128;
            }

            // 4-way pipelined execution (64 bytes per iteration)
            if (offset + 64 <= length)
            {
                Vector128<byte> b0 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 0)).AsByte();
                Vector128<byte> b1 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 1)).AsByte();
                Vector128<byte> b2 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 2)).AsByte();
                Vector128<byte> b3 = baseU32.WithElement(3, BinaryPrimitives.ReverseEndianness(c0 + 3)).AsByte();

                AesGcmKernelAesNi.Encrypt4Blocks(rkVec, ref b0, ref b1, ref b2, ref b3);

                (Vector128.Load(pSrc + offset + 0)  ^ b0).Store(pDst + offset + 0);
                (Vector128.Load(pSrc + offset + 16) ^ b1).Store(pDst + offset + 16);
                (Vector128.Load(pSrc + offset + 32) ^ b2).Store(pDst + offset + 32);
                (Vector128.Load(pSrc + offset + 48) ^ b3).Store(pDst + offset + 48);

                c0 += 4;
                offset += 64;
            }

            BinaryPrimitives.WriteUInt32BigEndian(counter.Slice(12, 4), c0);
        }

        // Single block loop & partial tail
        Span<byte> keystream = stackalloc byte[16];
        try
        {
            while (offset < length)
            {
                if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAesNi)
                {
                    Vector128<byte> b = AesGcmKernelAesNi.EncryptBlock(rkVec, Vector128.Create(counter));
                    b.CopyTo(keystream);
                }
                else
                {
                    AesGcmKernelScalar.EncryptBlock(new ReadOnlySpan<byte>(rkVec, 240), counter, keystream);
                }
                IncrementCounter32(counter);

                int remaining = Math.Min(16, length - offset);
                for (int k = 0; k < remaining; k++)
                {
                    pDst[offset + k] = (byte)(pSrc[offset + k] ^ keystream[k]);
                }
                offset += remaining;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keystream);
        }
    }

    private static void ComputeGhash(
        ReadOnlySpan<byte> hTable,
        ReadOnlySpan<byte> aad,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tagMask,
        Span<byte> tag)
    {
        ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(0, 8));
        ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(8, 8));
        ulong yHi = 0, yLo = 0;

        if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasPclmulqdq && hTable.Length >= 64)
        {
            var h1 = Vector128.Create(hLo, hHi);
            var h2 = LoadPower(hTable.Slice(16, 16));
            var h3 = LoadPower(hTable.Slice(32, 16));
            var h4 = LoadPower(hTable.Slice(48, 16));

            if (CpuCapabilities.HasVpclmulqdq && AesGcmKernelPclmul512.IsSupported && hTable.Length >= 128)
            {
                var h5 = LoadPower(hTable.Slice(64, 16));
                var h6 = LoadPower(hTable.Slice(80, 16));
                var h7 = LoadPower(hTable.Slice(96, 16));
                var h8 = LoadPower(hTable.Slice(112, 16));
                var h8to5 = Vector512.Create(Vector256.Create(h8, h7), Vector256.Create(h6, h5));
                var h4to1 = Vector512.Create(Vector256.Create(h4, h3), Vector256.Create(h2, h1));

                if (aad.Length > 0)
                    AesGcmKernelPclmul512.ProcessBlocks(ref yHi, ref yLo, aad, h8to5, h4to1, h1, h2, h3, h4);
                if (ciphertext.Length > 0)
                    AesGcmKernelPclmul512.ProcessBlocks(ref yHi, ref yLo, ciphertext, h8to5, h4to1, h1, h2, h3, h4);
            }
            else
            {
                if (aad.Length > 0)
                    AesGcmKernelPclmul.ProcessBlocks(ref yHi, ref yLo, aad, h1, h2, h3, h4);
                if (ciphertext.Length > 0)
                    AesGcmKernelPclmul.ProcessBlocks(ref yHi, ref yLo, ciphertext, h1, h2, h3, h4);
            }

            // Length Block
            Span<byte> lenBlock = stackalloc byte[16];
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)aad.Length * 8UL);
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)ciphertext.Length * 8UL);
            AesGcmKernelPclmul.GhashBlock(ref yHi, ref yLo, lenBlock, h1);
            CryptographicOperations.ZeroMemory(lenBlock);
        }
        else if (CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes && CpuCapabilities.HasArm64AdvSimd && hTable.Length >= 128)
        {
            var h1 = Vector128.Create(hLo, hHi);
            var h2 = LoadPower(hTable.Slice(16, 16));
            var h3 = LoadPower(hTable.Slice(32, 16));
            var h4 = LoadPower(hTable.Slice(48, 16));
            var h5 = LoadPower(hTable.Slice(64, 16));
            var h6 = LoadPower(hTable.Slice(80, 16));
            var h7 = LoadPower(hTable.Slice(96, 16));
            var h8 = LoadPower(hTable.Slice(112, 16));

            if (aad.Length > 0)
                AesGcmKernelArm64.ProcessBlocks(ref yHi, ref yLo, aad, h1, h2, h3, h4, h5, h6, h7, h8);
            if (ciphertext.Length > 0)
                AesGcmKernelArm64.ProcessBlocks(ref yHi, ref yLo, ciphertext, h1, h2, h3, h4, h5, h6, h7, h8);

            Span<byte> lenBlock = stackalloc byte[16];
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)aad.Length * 8UL);
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)ciphertext.Length * 8UL);
            AesGcmKernelArm64.GhashBlock(ref yHi, ref yLo, lenBlock, h1);
            CryptographicOperations.ZeroMemory(lenBlock);
        }
        else
        {
            // 1. Process AAD
            int aadOffset = 0;
            while (aadOffset + 16 <= aad.Length)
            {
                AesGcmKernelScalar.GhashBlock(ref yHi, ref yLo, aad.Slice(aadOffset, 16), hHi, hLo);
                aadOffset += 16;
            }
            if (aadOffset < aad.Length)
            {
                Span<byte> partialAad = stackalloc byte[16];
                aad.Slice(aadOffset).CopyTo(partialAad);
                AesGcmKernelScalar.GhashBlock(ref yHi, ref yLo, partialAad, hHi, hLo);
                CryptographicOperations.ZeroMemory(partialAad);
            }

            // 2. Process Ciphertext
            int ctOffset = 0;
            while (ctOffset + 16 <= ciphertext.Length)
            {
                AesGcmKernelScalar.GhashBlock(ref yHi, ref yLo, ciphertext.Slice(ctOffset, 16), hHi, hLo);
                ctOffset += 16;
            }
            if (ctOffset < ciphertext.Length)
            {
                Span<byte> partialCt = stackalloc byte[16];
                ciphertext.Slice(ctOffset).CopyTo(partialCt);
                AesGcmKernelScalar.GhashBlock(ref yHi, ref yLo, partialCt, hHi, hLo);
                CryptographicOperations.ZeroMemory(partialCt);
            }

            // 3. Process Length Block (64-bit len(AAD) in bits || 64-bit len(Ciphertext) in bits)
            Span<byte> lenBlock = stackalloc byte[16];
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)aad.Length * 8UL);
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)ciphertext.Length * 8UL);
            AesGcmKernelScalar.GhashBlock(ref yHi, ref yLo, lenBlock, hHi, hLo);
            CryptographicOperations.ZeroMemory(lenBlock);
        }

        // 4. Tag = GHASH ^ TagMask
        ulong maskHi = BinaryPrimitives.ReadUInt64BigEndian(tagMask.Slice(0, 8));
        ulong maskLo = BinaryPrimitives.ReadUInt64BigEndian(tagMask.Slice(8, 8));

        BinaryPrimitives.WriteUInt64BigEndian(tag.Slice(0, 8), yHi ^ maskHi);
        BinaryPrimitives.WriteUInt64BigEndian(tag.Slice(8, 8), yLo ^ maskLo);
    }
}
