namespace Glacier.Codec.Cryptography.AesGcm;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using System.Threading;
using Glacier.Codec.Hardware;

/// <summary>
/// Zero-allocation, high-performance parallel execution engine for AES-256-GCM.
/// Distributes CTR mode keystream generation and GF(2^128) carryless multiplication across
/// persistent worker threads to achieve &gt; 10.0 GB/s wire speed on VAES hardware.
/// </summary>
internal static unsafe class AesGcmParallelEngine
{
    private static readonly int s_workerCount = Math.Clamp(Environment.ProcessorCount, 1, 16);
    private static readonly Thread[] s_threads = new Thread[s_workerCount - 1];
    private static readonly WorkerSlot[] s_workers = CreateWorkerSlots(s_workerCount - 1);
    private static volatile bool s_shutdown;

    private sealed class WorkerSlot
    {
        public readonly AutoResetEvent StartEvent = new(false);
        public int WorkReady;
        public int Sleeping;
        public int Claimed;
        public int Completed;
        public int* RemainingPtr;
        public Exception? Error;
        public WorkerState State;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SignalWorker(WorkerSlot slot)
    {
        Volatile.Write(ref slot.WorkReady, 1);
        Thread.MemoryBarrier();
        if (Volatile.Read(ref slot.Sleeping) != 0)
        {
            slot.StartEvent.Set();
        }
    }

    private struct WorkerState
    {
        public Vector128<byte>* RoundKeys;
        public byte* Input;
        public byte* Output;
        public int Length;
        public uint StartCounter;
        public byte Nonce0, Nonce1, Nonce2, Nonce3, Nonce4, Nonce5, Nonce6, Nonce7, Nonce8, Nonce9, Nonce10, Nonce11;
        public Vector128<ulong> H1, H2, H3, H4, H5, H6, H7, H8;
        public Vector512<ulong> H8to5, H4to1;
        public bool HasV512;
        public bool IsArm64;
        public ulong InitialYHi;
        public ulong InitialYLo;
        public ulong OutYHi;
        public ulong OutYLo;
        public int Mode; // 1 = Encrypt (CTR then GHASH), 2 = Decrypt GHASH only, 3 = Decrypt CTR only
    }

    private static WorkerSlot[] CreateWorkerSlots(int count)
    {
        var slots = new WorkerSlot[count];
        for (int i = 0; i < count; i++)
        {
            slots[i] = new WorkerSlot();
        }
        return slots;
    }

    static AesGcmParallelEngine()
    {
        for (int i = 0; i < s_workers.Length; i++)
        {
            int slotIndex = i;
            s_threads[i] = new Thread(() => WorkerLoop(slotIndex))
            {
                IsBackground = true,
                Name = $"AesGcmParallelWorker-{slotIndex + 1}",
                Priority = ThreadPriority.AboveNormal
            };
            s_threads[i].Start();
        }

        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            s_shutdown = true;
            Thread.MemoryBarrier();
            for (int i = 0; i < s_workers.Length; i++)
            {
                s_workers[i]?.StartEvent.Set();
            }
        };
    }

    private static void WorkerLoop(int slotIndex)
    {
        WorkerSlot slot = s_workers[slotIndex];
        while (!s_shutdown)
        {
            while (Volatile.Read(ref slot.WorkReady) == 0 && !s_shutdown)
            {
                var spin = new SpinWait();
                for (int i = 0; i < 64 && Volatile.Read(ref slot.WorkReady) == 0 && !s_shutdown; i++)
                {
                    spin.SpinOnce(sleep1Threshold: -1);
                }
                if (Volatile.Read(ref slot.WorkReady) == 0 && !s_shutdown)
                {
                    Volatile.Write(ref slot.Sleeping, 1);
                    Thread.MemoryBarrier();
                    if (Volatile.Read(ref slot.WorkReady) == 0 && !s_shutdown)
                    {
                        slot.StartEvent.WaitOne();
                    }
                    Volatile.Write(ref slot.Sleeping, 0);
                }
            }
            if (s_shutdown) break;
            Volatile.Write(ref slot.WorkReady, 0);

            int* remPtr = slot.RemainingPtr;
            try
            {
                ExecuteWorkerJob(ref slot.State);
            }
            catch (Exception ex)
            {
                slot.Error = ex;
            }
            finally
            {
                if (remPtr != null)
                {
                    Interlocked.Decrement(ref *remPtr);
                }
                Volatile.Write(ref slot.Completed, 1);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int TryClaimWorkerSlots(int maxClaims, Span<int> claimedSlots)
    {
        if (s_shutdown) return 0;

        int claimedCount = 0;
        for (int i = 0; i < s_workers.Length && claimedCount < maxClaims; i++)
        {
            if (s_shutdown) break;
            if (Volatile.Read(ref s_workers[i].Claimed) == 0 &&
                Interlocked.CompareExchange(ref s_workers[i].Claimed, 1, 0) == 0)
            {
                claimedSlots[claimedCount++] = i;
            }
        }
        return claimedCount;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WaitForClaimedWorkers(ref int remaining, ReadOnlySpan<int> claimedSlots, bool throwOnErrorOrShutdown = true)
    {
        if (Volatile.Read(ref remaining) != 0)
        {
            var spin = new SpinWait();
            while (Volatile.Read(ref remaining) != 0)
            {
                spin.SpinOnce();
            }
        }

        Exception? firstError = null;
        for (int i = 0; i < claimedSlots.Length; i++)
        {
            WorkerSlot slot = s_workers[claimedSlots[i]];
            if (Volatile.Read(ref slot.Completed) == 0)
            {
                var spin = new SpinWait();
                while (Volatile.Read(ref slot.Completed) == 0)
                {
                    spin.SpinOnce();
                }
            }

            if (firstError is null && slot.Error is not null)
            {
                firstError = slot.Error;
            }
        }

        if (throwOnErrorOrShutdown)
        {
            if (firstError is not null)
            {
                ExceptionDispatchInfo.Capture(firstError).Throw();
            }
            if (s_shutdown)
            {
                throw new OperationCanceledException("AesGcmParallelEngine worker pool is shutting down.");
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ReleaseWorkerSlots(ReadOnlySpan<int> claimedSlots)
    {
        for (int i = 0; i < claimedSlots.Length; i++)
        {
            WorkerSlot slot = s_workers[claimedSlots[i]];
            slot.Error = null;
            slot.RemainingPtr = null;
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(
                System.Runtime.InteropServices.MemoryMarshal.AsBytes(
                    System.Runtime.InteropServices.MemoryMarshal.CreateSpan(ref slot.State, 1)));
            Volatile.Write(ref slot.Claimed, 0);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ExecuteWorkerJob(ref WorkerState state)
    {
        Span<byte> ctr = stackalloc byte[16];
        try
        {
            ctr[0] = state.Nonce0; ctr[1] = state.Nonce1; ctr[2] = state.Nonce2; ctr[3] = state.Nonce3;
            ctr[4] = state.Nonce4; ctr[5] = state.Nonce5; ctr[6] = state.Nonce6; ctr[7] = state.Nonce7;
            ctr[8] = state.Nonce8; ctr[9] = state.Nonce9; ctr[10] = state.Nonce10; ctr[11] = state.Nonce11;
            BinaryPrimitives.WriteUInt32BigEndian(ctr.Slice(12, 4), state.StartCounter);

            if (state.Mode == 1) // Encrypt: CTR then GHASH
            {
                AesGcmKernel.GctrCryptDirect(state.RoundKeys, ctr, state.Input, state.Output, state.Length);
                ulong yHi = state.InitialYHi, yLo = state.InitialYLo;
                ReadOnlySpan<byte> cipherSpan = new(state.Output, state.Length);
                if (state.IsArm64)
                    AesGcmKernelArm64.ProcessBlocks(ref yHi, ref yLo, cipherSpan, state.H1, state.H2, state.H3, state.H4, state.H5, state.H6, state.H7, state.H8);
                else if (state.HasV512)
                    AesGcmKernelPclmul512.ProcessBlocks(ref yHi, ref yLo, cipherSpan, state.H8to5, state.H4to1, state.H1, state.H2, state.H3, state.H4);
                else
                    AesGcmKernelPclmul.ProcessBlocks(ref yHi, ref yLo, cipherSpan, state.H1, state.H2, state.H3, state.H4);
                state.OutYHi = yHi;
                state.OutYLo = yLo;
            }
            else if (state.Mode == 2) // Decrypt: GHASH only (Input is ciphertext, Output untouched)
            {
                ulong yHi = state.InitialYHi, yLo = state.InitialYLo;
                ReadOnlySpan<byte> cipherSpan = new(state.Input, state.Length);
                if (state.IsArm64)
                    AesGcmKernelArm64.ProcessBlocks(ref yHi, ref yLo, cipherSpan, state.H1, state.H2, state.H3, state.H4, state.H5, state.H6, state.H7, state.H8);
                else if (state.HasV512)
                    AesGcmKernelPclmul512.ProcessBlocks(ref yHi, ref yLo, cipherSpan, state.H8to5, state.H4to1, state.H1, state.H2, state.H3, state.H4);
                else
                    AesGcmKernelPclmul.ProcessBlocks(ref yHi, ref yLo, cipherSpan, state.H1, state.H2, state.H3, state.H4);
                state.OutYHi = yHi;
                state.OutYLo = yLo;
            }
            else if (state.Mode == 3) // Decrypt: CTR only (run strictly after tag verified)
            {
                AesGcmKernel.GctrCryptDirect(state.RoundKeys, ctr, state.Input, state.Output, state.Length);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ctr);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> MulOne(Vector128<ulong> a, Vector128<ulong> b, bool isArm64)
        => isArm64 ? AesGcmKernelArm64.MulOne(a, b) : AesGcmKernelPclmul.MulOne(a, b);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> PowH(Vector128<ulong> h1, int power, bool isArm64)
    {
        Vector128<ulong> result = h1;
        power--;
        Vector128<ulong> baseVal = h1;
        while (power > 0)
        {
            if ((power & 1) != 0)
                result = MulOne(result, baseVal, isArm64);
            baseVal = MulOne(baseVal, baseVal, isArm64);
            power >>= 1;
        }
        return result;
    }

    public static void EncryptParallel(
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
        Span<byte> computedTag = stackalloc byte[16];
        try
        {
            AesGcmKernel.ComputeJ0(nonce, hTable, j0);
            AesGcmKernel.EncryptSingleBlock(roundKeys, j0, tagMask);

            uint baseCounter = BinaryPrimitives.ReadUInt32BigEndian(j0.Slice(12, 4)) + 1;

            int totalBytes = plaintext.Length;
            int totalBlocks = (totalBytes + 15) / 16;
            bool isX86 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasPclmulqdq;
            bool isArm64 = CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes && CpuCapabilities.HasArm64AdvSimd && hTable.Length >= 128;
            int minChunkBytes = isArm64 ? (4 * 1024 * 1024) : (2 * 1024 * 1024);
            int maxWorkers = isArm64 ? Math.Min(s_workerCount, 4) : s_workerCount;
            int desiredWorkers = Math.Min(maxWorkers, totalBytes / minChunkBytes);
            if ((!isX86 && !isArm64) || desiredWorkers <= 1)
            {
                AesGcmKernel.Encrypt(roundKeys, hTable, nonce, plaintext, ciphertext, tag, associatedData);
                return;
            }

            Span<int> claimedSlots = stackalloc int[16];
            int claimedCount = TryClaimWorkerSlots(desiredWorkers - 1, claimedSlots);
            if (claimedCount == 0)
            {
                AesGcmKernel.Encrypt(roundKeys, hTable, nonce, plaintext, ciphertext, tag, associatedData);
                return;
            }

            int numWorkers = claimedCount + 1;
            ReadOnlySpan<int> activeSlots = claimedSlots.Slice(0, claimedCount);

            int chunkBlocks = (totalBlocks / numWorkers / 16) * 16;
            if (chunkBlocks == 0) chunkBlocks = totalBlocks / numWorkers;
            int chunkBytes = chunkBlocks * 16;

            ulong yAadHi = 0, yAadLo = 0;
            ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(0, 8));
            ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(8, 8));
            var h1 = Vector128.Create(hLo, hHi);
            var h2 = AesGcmKernel.LoadPower(hTable.Slice(16, 16));
            var h3 = AesGcmKernel.LoadPower(hTable.Slice(32, 16));
            var h4 = AesGcmKernel.LoadPower(hTable.Slice(48, 16));
            Vector128<ulong> h5 = default, h6 = default, h7 = default, h8 = default;
            bool hasV512 = isX86 && CpuCapabilities.HasVpclmulqdq && AesGcmKernelPclmul512.IsSupported && hTable.Length >= 128;
            Vector512<ulong> h8to5 = default, h4to1 = default;
            if (hasV512 || isArm64)
            {
                h5 = AesGcmKernel.LoadPower(hTable.Slice(64, 16));
                h6 = AesGcmKernel.LoadPower(hTable.Slice(80, 16));
                h7 = AesGcmKernel.LoadPower(hTable.Slice(96, 16));
                h8 = AesGcmKernel.LoadPower(hTable.Slice(112, 16));
                if (hasV512)
                {
                    h8to5 = Vector512.Create(Vector256.Create(h8, h7), Vector256.Create(h6, h5));
                    h4to1 = Vector512.Create(Vector256.Create(h4, h3), Vector256.Create(h2, h1));
                }
            }

            if (associatedData.Length > 0)
            {
                if (isArm64)
                    AesGcmKernelArm64.ProcessBlocks(ref yAadHi, ref yAadLo, associatedData, h1, h2, h3, h4, h5, h6, h7, h8);
                else if (hasV512)
                    AesGcmKernelPclmul512.ProcessBlocks(ref yAadHi, ref yAadLo, associatedData, h8to5, h4to1, h1, h2, h3, h4);
                else
                    AesGcmKernelPclmul.ProcessBlocks(ref yAadHi, ref yAadLo, associatedData, h1, h2, h3, h4);
            }

            Vector128<ulong> yAccum;
            fixed (byte* rkPtr = roundKeys)
            fixed (byte* pPlain = plaintext)
            fixed (byte* pCipher = ciphertext)
            {
                Vector128<byte>* rkVec = (Vector128<byte>*)rkPtr;
                int remaining = 0;
                bool dispatched = false;
                WorkerState localState = default;

                try
                {
                    Volatile.Write(ref remaining, claimedCount);
                    dispatched = true;

                    for (int w = 0; w < numWorkers; w++)
                    {
                        int offset = w * chunkBytes;
                        int len = (w == numWorkers - 1) ? totalBytes - offset : chunkBytes;
                        uint ctrStart = baseCounter + (uint)(w * chunkBlocks);

                        ref WorkerState st = ref (w == 0 ? ref localState : ref s_workers[activeSlots[w - 1]].State);
                        st.RoundKeys = rkVec;
                        st.Input = pPlain + offset;
                        st.Output = pCipher + offset;
                        st.Length = len;
                        st.StartCounter = ctrStart;
                        st.Nonce0 = j0[0]; st.Nonce1 = j0[1]; st.Nonce2 = j0[2]; st.Nonce3 = j0[3];
                        st.Nonce4 = j0[4]; st.Nonce5 = j0[5]; st.Nonce6 = j0[6]; st.Nonce7 = j0[7];
                        st.Nonce8 = j0[8]; st.Nonce9 = j0[9]; st.Nonce10 = j0[10]; st.Nonce11 = j0[11];
                        st.H1 = h1; st.H2 = h2; st.H3 = h3; st.H4 = h4;
                        st.H5 = h5; st.H6 = h6; st.H7 = h7; st.H8 = h8;
                        st.H8to5 = h8to5; st.H4to1 = h4to1;
                        st.HasV512 = hasV512;
                        st.IsArm64 = isArm64;
                        st.InitialYHi = (w == 0) ? yAadHi : 0;
                        st.InitialYLo = (w == 0) ? yAadLo : 0;
                        st.Mode = 1;

                        if (w > 0)
                        {
                            WorkerSlot slot = s_workers[activeSlots[w - 1]];
                            slot.Error = null;
                            slot.Completed = 0;
                            slot.RemainingPtr = &remaining;
                            SignalWorker(slot);
                        }
                    }

                    // Worker 0 runs on calling thread
                    ExecuteWorkerJob(ref localState);

                    WaitForClaimedWorkers(ref remaining, activeSlots);

                    // Combine GHASH results from local + claimed worker slots
                    Vector128<ulong> hm = PowH(h1, chunkBlocks, isArm64);
                    yAccum = Vector128.Create(localState.OutYLo, localState.OutYHi);

                    for (int w = 1; w < numWorkers; w++)
                    {
                        ref WorkerState st = ref s_workers[activeSlots[w - 1]].State;
                        int wLen = st.Length;
                        int wBlocks = (wLen + 15) / 16;
                        Vector128<ulong> mult = (wBlocks == chunkBlocks) ? hm : PowH(h1, wBlocks, isArm64);
                        yAccum = MulOne(yAccum, mult, isArm64) ^ Vector128.Create(st.OutYLo, st.OutYHi);
                    }
                }
                finally
                {
                    if (dispatched)
                    {
                        WaitForClaimedWorkers(ref remaining, activeSlots, throwOnErrorOrShutdown: false);
                    }
                    ReleaseWorkerSlots(activeSlots);
                }
            }

            // Fold lengths and tag mask
            Span<byte> lenBlock = stackalloc byte[16];
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)associatedData.Length * 8);
            BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)plaintext.Length * 8);

            ulong yHiFin = yAccum.GetElement(1);
            ulong yLoFin = yAccum.GetElement(0);
            if (isArm64)
                AesGcmKernelArm64.GhashBlock(ref yHiFin, ref yLoFin, lenBlock, h1);
            else
                AesGcmKernelPclmul.GhashBlock(ref yHiFin, ref yLoFin, lenBlock, h1);

            BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(0, 8), yHiFin);
            BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(8, 8), yLoFin);

            for (int i = 0; i < 16; i++)
                tag[i] = (byte)(computedTag[i] ^ tagMask[i]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(j0);
            CryptographicOperations.ZeroMemory(tagMask);
            CryptographicOperations.ZeroMemory(computedTag);
        }
    }

    public static bool DecryptParallel(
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
        try
        {
            AesGcmKernel.ComputeJ0(nonce, hTable, j0);
            AesGcmKernel.EncryptSingleBlock(roundKeys, j0, tagMask);

            int totalBytes = ciphertext.Length;
            int totalBlocks = (totalBytes + 15) / 16;
            bool isX86 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasPclmulqdq;
            bool isArm64 = CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes && CpuCapabilities.HasArm64AdvSimd && hTable.Length >= 128;
            int minChunkBytes = isArm64 ? (4 * 1024 * 1024) : (2 * 1024 * 1024);
            int maxWorkers = isArm64 ? Math.Min(s_workerCount, 4) : s_workerCount;
            int desiredWorkers = Math.Min(maxWorkers, totalBytes / minChunkBytes);
            if ((!isX86 && !isArm64) || desiredWorkers <= 1)
            {
                return AesGcmKernel.Decrypt(roundKeys, hTable, nonce, ciphertext, expectedTag, plaintext, associatedData);
            }

            Span<int> claimedSlots = stackalloc int[16];
            int claimedCount = TryClaimWorkerSlots(desiredWorkers - 1, claimedSlots);
            if (claimedCount == 0)
            {
                return AesGcmKernel.Decrypt(roundKeys, hTable, nonce, ciphertext, expectedTag, plaintext, associatedData);
            }

            int numWorkers = claimedCount + 1;
            ReadOnlySpan<int> activeSlots = claimedSlots.Slice(0, claimedCount);

            int chunkBlocks = (totalBlocks / numWorkers / 16) * 16;
            if (chunkBlocks == 0) chunkBlocks = totalBlocks / numWorkers;
            int chunkBytes = chunkBlocks * 16;

            ulong yAadHi = 0, yAadLo = 0;
            ulong hHi = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(0, 8));
            ulong hLo = BinaryPrimitives.ReadUInt64BigEndian(hTable.Slice(8, 8));
            var h1 = Vector128.Create(hLo, hHi);
            var h2 = AesGcmKernel.LoadPower(hTable.Slice(16, 16));
            var h3 = AesGcmKernel.LoadPower(hTable.Slice(32, 16));
            var h4 = AesGcmKernel.LoadPower(hTable.Slice(48, 16));
            Vector128<ulong> h5 = default, h6 = default, h7 = default, h8 = default;
            bool hasV512 = isX86 && CpuCapabilities.HasVpclmulqdq && AesGcmKernelPclmul512.IsSupported && hTable.Length >= 128;
            Vector512<ulong> h8to5 = default, h4to1 = default;
            if (hasV512 || isArm64)
            {
                h5 = AesGcmKernel.LoadPower(hTable.Slice(64, 16));
                h6 = AesGcmKernel.LoadPower(hTable.Slice(80, 16));
                h7 = AesGcmKernel.LoadPower(hTable.Slice(96, 16));
                h8 = AesGcmKernel.LoadPower(hTable.Slice(112, 16));
                if (hasV512)
                {
                    h8to5 = Vector512.Create(Vector256.Create(h8, h7), Vector256.Create(h6, h5));
                    h4to1 = Vector512.Create(Vector256.Create(h4, h3), Vector256.Create(h2, h1));
                }
            }

            if (associatedData.Length > 0)
            {
                if (isArm64)
                    AesGcmKernelArm64.ProcessBlocks(ref yAadHi, ref yAadLo, associatedData, h1, h2, h3, h4, h5, h6, h7, h8);
                else if (hasV512)
                    AesGcmKernelPclmul512.ProcessBlocks(ref yAadHi, ref yAadLo, associatedData, h8to5, h4to1, h1, h2, h3, h4);
                else
                    AesGcmKernelPclmul.ProcessBlocks(ref yAadHi, ref yAadLo, associatedData, h1, h2, h3, h4);
            }

            fixed (byte* rkPtr = roundKeys)
            fixed (byte* pCipher = ciphertext)
            fixed (byte* pPlain = plaintext)
            {
                Vector128<byte>* rkVec = (Vector128<byte>*)rkPtr;
                uint baseCounter = BinaryPrimitives.ReadUInt32BigEndian(j0.Slice(12, 4)) + 1;
                Vector128<ulong> yAccum;
                int remaining = 0;
                bool dispatched = false;
                bool decryptSucceeded = false;
                WorkerState localState = default;

                try
                {
                    // Phase 1: Parallel GHASH over ciphertext (plaintext destination is completely untouched)
                    Volatile.Write(ref remaining, claimedCount);
                    dispatched = true;

                    for (int w = 0; w < numWorkers; w++)
                    {
                        int offset = w * chunkBytes;
                        int len = (w == numWorkers - 1) ? totalBytes - offset : chunkBytes;
                        uint ctrStart = baseCounter + (uint)(w * chunkBlocks);

                        ref WorkerState st = ref (w == 0 ? ref localState : ref s_workers[activeSlots[w - 1]].State);
                        st.RoundKeys = rkVec;
                        st.Input = pCipher + offset;
                        st.Output = null; // Do NOT touch caller plaintext buffer prior to tag verification
                        st.Length = len;
                        st.StartCounter = ctrStart;
                        st.Nonce0 = j0[0]; st.Nonce1 = j0[1]; st.Nonce2 = j0[2]; st.Nonce3 = j0[3];
                        st.Nonce4 = j0[4]; st.Nonce5 = j0[5]; st.Nonce6 = j0[6]; st.Nonce7 = j0[7];
                        st.Nonce8 = j0[8]; st.Nonce9 = j0[9]; st.Nonce10 = j0[10]; st.Nonce11 = j0[11];
                        st.H1 = h1; st.H2 = h2; st.H3 = h3; st.H4 = h4;
                        st.H5 = h5; st.H6 = h6; st.H7 = h7; st.H8 = h8;
                        st.H8to5 = h8to5; st.H4to1 = h4to1;
                        st.HasV512 = hasV512;
                        st.IsArm64 = isArm64;
                        st.InitialYHi = (w == 0) ? yAadHi : 0;
                        st.InitialYLo = (w == 0) ? yAadLo : 0;
                        st.Mode = 2; // Parallel GHASH only

                        if (w > 0)
                        {
                            WorkerSlot slot = s_workers[activeSlots[w - 1]];
                            slot.Error = null;
                            slot.Completed = 0;
                            slot.RemainingPtr = &remaining;
                            SignalWorker(slot);
                        }
                    }

                    ExecuteWorkerJob(ref localState);

                    WaitForClaimedWorkers(ref remaining, activeSlots);

                    // Combine GHASH results from local + claimed worker slots
                    Vector128<ulong> hm = PowH(h1, chunkBlocks, isArm64);
                    yAccum = Vector128.Create(localState.OutYLo, localState.OutYHi);

                    for (int w = 1; w < numWorkers; w++)
                    {
                        ref WorkerState st = ref s_workers[activeSlots[w - 1]].State;
                        int wLen = st.Length;
                        int wBlocks = (wLen + 15) / 16;
                        Vector128<ulong> mult = (wBlocks == chunkBlocks) ? hm : PowH(h1, wBlocks, isArm64);
                        yAccum = MulOne(yAccum, mult, isArm64) ^ Vector128.Create(st.OutYLo, st.OutYHi);
                    }

                    Span<byte> lenBlock = stackalloc byte[16];
                    BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)associatedData.Length * 8);
                    BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)ciphertext.Length * 8);

                    ulong yHiFin = yAccum.GetElement(1);
                    ulong yLoFin = yAccum.GetElement(0);
                    if (isArm64)
                        AesGcmKernelArm64.GhashBlock(ref yHiFin, ref yLoFin, lenBlock, h1);
                    else
                        AesGcmKernelPclmul.GhashBlock(ref yHiFin, ref yLoFin, lenBlock, h1);

                    BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(0, 8), yHiFin);
                    BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(8, 8), yLoFin);

                    for (int i = 0; i < 16; i++)
                        computedTag[i] ^= tagMask[i];

                    // Constant-time tag check. If invalid, zero destination buffer and abort immediately without releasing unauthenticated plaintext.
                    if (!CryptographicOperations.FixedTimeEquals(computedTag, expectedTag.Slice(0, 16)))
                    {
                        CryptographicOperations.ZeroMemory(plaintext.Slice(0, ciphertext.Length));
                        return false;
                    }

                    // Phase 2: Tag authenticated! Reuse the same claimed slots for parallel CTR keystream decryption.
                    Volatile.Write(ref remaining, claimedCount);

                    for (int w = 0; w < numWorkers; w++)
                    {
                        int offset = w * chunkBytes;
                        int len = (w == numWorkers - 1) ? totalBytes - offset : chunkBytes;
                        uint ctrStart = baseCounter + (uint)(w * chunkBlocks);

                        ref WorkerState st = ref (w == 0 ? ref localState : ref s_workers[activeSlots[w - 1]].State);
                        st.Input = pCipher + offset;
                        st.Output = pPlain + offset;
                        st.Length = len;
                        st.StartCounter = ctrStart;
                        st.Mode = 3; // CTR decryption only

                        if (w > 0)
                        {
                            WorkerSlot slot = s_workers[activeSlots[w - 1]];
                            slot.Error = null;
                            slot.Completed = 0;
                            slot.RemainingPtr = &remaining;
                            SignalWorker(slot);
                        }
                    }

                    ExecuteWorkerJob(ref localState);
                    WaitForClaimedWorkers(ref remaining, activeSlots);
                    decryptSucceeded = true;
                    return true;
                }
                finally
                {
                    if (dispatched)
                    {
                        WaitForClaimedWorkers(ref remaining, activeSlots, throwOnErrorOrShutdown: false);
                    }
                    if (!decryptSucceeded)
                    {
                        CryptographicOperations.ZeroMemory(plaintext.Slice(0, ciphertext.Length));
                    }
                    ReleaseWorkerSlots(activeSlots);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(j0);
            CryptographicOperations.ZeroMemory(tagMask);
            CryptographicOperations.ZeroMemory(computedTag);
        }
    }
}
