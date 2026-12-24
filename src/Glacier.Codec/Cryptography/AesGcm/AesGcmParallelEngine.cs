namespace Glacier.Codec.Cryptography.AesGcm;

using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using System.Threading;
using Glacier.Codec.Hardware;

/// <summary>
/// Zero-allocation, high-performance parallel execution engine for AES-256-GCM.
/// Distributes stitched CTR+GHASH encryption and fail-secure two-phase GHASH-then-CTR decryption
/// across persistent user-space spinning worker threads without OS sleep/demotion stalls.
/// </summary>
internal static unsafe class AesGcmParallelEngine
{
    public const int Arm64ParallelThresholdBytes = 256 * 1024;
    public const int X86ParallelThresholdBytes = 8 * 1024 * 1024;

    private const int MinChunkBytes = 32 * 1024;
    private const int Arm64DynamicStealingThresholdBytes = 4 * 1024 * 1024;
    private const int TargetDynamicTileBytes = 64 * 1024;
    private const int MaxDynamicTiles = 256;

    private static readonly int s_workerCount = Math.Clamp(Environment.ProcessorCount, 1, 16);
    private static readonly Thread[] s_threads = new Thread[s_workerCount - 1];
    private static readonly WorkerSlot[] s_workers = CreateWorkerSlots(s_workerCount - 1);
    private static volatile bool s_shutdown;

    // 75 us user-space post-release spin keeps workers hot across back-to-back calls before entering WaitOne().
    private static readonly long s_idleSpinTicks = Math.Max(1L, Stopwatch.Frequency * 75L / 1_000_000L);
    // 250 us pure Thread.SpinWait(4) cap before Thread.Yield() prevents livelock on oversubscribed 2-4 vCPU VMs.
    private static readonly long s_oversubscribedYieldTicks = Math.Max(1L, Stopwatch.Frequency * 250L / 1_000_000L);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static int GetParallelThresholdBytes()
        => (CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes && CpuCapabilities.HasArm64AdvSimd)
            ? Arm64ParallelThresholdBytes
            : X86ParallelThresholdBytes;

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

    private struct SharedTileContext
    {
        public Vector128<byte>* RoundKeys;
        public byte* Input;
        public byte* Output; // Strictly null during Phase 1 Decrypt (Mode 5) prior to FixedTimeEquals tag check!
        public int TotalBytes;
        public uint BaseCounter;
        public byte Nonce0, Nonce1, Nonce2, Nonce3, Nonce4, Nonce5, Nonce6, Nonce7, Nonce8, Nonce9, Nonce10, Nonce11;
        public int TileBytes;
        public int TileBlocks;
        public int NumTiles;
        public int NextTile;
        public ulong* TileYHi;
        public ulong* TileYLo;
        public ulong AadYHi;
        public ulong AadYLo;
        public Vector128<ulong> H1, H2, H3, H4, H5, H6, H7, H8;
    }

    private struct WorkerState
    {
        public Vector128<byte>* RoundKeys;
        public byte* Input;
        public byte* Output;
        public SharedTileContext* SharedCtx;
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
        public int Mode;
        // Modes:
        // 1 = Static Encrypt (Stitched CTR+GHASH)
        // 2 = Static Decrypt Phase 1 (GHASH only, Output is null)
        // 3 = Static Decrypt Phase 2 (CTR only, post-tag-verify)
        // 4 = Dynamic Tile Encrypt (ARM64 Stitched CTR+GHASH)
        // 5 = Dynamic Tile Decrypt Phase 1 (ARM64 GHASH only, SharedCtx->Output is null)
        // 6 = Dynamic Tile Decrypt Phase 2 (ARM64 CTR only, post-tag-verify)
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

        AppDomain.CurrentDomain.ProcessExit += static (_, _) =>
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
                // 1. While claimed by an active EncryptParallel / DecryptParallel caller, NEVER enter WaitOne():
                //    spin in user-space so Phase 2 starts in nanoseconds on the exact same warm Super/P-cores.
                if (Volatile.Read(ref slot.Claimed) != 0)
                {
                    long claimedStart = Stopwatch.GetTimestamp();
                    while (Volatile.Read(ref slot.WorkReady) == 0 &&
                           Volatile.Read(ref slot.Claimed) != 0 &&
                           !s_shutdown)
                    {
                        Thread.SpinWait(4);
                        if (Stopwatch.GetTimestamp() - claimedStart > s_oversubscribedYieldTicks)
                        {
                            Thread.Yield();
                        }
                    }
                    continue;
                }

                // 2. Unclaimed post-release user-space spin (~75 us) keeps P-cores hot across back-to-back calls.
                long idleStart = Stopwatch.GetTimestamp();
                while (Volatile.Read(ref slot.WorkReady) == 0 &&
                       Volatile.Read(ref slot.Claimed) == 0 &&
                       !s_shutdown)
                {
                    Thread.SpinWait(4);
                    if (Stopwatch.GetTimestamp() - idleStart >= s_idleSpinTicks)
                    {
                        break;
                    }
                }

                if (Volatile.Read(ref slot.WorkReady) != 0 ||
                    Volatile.Read(ref slot.Claimed) != 0 ||
                    s_shutdown)
                {
                    continue;
                }

                // 3. Genuinely idle (> 75 us unclaimed): Dekker sleep protocol.
                Volatile.Write(ref slot.Sleeping, 1);
                Thread.MemoryBarrier();
                if (Volatile.Read(ref slot.WorkReady) == 0 && !s_shutdown)
                {
                    slot.StartEvent.WaitOne();
                }
                Volatile.Write(ref slot.Sleeping, 0);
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
        long waitStart = Stopwatch.GetTimestamp();
        while (Volatile.Read(ref remaining) != 0)
        {
            Thread.SpinWait(4);
            if (Stopwatch.GetTimestamp() - waitStart > s_oversubscribedYieldTicks)
            {
                Thread.Yield();
            }
        }

        Exception? firstError = null;
        for (int i = 0; i < claimedSlots.Length; i++)
        {
            WorkerSlot slot = s_workers[claimedSlots[i]];
            while (Volatile.Read(ref slot.Completed) == 0)
            {
                Thread.SpinWait(4);
                if (Stopwatch.GetTimestamp() - waitStart > s_oversubscribedYieldTicks)
                {
                    Thread.Yield();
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
            CryptographicOperations.ZeroMemory(
                MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref slot.State, 1)));
            Volatile.Write(ref slot.Claimed, 0);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void ExecuteWorkerJob(ref WorkerState state)
    {
        Span<byte> ctr = stackalloc byte[16];
        try
        {
            int mode = state.Mode;
            if (mode <= 3)
            {
                ctr[0] = state.Nonce0; ctr[1] = state.Nonce1; ctr[2] = state.Nonce2; ctr[3] = state.Nonce3;
                ctr[4] = state.Nonce4; ctr[5] = state.Nonce5; ctr[6] = state.Nonce6; ctr[7] = state.Nonce7;
                ctr[8] = state.Nonce8; ctr[9] = state.Nonce9; ctr[10] = state.Nonce10; ctr[11] = state.Nonce11;
                BinaryPrimitives.WriteUInt32BigEndian(ctr.Slice(12, 4), state.StartCounter);

                if (mode == 1) // Static Encrypt: Stitched CTR+GHASH (never re-reads Output)
                {
                    ulong yHi = state.InitialYHi, yLo = state.InitialYLo;
                    if (state.IsArm64)
                    {
                        AesGcmKernelArm64.EncryptChunkStitched(
                            state.RoundKeys, ctr, state.Input, state.Output, state.Length,
                            ref yHi, ref yLo,
                            state.H1, state.H2, state.H3, state.H4, state.H5, state.H6, state.H7, state.H8);
                    }
                    else if (state.HasV512 && CpuCapabilities.HasAesNi)
                    {
                        AesGcmKernel.EncryptChunkStitchedV512(
                            state.RoundKeys, ctr, state.Input, state.Output, state.Length,
                            ref yHi, ref yLo, state.H8to5, state.H4to1,
                            state.H1, state.H2, state.H3, state.H4);
                    }
                    else
                    {
                        AesGcmKernel.GctrCryptDirect(state.RoundKeys, ctr, state.Input, state.Output, state.Length);
                        AesGcmKernelPclmul.ProcessBlocks(ref yHi, ref yLo, new ReadOnlySpan<byte>(state.Output, state.Length), state.H1, state.H2, state.H3, state.H4);
                    }
                    state.OutYHi = yHi;
                    state.OutYLo = yLo;
                }
                else if (mode == 2) // Static Decrypt Phase 1: GHASH only (Output untouched)
                {
                    ulong yHi = state.InitialYHi, yLo = state.InitialYLo;
                    if (state.IsArm64)
                    {
                        AesGcmKernelArm64.ProcessBlocksDirect(
                            ref yHi, ref yLo, state.Input, state.Length,
                            state.H1, state.H2, state.H3, state.H4, state.H5, state.H6, state.H7, state.H8);
                    }
                    else if (state.HasV512)
                    {
                        AesGcmKernelPclmul512.ProcessBlocks(
                            ref yHi, ref yLo, new ReadOnlySpan<byte>(state.Input, state.Length),
                            state.H8to5, state.H4to1, state.H1, state.H2, state.H3, state.H4);
                    }
                    else
                    {
                        AesGcmKernelPclmul.ProcessBlocks(
                            ref yHi, ref yLo, new ReadOnlySpan<byte>(state.Input, state.Length),
                            state.H1, state.H2, state.H3, state.H4);
                    }
                    state.OutYHi = yHi;
                    state.OutYLo = yLo;
                }
                else if (mode == 3) // Static Decrypt Phase 2: CTR only (strictly post-tag-verify)
                {
                    AesGcmKernel.GctrCryptDirect(state.RoundKeys, ctr, state.Input, state.Output, state.Length);
                }
            }
            else
            {
                SharedTileContext* ctx = state.SharedCtx;
                ctr[0] = ctx->Nonce0; ctr[1] = ctx->Nonce1; ctr[2] = ctx->Nonce2; ctr[3] = ctx->Nonce3;
                ctr[4] = ctx->Nonce4; ctr[5] = ctx->Nonce5; ctr[6] = ctx->Nonce6; ctr[7] = ctx->Nonce7;
                ctr[8] = ctx->Nonce8; ctr[9] = ctx->Nonce9; ctr[10] = ctx->Nonce10; ctr[11] = ctx->Nonce11;

                if (mode == 4) // Dynamic ARM64 Tile Encrypt (Stitched CTR+GHASH)
                {
                    while (true)
                    {
                        int t = Interlocked.Increment(ref ctx->NextTile) - 1;
                        if (t >= ctx->NumTiles) break;

                        int off = t * ctx->TileBytes;
                        int len = (t == ctx->NumTiles - 1) ? (ctx->TotalBytes - off) : ctx->TileBytes;
                        uint tileCtr = ctx->BaseCounter + (uint)t * (uint)ctx->TileBlocks;
                        BinaryPrimitives.WriteUInt32BigEndian(ctr.Slice(12, 4), tileCtr);

                        ulong yHi = (t == 0) ? ctx->AadYHi : 0UL;
                        ulong yLo = (t == 0) ? ctx->AadYLo : 0UL;
                        AesGcmKernelArm64.EncryptChunkStitched(
                            ctx->RoundKeys, ctr, ctx->Input + off, ctx->Output + off, len,
                            ref yHi, ref yLo,
                            ctx->H1, ctx->H2, ctx->H3, ctx->H4, ctx->H5, ctx->H6, ctx->H7, ctx->H8);
                        ctx->TileYHi[t] = yHi;
                        ctx->TileYLo[t] = yLo;
                    }
                }
                else if (mode == 5) // Dynamic ARM64 Tile Decrypt Phase 1 (GHASH only, ctx->Output is null)
                {
                    while (true)
                    {
                        int t = Interlocked.Increment(ref ctx->NextTile) - 1;
                        if (t >= ctx->NumTiles) break;

                        int off = t * ctx->TileBytes;
                        int len = (t == ctx->NumTiles - 1) ? (ctx->TotalBytes - off) : ctx->TileBytes;
                        ulong yHi = (t == 0) ? ctx->AadYHi : 0UL;
                        ulong yLo = (t == 0) ? ctx->AadYLo : 0UL;
                        AesGcmKernelArm64.ProcessBlocksDirect(
                            ref yHi, ref yLo, ctx->Input + off, len,
                            ctx->H1, ctx->H2, ctx->H3, ctx->H4, ctx->H5, ctx->H6, ctx->H7, ctx->H8);
                        ctx->TileYHi[t] = yHi;
                        ctx->TileYLo[t] = yLo;
                    }
                }
                else if (mode == 6) // Dynamic ARM64 Tile Decrypt Phase 2 (CTR only, strictly post-tag-verify)
                {
                    while (true)
                    {
                        int t = Interlocked.Increment(ref ctx->NextTile) - 1;
                        if (t >= ctx->NumTiles) break;

                        int off = t * ctx->TileBytes;
                        int len = (t == ctx->NumTiles - 1) ? (ctx->TotalBytes - off) : ctx->TileBytes;
                        uint tileCtr = ctx->BaseCounter + (uint)t * (uint)ctx->TileBlocks;
                        BinaryPrimitives.WriteUInt32BigEndian(ctr.Slice(12, 4), tileCtr);

                        AesGcmKernelArm64.GctrCryptDirect(
                            ctx->RoundKeys, ctr, ctx->Input + off, ctx->Output + off, len);
                    }
                }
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

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ComputeDynamicTileGeometry(int totalBytes, out int tileBytes, out int tileBlocks, out int numTiles)
    {
        long minTileForCap = ((long)totalBytes + MaxDynamicTiles - 1L) / MaxDynamicTiles;
        long aligned = ((Math.Max((long)TargetDynamicTileBytes, minTileForCap) + 127L) / 128L) * 128L;
        tileBytes = (int)aligned;
        tileBlocks = tileBytes / 16;
        numTiles = (int)(((long)totalBytes + tileBytes - 1L) / tileBytes);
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
        Span<byte> lenBlock = stackalloc byte[16];
        try
        {
            AesGcmKernel.ComputeJ0(nonce, hTable, j0);
            AesGcmKernel.EncryptSingleBlock(roundKeys, j0, tagMask);

            uint baseCounter = BinaryPrimitives.ReadUInt32BigEndian(j0.Slice(12, 4)) + 1;

            int totalBytes = plaintext.Length;
            int totalBlocks = (totalBytes + 15) / 16;
            bool isX86 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasPclmulqdq;
            bool isArm64 = CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes && CpuCapabilities.HasArm64AdvSimd && hTable.Length >= 128;
            bool useDynamicTiles = isArm64 && totalBytes >= Arm64DynamicStealingThresholdBytes;
            int maxWorkers = isArm64
                ? (useDynamicTiles ? Math.Min(s_workerCount, Math.Max(6, Environment.ProcessorCount - 2)) : Math.Min(s_workerCount, 6))
                : s_workerCount;
            int desiredWorkers = Math.Min(maxWorkers, totalBytes / MinChunkBytes);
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

            Span<ulong> tileYHi = stackalloc ulong[useDynamicTiles ? MaxDynamicTiles : 1];
            Span<ulong> tileYLo = stackalloc ulong[useDynamicTiles ? MaxDynamicTiles : 1];
            Vector128<ulong> yAccum;

            fixed (byte* rkPtr = roundKeys)
            fixed (byte* pPlain = plaintext)
            fixed (byte* pCipher = ciphertext)
            fixed (ulong* pTileYHi = tileYHi, pTileYLo = tileYLo)
            {
                Vector128<byte>* rkVec = (Vector128<byte>*)rkPtr;
                int remaining = 0;
                bool dispatched = false;
                WorkerState localState = default;
                SharedTileContext sharedCtx = default;

                try
                {
                    if (useDynamicTiles)
                    {
                        ComputeDynamicTileGeometry(totalBytes, out int tileBytes, out int tileBlocks, out int numTiles);
                        sharedCtx.RoundKeys = rkVec;
                        sharedCtx.Input = pPlain;
                        sharedCtx.Output = pCipher;
                        sharedCtx.TotalBytes = totalBytes;
                        sharedCtx.BaseCounter = baseCounter;
                        sharedCtx.Nonce0 = j0[0]; sharedCtx.Nonce1 = j0[1]; sharedCtx.Nonce2 = j0[2]; sharedCtx.Nonce3 = j0[3];
                        sharedCtx.Nonce4 = j0[4]; sharedCtx.Nonce5 = j0[5]; sharedCtx.Nonce6 = j0[6]; sharedCtx.Nonce7 = j0[7];
                        sharedCtx.Nonce8 = j0[8]; sharedCtx.Nonce9 = j0[9]; sharedCtx.Nonce10 = j0[10]; sharedCtx.Nonce11 = j0[11];
                        sharedCtx.TileBytes = tileBytes;
                        sharedCtx.TileBlocks = tileBlocks;
                        sharedCtx.NumTiles = numTiles;
                        sharedCtx.NextTile = 0;
                        sharedCtx.TileYHi = pTileYHi;
                        sharedCtx.TileYLo = pTileYLo;
                        sharedCtx.AadYHi = yAadHi;
                        sharedCtx.AadYLo = yAadLo;
                        sharedCtx.H1 = h1; sharedCtx.H2 = h2; sharedCtx.H3 = h3; sharedCtx.H4 = h4;
                        sharedCtx.H5 = h5; sharedCtx.H6 = h6; sharedCtx.H7 = h7; sharedCtx.H8 = h8;

                        Volatile.Write(ref remaining, claimedCount);
                        dispatched = true;

                        localState.SharedCtx = &sharedCtx;
                        localState.Mode = 4;

                        for (int w = 1; w < numWorkers; w++)
                        {
                            WorkerSlot slot = s_workers[activeSlots[w - 1]];
                            slot.State.SharedCtx = &sharedCtx;
                            slot.State.Mode = 4;
                            slot.Error = null;
                            slot.Completed = 0;
                            slot.RemainingPtr = &remaining;
                            SignalWorker(slot);
                        }

                        ExecuteWorkerJob(ref localState);
                        WaitForClaimedWorkers(ref remaining, activeSlots);

                        Vector128<ulong> hm = PowH(h1, tileBlocks, isArm64: true);
                        yAccum = Vector128.Create(tileYLo[0], tileYHi[0]);
                        for (int t = 1; t < numTiles; t++)
                        {
                            int tLen = (t == numTiles - 1) ? (totalBytes - t * tileBytes) : tileBytes;
                            int tBlocks = (tLen + 15) / 16;
                            Vector128<ulong> mult = (tBlocks == tileBlocks) ? hm : PowH(h1, tBlocks, isArm64: true);
                            yAccum = AesGcmKernelArm64.MulOne(yAccum, mult) ^ Vector128.Create(tileYLo[t], tileYHi[t]);
                        }
                    }
                    else
                    {
                        int chunkBlocks = (totalBlocks / numWorkers / 8) * 8;
                        if (chunkBlocks == 0) chunkBlocks = Math.Max(1, totalBlocks / numWorkers);
                        int chunkBytes = chunkBlocks * 16;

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

                        ExecuteWorkerJob(ref localState);
                        WaitForClaimedWorkers(ref remaining, activeSlots);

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
                }
                finally
                {
                    if (dispatched)
                    {
                        WaitForClaimedWorkers(ref remaining, activeSlots, throwOnErrorOrShutdown: false);
                    }
                    ReleaseWorkerSlots(activeSlots);
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref localState, 1)));
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref sharedCtx, 1)));
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(tileYHi));
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(tileYLo));
                }
            }

            // Fold lengths and tag mask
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
            CryptographicOperations.ZeroMemory(lenBlock);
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
        Span<byte> lenBlock = stackalloc byte[16];
        try
        {
            AesGcmKernel.ComputeJ0(nonce, hTable, j0);
            AesGcmKernel.EncryptSingleBlock(roundKeys, j0, tagMask);

            int totalBytes = ciphertext.Length;
            int totalBlocks = (totalBytes + 15) / 16;
            bool isX86 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasPclmulqdq;
            bool isArm64 = CpuCapabilities.IsArm64 && CpuCapabilities.HasArm64Aes && CpuCapabilities.HasArm64AdvSimd && hTable.Length >= 128;
            bool useDynamicTiles = isArm64 && totalBytes >= Arm64DynamicStealingThresholdBytes;
            int maxWorkers = isArm64
                ? (useDynamicTiles ? Math.Min(s_workerCount, Math.Max(6, Environment.ProcessorCount - 2)) : Math.Min(s_workerCount, 6))
                : s_workerCount;
            int desiredWorkers = Math.Min(maxWorkers, totalBytes / MinChunkBytes);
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

            Span<ulong> tileYHi = stackalloc ulong[useDynamicTiles ? MaxDynamicTiles : 1];
            Span<ulong> tileYLo = stackalloc ulong[useDynamicTiles ? MaxDynamicTiles : 1];

            fixed (byte* rkPtr = roundKeys)
            fixed (byte* pCipher = ciphertext)
            fixed (byte* pPlain = plaintext)
            fixed (ulong* pTileYHi = tileYHi, pTileYLo = tileYLo)
            {
                Vector128<byte>* rkVec = (Vector128<byte>*)rkPtr;
                uint baseCounter = BinaryPrimitives.ReadUInt32BigEndian(j0.Slice(12, 4)) + 1;
                Vector128<ulong> yAccum;
                int remaining = 0;
                bool dispatched = false;
                bool decryptSucceeded = false;
                WorkerState localState = default;
                SharedTileContext sharedCtx = default;

                try
                {
                    if (useDynamicTiles)
                    {
                        // Phase 1: Dynamic parallel GHASH over ciphertext (sharedCtx.Output is null -> plaintext untouched!)
                        ComputeDynamicTileGeometry(totalBytes, out int tileBytes, out int tileBlocks, out int numTiles);
                        sharedCtx.RoundKeys = rkVec;
                        sharedCtx.Input = pCipher;
                        sharedCtx.Output = null; // Strictly null prior to FixedTimeEquals tag verification!
                        sharedCtx.TotalBytes = totalBytes;
                        sharedCtx.BaseCounter = baseCounter;
                        sharedCtx.Nonce0 = j0[0]; sharedCtx.Nonce1 = j0[1]; sharedCtx.Nonce2 = j0[2]; sharedCtx.Nonce3 = j0[3];
                        sharedCtx.Nonce4 = j0[4]; sharedCtx.Nonce5 = j0[5]; sharedCtx.Nonce6 = j0[6]; sharedCtx.Nonce7 = j0[7];
                        sharedCtx.Nonce8 = j0[8]; sharedCtx.Nonce9 = j0[9]; sharedCtx.Nonce10 = j0[10]; sharedCtx.Nonce11 = j0[11];
                        sharedCtx.TileBytes = tileBytes;
                        sharedCtx.TileBlocks = tileBlocks;
                        sharedCtx.NumTiles = numTiles;
                        sharedCtx.NextTile = 0;
                        sharedCtx.TileYHi = pTileYHi;
                        sharedCtx.TileYLo = pTileYLo;
                        sharedCtx.AadYHi = yAadHi;
                        sharedCtx.AadYLo = yAadLo;
                        sharedCtx.H1 = h1; sharedCtx.H2 = h2; sharedCtx.H3 = h3; sharedCtx.H4 = h4;
                        sharedCtx.H5 = h5; sharedCtx.H6 = h6; sharedCtx.H7 = h7; sharedCtx.H8 = h8;

                        Volatile.Write(ref remaining, claimedCount);
                        dispatched = true;

                        localState.SharedCtx = &sharedCtx;
                        localState.Mode = 5;

                        for (int w = 1; w < numWorkers; w++)
                        {
                            WorkerSlot slot = s_workers[activeSlots[w - 1]];
                            slot.State.SharedCtx = &sharedCtx;
                            slot.State.Mode = 5;
                            slot.Error = null;
                            slot.Completed = 0;
                            slot.RemainingPtr = &remaining;
                            SignalWorker(slot);
                        }

                        ExecuteWorkerJob(ref localState);
                        WaitForClaimedWorkers(ref remaining, activeSlots);

                        Vector128<ulong> hm = PowH(h1, tileBlocks, isArm64: true);
                        yAccum = Vector128.Create(tileYLo[0], tileYHi[0]);
                        for (int t = 1; t < numTiles; t++)
                        {
                            int tLen = (t == numTiles - 1) ? (totalBytes - t * tileBytes) : tileBytes;
                            int tBlocks = (tLen + 15) / 16;
                            Vector128<ulong> mult = (tBlocks == tileBlocks) ? hm : PowH(h1, tBlocks, isArm64: true);
                            yAccum = AesGcmKernelArm64.MulOne(yAccum, mult) ^ Vector128.Create(tileYLo[t], tileYHi[t]);
                        }

                        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(0, 8), (ulong)associatedData.Length * 8);
                        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.Slice(8, 8), (ulong)ciphertext.Length * 8);

                        ulong yHiFin = yAccum.GetElement(1);
                        ulong yLoFin = yAccum.GetElement(0);
                        AesGcmKernelArm64.GhashBlock(ref yHiFin, ref yLoFin, lenBlock, h1);

                        BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(0, 8), yHiFin);
                        BinaryPrimitives.WriteUInt64BigEndian(computedTag.Slice(8, 8), yLoFin);
                        for (int i = 0; i < 16; i++)
                            computedTag[i] ^= tagMask[i];

                        if (!CryptographicOperations.FixedTimeEquals(computedTag, expectedTag.Slice(0, 16)))
                        {
                            CryptographicOperations.ZeroMemory(plaintext.Slice(0, ciphertext.Length));
                            return false;
                        }

                        // Phase 2: Tag authenticated! Bind pPlain and dispatch dynamic CTR decryption across warm cores.
                        sharedCtx.Output = pPlain;
                        sharedCtx.NextTile = 0;
                        Volatile.Write(ref remaining, claimedCount);

                        localState.Mode = 6;
                        for (int w = 1; w < numWorkers; w++)
                        {
                            WorkerSlot slot = s_workers[activeSlots[w - 1]];
                            slot.State.Mode = 6;
                            slot.Error = null;
                            slot.Completed = 0;
                            slot.RemainingPtr = &remaining;
                            SignalWorker(slot);
                        }

                        ExecuteWorkerJob(ref localState);
                        WaitForClaimedWorkers(ref remaining, activeSlots);
                        decryptSucceeded = true;
                        return true;
                    }
                    else
                    {
                        int chunkBlocks = (totalBlocks / numWorkers / 8) * 8;
                        if (chunkBlocks == 0) chunkBlocks = Math.Max(1, totalBlocks / numWorkers);
                        int chunkBytes = chunkBlocks * 16;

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
                            st.Mode = 2;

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

                        // Phase 2: Tag authenticated! Reuse the exact same warm P-core slots for parallel CTR decryption.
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
                            st.Mode = 3;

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
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref localState, 1)));
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref sharedCtx, 1)));
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(tileYHi));
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(tileYLo));
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(j0);
            CryptographicOperations.ZeroMemory(tagMask);
            CryptographicOperations.ZeroMemory(computedTag);
            CryptographicOperations.ZeroMemory(lenBlock);
        }
    }
}
