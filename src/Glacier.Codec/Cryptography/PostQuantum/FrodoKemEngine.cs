namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using Glacier.Codec.Hardware;
using Glacier.Codec.Memory;

/// <summary>
/// Common engine base class and factory for unstructured-lattice FrodoKEM-AES
/// (ISO/IEC 18033-2 / Microsoft PQCrypto-LWEKE salted FrodoKEM with AES-128 matrix generation).
/// Uses streaming row-batched AES-128 expansion and <see cref="UnmanagedSlabPool"/> scratch
/// for constant-time operation with zero steady-state GC heap allocations.
/// </summary>
public abstract class FrodoKemEngine : IKeyEncapsulationMechanism, IDisposable
{
    private static readonly Lazy<FrodoKem976Aes> s_frodo976 = new(() => new FrodoKem976Aes());
    private static readonly Lazy<FrodoKem1344Aes> s_frodo1344 = new(() => new FrodoKem1344Aes());

    /// <summary>Singleton instance of FrodoKEM-976-AES (NIST Security Level 3, n=976).</summary>
    public static FrodoKem976Aes FrodoKem976Aes => s_frodo976.Value;

    /// <summary>Singleton instance of FrodoKEM-1344-AES (NIST Security Level 5, n=1344).</summary>
    public static FrodoKem1344Aes FrodoKem1344Aes => s_frodo1344.Value;

    protected const int NBar = 8;
    protected const int LogQ = 16;
    protected const int BytesSeedA = 16;
    private const int AesStripeBatchRows = 4;

    public int DimensionN { get; }
    public int ExtractedBits { get; }
    public int BytesMu { get; }
    public int BytesSalt { get; }
    public int BytesSeedSE { get; }
    public int BytesPkHash { get; }

    public abstract KemAlgorithm Algorithm { get; }
    public abstract string AlgorithmName { get; }
    public abstract int PublicKeySizeInBytes { get; }
    public abstract int SecretKeySizeInBytes { get; }
    public abstract int CiphertextSizeInBytes { get; }
    public abstract int SharedSecretSizeInBytes { get; }

    protected abstract ReadOnlySpan<ushort> CdfTable { get; }

    protected FrodoKemEngine(int dimensionN, int extractedBits, int sharedSecretBytes)
    {
        DimensionN = dimensionN;
        ExtractedBits = extractedBits;
        BytesMu = (extractedBits * NBar * NBar) / 8;
        BytesSalt = 2 * sharedSecretBytes;
        BytesSeedSE = 2 * sharedSecretBytes;
        BytesPkHash = sharedSecretBytes;
    }

    /// <summary>Generates a <see cref="KemKeyPair"/> backed by <see cref="SecureMemory"/>.</summary>
    public KemKeyPair CreateKeyPair() => KemFactory.CreateKeyPair(this);

    public abstract void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey);
    public abstract void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret);
    public abstract void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret);

    protected void KeyGenInternal(ReadOnlySpan<byte> randomness, Span<byte> publicKey, Span<byte> secretKey)
    {
        int n = DimensionN;
        int matLen = n * NBar;
        int ssBytes = SharedSecretSizeInBytes;
        int pkBytes = PublicKeySizeInBytes;

        ReadOnlySpan<byte> randomnessS = randomness.Slice(0, ssBytes);
        ReadOnlySpan<byte> randomnessSeedSE = randomness.Slice(ssBytes, BytesSeedSE);
        ReadOnlySpan<byte> randomnessZ = randomness.Slice(ssBytes + BytesSeedSE, BytesSeedA);

        Span<byte> pkSeedA = publicKey.Slice(0, BytesSeedA);
        KeccakSponge.Shake256(randomnessZ, pkSeedA);

        int stripeElems = AesStripeBatchRows * n;
        int totalShorts = 3 * matLen + 2 * stripeElems; // B, S, E, aIn, aOut
        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(totalShorts * sizeof(ushort));
        Span<ushort> work = MemoryMarshal.Cast<byte, ushort>(lease.Span.Slice(0, totalShorts * sizeof(ushort)));

        Span<ushort> bMat = work.Slice(0, matLen);
        Span<ushort> sMat = work.Slice(matLen, matLen);
        Span<ushort> eMat = work.Slice(2 * matLen, matLen);
        Span<ushort> aScratch = work.Slice(3 * matLen, 2 * stripeElems);

        Span<byte> shakeInputSeedSE = stackalloc byte[1 + BytesSeedSE];
        try
        {
            shakeInputSeedSE[0] = 0x5F;
            randomnessSeedSE.CopyTo(shakeInputSeedSE.Slice(1));

            Span<byte> seBytes = MemoryMarshal.AsBytes(work.Slice(matLen, 2 * matLen));
            KeccakSponge.Shake256(shakeInputSeedSE, seBytes);
            EnsureLittleEndianShorts(work.Slice(matLen, 2 * matLen));

            SampleN(sMat, CdfTable);
            SampleN(eMat, CdfTable);

            MulAddAsPlusE(bMat, sMat, eMat, pkSeedA, n, aScratch);

            Span<byte> pkB = publicKey.Slice(BytesSeedA, pkBytes - BytesSeedA);
            PackUInt16BigEndian(pkB, bMat);

            // sk = s || pk || LE(S) || pkh
            randomnessS.CopyTo(secretKey.Slice(0, ssBytes));
            publicKey.Slice(0, pkBytes).CopyTo(secretKey.Slice(ssBytes, pkBytes));

            Span<byte> skS = secretKey.Slice(ssBytes + pkBytes, matLen * sizeof(ushort));
            WriteLittleEndianShorts(sMat, skS);

            Span<byte> skPkh = secretKey.Slice(ssBytes + pkBytes + matLen * sizeof(ushort), BytesPkHash);
            KeccakSponge.Shake256(publicKey.Slice(0, pkBytes), skPkh);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shakeInputSeedSE);
        }
    }

    protected void EncapsInternal(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> muAndSalt,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        int n = DimensionN;
        int matLen = n * NBar;
        int barLen = NBar * NBar;
        int pkBytes = PublicKeySizeInBytes;
        int ctBytes = CiphertextSizeInBytes;
        int ssBytes = SharedSecretSizeInBytes;

        ReadOnlySpan<byte> pkSeedA = publicKey.Slice(0, BytesSeedA);
        ReadOnlySpan<byte> pkB = publicKey.Slice(BytesSeedA, pkBytes - BytesSeedA);
        ReadOnlySpan<byte> mu = muAndSalt.Slice(0, BytesMu);
        ReadOnlySpan<byte> salt = muAndSalt.Slice(BytesMu, BytesSalt);

        int stripeElems = AesStripeBatchRows * n;
        int spEpEppElems = (2 * n + NBar) * NBar;
        int totalShorts = matLen + matLen + spEpEppElems + 2 * barLen + 2 * stripeElems; // B, Bp, (Sp|Ep|Epp), V, C, aScratch
        int totalShortBytes = totalShorts * sizeof(ushort);
        int finBytes = ctBytes + ssBytes;

        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(totalShortBytes + finBytes);
        Span<ushort> work = MemoryMarshal.Cast<byte, ushort>(lease.Span.Slice(0, totalShortBytes));
        Span<byte> finBuf = lease.Span.Slice(totalShortBytes, finBytes);

        Span<ushort> bMat = work.Slice(0, matLen);
        Span<ushort> bpMat = work.Slice(matLen, matLen);
        Span<ushort> spMat = work.Slice(2 * matLen, n * NBar);
        Span<ushort> epMat = work.Slice(2 * matLen + n * NBar, n * NBar);
        Span<ushort> eppMat = work.Slice(2 * matLen + 2 * n * NBar, barLen);
        Span<ushort> vMat = work.Slice(2 * matLen + spEpEppElems, barLen);
        Span<ushort> cMat = work.Slice(2 * matLen + spEpEppElems + barLen, barLen);
        Span<ushort> aScratch = work.Slice(2 * matLen + spEpEppElems + 2 * barLen, 2 * stripeElems);

        Span<byte> g2In = stackalloc byte[BytesPkHash + BytesMu + BytesSalt];
        Span<byte> g2Out = stackalloc byte[BytesSeedSE + ssBytes];
        Span<byte> shakeInputSeedSE = stackalloc byte[1 + BytesSeedSE];
        try
        {
            KeccakSponge.Shake256(publicKey, g2In.Slice(0, BytesPkHash));
            mu.CopyTo(g2In.Slice(BytesPkHash, BytesMu));
            salt.CopyTo(g2In.Slice(BytesPkHash + BytesMu, BytesSalt));
            KeccakSponge.Shake256(g2In, g2Out);

            ReadOnlySpan<byte> seedSE = g2Out.Slice(0, BytesSeedSE);
            ReadOnlySpan<byte> k = g2Out.Slice(BytesSeedSE, ssBytes);

            shakeInputSeedSE[0] = 0x96;
            seedSE.CopyTo(shakeInputSeedSE.Slice(1));

            Span<byte> spBytes = MemoryMarshal.AsBytes(work.Slice(2 * matLen, spEpEppElems));
            KeccakSponge.Shake256(shakeInputSeedSE, spBytes);
            EnsureLittleEndianShorts(work.Slice(2 * matLen, spEpEppElems));

            SampleN(spMat, CdfTable);
            SampleN(epMat, CdfTable);
            MulAddSaPlusE(bpMat, spMat, epMat, pkSeedA, n, aScratch);
            PackUInt16BigEndian(ciphertext.Slice(0, matLen * sizeof(ushort)), bpMat);

            SampleN(eppMat, CdfTable);
            UnpackUInt16BigEndian(bMat, pkB);
            MulAddSbPlusE(vMat, bMat, spMat, eppMat, n);

            KeyEncode(cMat, mu, ExtractedBits);
            AddMatrices(cMat, vMat, cMat);
            PackUInt16BigEndian(ciphertext.Slice(matLen * sizeof(ushort), barLen * sizeof(ushort)), cMat);

            salt.CopyTo(ciphertext.Slice(ctBytes - BytesSalt, BytesSalt));

            ciphertext.Slice(0, ctBytes).CopyTo(finBuf.Slice(0, ctBytes));
            k.CopyTo(finBuf.Slice(ctBytes, ssBytes));
            KeccakSponge.Shake256(finBuf, sharedSecret.Slice(0, ssBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(g2In);
            CryptographicOperations.ZeroMemory(g2Out);
            CryptographicOperations.ZeroMemory(shakeInputSeedSE);
        }
    }

    protected void DecapsInternal(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        int n = DimensionN;
        int matLen = n * NBar;
        int barLen = NBar * NBar;
        int pkBytes = PublicKeySizeInBytes;
        int ctBytes = CiphertextSizeInBytes;
        int ssBytes = SharedSecretSizeInBytes;

        ReadOnlySpan<byte> ctC1 = ciphertext.Slice(0, matLen * sizeof(ushort));
        ReadOnlySpan<byte> ctC2 = ciphertext.Slice(matLen * sizeof(ushort), barLen * sizeof(ushort));
        ReadOnlySpan<byte> salt = ciphertext.Slice(ctBytes - BytesSalt, BytesSalt);

        ReadOnlySpan<byte> skS_rand = secretKey.Slice(0, ssBytes);
        ReadOnlySpan<byte> skPk = secretKey.Slice(ssBytes, pkBytes);
        ReadOnlySpan<byte> skS = secretKey.Slice(ssBytes + pkBytes, matLen * sizeof(ushort));
        ReadOnlySpan<byte> skPkh = secretKey.Slice(ssBytes + pkBytes + matLen * sizeof(ushort), BytesPkHash);
        ReadOnlySpan<byte> pkSeedA = skPk.Slice(0, BytesSeedA);
        ReadOnlySpan<byte> pkB = skPk.Slice(BytesSeedA, pkBytes - BytesSeedA);

        int stripeElems = AesStripeBatchRows * n;
        int spEpEppElems = (2 * n + NBar) * NBar;
        // Bp, S, B, BBp, (Sp|Ep|Epp), C, W, CC, aScratch
        int totalShorts = 4 * matLen + spEpEppElems + 3 * barLen + 2 * stripeElems;
        int totalShortBytes = totalShorts * sizeof(ushort);
        int finBytes = ctBytes + ssBytes;

        using SlabLease lease = UnmanagedSlabPool.Shared.Rent(totalShortBytes + finBytes);
        Span<ushort> work = MemoryMarshal.Cast<byte, ushort>(lease.Span.Slice(0, totalShortBytes));
        Span<byte> finBuf = lease.Span.Slice(totalShortBytes, finBytes);

        Span<ushort> bpMat = work.Slice(0, matLen);
        Span<ushort> sMat = work.Slice(matLen, matLen);
        Span<ushort> bMat = work.Slice(2 * matLen, matLen);
        Span<ushort> bbpMat = work.Slice(3 * matLen, matLen);
        Span<ushort> spMat = work.Slice(4 * matLen, n * NBar);
        Span<ushort> epMat = work.Slice(4 * matLen + n * NBar, n * NBar);
        Span<ushort> eppMat = work.Slice(4 * matLen + 2 * n * NBar, barLen);
        Span<ushort> cMat = work.Slice(4 * matLen + spEpEppElems, barLen);
        Span<ushort> wMat = work.Slice(4 * matLen + spEpEppElems + barLen, barLen);
        Span<ushort> ccMat = work.Slice(4 * matLen + spEpEppElems + 2 * barLen, barLen);
        Span<ushort> aScratch = work.Slice(4 * matLen + spEpEppElems + 3 * barLen, 2 * stripeElems);

        Span<byte> g2In = stackalloc byte[BytesPkHash + BytesMu + BytesSalt];
        Span<byte> g2Out = stackalloc byte[BytesSeedSE + ssBytes];
        Span<byte> shakeInputSeedSE = stackalloc byte[1 + BytesSeedSE];
        try
        {
            ReadLittleEndianShorts(skS, sMat);
            UnpackUInt16BigEndian(bpMat, ctC1);
            UnpackUInt16BigEndian(cMat, ctC2);

            // W = C - Bp * S; mu' = Decode(W)
            MulBs(wMat, bpMat, sMat, n);
            SubMatrices(wMat, cMat, wMat);

            Span<byte> muPrime = g2In.Slice(BytesPkHash, BytesMu);
            KeyDecode(muPrime, wMat, ExtractedBits);

            skPkh.CopyTo(g2In.Slice(0, BytesPkHash));
            salt.CopyTo(g2In.Slice(BytesPkHash + BytesMu, BytesSalt));
            KeccakSponge.Shake256(g2In, g2Out);

            ReadOnlySpan<byte> seedSEPrime = g2Out.Slice(0, BytesSeedSE);
            ReadOnlySpan<byte> kPrime = g2Out.Slice(BytesSeedSE, ssBytes);

            shakeInputSeedSE[0] = 0x96;
            seedSEPrime.CopyTo(shakeInputSeedSE.Slice(1));

            Span<byte> spBytes = MemoryMarshal.AsBytes(work.Slice(4 * matLen, spEpEppElems));
            KeccakSponge.Shake256(shakeInputSeedSE, spBytes);
            EnsureLittleEndianShorts(work.Slice(4 * matLen, spEpEppElems));

            SampleN(spMat, CdfTable);
            SampleN(epMat, CdfTable);
            MulAddSaPlusE(bbpMat, spMat, epMat, pkSeedA, n, aScratch);

            SampleN(eppMat, CdfTable);
            UnpackUInt16BigEndian(bMat, pkB);
            MulAddSbPlusE(wMat, bMat, spMat, eppMat, n);

            KeyEncode(ccMat, muPrime, ExtractedBits);
            AddMatrices(ccMat, wMat, ccMat);

            ciphertext.Slice(0, ctBytes).CopyTo(finBuf.Slice(0, ctBytes));
            Span<byte> finK = finBuf.Slice(ctBytes, ssBytes);

            int selector = ConstantTimeVerify(bpMat, bbpMat) | ConstantTimeVerify(cMat, ccMat);
            ConstantTimeSelect(finK, kPrime, skS_rand, selector);

            KeccakSponge.Shake256(finBuf, sharedSecret.Slice(0, ssBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(g2In);
            CryptographicOperations.ZeroMemory(g2Out);
            CryptographicOperations.ZeroMemory(shakeInputSeedSE);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static unsafe void SampleN(Span<ushort> samples, ReadOnlySpan<ushort> cdfTable)
    {
        int lenMinusOne = cdfTable.Length - 1;
        int i = 0;

        fixed (ushort* ps = samples)
        {
            if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512BW && Vector512.IsHardwareAccelerated)
            {
                Vector512<ushort> one = Vector512.Create((ushort)1);
                for (; i + 32 <= samples.Length; i += 32)
                {
                    Vector512<ushort> raw = Vector512.Load(ps + i);
                    Vector512<ushort> prnd = Vector512.ShiftRightLogical(raw, 1);
                    Vector512<ushort> sign = raw & one;
                    Vector512<ushort> sample = Vector512<ushort>.Zero;
                    for (int j = 0; j < lenMinusOne; j++)
                    {
                        Vector512<ushort> diff = Vector512.Create(cdfTable[j]) - prnd;
                        sample += Vector512.ShiftRightLogical(diff, 15);
                    }
                    Vector512<ushort> negSign = Vector512<ushort>.Zero - sign;
                    ((negSign ^ sample) + sign).Store(ps + i);
                }
            }
            else if (CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && Vector256.IsHardwareAccelerated)
            {
                Vector256<ushort> one = Vector256.Create((ushort)1);
                for (; i + 16 <= samples.Length; i += 16)
                {
                    Vector256<ushort> raw = Vector256.Load(ps + i);
                    Vector256<ushort> prnd = Vector256.ShiftRightLogical(raw, 1);
                    Vector256<ushort> sign = raw & one;
                    Vector256<ushort> sample = Vector256<ushort>.Zero;
                    for (int j = 0; j < lenMinusOne; j++)
                    {
                        Vector256<ushort> diff = Vector256.Create(cdfTable[j]) - prnd;
                        sample += Vector256.ShiftRightLogical(diff, 15);
                    }
                    Vector256<ushort> negSign = Vector256<ushort>.Zero - sign;
                    ((negSign ^ sample) + sign).Store(ps + i);
                }
            }

            for (; i < samples.Length; i++)
            {
                ushort raw = ps[i];
                ushort prnd = (ushort)(raw >> 1);
                ushort sign = (ushort)(raw & 1);
                ushort sample = 0;

                for (int j = 0; j < lenMinusOne; j++)
                {
                    sample += (ushort)((ushort)(cdfTable[j] - prnd) >> 15);
                }

                uint negSign = unchecked((uint)-(int)sign);
                ps[i] = (ushort)((negSign ^ sample) + sign);
            }
        }
    }

    internal static void PackUInt16BigEndian(Span<byte> dst, ReadOnlySpan<ushort> src)
    {
        if (BitConverter.IsLittleEndian)
        {
            BinaryPrimitives.ReverseEndianness(src, MemoryMarshal.Cast<byte, ushort>(dst.Slice(0, src.Length * 2)));
            return;
        }

        for (int i = 0; i < src.Length; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(dst.Slice(i * 2, 2), src[i]);
        }
    }

    internal static void UnpackUInt16BigEndian(Span<ushort> dst, ReadOnlySpan<byte> src)
    {
        if (BitConverter.IsLittleEndian)
        {
            BinaryPrimitives.ReverseEndianness(MemoryMarshal.Cast<byte, ushort>(src.Slice(0, dst.Length * 2)), dst);
            return;
        }

        for (int i = 0; i < dst.Length; i++)
        {
            dst[i] = BinaryPrimitives.ReadUInt16BigEndian(src.Slice(i * 2, 2));
        }
    }

    private static void EnsureLittleEndianShorts(Span<ushort> data)
    {
        if (!BitConverter.IsLittleEndian)
        {
            for (int i = 0; i < data.Length; i++)
            {
                data[i] = BinaryPrimitives.ReverseEndianness(data[i]);
            }
        }
    }

    private static void WriteLittleEndianShorts(ReadOnlySpan<ushort> src, Span<byte> dst)
    {
        if (BitConverter.IsLittleEndian)
        {
            MemoryMarshal.AsBytes(src).CopyTo(dst);
        }
        else
        {
            for (int i = 0; i < src.Length; i++)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(dst.Slice(i * 2, 2), src[i]);
            }
        }
    }

    private static void ReadLittleEndianShorts(ReadOnlySpan<byte> src, Span<ushort> dst)
    {
        if (BitConverter.IsLittleEndian)
        {
            src.CopyTo(MemoryMarshal.AsBytes(dst));
        }
        else
        {
            for (int i = 0; i < dst.Length; i++)
            {
                dst[i] = BinaryPrimitives.ReadUInt16LittleEndian(src.Slice(i * 2, 2));
            }
        }
    }

    private static unsafe void GenerateARowsAes128(
        ReadOnlySpan<byte> roundKeys176,
        int startRow,
        int rowCount,
        int n,
        Span<ushort> aInShorts,
        Span<ushort> aOutShorts)
    {
        int totalShorts = rowCount * n;
        Span<byte> inBytes = MemoryMarshal.AsBytes(aInShorts.Slice(0, totalShorts));
        inBytes.Clear();

        for (int r = 0; r < rowCount; r++)
        {
            ushort rowIdx = (ushort)(startRow + r);
            int rowBase = r * n;
            for (int j = 0; j < n; j += 8)
            {
                if (BitConverter.IsLittleEndian)
                {
                    aInShorts[rowBase + j] = rowIdx;
                    aInShorts[rowBase + j + 1] = (ushort)j;
                }
                else
                {
                    aInShorts[rowBase + j] = BinaryPrimitives.ReverseEndianness(rowIdx);
                    aInShorts[rowBase + j + 1] = BinaryPrimitives.ReverseEndianness((ushort)j);
                }
            }
        }

        Span<byte> outBytes = MemoryMarshal.AsBytes(aOutShorts.Slice(0, totalShorts));
        FrodoAes128.EncryptBlocks(roundKeys176, inBytes, outBytes);
        EnsureLittleEndianShorts(aOutShorts.Slice(0, totalShorts));
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static unsafe void MulAddAsPlusE(
        Span<ushort> outMat,
        ReadOnlySpan<ushort> sMat,
        ReadOnlySpan<ushort> eMat,
        ReadOnlySpan<byte> seedA,
        int n,
        Span<ushort> aScratch)
    {
        Span<byte> rk = stackalloc byte[FrodoAes128.RoundKeysBytes];
        FrodoAes128.ExpandKey(seedA, rk);

        int stripeElems = AesStripeBatchRows * n;
        Span<ushort> aIn = aScratch.Slice(0, stripeElems);
        Span<ushort> aOut = aScratch.Slice(stripeElems, stripeElems);

        bool useAvx512 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512F && CpuCapabilities.HasAvx512BW && Vector512.IsHardwareAccelerated;
        bool useAvx2 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && Vector256.IsHardwareAccelerated;

        fixed (ushort* outPtr = outMat)
        fixed (ushort* ePtr = eMat)
        fixed (ushort* sPtr = sMat)
        fixed (ushort* aPtrBase = aOut)
        {
            for (int iBase = 0; iBase < n; iBase += AesStripeBatchRows)
            {
                int rows = Math.Min(AesStripeBatchRows, n - iBase);
                GenerateARowsAes128(rk, iBase, rows, n, aIn, aOut);

                for (int r = 0; r < rows; r++)
                {
                    int i = iBase + r;
                    ushort* aRow = aPtrBase + r * n;
                    ushort* outRow = outPtr + i * NBar;
                    ushort* eRow = ePtr + i * NBar;

                    for (int k = 0; k < NBar; k++)
                    {
                        ushort* sRow = sPtr + k * n;
                        ushort sum = DotProductMod2Pow16(aRow, sRow, n, useAvx512, useAvx2);
                        outRow[k] = (ushort)(eRow[k] + sum);
                    }
                }
            }
        }

        CryptographicOperations.ZeroMemory(rk);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static unsafe void MulAddSaPlusE(
        Span<ushort> outMat,
        ReadOnlySpan<ushort> sMat,
        ReadOnlySpan<ushort> eMat,
        ReadOnlySpan<byte> seedA,
        int n,
        Span<ushort> aScratch)
    {
        eMat.CopyTo(outMat);

        Span<byte> rk = stackalloc byte[FrodoAes128.RoundKeysBytes];
        FrodoAes128.ExpandKey(seedA, rk);

        int stripeElems = AesStripeBatchRows * n;
        Span<ushort> aIn = aScratch.Slice(0, stripeElems);
        Span<ushort> aOut = aScratch.Slice(stripeElems, stripeElems);

        bool useAvx512 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512F && CpuCapabilities.HasAvx512BW && Vector512.IsHardwareAccelerated;
        bool useAvx2 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && Vector256.IsHardwareAccelerated;

        fixed (ushort* outPtr = outMat)
        fixed (ushort* sPtr = sMat)
        fixed (ushort* aPtrBase = aOut)
        {
            for (int iBase = 0; iBase < n; iBase += AesStripeBatchRows)
            {
                int rows = Math.Min(AesStripeBatchRows, n - iBase);
                GenerateARowsAes128(rk, iBase, rows, n, aIn, aOut);

                for (int r = 0; r < rows; r++)
                {
                    int i = iBase + r;
                    ushort* aRow = aPtrBase + r * n;

                    for (int k = 0; k < NBar; k++)
                    {
                        ushort sVal = sPtr[k * n + i];
                        ushort* outRow = outPtr + k * n;
                        ScalarMulAddRow(outRow, aRow, sVal, n, useAvx512, useAvx2);
                    }
                }
            }
        }

        CryptographicOperations.ZeroMemory(rk);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static unsafe ushort DotProductMod2Pow16(ushort* a, ushort* b, int n, bool useAvx512, bool useAvx2)
    {
        int j = 0;
        ushort sum = 0;

        if (useAvx512)
        {
            Vector512<ushort> acc = Vector512<ushort>.Zero;
            for (; j + 32 <= n; j += 32)
            {
                Vector512<ushort> va = Vector512.Load(a + j);
                Vector512<ushort> vb = Vector512.Load(b + j);
                acc += va * vb;
            }
            sum += Vector512.Sum(acc);
        }
        else if (useAvx2)
        {
            Vector256<ushort> acc = Vector256<ushort>.Zero;
            for (; j + 16 <= n; j += 16)
            {
                Vector256<ushort> va = Vector256.Load(a + j);
                Vector256<ushort> vb = Vector256.Load(b + j);
                acc += va * vb;
            }
            sum += Vector256.Sum(acc);
        }

        for (; j < n; j++)
        {
            sum += (ushort)(a[j] * b[j]);
        }

        return sum;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static unsafe void ScalarMulAddRow(ushort* outRow, ushort* aRow, ushort scalar, int n, bool useAvx512, bool useAvx2)
    {
        int j = 0;

        if (useAvx512)
        {
            Vector512<ushort> sv = Vector512.Create(scalar);
            for (; j + 32 <= n; j += 32)
            {
                Vector512<ushort> va = Vector512.Load(aRow + j);
                Vector512<ushort> vo = Vector512.Load(outRow + j);
                Vector512.Store(vo + sv * va, outRow + j);
            }
        }
        else if (useAvx2)
        {
            Vector256<ushort> sv = Vector256.Create(scalar);
            for (; j + 16 <= n; j += 16)
            {
                Vector256<ushort> va = Vector256.Load(aRow + j);
                Vector256<ushort> vo = Vector256.Load(outRow + j);
                Vector256.Store(vo + sv * va, outRow + j);
            }
        }

        for (; j < n; j++)
        {
            outRow[j] += (ushort)(scalar * aRow[j]);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static unsafe void MulBs(Span<ushort> outMat, ReadOnlySpan<ushort> bMat, ReadOnlySpan<ushort> sMat, int n)
    {
        bool useAvx512 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx512F && CpuCapabilities.HasAvx512BW && Vector512.IsHardwareAccelerated;
        bool useAvx2 = CpuCapabilities.IsX86_64 && CpuCapabilities.HasAvx2 && Vector256.IsHardwareAccelerated;

        fixed (ushort* bPtr = bMat)
        fixed (ushort* sPtr = sMat)
        {
            for (int i = 0; i < NBar; i++)
            {
                ushort* bRow = bPtr + i * n;
                for (int j = 0; j < NBar; j++)
                {
                    ushort* sRow = sPtr + j * n;
                    outMat[i * NBar + j] = DotProductMod2Pow16(bRow, sRow, n, useAvx512, useAvx2);
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void MulAddSbPlusE(
        Span<ushort> outMat,
        ReadOnlySpan<ushort> bMat,
        ReadOnlySpan<ushort> sMat,
        ReadOnlySpan<ushort> eMat,
        int n)
    {
        for (int k = 0; k < NBar; k++)
        {
            int kOff = k * n;
            int outOff = k * NBar;
            for (int i = 0; i < NBar; i++)
            {
                ushort sum = eMat[outOff + i];
                for (int j = 0; j < n; j++)
                {
                    sum += (ushort)(sMat[kOff + j] * bMat[j * NBar + i]);
                }
                outMat[outOff + i] = sum;
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AddMatrices(Span<ushort> outMat, ReadOnlySpan<ushort> a, ReadOnlySpan<ushort> b)
    {
        for (int i = 0; i < NBar * NBar; i++)
        {
            outMat[i] = (ushort)(a[i] + b[i]);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SubMatrices(Span<ushort> outMat, ReadOnlySpan<ushort> a, ReadOnlySpan<ushort> b)
    {
        for (int i = 0; i < NBar * NBar; i++)
        {
            outMat[i] = (ushort)(a[i] - b[i]);
        }
    }

    internal static void KeyEncode(Span<ushort> outMat, ReadOnlySpan<byte> mu, int extractedBits)
    {
        const int nWords = (NBar * NBar) / 8;
        ulong mask = (1UL << extractedBits) - 1UL;
        int shift = LogQ - extractedBits;
        int pos = 0;

        for (int i = 0; i < nWords; i++)
        {
            ulong temp = 0;
            for (int j = 0; j < extractedBits; j++)
            {
                temp |= (ulong)mu[i * extractedBits + j] << (8 * j);
            }

            for (int j = 0; j < 8; j++)
            {
                outMat[pos++] = (ushort)((temp & mask) << shift);
                temp >>= extractedBits;
            }
        }
    }

    internal static void KeyDecode(Span<byte> muOut, ReadOnlySpan<ushort> inMat, int extractedBits)
    {
        const int nWords = (NBar * NBar) / 8;
        uint maskEx = (1u << extractedBits) - 1u;
        int shift = LogQ - extractedBits;
        uint roundAdd = 1u << (shift - 1);
        int index = 0;

        for (int i = 0; i < nWords; i++)
        {
            ulong tempLong = 0;
            for (int j = 0; j < 8; j++)
            {
                uint temp = (inMat[index++] + roundAdd) >> shift;
                tempLong |= (ulong)(temp & maskEx) << (extractedBits * j);
            }

            for (int j = 0; j < extractedBits; j++)
            {
                muOut[i * extractedBits + j] = (byte)((tempLong >> (8 * j)) & 0xFF);
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int ConstantTimeVerify(ReadOnlySpan<ushort> a, ReadOnlySpan<ushort> b)
    {
        ushort r = 0;
        for (int i = 0; i < a.Length; i++)
        {
            r |= (ushort)(a[i] ^ b[i]);
        }

        // Returns 0 if equal, -1 if unequal
        int s = ((int)(-(short)(r >> 1)) | (int)(-(short)(r & 1))) >> 31;
        return s;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ConstantTimeSelect(Span<byte> r, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, int selector)
    {
        byte maskB = unchecked((byte)selector);
        byte maskA = unchecked((byte)~selector);
        for (int i = 0; i < r.Length; i++)
        {
            r[i] = (byte)((maskA & a[i]) | (maskB & b[i]));
        }
    }

    public void Dispose() { }
}
