namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

/// <summary>
/// Parameterized pure C# implementation of NIST FIPS 205 Stateless Hash-Based Digital Signature
/// Algorithm (SLH-DSA) with SHAKE256 instantiations (<c>128f</c>, <c>256f</c>, <c>256s</c>),
/// reusing <see cref="KeccakSponge"/> with zero external dependencies.
/// </summary>
public sealed class SlhDsaShakeEngine : ISignatureAlgorithm
{
    private const int W = 16;
    private const int LgW = 4;
    private const int Len2 = 3;

    private const uint AdrsWotsHash = 0;
    private const uint AdrsWotsPk = 1;
    private const uint AdrsTree = 2;
    private const uint AdrsForsTree = 3;
    private const uint AdrsForsRoots = 4;
    private const uint AdrsWotsPrf = 5;
    private const uint AdrsForsPrf = 6;

    public static SlhDsaShakeEngine SlhDsaShake128f { get; } = new(
        SignatureAlgorithm.SlhDsaShake128f, "SLH-DSA-SHAKE-128f",
        n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34);

    public static SlhDsaShakeEngine SlhDsaShake256f { get; } = new(
        SignatureAlgorithm.SlhDsaShake256f, "SLH-DSA-SHAKE-256f",
        n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49);

    public static SlhDsaShakeEngine SlhDsaShake256s { get; } = new(
        SignatureAlgorithm.SlhDsaShake256s, "SLH-DSA-SHAKE-256s",
        n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47);

    private readonly int _n;
    private readonly int _h;
    private readonly int _d;
    private readonly int _hp;
    private readonly int _a;
    private readonly int _k;
    private readonly int _m;
    private readonly int _len1;
    private readonly int _len;

    public SignatureAlgorithm Algorithm { get; }
    public string AlgorithmName { get; }
    public int PublicKeySizeInBytes { get; }
    public int SecretKeySizeInBytes { get; }
    public int SignatureSizeInBytes { get; }

    internal SlhDsaShakeEngine(
        SignatureAlgorithm algorithm,
        string algorithmName,
        int n,
        int h,
        int d,
        int hp,
        int a,
        int k,
        int m)
    {
        Algorithm = algorithm;
        AlgorithmName = algorithmName;
        _n = n;
        _h = h;
        _d = d;
        _hp = hp;
        _a = a;
        _k = k;
        _m = m;
        _len1 = 2 * n;
        _len = _len1 + Len2;

        PublicKeySizeInBytes = 2 * n;
        SecretKeySizeInBytes = 4 * n;
        SignatureSizeInBytes = n + (k * (a + 1) * n) + ((h + (d * _len)) * n);
    }

    public void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length < PublicKeySizeInBytes)
            throw new ArgumentException($"Public key buffer must be at least {PublicKeySizeInBytes} bytes.", nameof(publicKey));
        if (secretKey.Length < SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key buffer must be at least {SecretKeySizeInBytes} bytes.", nameof(secretKey));

        Span<byte> seeds = stackalloc byte[3 * _n];
        RandomNumberGenerator.Fill(seeds);
        try
        {
            KeyGenInternal(
                seeds.Slice(0, _n),
                seeds.Slice(_n, _n),
                seeds.Slice(2 * _n, _n),
                publicKey,
                secretKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seeds);
        }
    }

    internal void KeyGenInternal(
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> skPrf,
        ReadOnlySpan<byte> pkSeed,
        Span<byte> publicKey,
        Span<byte> secretKey)
    {
        if (skSeed.Length != _n || skPrf.Length != _n || pkSeed.Length != _n)
            throw new ArgumentException($"SLH-DSA seeds must each be {_n} bytes.");

        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetLayerAddress(adrs, (uint)(_d - 1));

        Span<byte> pkRoot = stackalloc byte[_n];
        try
        {
            ComputeXmssRootAndAuth(skSeed, pkSeed, adrs, targetLeafIdx: 0, authOut: Span<byte>.Empty, rootOut: pkRoot);

            Span<byte> pk = publicKey.Slice(0, PublicKeySizeInBytes);
            pkSeed.CopyTo(pk.Slice(0, _n));
            pkRoot.CopyTo(pk.Slice(_n, _n));

            Span<byte> sk = secretKey.Slice(0, SecretKeySizeInBytes);
            skSeed.CopyTo(sk.Slice(0, _n));
            skPrf.CopyTo(sk.Slice(_n, _n));
            pkSeed.CopyTo(sk.Slice(2 * _n, _n));
            pkRoot.CopyTo(sk.Slice(3 * _n, _n));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkRoot);
        }
    }

    public void Sign(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
            throw new ArgumentException("Signature context must be at most 255 bytes.", nameof(context));
        if (secretKey.Length != SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key must be {SecretKeySizeInBytes} bytes.", nameof(secretKey));

        Span<byte> optRand = stackalloc byte[_n];
        RandomNumberGenerator.Fill(optRand);
        try
        {
            SignWithOptRand(secretKey, message, context, optRand, signature);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(optRand);
        }
    }

    public void SignDeterministic(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        Span<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
            throw new ArgumentException("Signature context must be at most 255 bytes.", nameof(context));
        if (secretKey.Length != SecretKeySizeInBytes)
            throw new ArgumentException($"Secret key must be {SecretKeySizeInBytes} bytes.", nameof(secretKey));

        ReadOnlySpan<byte> pkSeed = secretKey.Slice(2 * _n, _n);
        SignWithOptRand(secretKey, message, context, pkSeed, signature);
    }

    private void SignWithOptRand(
        ReadOnlySpan<byte> secretKey,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> optRand,
        Span<byte> signature)
    {
        if (signature.Length < SignatureSizeInBytes)
            throw new ArgumentException($"Signature buffer must be at least {SignatureSizeInBytes} bytes.", nameof(signature));
        if (signature.Overlaps(secretKey) || signature.Overlaps(message) || signature.Overlaps(context))
            throw new ArgumentException("Signature destination must not overlap input spans.", nameof(signature));

        ReadOnlySpan<byte> skSeed = secretKey.Slice(0, _n);
        ReadOnlySpan<byte> skPrf = secretKey.Slice(_n, _n);
        ReadOnlySpan<byte> pkSeed = secretKey.Slice(2 * _n, _n);
        ReadOnlySpan<byte> pkRoot = secretKey.Slice(3 * _n, _n);

        Span<byte> r = signature.Slice(0, _n);
        PrfMsg(skPrf, optRand, context, message, r);

        Span<byte> digest = stackalloc byte[_m];
        HMsg(r, pkSeed, pkRoot, context, message, digest);

        ExtractDigestIndices(digest, out ReadOnlySpan<byte> md, out ulong idxTree, out uint idxLeaf);

        int offset = _n;
        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetTreeAddress(adrs, idxTree);
        SetTypeAndClear(adrs, AdrsForsTree);
        SetKeyPairAddress(adrs, idxLeaf);

        int forsSigBytes = _k * (_a + 1) * _n;
        Span<byte> forsPk = stackalloc byte[_n];
        try
        {
            ForsSign(md, skSeed, pkSeed, adrs, signature.Slice(offset, forsSigBytes));
            ForsPkFromSig(signature.Slice(offset, forsSigBytes), md, pkSeed, adrs, forsPk);
            offset += forsSigBytes;

            int htSigBytes = (_h + (_d * _len)) * _n;
            HtSign(forsPk, skSeed, pkSeed, idxTree, idxLeaf, signature.Slice(offset, htSigBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digest);
            CryptographicOperations.ZeroMemory(forsPk);
        }
    }

    public bool Verify(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        if (context.Length > 255)
            throw new ArgumentException("Signature context must be at most 255 bytes.", nameof(context));
        if (publicKey.Length != PublicKeySizeInBytes || signature.Length != SignatureSizeInBytes)
            return false;

        ReadOnlySpan<byte> pkSeed = publicKey.Slice(0, _n);
        ReadOnlySpan<byte> pkRoot = publicKey.Slice(_n, _n);
        ReadOnlySpan<byte> r = signature.Slice(0, _n);

        Span<byte> digest = stackalloc byte[_m];
        HMsg(r, pkSeed, pkRoot, context, message, digest);
        ExtractDigestIndices(digest, out ReadOnlySpan<byte> md, out ulong idxTree, out uint idxLeaf);

        int offset = _n;
        int forsSigBytes = _k * (_a + 1) * _n;
        ReadOnlySpan<byte> sigFors = signature.Slice(offset, forsSigBytes);
        offset += forsSigBytes;
        ReadOnlySpan<byte> sigHt = signature.Slice(offset);

        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetTreeAddress(adrs, idxTree);
        SetTypeAndClear(adrs, AdrsForsTree);
        SetKeyPairAddress(adrs, idxLeaf);

        Span<byte> forsPk = stackalloc byte[_n];
        ForsPkFromSig(sigFors, md, pkSeed, adrs, forsPk);

        return HtVerify(forsPk, sigHt, pkSeed, idxTree, idxLeaf, pkRoot);
    }

    private void ExtractDigestIndices(
        ReadOnlySpan<byte> digest,
        out ReadOnlySpan<byte> md,
        out ulong idxTree,
        out uint idxLeaf)
    {
        int mdBytes = ((_k * _a) + 7) / 8;
        int treeBits = _h - _hp;
        int treeBytes = (treeBits + 7) / 8;
        int leafBytes = (_hp + 7) / 8;

        md = digest.Slice(0, mdBytes);
        ReadOnlySpan<byte> treeSlice = digest.Slice(mdBytes, treeBytes);
        ReadOnlySpan<byte> leafSlice = digest.Slice(mdBytes + treeBytes, leafBytes);

        ulong rawTree = ToUInt64BigEndian(treeSlice);
        ulong treeMask = treeBits == 64 ? ulong.MaxValue : ((1UL << treeBits) - 1UL);
        idxTree = rawTree & treeMask;

        uint rawLeaf = (uint)ToUInt64BigEndian(leafSlice);
        uint leafMask = (1U << _hp) - 1U;
        idxLeaf = rawLeaf & leafMask;
    }

    private static ulong ToUInt64BigEndian(ReadOnlySpan<byte> bytes)
    {
        ulong val = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            val = (val << 8) | bytes[i];
        }
        return val;
    }

    private void ForsSign(
        ReadOnlySpan<byte> md,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> baseAdrs,
        Span<byte> sigDest)
    {
        Span<int> indices = stackalloc int[_k];
        Base2B(md, _a, indices);

        Span<byte> adrs = stackalloc byte[32];
        baseAdrs.CopyTo(adrs);
        uint kp = GetKeyPairAddress(adrs);

        int leavesPerTree = 1 << _a;
        int treeStepBytes = (_a + 1) * _n;
        Span<byte> scratchRoot = stackalloc byte[_n];
        Span<byte> leafPrfAdrs = stackalloc byte[32];

        for (int i = 0; i < _k; i++)
        {
            uint idx = (uint)indices[i];
            uint treeOffset = (uint)(i * leavesPerTree);

            // Private value for chosen leaf
            adrs.CopyTo(leafPrfAdrs);
            SetTypeAndClear(leafPrfAdrs, AdrsForsPrf);
            SetKeyPairAddress(leafPrfAdrs, kp);
            SetTreeIndex(leafPrfAdrs, treeOffset + idx);
            Span<byte> treeSig = sigDest.Slice(i * treeStepBytes, treeStepBytes);
            Prf(pkSeed, skSeed, leafPrfAdrs, treeSig.Slice(0, _n));

            ComputeForsTreeRootAndAuth(
                skSeed,
                pkSeed,
                adrs,
                kp,
                treeOffset,
                targetLeafIdx: idx,
                authOut: treeSig.Slice(_n, _a * _n),
                rootOut: scratchRoot);
        }
    }

    private void ForsPkFromSig(
        ReadOnlySpan<byte> sigFors,
        ReadOnlySpan<byte> md,
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> baseAdrs,
        Span<byte> pkOut)
    {
        Span<int> indices = stackalloc int[_k];
        Base2B(md, _a, indices);

        Span<byte> adrs = stackalloc byte[32];
        baseAdrs.CopyTo(adrs);
        uint kp = GetKeyPairAddress(adrs);

        int leavesPerTree = 1 << _a;
        int treeStepBytes = (_a + 1) * _n;
        Span<byte> roots = stackalloc byte[_k * _n];
        Span<byte> node = stackalloc byte[_n];
        Span<byte> pair = stackalloc byte[2 * _n];

        for (int i = 0; i < _k; i++)
        {
            ReadOnlySpan<byte> treeSig = sigFors.Slice(i * treeStepBytes, treeStepBytes);
            ReadOnlySpan<byte> skVal = treeSig.Slice(0, _n);
            ReadOnlySpan<byte> auth = treeSig.Slice(_n, _a * _n);

            uint idx = (uint)indices[i];
            uint nodeIdx = (uint)(i * leavesPerTree) + idx;

            SetTypeAndClear(adrs, AdrsForsTree);
            SetKeyPairAddress(adrs, kp);
            SetTreeHeight(adrs, 0);
            SetTreeIndex(adrs, nodeIdx);
            F(pkSeed, adrs, skVal, node);

            for (int j = 0; j < _a; j++)
            {
                ReadOnlySpan<byte> authNode = auth.Slice(j * _n, _n);
                SetTreeHeight(adrs, (uint)(j + 1));
                uint parentIdx = nodeIdx >> 1;
                SetTreeIndex(adrs, parentIdx);

                if (((idx >> j) & 1U) == 0)
                {
                    node.CopyTo(pair.Slice(0, _n));
                    authNode.CopyTo(pair.Slice(_n, _n));
                }
                else
                {
                    authNode.CopyTo(pair.Slice(0, _n));
                    node.CopyTo(pair.Slice(_n, _n));
                }

                H(pkSeed, adrs, pair, node);
                nodeIdx = parentIdx;
            }

            node.CopyTo(roots.Slice(i * _n, _n));
        }

        SetTypeAndClear(adrs, AdrsForsRoots);
        SetKeyPairAddress(adrs, kp);
        Tl(pkSeed, adrs, roots, pkOut);
    }

    private void HtSign(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> pkSeed,
        ulong idxTree,
        uint idxLeaf,
        Span<byte> sigHt)
    {
        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetLayerAddress(adrs, 0);
        SetTreeAddress(adrs, idxTree);

        int xmssSigLen = (_len + _hp) * _n;
        Span<byte> root = stackalloc byte[_n];
        try
        {
            XmssSign(message, skSeed, idxLeaf, pkSeed, adrs, sigHt.Slice(0, xmssSigLen), root);

            ulong curTree = idxTree;
            uint leafMask = (1U << _hp) - 1U;
            for (int layer = 1; layer < _d; layer++)
            {
                uint curLeaf = (uint)(curTree & leafMask);
                curTree >>= _hp;
                SetLayerAddress(adrs, (uint)layer);
                SetTreeAddress(adrs, curTree);
                XmssSign(root, skSeed, curLeaf, pkSeed, adrs, sigHt.Slice(layer * xmssSigLen, xmssSigLen), root);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(root);
        }
    }

    private bool HtVerify(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> sigHt,
        ReadOnlySpan<byte> pkSeed,
        ulong idxTree,
        uint idxLeaf,
        ReadOnlySpan<byte> pkRoot)
    {
        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetLayerAddress(adrs, 0);
        SetTreeAddress(adrs, idxTree);

        int xmssSigLen = (_len + _hp) * _n;
        Span<byte> node = stackalloc byte[_n];
        XmssPkFromSig(idxLeaf, sigHt.Slice(0, xmssSigLen), message, pkSeed, adrs, node);

        ulong curTree = idxTree;
        uint leafMask = (1U << _hp) - 1U;
        for (int layer = 1; layer < _d; layer++)
        {
            uint curLeaf = (uint)(curTree & leafMask);
            curTree >>= _hp;
            SetLayerAddress(adrs, (uint)layer);
            SetTreeAddress(adrs, curTree);
            XmssPkFromSig(curLeaf, sigHt.Slice(layer * xmssSigLen, xmssSigLen), node, pkSeed, adrs, node);
        }

        return CryptographicOperations.FixedTimeEquals(node, pkRoot);
    }

    private void XmssSign(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> skSeed,
        uint idxLeaf,
        ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs,
        Span<byte> sigXmss,
        Span<byte> rootOut)
    {
        int wotsSigLen = _len * _n;
        WotsSign(message, skSeed, pkSeed, adrs, idxLeaf, sigXmss.Slice(0, wotsSigLen));
        ComputeXmssRootAndAuth(
            skSeed,
            pkSeed,
            adrs,
            targetLeafIdx: idxLeaf,
            authOut: sigXmss.Slice(wotsSigLen, _hp * _n),
            rootOut: rootOut);
    }

    private void XmssPkFromSig(
        uint idxLeaf,
        ReadOnlySpan<byte> sigXmss,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs,
        Span<byte> rootOut)
    {
        int wotsSigLen = _len * _n;
        Span<byte> node = stackalloc byte[_n];
        WotsPkFromSig(sigXmss.Slice(0, wotsSigLen), message, pkSeed, adrs, idxLeaf, node);

        ReadOnlySpan<byte> auth = sigXmss.Slice(wotsSigLen, _hp * _n);
        SetTypeAndClear(adrs, AdrsTree);
        Span<byte> pair = stackalloc byte[2 * _n];
        uint curIdx = idxLeaf;

        for (int k = 0; k < _hp; k++)
        {
            ReadOnlySpan<byte> authNode = auth.Slice(k * _n, _n);
            SetTreeHeight(adrs, (uint)(k + 1));
            uint parentIdx = curIdx >> 1;
            SetTreeIndex(adrs, parentIdx);

            if (((idxLeaf >> k) & 1U) == 0)
            {
                node.CopyTo(pair.Slice(0, _n));
                authNode.CopyTo(pair.Slice(_n, _n));
            }
            else
            {
                authNode.CopyTo(pair.Slice(0, _n));
                node.CopyTo(pair.Slice(_n, _n));
            }

            H(pkSeed, adrs, pair, node);
            curIdx = parentIdx;
        }

        node.CopyTo(rootOut);
    }

    private void ComputeXmssRootAndAuth(
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> baseAdrs,
        uint targetLeafIdx,
        Span<byte> authOut,
        Span<byte> rootOut)
    {
        int totalLeaves = 1 << _hp;
        Span<byte> stackNodes = stackalloc byte[(_hp + 1) * _n];
        Span<int> stackHeights = stackalloc int[_hp + 1];
        Span<uint> stackIndices = stackalloc uint[_hp + 1];
        int top = 0;

        Span<byte> treeAdrs = stackalloc byte[32];
        baseAdrs.CopyTo(treeAdrs);
        Span<byte> pair = stackalloc byte[2 * _n];
        Span<byte> leaf = stackalloc byte[_n];

        for (uint leafIdx = 0; leafIdx < (uint)totalLeaves; leafIdx++)
        {
            WotsPkGen(skSeed, pkSeed, baseAdrs, leafIdx, leaf);
            if (!authOut.IsEmpty && (leafIdx ^ targetLeafIdx) == 1U)
            {
                leaf.CopyTo(authOut.Slice(0, _n));
            }

            leaf.CopyTo(stackNodes.Slice(top * _n, _n));
            stackHeights[top] = 0;
            stackIndices[top] = leafIdx;
            top++;

            while (top >= 2 && stackHeights[top - 1] == stackHeights[top - 2])
            {
                int z = stackHeights[top - 1] + 1;
                uint parentIdx = stackIndices[top - 1] >> 1;

                stackNodes.Slice((top - 2) * _n, _n).CopyTo(pair.Slice(0, _n));
                stackNodes.Slice((top - 1) * _n, _n).CopyTo(pair.Slice(_n, _n));

                SetTypeAndClear(treeAdrs, AdrsTree);
                SetTreeHeight(treeAdrs, (uint)z);
                SetTreeIndex(treeAdrs, parentIdx);
                H(pkSeed, treeAdrs, pair, stackNodes.Slice((top - 2) * _n, _n));

                stackHeights[top - 2] = z;
                stackIndices[top - 2] = parentIdx;
                top--;

                if (!authOut.IsEmpty && z < _hp && (parentIdx ^ (targetLeafIdx >> z)) == 1U)
                {
                    stackNodes.Slice((top - 1) * _n, _n).CopyTo(authOut.Slice(z * _n, _n));
                }
            }
        }

        stackNodes.Slice(0, _n).CopyTo(rootOut);
    }

    private void ComputeForsTreeRootAndAuth(
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> baseAdrs,
        uint kp,
        uint treeOffset,
        uint targetLeafIdx,
        Span<byte> authOut,
        Span<byte> rootOut)
    {
        int totalLeaves = 1 << _a;
        Span<byte> stackNodes = stackalloc byte[(_a + 1) * _n];
        Span<int> stackHeights = stackalloc int[_a + 1];
        Span<uint> stackIndices = stackalloc uint[_a + 1];
        int top = 0;

        Span<byte> prfAdrs = stackalloc byte[32];
        Span<byte> nodeAdrs = stackalloc byte[32];
        Span<byte> sk = stackalloc byte[_n];
        Span<byte> pair = stackalloc byte[2 * _n];
        Span<byte> batchLeaves = stackalloc byte[8 * _n];

        baseAdrs.CopyTo(prfAdrs);
        SetTypeAndClear(prfAdrs, AdrsForsPrf);
        SetKeyPairAddress(prfAdrs, kp);

        baseAdrs.CopyTo(nodeAdrs);
        SetTypeAndClear(nodeAdrs, AdrsForsTree);
        SetKeyPairAddress(nodeAdrs, kp);
        SetTreeHeight(nodeAdrs, 0);

        int batchWidth = KeccakBatched.IsAvx512Supported && totalLeaves >= 8
            ? 8
            : (KeccakBatched.IsAvx2Supported && totalLeaves >= 4 ? 4 : 1);

        try
        {
            for (uint baseLeaf = 0; baseLeaf < (uint)totalLeaves; baseLeaf += (uint)batchWidth)
            {
                if (batchWidth == 8)
                {
                    KeccakBatched.SlhForsLeaves8x(pkSeed, skSeed, prfAdrs, nodeAdrs, _n, treeOffset + baseLeaf, batchLeaves);
                }
                else if (batchWidth == 4)
                {
                    KeccakBatched.SlhForsLeaves4x(pkSeed, skSeed, prfAdrs, nodeAdrs, _n, treeOffset + baseLeaf, batchLeaves);
                }
                else
                {
                    SetTreeIndex(prfAdrs, treeOffset + baseLeaf);
                    Prf(pkSeed, skSeed, prfAdrs, sk);
                    SetTreeHeight(nodeAdrs, 0);
                    SetTreeIndex(nodeAdrs, treeOffset + baseLeaf);
                    F(pkSeed, nodeAdrs, sk, batchLeaves.Slice(0, _n));
                }

                for (int b = 0; b < batchWidth; b++)
                {
                    uint leafIdx = baseLeaf + (uint)b;
                    ReadOnlySpan<byte> curLeaf = batchLeaves.Slice(b * _n, _n);

                    if ((leafIdx ^ targetLeafIdx) == 1U)
                    {
                        curLeaf.CopyTo(authOut.Slice(0, _n));
                    }

                    curLeaf.CopyTo(stackNodes.Slice(top * _n, _n));
                    stackHeights[top] = 0;
                    stackIndices[top] = leafIdx;
                    top++;

                    while (top >= 2 && stackHeights[top - 1] == stackHeights[top - 2])
                    {
                        int z = stackHeights[top - 1] + 1;
                        uint parentRelIdx = stackIndices[top - 1] >> 1;
                        uint parentAbsIdx = (treeOffset >> z) + parentRelIdx;

                        stackNodes.Slice((top - 2) * _n, _n).CopyTo(pair.Slice(0, _n));
                        stackNodes.Slice((top - 1) * _n, _n).CopyTo(pair.Slice(_n, _n));

                        SetTreeHeight(nodeAdrs, (uint)z);
                        SetTreeIndex(nodeAdrs, parentAbsIdx);
                        H(pkSeed, nodeAdrs, pair, stackNodes.Slice((top - 2) * _n, _n));

                        stackHeights[top - 2] = z;
                        stackIndices[top - 2] = parentRelIdx;
                        top--;

                        if (z < _a && (parentRelIdx ^ (targetLeafIdx >> z)) == 1U)
                        {
                            stackNodes.Slice((top - 1) * _n, _n).CopyTo(authOut.Slice(z * _n, _n));
                        }
                    }
                }
            }

            stackNodes.Slice(0, _n).CopyTo(rootOut);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sk);
            CryptographicOperations.ZeroMemory(batchLeaves);
        }
    }

    private void WotsPkGen(
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> baseAdrs,
        uint kp,
        Span<byte> pkOut)
    {
        Span<byte> skAdrs = stackalloc byte[32];
        Span<byte> chainAdrs = stackalloc byte[32];
        Span<byte> pkAdrs = stackalloc byte[32];
        baseAdrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, AdrsWotsPrf);
        SetKeyPairAddress(skAdrs, kp);

        baseAdrs.CopyTo(chainAdrs);
        SetTypeAndClear(chainAdrs, AdrsWotsHash);
        SetKeyPairAddress(chainAdrs, kp);

        Span<byte> tmp = stackalloc byte[_len * _n];

        try
        {
            KeccakBatched.SlhWotsPrfAndChainBatch(pkSeed, skSeed, skAdrs, chainAdrs, _n, _len, W - 1, tmp);

            baseAdrs.CopyTo(pkAdrs);
            SetTypeAndClear(pkAdrs, AdrsWotsPk);
            SetKeyPairAddress(pkAdrs, kp);
            Tl(pkSeed, pkAdrs, tmp, pkOut);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tmp);
        }
    }

    private void WotsSign(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> skSeed,
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> baseAdrs,
        uint kp,
        Span<byte> sigDest)
    {
        Span<int> msgDigits = stackalloc int[_len];
        ComputeWotsDigitsWithChecksum(message, msgDigits);

        Span<byte> skAdrs = stackalloc byte[32];
        Span<byte> chainAdrs = stackalloc byte[32];
        baseAdrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, AdrsWotsPrf);
        SetKeyPairAddress(skAdrs, kp);

        baseAdrs.CopyTo(chainAdrs);
        SetTypeAndClear(chainAdrs, AdrsWotsHash);
        SetKeyPairAddress(chainAdrs, kp);

        Span<byte> sk = stackalloc byte[_n];
        try
        {
            for (int i = 0; i < _len; i++)
            {
                SetChainAddress(skAdrs, (uint)i);
                Prf(pkSeed, skSeed, skAdrs, sk);

                SetChainAddress(chainAdrs, (uint)i);
                Chain(sk, start: 0, steps: msgDigits[i], pkSeed, chainAdrs, sigDest.Slice(i * _n, _n));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sk);
        }
    }

    private void WotsPkFromSig(
        ReadOnlySpan<byte> sig,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> baseAdrs,
        uint kp,
        Span<byte> pkOut)
    {
        Span<int> msgDigits = stackalloc int[_len];
        ComputeWotsDigitsWithChecksum(message, msgDigits);

        Span<byte> chainAdrs = stackalloc byte[32];
        Span<byte> pkAdrs = stackalloc byte[32];
        baseAdrs.CopyTo(chainAdrs);
        SetTypeAndClear(chainAdrs, AdrsWotsHash);
        SetKeyPairAddress(chainAdrs, kp);

        Span<byte> tmp = stackalloc byte[_len * _n];
        for (int i = 0; i < _len; i++)
        {
            SetChainAddress(chainAdrs, (uint)i);
            int d = msgDigits[i];
            Chain(sig.Slice(i * _n, _n), start: d, steps: (W - 1) - d, pkSeed, chainAdrs, tmp.Slice(i * _n, _n));
        }

        baseAdrs.CopyTo(pkAdrs);
        SetTypeAndClear(pkAdrs, AdrsWotsPk);
        SetKeyPairAddress(pkAdrs, kp);
        Tl(pkSeed, pkAdrs, tmp, pkOut);
    }

    private void ComputeWotsDigitsWithChecksum(ReadOnlySpan<byte> message, Span<int> digits)
    {
        Base2B(message, LgW, digits.Slice(0, _len1));
        int csum = 0;
        for (int i = 0; i < _len1; i++)
        {
            csum += (W - 1) - digits[i];
        }

        // len2 = 3, lg_w = 4 -> 12 bits -> left-shift by (8 - (12 % 8)) % 8 = 4 bits into 2 bytes BE
        csum <<= 4;
        Span<byte> csumBytes = [(byte)(csum >> 8), (byte)csum];
        Base2B(csumBytes, LgW, digits.Slice(_len1, Len2));
    }

    private void Chain(
        ReadOnlySpan<byte> x,
        int start,
        int steps,
        ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs,
        Span<byte> dest)
    {
        x.CopyTo(dest);
        for (int i = start; i < start + steps; i++)
        {
            SetHashAddress(adrs, (uint)i);
            F(pkSeed, adrs, dest, dest);
        }
    }

    private static void Base2B(ReadOnlySpan<byte> x, int b, Span<int> outVals)
    {
        int inIdx = 0;
        int bits = 0;
        int total = 0;
        int mask = (1 << b) - 1;

        for (int i = 0; i < outVals.Length; i++)
        {
            while (bits < b)
            {
                total = (total << 8) | x[inIdx++];
                bits += 8;
            }
            bits -= b;
            outVals[i] = (total >> bits) & mask;
        }
    }

    private void F(ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> adrs32, ReadOnlySpan<byte> m1, Span<byte> dest)
    {
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(pkSeed);
        sponge.Absorb(adrs32);
        sponge.Absorb(m1.Slice(0, _n));
        sponge.Pad(0x1F);
        sponge.Squeeze(dest.Slice(0, _n));
    }

    private void H(ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> adrs32, ReadOnlySpan<byte> m1m2, Span<byte> dest)
    {
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(pkSeed);
        sponge.Absorb(adrs32);
        sponge.Absorb(m1m2.Slice(0, 2 * _n));
        sponge.Pad(0x1F);
        sponge.Squeeze(dest.Slice(0, _n));
    }

    private void Tl(ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> adrs32, ReadOnlySpan<byte> ml, Span<byte> dest)
    {
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(pkSeed);
        sponge.Absorb(adrs32);
        sponge.Absorb(ml);
        sponge.Pad(0x1F);
        sponge.Squeeze(dest.Slice(0, _n));
    }

    private void Prf(ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> skSeed, ReadOnlySpan<byte> adrs32, Span<byte> dest)
    {
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(pkSeed);
        sponge.Absorb(adrs32);
        sponge.Absorb(skSeed);
        sponge.Pad(0x1F);
        sponge.Squeeze(dest.Slice(0, _n));
    }

    private void PrfMsg(
        ReadOnlySpan<byte> skPrf,
        ReadOnlySpan<byte> optRand,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> message,
        Span<byte> dest)
    {
        Span<byte> prefix = [0x00, (byte)context.Length];
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(skPrf);
        sponge.Absorb(optRand);
        sponge.Absorb(prefix);
        sponge.Absorb(context);
        sponge.Absorb(message);
        sponge.Pad(0x1F);
        sponge.Squeeze(dest.Slice(0, _n));
    }

    private void HMsg(
        ReadOnlySpan<byte> r,
        ReadOnlySpan<byte> pkSeed,
        ReadOnlySpan<byte> pkRoot,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> message,
        Span<byte> destM)
    {
        Span<byte> prefix = [0x00, (byte)context.Length];
        using var sponge = new KeccakSponge(rateInBytes: 136);
        sponge.Absorb(r);
        sponge.Absorb(pkSeed);
        sponge.Absorb(pkRoot);
        sponge.Absorb(prefix);
        sponge.Absorb(context);
        sponge.Absorb(message);
        sponge.Pad(0x1F);
        sponge.Squeeze(destM.Slice(0, _m));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetLayerAddress(Span<byte> adrs, uint layer)
        => BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(0, 4), layer);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetTreeAddress(Span<byte> adrs, ulong tree)
    {
        adrs.Slice(4, 4).Clear();
        BinaryPrimitives.WriteUInt64BigEndian(adrs.Slice(8, 8), tree);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetTypeAndClear(Span<byte> adrs, uint type)
    {
        BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(16, 4), type);
        adrs.Slice(20, 12).Clear();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetKeyPairAddress(Span<byte> adrs, uint kp)
        => BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(20, 4), kp);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint GetKeyPairAddress(ReadOnlySpan<byte> adrs)
        => BinaryPrimitives.ReadUInt32BigEndian(adrs.Slice(20, 4));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetTreeHeight(Span<byte> adrs, uint height)
        => BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(24, 4), height);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetChainAddress(Span<byte> adrs, uint chain)
        => BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(24, 4), chain);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetTreeIndex(Span<byte> adrs, uint index)
        => BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(28, 4), index);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SetHashAddress(Span<byte> adrs, uint hash)
        => BinaryPrimitives.WriteUInt32BigEndian(adrs.Slice(28, 4), hash);
}
