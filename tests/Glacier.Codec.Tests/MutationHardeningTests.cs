namespace Glacier.Codec.Tests;

using System;
using System.Security.Cryptography;
using Glacier.Codec.Cryptography;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Cryptography.ChaCha20Poly1305;
using Glacier.Codec.Cryptography.CommittingAead;
using Xunit;

public sealed class MutationHardeningTests
{
    private static readonly byte[] s_key32 = CreateSeq(32, 0x11);
    private static readonly byte[] s_nonce12 = CreateSeq(12, 0x22);
    private static readonly byte[] s_nonce24 = CreateSeq(24, 0x33);
    private static readonly byte[] s_pt = CreateSeq(17, 0x44);
    private static readonly byte[] s_aad = CreateSeq(9, 0x55);

    private static byte[] CreateSeq(int len, byte start)
    {
        byte[] b = new byte[len];
        for (int i = 0; i < len; i++) b[i] = unchecked((byte)(start + i));
        return b;
    }

    // -------------------------------------------------------------------------
    // AeadValidation
    // -------------------------------------------------------------------------

    [Fact]
    public void AeadValidation_PartialOverlap_ThrowsWithClearMessage()
    {
        byte[] buf = new byte[32];
        var ex = Assert.Throws<ArgumentException>(() => AeadValidation.ThrowIfPartialOverlap(buf.AsSpan(0, 16), buf.AsSpan(1, 16)));
        Assert.Contains("overlap", ex.Message, StringComparison.OrdinalIgnoreCase);

        // Exact in-place (offset 0) is allowed.
        AeadValidation.ThrowIfPartialOverlap(buf.AsSpan(0, 16), buf.AsSpan(0, 16));
        AeadValidation.ThrowIfPartialOverlap([], buf);
    }

    // -------------------------------------------------------------------------
    // Aes256GcmCipher
    // -------------------------------------------------------------------------

    [Fact]
    public void Aes256GcmCipher_InstanceAndStatic_ValidationDisposalAndBoundaries()
    {
        var badKey = Assert.Throws<ArgumentException>(() => new Aes256GcmCipher(new byte[31]));
        Assert.Contains("32", badKey.Message, StringComparison.Ordinal);
        Assert.Equal("key", badKey.ParamName);

        using var cipher = new Aes256GcmCipher(s_key32);
        Assert.Equal(32, cipher.KeySizeInBytes);
        Assert.Equal(12, cipher.NonceSizeInBytes);
        Assert.Equal(16, cipher.TagSizeInBytes);

        byte[] ct = new byte[s_pt.Length];
        byte[] tag = new byte[16];
        byte[] ptOut = new byte[s_pt.Length];

        // Instance Encrypt validation
        var encBadNonce = Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, new byte[11], ct, tag));
        Assert.Contains("12", encBadNonce.Message, StringComparison.Ordinal);
        Assert.Equal("nonce", encBadNonce.ParamName);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce12, ct, new byte[15])).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce12, new byte[s_pt.Length - 1], tag)).Message, StringComparison.OrdinalIgnoreCase);

        cipher.Encrypt(s_pt, s_aad, s_nonce12, ct, tag);

        // Instance Decrypt validation
        var decBadNonce = Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, new byte[11], tag, ptOut));
        Assert.Contains("12", decBadNonce.Message, StringComparison.Ordinal);
        Assert.Equal("nonce", decBadNonce.ParamName);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, s_nonce12, new byte[15], ptOut)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, s_nonce12, new byte[17], ptOut)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, s_nonce12, tag, new byte[ct.Length - 1])).Message, StringComparison.OrdinalIgnoreCase);

        Assert.True(cipher.Decrypt(ct, s_aad, s_nonce12, tag, ptOut));
        Assert.Equal(s_pt, ptOut);

        // Static EncryptBlock / DecryptBlock validation & partial overlap
        var sbBadKey = Assert.Throws<ArgumentException>(() => Aes256GcmCipher.EncryptBlock(new byte[31], s_nonce12, s_pt, ct, tag, s_aad));
        Assert.Contains("32", sbBadKey.Message, StringComparison.Ordinal);
        Assert.Equal("key", sbBadKey.ParamName);
        var sbBadNonce = Assert.Throws<ArgumentException>(() => Aes256GcmCipher.EncryptBlock(s_key32, new byte[11], s_pt, ct, tag, s_aad));
        Assert.Contains("12", sbBadNonce.Message, StringComparison.Ordinal);
        Assert.Equal("nonce", sbBadNonce.ParamName);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => Aes256GcmCipher.EncryptBlock(s_key32, s_nonce12, s_pt, ct, new byte[15], s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => Aes256GcmCipher.EncryptBlock(s_key32, s_nonce12, s_pt, new byte[s_pt.Length - 1], tag, s_aad)).Message, StringComparison.OrdinalIgnoreCase);
        byte[] ov = new byte[32];
        Assert.Throws<ArgumentException>(() => Aes256GcmCipher.EncryptBlock(s_key32, s_nonce12, ov.AsSpan(0, 16), ov.AsSpan(1, 16), tag));

        byte[] tagStatic = new byte[16];
        Aes256GcmCipher.EncryptBlock(s_key32, s_nonce12, s_pt, ct, tagStatic, s_aad);
        Assert.Equal(tag, tagStatic);

        var dbBadKey = Assert.Throws<ArgumentException>(() => Aes256GcmCipher.DecryptBlock(new byte[31], s_nonce12, ct, tag, ptOut, s_aad));
        Assert.Contains("32", dbBadKey.Message, StringComparison.Ordinal);
        Assert.Equal("key", dbBadKey.ParamName);
        var dbBadNonce = Assert.Throws<ArgumentException>(() => Aes256GcmCipher.DecryptBlock(s_key32, new byte[11], ct, tag, ptOut, s_aad));
        Assert.Contains("12", dbBadNonce.Message, StringComparison.Ordinal);
        Assert.Equal("nonce", dbBadNonce.ParamName);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => Aes256GcmCipher.DecryptBlock(s_key32, s_nonce12, ct, new byte[15], ptOut, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => Aes256GcmCipher.DecryptBlock(s_key32, s_nonce12, ct, tag, new byte[ct.Length - 1], s_aad)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => Aes256GcmCipher.DecryptBlock(s_key32, s_nonce12, ov.AsSpan(0, 16), tag, ov.AsSpan(1, 16)));

        Assert.True(Aes256GcmCipher.DecryptBlock(s_key32, s_nonce12, ct, tagStatic, ptOut, s_aad));
        Assert.Equal(s_pt, ptOut);

        // Static 8 MiB path exercises parallel-dispatch threshold in EncryptBlock/DecryptBlock.
        byte[] bigPt = new byte[8 * 1024 * 1024];
        bigPt[0] = 0x5A;
        bigPt[^1] = 0xA5;
        byte[] bigCt = new byte[bigPt.Length];
        byte[] bigTag = new byte[16];
        byte[] bigOut = new byte[bigPt.Length];
        Aes256GcmCipher.EncryptBlock(s_key32, s_nonce12, bigPt, bigCt, bigTag, s_aad);
        Assert.True(Aes256GcmCipher.DecryptBlock(s_key32, s_nonce12, bigCt, bigTag, bigOut, s_aad));
        Assert.Equal(0x5A, bigOut[0]);
        Assert.Equal(0xA5, bigOut[^1]);

        cipher.Encrypt(bigPt, s_aad, s_nonce12, bigCt, bigTag);
        Assert.True(cipher.Decrypt(bigCt, s_aad, s_nonce12, bigTag, bigOut));
        Assert.Equal(0x5A, bigOut[0]);
        Assert.Equal(0xA5, bigOut[^1]);

        // Dispose idempotency & post-dispose ObjectDisposedException
        cipher.Dispose();
        cipher.Dispose();
        Assert.Throws<ObjectDisposedException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce12, ct, tag));
        Assert.Throws<ObjectDisposedException>(() => cipher.Decrypt(ct, s_aad, s_nonce12, tag, ptOut));
    }

    // -------------------------------------------------------------------------
    // ChaCha20Poly1305Cipher
    // -------------------------------------------------------------------------

    [Fact]
    public void ChaCha20Poly1305Cipher_InstanceAndStatic_ValidationDisposalAndBoundaries()
    {
        Assert.Contains("32", Assert.Throws<ArgumentException>(() => new ChaCha20Poly1305Cipher(new byte[31])).Message, StringComparison.Ordinal);

        using var cipher = new ChaCha20Poly1305Cipher(s_key32);
        Assert.Equal(32, cipher.KeySizeInBytes);
        Assert.Equal(12, cipher.NonceSizeInBytes);
        Assert.Equal(16, cipher.TagSizeInBytes);

        byte[] ct = new byte[s_pt.Length];
        byte[] tag = new byte[16];
        byte[] ptOut = new byte[s_pt.Length];
        byte[] ov = new byte[32];

        // Instance Encrypt/Decrypt validation
        Assert.Contains("12", Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, new byte[11], ct, tag)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce12, ct, new byte[15])).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce12, new byte[s_pt.Length - 1], tag)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => cipher.Encrypt(ov.AsSpan(0, 16), s_aad, s_nonce12, ov.AsSpan(1, 16), tag));

        cipher.Encrypt(s_pt, s_aad, s_nonce12, ct, tag);

        Assert.Contains("12", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, new byte[11], tag, ptOut)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, s_nonce12, new byte[15], ptOut)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, s_nonce12, tag, new byte[ct.Length - 1])).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => cipher.Decrypt(ov.AsSpan(0, 16), s_aad, s_nonce12, tag, ov.AsSpan(1, 16)));
        Assert.True(cipher.Decrypt(ct, s_aad, s_nonce12, tag, ptOut));
        Assert.Equal(s_pt, ptOut);

        // Static Encrypt/Decrypt validation
        Assert.Contains("32", Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Encrypt(new byte[31], s_nonce12, s_pt, ct, tag, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("12", Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Encrypt(s_key32, new byte[11], s_pt, ct, tag, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Encrypt(s_key32, s_nonce12, s_pt, ct, new byte[15], s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Encrypt(s_key32, s_nonce12, s_pt, new byte[s_pt.Length - 1], tag, s_aad)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Encrypt(s_key32, s_nonce12, ov.AsSpan(0, 16), ov.AsSpan(1, 16), tag));

        byte[] tagStatic = new byte[16];
        ChaCha20Poly1305Cipher.Encrypt(s_key32, s_nonce12, s_pt, ct, tagStatic, s_aad);
        Assert.Equal(tag, tagStatic);

        Assert.Contains("32", Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Decrypt(new byte[31], s_nonce12, ct, tag, ptOut, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("12", Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Decrypt(s_key32, new byte[11], ct, tag, ptOut, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Decrypt(s_key32, s_nonce12, ct, new byte[15], ptOut, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Decrypt(s_key32, s_nonce12, ct, tag, new byte[ct.Length - 1], s_aad)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => ChaCha20Poly1305Cipher.Decrypt(s_key32, s_nonce12, ov.AsSpan(0, 16), tag, ov.AsSpan(1, 16)));
        Assert.True(ChaCha20Poly1305Cipher.Decrypt(s_key32, s_nonce12, ct, tagStatic, ptOut, s_aad));
        Assert.Equal(s_pt, ptOut);

        cipher.Dispose();
        cipher.Dispose();
        Assert.Throws<ObjectDisposedException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce12, ct, tag));
        Assert.Throws<ObjectDisposedException>(() => cipher.Decrypt(ct, s_aad, s_nonce12, tag, ptOut));
    }

    // -------------------------------------------------------------------------
    // XChaCha20Poly1305Cipher
    // -------------------------------------------------------------------------

    [Fact]
    public void XChaCha20Poly1305Cipher_InstanceAndStatic_ValidationDisposalAndBoundaries()
    {
        Assert.Contains("32", Assert.Throws<ArgumentException>(() => new XChaCha20Poly1305Cipher(new byte[31])).Message, StringComparison.Ordinal);

        using var cipher = new XChaCha20Poly1305Cipher(s_key32);
        Assert.Equal(32, cipher.KeySizeInBytes);
        Assert.Equal(24, cipher.NonceSizeInBytes);
        Assert.Equal(16, cipher.TagSizeInBytes);

        byte[] ct = new byte[s_pt.Length];
        byte[] tag = new byte[16];
        byte[] ptOut = new byte[s_pt.Length];
        byte[] ov = new byte[32];

        Assert.Contains("24", Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, new byte[23], ct, tag)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce24, ct, new byte[15])).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce24, new byte[s_pt.Length - 1], tag)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => cipher.Encrypt(ov.AsSpan(0, 16), s_aad, s_nonce24, ov.AsSpan(1, 16), tag));

        cipher.Encrypt(s_pt, s_aad, s_nonce24, ct, tag);

        Assert.Contains("24", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, new byte[23], tag, ptOut)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, s_nonce24, new byte[15], ptOut)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => cipher.Decrypt(ct, s_aad, s_nonce24, tag, new byte[ct.Length - 1])).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => cipher.Decrypt(ov.AsSpan(0, 16), s_aad, s_nonce24, tag, ov.AsSpan(1, 16)));
        Assert.True(cipher.Decrypt(ct, s_aad, s_nonce24, tag, ptOut));
        Assert.Equal(s_pt, ptOut);

        // Static Encrypt/Decrypt validation
        Assert.Contains("32", Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Encrypt(new byte[31], s_nonce24, s_pt, ct, tag, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("24", Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Encrypt(s_key32, new byte[23], s_pt, ct, tag, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Encrypt(s_key32, s_nonce24, s_pt, ct, new byte[15], s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Encrypt(s_key32, s_nonce24, s_pt, new byte[s_pt.Length - 1], tag, s_aad)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Encrypt(s_key32, s_nonce24, ov.AsSpan(0, 16), ov.AsSpan(1, 16), tag));

        byte[] tagStatic = new byte[16];
        XChaCha20Poly1305Cipher.Encrypt(s_key32, s_nonce24, s_pt, ct, tagStatic, s_aad);
        Assert.Equal(tag, tagStatic);

        Assert.Contains("32", Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Decrypt(new byte[31], s_nonce24, ct, tag, ptOut, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("24", Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Decrypt(s_key32, new byte[23], ct, tag, ptOut, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("16", Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Decrypt(s_key32, s_nonce24, ct, new byte[15], ptOut, s_aad)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Decrypt(s_key32, s_nonce24, ct, tag, new byte[ct.Length - 1], s_aad)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => XChaCha20Poly1305Cipher.Decrypt(s_key32, s_nonce24, ov.AsSpan(0, 16), tag, ov.AsSpan(1, 16)));
        Assert.True(XChaCha20Poly1305Cipher.Decrypt(s_key32, s_nonce24, ct, tagStatic, ptOut, s_aad));
        Assert.Equal(s_pt, ptOut);

        cipher.Dispose();
        cipher.Dispose();
        Assert.Throws<ObjectDisposedException>(() => cipher.Encrypt(s_pt, s_aad, s_nonce24, ct, tag));
        Assert.Throws<ObjectDisposedException>(() => cipher.Decrypt(ct, s_aad, s_nonce24, tag, ptOut));
    }

    // -------------------------------------------------------------------------
    // CommittingAeadCipher
    // -------------------------------------------------------------------------

    [Fact]
    public void CommittingAeadCipher_ValidationZeroingAndStaticPaths()
    {
        Assert.Contains("32", Assert.Throws<ArgumentException>(() => new CommittingAeadCipher(new byte[31])).Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentOutOfRangeException>(() => new CommittingAeadCipher(s_key32, (CommittingAeadAlgorithm)99));

        byte[] ct = new byte[s_pt.Length];
        byte[] tag = new byte[CommittingAeadCipher.TagSize];
        byte[] ptOut = new byte[s_pt.Length];

        using var c = new CommittingAeadCipher(s_key32, CommittingAeadAlgorithm.Aes256GcmSiv);
        Assert.Contains("12", Assert.Throws<ArgumentException>(() => c.Encrypt(s_pt, s_aad, new byte[11], ct, tag)).Message, StringComparison.Ordinal);
        Assert.Contains("at least 48", Assert.Throws<ArgumentException>(() => c.Encrypt(s_pt, s_aad, s_nonce12, ct, new byte[47])).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => c.Encrypt(s_pt, s_aad, s_nonce12, new byte[s_pt.Length - 1], tag)).Message, StringComparison.OrdinalIgnoreCase);

        c.Encrypt(s_pt, s_aad, s_nonce12, ct, tag);

        // Larger-than-48 tag buffer is accepted on Encrypt (exactTagLength: false).
        byte[] tag49 = new byte[49];
        c.Encrypt(s_pt, s_aad, s_nonce12, ct, tag49);
        Assert.Equal(tag, tag49[..48]);

        Assert.Contains("exactly 48", Assert.Throws<ArgumentException>(() => c.Decrypt(ct, s_aad, s_nonce12, new byte[49], ptOut)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("12", Assert.Throws<ArgumentException>(() => c.Decrypt(ct, s_aad, new byte[11], tag, ptOut)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => c.Decrypt(ct, s_aad, s_nonce12, tag, new byte[ct.Length - 1])).Message, StringComparison.OrdinalIgnoreCase);

        // Tampered commitment zeroes output buffer and returns false.
        byte[] badTag = [.. tag];
        badTag[0] ^= 0x01;
        ptOut.AsSpan().Fill(0xAA);
        Assert.False(c.Decrypt(ct, s_aad, s_nonce12, badTag, ptOut));
        Assert.All(ptOut, b => Assert.Equal(0, b));

        // Static EncryptBlock / DecryptBlock validation across algorithms
        Assert.Contains("32", Assert.Throws<ArgumentException>(() => CommittingAeadCipher.EncryptBlock(new byte[31], s_nonce12, s_pt, ct, tag)).Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentOutOfRangeException>(() => CommittingAeadCipher.EncryptBlock(s_key32, s_nonce12, s_pt, ct, tag, s_aad, (CommittingAeadAlgorithm)99));
        Assert.Contains("24", Assert.Throws<ArgumentException>(() => CommittingAeadCipher.EncryptBlock(s_key32, s_nonce12, s_pt, ct, tag, s_aad, CommittingAeadAlgorithm.XChaCha20Poly1305)).Message, StringComparison.Ordinal);
        Assert.Contains("48", Assert.Throws<ArgumentException>(() => CommittingAeadCipher.EncryptBlock(s_key32, s_nonce12, s_pt, ct, new byte[47])).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => CommittingAeadCipher.EncryptBlock(s_key32, s_nonce12, s_pt, new byte[s_pt.Length - 1], tag)).Message, StringComparison.OrdinalIgnoreCase);

        Assert.Contains("32", Assert.Throws<ArgumentException>(() => CommittingAeadCipher.DecryptBlock(new byte[31], s_nonce12, ct, tag, ptOut)).Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentOutOfRangeException>(() => CommittingAeadCipher.DecryptBlock(s_key32, s_nonce12, ct, tag, ptOut, s_aad, (CommittingAeadAlgorithm)99));
        Assert.Contains("24", Assert.Throws<ArgumentException>(() => CommittingAeadCipher.DecryptBlock(s_key32, s_nonce12, ct, tag, ptOut, s_aad, CommittingAeadAlgorithm.XChaCha20Poly1305)).Message, StringComparison.Ordinal);
        Assert.Contains("48", Assert.Throws<ArgumentException>(() => CommittingAeadCipher.DecryptBlock(s_key32, s_nonce12, ct, new byte[47], ptOut)).Message, StringComparison.Ordinal);
        Assert.Contains("too small", Assert.Throws<ArgumentException>(() => CommittingAeadCipher.DecryptBlock(s_key32, s_nonce12, ct, tag, new byte[ct.Length - 1])).Message, StringComparison.OrdinalIgnoreCase);

        ptOut.AsSpan().Fill(0xBB);
        Assert.False(CommittingAeadCipher.DecryptBlock(s_key32, s_nonce12, ct, badTag, ptOut, s_aad));
        Assert.All(ptOut, b => Assert.Equal(0, b));
    }
}
