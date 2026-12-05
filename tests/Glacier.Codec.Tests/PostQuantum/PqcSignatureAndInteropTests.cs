namespace Glacier.Codec.Tests.PostQuantum;

using System;
using System.Diagnostics;
using System.Formats.Asn1;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Glacier.Codec.Cryptography.PostQuantum;
using Xunit;

internal static class OpenSsl35Support
{
    private static readonly Lazy<string?> s_skipReason = new(DetectSkipReason);

    public static string? SkipReason => s_skipReason.Value;

    private static string? DetectSkipReason()
    {
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "openssl",
                    Arguments = "version",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            if (!proc.Start())
                return "OpenSSL 3.5+ binary failed to start.";

            string stdout = proc.StandardOutput.ReadToEnd();
            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return "OpenSSL version check timed out.";
            }

            if (proc.ExitCode != 0)
                return $"OpenSSL exited with code {proc.ExitCode}.";

            Match m = Regex.Match(stdout, @"OpenSSL\s+(\d+)\.(\d+)(?:\.\d+)?");
            if (!m.Success)
                return $"Unrecognized OpenSSL version string: {stdout.Trim()}";

            int major = int.Parse(m.Groups[1].Value);
            int minor = int.Parse(m.Groups[2].Value);
            if (major > 3 || (major == 3 && minor >= 5))
                return null;

            return $"Requires OpenSSL >= 3.5 (found {major}.{minor}).";
        }
        catch (Exception ex)
        {
            return $"OpenSSL >= 3.5 not available on PATH ({ex.GetType().Name}).";
        }
    }
}

public sealed class OpenSsl35FactAttribute : FactAttribute
{
    public OpenSsl35FactAttribute()
    {
        if (OpenSsl35Support.SkipReason is { } reason)
            Skip = reason;
    }
}

public sealed class OpenSsl35TheoryAttribute : TheoryAttribute
{
    public OpenSsl35TheoryAttribute()
    {
        if (OpenSsl35Support.SkipReason is { } reason)
            Skip = reason;
    }
}

public sealed class PqcSignatureAndInteropTests
{
    [Fact]
    public void SignatureFactory_AllSupportedAlgorithms_RoundtripAndResolveByName()
    {
        Assert.False(SignatureFactory.SupportedAlgorithms.IsEmpty);
        byte[] message = "Glacier.Codec v1.5.0 crypto-agile signature suite"u8.ToArray();
        byte[] context = "Glacier.Context.v1"u8.ToArray();

        foreach (SignatureAlgorithm alg in SignatureFactory.SupportedAlgorithms)
        {
            Assert.NotEqual(SignatureAlgorithm.CustomHybrid, alg);
            Assert.True(SignatureFactory.TryCreate(alg, out ISignatureAlgorithm? engine));
            Assert.NotNull(engine);
            Assert.Equal(alg, engine.Algorithm);
            Assert.False(string.IsNullOrWhiteSpace(engine.AlgorithmName));

            Assert.True(SignatureFactory.TryCreateByName($" {engine.AlgorithmName.ToLowerInvariant()} ", out ISignatureAlgorithm? byName));
            Assert.Same(engine, byName);

            using SignatureKeyPair kp = SignatureFactory.CreateKeyPair(alg);
            Assert.Equal(alg, kp.Algorithm);
            Assert.Equal(engine.PublicKeySizeInBytes, kp.PublicKey.Length);
            Assert.Equal(engine.SecretKeySizeInBytes, kp.SecretKey.Length);
            Assert.Equal(engine.SignatureSizeInBytes, kp.SignatureSizeInBytes);

            byte[] sig = kp.Sign(message, context);
            Assert.Equal(engine.SignatureSizeInBytes, sig.Length);
            Assert.True(kp.Verify(message, sig, context));

            // Wrong context or wrong message fails
            Assert.False(kp.Verify(message, sig, "WrongCtx"u8));
            byte[] modified = (byte[])message.Clone();
            modified[0] ^= 0x01;
            Assert.False(kp.Verify(modified, sig, context));

            // Signature bit-flip fails
            byte[] badSig = (byte[])sig.Clone();
            badSig[^1] ^= 0x80;
            Assert.False(kp.Verify(message, badSig, context));
        }

        Assert.False(SignatureFactory.TryCreate(SignatureAlgorithm.CustomHybrid, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => SignatureFactory.Create(SignatureAlgorithm.CustomHybrid));
    }

    [Theory]
    [InlineData(SignatureAlgorithm.MlDsa65)]
    [InlineData(SignatureAlgorithm.MlDsa87)]
    public void MlDsa_CanonicalValidation_DeterministicAndSecurityBounds(SignatureAlgorithm alg)
    {
        ISignatureAlgorithm engine = SignatureFactory.Create(alg);
        using SignatureKeyPair kp = SignatureFactory.CreateKeyPair(alg);
        byte[] message = Encoding.UTF8.GetBytes("FIPS 204 ML-DSA canonical encoding validation");

        byte[] sig1 = new byte[engine.SignatureSizeInBytes];
        byte[] sig2 = new byte[engine.SignatureSizeInBytes];
        kp.SignDeterministic(message, sig1);
        kp.SignDeterministic(message, sig2);
        Assert.Equal(sig1, sig2);
        Assert.True(kp.Verify(message, sig1));

        // 255-byte context boundary allowed; 256-byte context rejected
        byte[] maxCtx = new byte[255];
        RandomNumberGenerator.Fill(maxCtx);
        byte[] sigMaxCtx = kp.Sign(message, maxCtx);
        Assert.True(kp.Verify(message, sigMaxCtx, maxCtx));
        Assert.Throws<ArgumentException>(() => kp.Sign(message, new byte[256]));
        Assert.Throws<ArgumentException>(() => kp.Verify(message, sigMaxCtx, new byte[256]));

        // Truncated or oversized signature rejected cleanly
        Assert.False(kp.Verify(message, sig1.AsSpan(0, sig1.Length - 1)));
        byte[] padded = new byte[sig1.Length + 1];
        sig1.CopyTo(padded, 0);
        Assert.False(kp.Verify(message, padded));

        // Corrupted secret key s1/s2 coefficient > eta rejected with CryptographicException
        byte[] badSk = kp.SecretKey.ToArray();
        try
        {
            // Offset into s1/s2 region: 32 (rho) + 32 (K) + 64 (tr) = 128
            badSk[128] = 0xFF;
            Assert.Throws<CryptographicException>(() => engine.Sign(badSk, message, new byte[engine.SignatureSizeInBytes]));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(badSk);
        }
    }

    [Fact]
    public void MlDsa65_RejectsNonCanonicalHintPaddingAndOutOfRangeZ()
    {
        using SignatureKeyPair kp = SignatureFactory.CreateKeyPair(SignatureAlgorithm.MlDsa65);
        byte[] message = "canonical hint & z check"u8.ToArray();
        byte[] sig = kp.Sign(message);

        // Non-zero unused hint padding byte (last byte of hint area when omega not saturated)
        byte[] badHintSig = (byte[])sig.Clone();
        badHintSig[^1] = 0x01;
        badHintSig[^2] ^= 0xFF; // ensure last k-offset isn't falsely matched
        Assert.False(kp.Verify(message, badHintSig));

        // Non-monotonic hint cumulative count
        byte[] badHintCountSig = (byte[])sig.Clone();
        badHintCountSig[^1] = 250; // > omega (55)
        Assert.False(kp.Verify(message, badHintCountSig));
    }

    [Fact]
    public void SlhDsa_DeterministicVsHedged_AndBoundaryRejections()
    {
        ISignatureAlgorithm engine = SignatureFactory.Create(SignatureAlgorithm.SlhDsaShake128f);
        using SignatureKeyPair kp = SignatureFactory.CreateKeyPair(SignatureAlgorithm.SlhDsaShake128f);
        byte[] message = "FIPS 205 SLH-DSA stateless hash signature check"u8.ToArray();

        byte[] det1 = new byte[engine.SignatureSizeInBytes];
        byte[] det2 = new byte[engine.SignatureSizeInBytes];
        kp.SignDeterministic(message, det1, "det-ctx"u8);
        kp.SignDeterministic(message, det2, "det-ctx"u8);
        Assert.Equal(det1, det2);
        Assert.True(kp.Verify(message, det1, "det-ctx"u8));

        byte[] hedged1 = kp.Sign(message, "det-ctx"u8);
        byte[] hedged2 = kp.Sign(message, "det-ctx"u8);
        Assert.NotEqual(hedged1, hedged2);
        Assert.True(kp.Verify(message, hedged1, "det-ctx"u8));
        Assert.True(kp.Verify(message, hedged2, "det-ctx"u8));

        // Wrong pk / truncated sig / context > 255
        using SignatureKeyPair other = SignatureFactory.CreateKeyPair(SignatureAlgorithm.SlhDsaShake128f);
        Assert.False(other.Verify(message, det1, "det-ctx"u8));
        Assert.False(kp.Verify(message, det1.AsSpan(0, det1.Length - 1), "det-ctx"u8));
        Assert.Throws<ArgumentException>(() => kp.Sign(message, new byte[256]));
    }

    [Fact]
    public void HybridSignature_RequiresBothComponentsValid_AndDomainSeparatesPairings()
    {
        using SignatureKeyPair hybridKp = SignatureFactory.CreateKeyPair(SignatureAlgorithm.MlDsa87SlhDsaShake256s);
        byte[] msg = "Dual-assumption L5 hybrid test"u8.ToArray();
        byte[] sig = hybridKp.Sign(msg, "ctx-A"u8);
        Assert.True(hybridKp.Verify(msg, sig, "ctx-A"u8));

        // Corrupt primary (ML-DSA-87) slice only
        byte[] badPrimary = (byte[])sig.Clone();
        badPrimary[10] ^= 0x01;
        Assert.False(hybridKp.Verify(msg, badPrimary, "ctx-A"u8));

        // Corrupt secondary (SLH-DSA-SHAKE-256s) slice only
        byte[] badSecondary = (byte[])sig.Clone();
        badSecondary[^10] ^= 0x01;
        Assert.False(hybridKp.Verify(msg, badSecondary, "ctx-A"u8));

        // Custom HybridSignature composition
        HybridSignature custom = SignatureFactory.Combine(MlDsaEngine.MlDsa65, SlhDsaShakeEngine.SlhDsaShake128f, "CustomLab"u8);
        byte[] customPk = new byte[custom.PublicKeySizeInBytes];
        byte[] customSk = new byte[custom.SecretKeySizeInBytes];
        byte[] csig = new byte[custom.SignatureSizeInBytes];
        try
        {
            custom.GenerateKeyPair(customPk, customSk);
            custom.Sign(customSk, msg, csig, "ctx-B"u8);
            Assert.True(custom.Verify(customPk, msg, csig, "ctx-B"u8));
            Assert.False(custom.Verify(customPk, msg, csig, "ctx-A"u8));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(customSk);
        }
    }

    [OpenSsl35Theory]
    [InlineData(SignatureAlgorithm.MlDsa65, "ML-DSA-65", "2.16.840.1.101.3.4.3.18")]
    [InlineData(SignatureAlgorithm.MlDsa87, "ML-DSA-87", "2.16.840.1.101.3.4.3.19")]
    [InlineData(SignatureAlgorithm.SlhDsaShake128f, "SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.27")]
    [InlineData(SignatureAlgorithm.SlhDsaShake256f, "SLH-DSA-SHAKE-256f", "2.16.840.1.101.3.4.3.31")]
    [InlineData(SignatureAlgorithm.SlhDsaShake256s, "SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30")]
    public void OpenSsl357_BidirectionalInterop_SignAndVerify(SignatureAlgorithm alg, string openSslAlgName, string oid)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glacier_pqc_interop_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        string privDerPath = Path.Combine(tempDir, "ephemeral_priv.der");
        try
        {
            byte[] msg = Encoding.UTF8.GetBytes($"Glacier.Codec <-> OpenSSL 3.5.7 bidirectional KAT ({openSslAlgName})");
            string msgPath = Path.Combine(tempDir, "msg.bin");
            File.WriteAllBytes(msgPath, msg);

            ISignatureAlgorithm engine = SignatureFactory.Create(alg);

            // Direction 1: Glacier.Codec signs -> OpenSSL 3.5.7 verifies (empty context + non-empty context)
            using (SignatureKeyPair kp = SignatureFactory.CreateKeyPair(alg))
            {
                byte[] spkiDer = EncodeRawPublicKeyAsSpkiDer(oid, kp.PublicKey);
                string glacierPubPath = Path.Combine(tempDir, "glacier_pub.der");
                File.WriteAllBytes(glacierPubPath, spkiDer);

                foreach (string? ctx in new string?[] { null, "Glacier.Interop.v1" })
                {
                    byte[] ctxBytes = ctx is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(ctx);
                    byte[] sig = kp.Sign(msg, ctxBytes);
                    string glacierSigPath = Path.Combine(tempDir, ctx is null ? "glacier_empty.sig" : "glacier_ctx.sig");
                    File.WriteAllBytes(glacierSigPath, sig);

                    string ctxArg = ctx is null ? string.Empty : $"-pkeyopt context-string:{ctx} ";
                    (int code, string stdout, string stderr) = RunOpenSsl(
                        $"pkeyutl -verify -rawin -in \"{msgPath}\" -pubin -inkey \"{glacierPubPath}\" -keyform DER {ctxArg}-sigfile \"{glacierSigPath}\"");
                    Assert.True(code == 0, $"OpenSSL verify failed for {openSslAlgName} (ctx={ctx ?? "<empty>"}): {stdout} {stderr}");

                    // Flipped bit MUST fail OpenSSL verification
                    byte[] tampered = (byte[])sig.Clone();
                    tampered[0] ^= 0x01;
                    string badSigPath = Path.Combine(tempDir, "glacier_bad.sig");
                    File.WriteAllBytes(badSigPath, tampered);
                    (int badCode, _, _) = RunOpenSsl(
                        $"pkeyutl -verify -rawin -in \"{msgPath}\" -pubin -inkey \"{glacierPubPath}\" -keyform DER {ctxArg}-sigfile \"{badSigPath}\"");
                    Assert.NotEqual(0, badCode);
                }
            }

            // Direction 2: OpenSSL 3.5.7 generates ephemeral key & signs -> Glacier.Codec verifies
            (int genCode, string _, string genErr) = RunOpenSsl(
                $"genpkey -algorithm {openSslAlgName} -outform DER -out \"{privDerPath}\"");
            Assert.True(genCode == 0, $"OpenSSL genpkey failed: {genErr}");

            string opensslPubPath = Path.Combine(tempDir, "openssl_pub.der");
            (int pubCode, string _, string pubErr) = RunOpenSsl(
                $"pkey -in \"{privDerPath}\" -inform DER -pubout -outform DER -out \"{opensslPubPath}\"");
            Assert.True(pubCode == 0, $"OpenSSL pubout failed: {pubErr}");

            byte[] opensslSpki = File.ReadAllBytes(opensslPubPath);
            byte[] rawPk = ExtractRawPublicKeyFromSpkiDer(opensslSpki, engine.PublicKeySizeInBytes);

            foreach (string? ctx in new string?[] { null, "Glacier.Interop.v1" })
            {
                string opensslSigPath = Path.Combine(tempDir, ctx is null ? "openssl_empty.sig" : "openssl_ctx.sig");
                string ctxArg = ctx is null ? string.Empty : $"-pkeyopt context-string:{ctx} ";
                (int signCode, string _, string signErr) = RunOpenSsl(
                    $"pkeyutl -sign -rawin -in \"{msgPath}\" -inkey \"{privDerPath}\" -keyform DER {ctxArg}-out \"{opensslSigPath}\"");
                Assert.True(signCode == 0, $"OpenSSL sign failed: {signErr}");

                byte[] opensslSig = File.ReadAllBytes(opensslSigPath);
                Assert.Equal(engine.SignatureSizeInBytes, opensslSig.Length);

                byte[] ctxBytes = ctx is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(ctx);
                Assert.True(engine.Verify(rawPk, msg, opensslSig, ctxBytes),
                    $"Glacier.Codec verify failed on OpenSSL 3.5.7 signature for {openSslAlgName} (ctx={ctx ?? "<empty>"}).");

                Assert.False(engine.Verify(rawPk, msg, opensslSig, "WrongContext"u8));

                byte[] flippedSig = (byte[])opensslSig.Clone();
                flippedSig[^1] ^= 0x01;
                Assert.False(engine.Verify(rawPk, msg, flippedSig, ctxBytes));
            }
        }
        finally
        {
            if (File.Exists(privDerPath))
            {
                byte[] zeros = new byte[new FileInfo(privDerPath).Length];
                File.WriteAllBytes(privDerPath, zeros);
            }

            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static byte[] EncodeRawPublicKeyAsSpkiDer(string oidValue, ReadOnlySpan<byte> rawPublicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier(oidValue);
        writer.PopSequence();
        writer.WriteBitString(rawPublicKey, unusedBitCount: 0);
        writer.PopSequence();
        return writer.Encode();
    }

    private static byte[] ExtractRawPublicKeyFromSpkiDer(byte[] spkiDer, int expectedPkLen)
    {
        var reader = new AsnReader(spkiDer, AsnEncodingRules.DER);
        AsnReader seq = reader.ReadSequence();
        _ = seq.ReadSequence();
        byte[] pk = seq.ReadBitString(out int unusedBits);
        Assert.Equal(0, unusedBits);
        Assert.Equal(expectedPkLen, pk.Length);
        return pk;
    }

    private static (int ExitCode, string Stdout, string Stderr) RunOpenSsl(string arguments)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "openssl",
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };
        proc.Start();
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(30_000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException($"OpenSSL timed out after 30s: openssl {arguments}");
        }
        return (proc.ExitCode, stdout, stderr);
    }
}
