namespace Glacier.Codec.Tests.Kat;

using System;
using System.Diagnostics;
using System.Formats.Asn1;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Tests.PostQuantum;
using Xunit;

public sealed class PqcExternalKatTests
{
    [Fact]
    public void MlKem768_NegativeAcvpModulusCheck_RejectsCoeffEqualOrAboveQ()
    {
        byte[] d = Convert.FromHexString("E582B7D75E6C80B05AE392A1FC9F7153B12390FD99930368CC67A768BAEBC8A0");
        byte[] z = Convert.FromHexString("1CDACB8740C0B87C4A379575F187B367CBFA3B300BF591B109F79816E9CBE8F0");
        byte[] ek = new byte[MlKem768.PublicKeyBytes];
        byte[] dk = new byte[MlKem768.SecretKeyBytes];
        MlKemEngine.MlKem768.GenerateKeyPairDerand(d, z, ek, dk);

        // First 12-bit coefficient = 3329 (0xD01) -> out of range [0, 3328] per FIPS 203 §7.2
        byte[] invalidEk = (byte[])ek.Clone();
        invalidEk[0] = 0x01;
        invalidEk[1] = (byte)((invalidEk[1] & 0xF0) | 0x0D);

        byte[] ct = new byte[MlKem768.CiphertextBytes];
        byte[] ss = new byte[MlKem768.SharedSecretBytes];
        Assert.Throws<CryptographicException>(() => MlKemEngine.MlKem768.Encapsulate(invalidEk, ct, ss));
    }

    // Verified against OpenSSL 3.5.7 (`genpkey -pkeyopt hexseed:...` + `pkeyutl -sign -pkeyopt deterministic:1 -pkeyopt context-string:KAT`)
    [Theory]
    [InlineData(SignatureAlgorithm.MlDsa65, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "Glacier.Codec FIPS 204 ACVP KAT", "D666806E11CEE19A7C989F7445F90DD419CF4D2D51DB8C0FDB4C0F0A542238C9", "F30A70FC3DBF67C1A5FB54297AA5E99871C901313689D5A7E3E5BD91DE99E843")]
    [InlineData(SignatureAlgorithm.MlDsa87, "F0E1D2C3B4A5968778695A4B3C2D1E0F00112233445566778899AABBCCDDEEFF", "Glacier.Codec FIPS 204 ML-DSA-87 KAT", "96C9FC85C636BDA3E2D44D76F430D9349C285F7A6A237BF1C335EDC2C96FFC86", "E5CC034771F8381D2F459C1557E7E5EC08DAA4CAE648C95B8874522A390DDB1A")]
    public void MlDsa_DeterministicKeyGenAndSign_MatchesOpenSsl357Kat(
        SignatureAlgorithm alg,
        string seedHex,
        string messageText,
        string expectedPkSha256,
        string expectedSigSha256)
    {
        MlDsaEngine engine = (MlDsaEngine)SignatureFactory.Create(alg);
        byte[] seed = Convert.FromHexString(seedHex);
        byte[] pk = new byte[engine.PublicKeySizeInBytes];
        byte[] sk = new byte[engine.SecretKeySizeInBytes];
        byte[] sig = new byte[engine.SignatureSizeInBytes];
        byte[] msg = Encoding.ASCII.GetBytes(messageText);

        engine.KeyGenInternal(seed, pk, sk);
        Assert.Equal(expectedPkSha256, Convert.ToHexString(SHA256.HashData(pk)));

        engine.SignDeterministic(sk, msg, sig, "KAT"u8);
        Assert.Equal(expectedSigSha256, Convert.ToHexString(SHA256.HashData(sig)));
        Assert.True(engine.Verify(pk, msg, sig, "KAT"u8));
    }

    // Verified against OpenSSL 3.5.7 (`genpkey -pkeyopt hexseed:...` + `pkeyutl -sign -pkeyopt deterministic:1 -pkeyopt context-string:KAT`)
    [Theory]
    [InlineData(SignatureAlgorithm.SlhDsaShake128f, 16, "Glacier.Codec FIPS 205 SLH-DSA-128f KAT", "E3EAF1F8FF060D141B222930373E454C94C1323ADE00C20D9472414EFDC505D2", "3D9927F2AC7CBF9FB5296882BE650ADC65C2473B0DCFFEF2C8EE3F2597855535")]
    [InlineData(SignatureAlgorithm.SlhDsaShake256f, 32, "Glacier.Codec FIPS 205 SLH-DSA-256f KAT", "C3CAD1D8DFE6EDF4FB020910171E252C333A41484F565D646B727980878E959CAD168FACC71734D63D828F3BD6680716AF407914D82952D5793ED2C4DE15C921", "399D7EC6450D0D040BB2AAFCA81BD79184B84502D3B38E30C6D467836F60E589")]
    [InlineData(SignatureAlgorithm.SlhDsaShake256s, 32, "Glacier.Codec FIPS 205 SLH-DSA-256s KAT", "C3CAD1D8DFE6EDF4FB020910171E252C333A41484F565D646B727980878E959C5B7489F7BE6F0D2FB389E75D475D967A6AC46DA2198A2E365B38E2EACABA4557", "54492650055386E6D93224BD02DB1A9577A90ED91720A099BA783E6CD7C3D084")]
    public void SlhDsaShake_DeterministicKeyGenAndSign_MatchesOpenSsl357Kat(
        SignatureAlgorithm alg,
        int n,
        string messageText,
        string expectedPkHex,
        string expectedSigSha256)
    {
        SlhDsaShakeEngine engine = (SlhDsaShakeEngine)SignatureFactory.Create(alg);
        byte[] seed = new byte[3 * n];
        for (int i = 0; i < seed.Length; i++) seed[i] = (byte)((i * 7 + 3) % 256);

        byte[] pk = new byte[engine.PublicKeySizeInBytes];
        byte[] sk = new byte[engine.SecretKeySizeInBytes];
        byte[] sig = new byte[engine.SignatureSizeInBytes];
        byte[] msg = Encoding.ASCII.GetBytes(messageText);

        engine.KeyGenInternal(seed.AsSpan(0, n), seed.AsSpan(n, n), seed.AsSpan(2 * n, n), pk, sk);
        Assert.Equal(expectedPkHex, Convert.ToHexString(pk));

        engine.SignDeterministic(sk, msg, sig, "KAT"u8);
        Assert.Equal(expectedSigSha256, Convert.ToHexString(SHA256.HashData(sig)));
        Assert.True(engine.Verify(pk, msg, sig, "KAT"u8));
    }

    [OpenSsl35Theory]
    [InlineData(KemAlgorithm.MlKem768, "ML-KEM-768", "2.16.840.1.101.3.4.4.2")]
    [InlineData(KemAlgorithm.MlKem1024, "ML-KEM-1024", "2.16.840.1.101.3.4.4.3")]
    public void OpenSsl357_MlKem_BidirectionalInterop(KemAlgorithm alg, string openSslAlgName, string oid)
    {
        IKeyEncapsulationMechanism kem = KemFactory.Create(alg);
        string tempDir = Path.Combine(Path.GetTempPath(), $"glacier_mlkem_interop_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string osslPrivPem = Path.Combine(tempDir, "ossl_priv.pem");
        try
        {
            // Direction 1: OpenSSL generates keypair, Glacier encapsulates -> OpenSSL decapsulates
            RunOpenSsl($"genpkey -algorithm {openSslAlgName} -out \"{osslPrivPem}\"");
            string osslPubDerPath = Path.Combine(tempDir, "ossl_pub.der");
            RunOpenSsl($"pkey -in \"{osslPrivPem}\" -pubout -outform DER -out \"{osslPubDerPath}\"");

            byte[] osslSpki = File.ReadAllBytes(osslPubDerPath);
            byte[] rawEk = ExtractRawBitString(osslSpki, kem.PublicKeySizeInBytes);

            byte[] ct = new byte[kem.CiphertextSizeInBytes];
            byte[] ssGlacier = new byte[kem.SharedSecretSizeInBytes];
            kem.Encapsulate(rawEk, ct, ssGlacier);

            string ctPath = Path.Combine(tempDir, "glacier.ct");
            string ssOsslPath = Path.Combine(tempDir, "ossl_decap.ss");
            File.WriteAllBytes(ctPath, ct);
            RunOpenSsl($"pkeyutl -decap -inkey \"{osslPrivPem}\" -in \"{ctPath}\" -secret \"{ssOsslPath}\"");

            byte[] ssOssl = File.ReadAllBytes(ssOsslPath);
            Assert.Equal(ssGlacier, ssOssl);

            // Direction 2: Glacier generates keypair, OpenSSL encapsulates -> Glacier decapsulates
            using KemKeyPair kp = KemFactory.CreateKeyPair(alg);
            string gPubPath = Path.Combine(tempDir, "glacier_pub.der");
            File.WriteAllBytes(gPubPath, EncodeRawSpkiDer(oid, kp.PublicKey));

            string osslCtPath = Path.Combine(tempDir, "ossl.ct");
            string osslSsPath = Path.Combine(tempDir, "ossl.ss");
            RunOpenSsl($"pkeyutl -encap -inkey \"{gPubPath}\" -pubin -keyform DER -out \"{osslCtPath}\" -secret \"{osslSsPath}\"");

            byte[] osslCt = File.ReadAllBytes(osslCtPath);
            byte[] osslEncapSs = File.ReadAllBytes(osslSsPath);
            byte[] gDecapSs = new byte[kem.SharedSecretSizeInBytes];
            kp.Decapsulate(osslCt, gDecapSs);

            Assert.Equal(osslEncapSs, gDecapSs);
        }
        finally
        {
            if (File.Exists(osslPrivPem))
            {
                File.WriteAllBytes(osslPrivPem, new byte[new FileInfo(osslPrivPem).Length]);
            }
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static byte[] EncodeRawSpkiDer(string oid, ReadOnlySpan<byte> publicKey)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.PushSequence();
        w.PushSequence();
        w.WriteObjectIdentifier(oid);
        w.PopSequence();
        w.WriteBitString(publicKey, 0);
        w.PopSequence();
        return w.Encode();
    }

    private static byte[] ExtractRawBitString(byte[] spkiDer, int expectedLen)
    {
        var r = new AsnReader(spkiDer, AsnEncodingRules.DER);
        AsnReader seq = r.ReadSequence();
        _ = seq.ReadSequence();
        byte[] raw = seq.ReadBitString(out int unusedBits);
        Assert.Equal(0, unusedBits);
        Assert.Equal(expectedLen, raw.Length);
        return raw;
    }

    private static void RunOpenSsl(string arguments)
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
            throw new TimeoutException($"OpenSSL timed out: {arguments}");
        }
        Assert.True(proc.ExitCode == 0, $"openssl {arguments} failed ({proc.ExitCode}): {stdout} {stderr}");
    }
}
