using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Cryptography.CommittingAead;
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.PostQuantum;
using Glacier.Codec.Hashing.Blake3;

Console.WriteLine("=== Glacier.Codec Post-Quantum Crypto-Agility & GlacierEnvelope Examples ===\n");

// 1. Crypto-agile wire envelope swapping across lattice, unstructured-lattice, code-based, and hybrid KEMs.
KemAlgorithm[] suite =
[
    KemAlgorithm.MlKem1024,
    KemAlgorithm.XWing,
    KemAlgorithm.MlKem1024X25519,
    KemAlgorithm.FrodoKem1344Aes,
    KemAlgorithm.Hqc256,
    KemAlgorithm.MlKem1024FrodoKem1344,
    KemAlgorithm.MlKem1024Hqc256
];

ReadOnlySpan<byte> payload = "Archival & wire-speed payload protected with crypto-agile PQC + CMT-1 AEAD"u8;

foreach (KemAlgorithm alg in suite)
{
    using KemKeyPair recipient = KemFactory.CreateKeyPair(alg);
    byte[] envelope = SealCryptoAgileEnvelope(alg, recipient.PublicKey, payload);
    byte[] opened = OpenCryptoAgileEnvelope(recipient, envelope);

    if (!payload.SequenceEqual(opened))
    {
        throw new InvalidOperationException($"Roundtrip mismatch for {alg}");
    }

    Console.WriteLine($"[OK] {recipient.AlgorithmName,-30} | pk={recipient.PublicKey.Length,6} B | ct={recipient.CiphertextSizeInBytes,6} B | envelope={envelope.Length,6} B");
}

// 2. Production GlacierEnvelope (.gpqc v1): multi-recipient (KEM + Argon2id passphrase) + PQC sender signature + streaming.
Console.WriteLine("\n=== Production GlacierEnvelope (.gpqc v1: ML-KEM-1024+HQC-256 + Argon2id + ML-DSA-87+SLH-DSA-SHAKE-256s) ===");
using (KemKeyPair kemRecipient = GlacierEnvelope.CreateKeyPair(KemAlgorithm.MlKem1024Hqc256))
using (SignatureKeyPair senderSig = GlacierEnvelope.CreateSigningKeyPair(SignatureAlgorithm.MlDsa87SlhDsaShake256s))
using (var signingCreds = new EnvelopeSigningCredentials(in senderSig))
using (var verifiers = new EnvelopeVerifierSet().AddSigner(in senderSig))
using (var recipients = new EnvelopeRecipientSet()
    .AddKem(in kemRecipient)
    .AddPassphrase("correct-horse-battery-staple"u8))
using (var kemCreds = new EnvelopeCredentialSet().AddKem(in kemRecipient))
{
    byte[] aad = "tenant:glacier-archive|v1"u8.ToArray();
    var encOpts = new EnvelopeEncryptionOptions
    {
        AeadAlgorithm = CommittingAeadAlgorithm.Aes256GcmSiv,
        SigningCredentials = signingCreds
    };
    EnvelopeDecryptionOptions decOpts = EnvelopeDecryptionOptions.CreateStrictSigned(verifiers);

    using var ptIn = new MemoryStream(payload.ToArray(), writable: false);
    using var gpqcStream = new MemoryStream();
    GlacierEnvelope.Encrypt(ptIn, gpqcStream, recipients, aad, encOpts);

    gpqcStream.Position = 0;
    if (!GlacierEnvelope.VerifySignature(gpqcStream, verifiers))
    {
        throw new InvalidOperationException("GlacierEnvelope signature verification failed.");
    }

    gpqcStream.Position = 0;
    using var ptOut = new MemoryStream();
    GlacierEnvelope.Decrypt(gpqcStream, ptOut, kemCreds, aad, decOpts);

    if (!payload.SequenceEqual(ptOut.ToArray()))
    {
        throw new InvalidOperationException("GlacierEnvelope roundtrip mismatch.");
    }

    Console.WriteLine($"[OK] GlacierEnvelope sealed+signed+verified: {gpqcStream.Length} B");
}

// 3. Composable custom HybridKem with explicit application domain separation label.
Console.WriteLine("\n=== Custom Composable HybridKem (FrodoKEM-976-AES + HQC-192) ===");
var customHybrid = new HybridKem(
    FrodoKemEngine.FrodoKem976Aes,
    HqcEngine.Hqc192,
    "Glacier.CustomArchive.v1|UnstructuredLWE+CodeBased"u8);

using (KemKeyPair customKp = customHybrid.CreateKeyPair())
{
    byte[] ct = new byte[customHybrid.CiphertextSizeInBytes];
    byte[] ssSender = new byte[customHybrid.SharedSecretSizeInBytes];
    byte[] ssReceiver = new byte[customHybrid.SharedSecretSizeInBytes];

    customHybrid.Encapsulate(customKp.PublicKey, ct, ssSender);
    customKp.Decapsulate(ct, ssReceiver);

    if (!CryptographicOperations.FixedTimeEquals(ssSender, ssReceiver))
    {
        throw new InvalidOperationException("Custom hybrid decapsulation mismatch.");
    }

    Console.WriteLine($"[OK] {customHybrid.AlgorithmName,-30} | pk={customHybrid.PublicKeySizeInBytes,6} B | ct={customHybrid.CiphertextSizeInBytes,6} B | ss={customHybrid.SharedSecretSizeInBytes} B");
}

// 4. Conservative archival key exchange lookup by canonical algorithm name.
if (KemFactory.TryCreateByName("ML-KEM-1024+HQC-256", out IKeyEncapsulationMechanism? resolved))
{
    Console.WriteLine($"\n[OK] Resolved by name: '{resolved.AlgorithmName}' -> Wire ID {(byte)resolved.Algorithm}");
}

static byte[] SealCryptoAgileEnvelope(KemAlgorithm alg, ReadOnlySpan<byte> recipientPk, ReadOnlySpan<byte> plaintext)
{
    IKeyEncapsulationMechanism kem = KemFactory.Create(alg);
    byte[] kemCt = new byte[kem.CiphertextSizeInBytes];
    byte[] sharedSecret = new byte[kem.SharedSecretSizeInBytes];
    Span<byte> aeadKey = stackalloc byte[32];
    byte[] nonce = new byte[12];
    byte[] aeadCt = new byte[plaintext.Length];
    byte[] tag = new byte[CommittingAead.TagSize];
    byte[] header = [(byte)alg];

    try
    {
        kem.Encapsulate(recipientPk, kemCt, sharedSecret);
        Blake3Hasher.HashKeyed(sharedSecret, "Glacier.PqcEnvelope.KeyWrap.v1__"u8, aeadKey);
        RandomNumberGenerator.Fill(nonce);

        CommittingAead.Encrypt(aeadKey, nonce, plaintext, aeadCt, tag, header, CommittingAeadAlgorithm.Aes256GcmSiv);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(sharedSecret);
        CryptographicOperations.ZeroMemory(aeadKey);
    }

    byte[] packet = new byte[1 + kemCt.Length + nonce.Length + tag.Length + aeadCt.Length];
    int offset = 0;
    packet[offset++] = (byte)alg;
    kemCt.CopyTo(packet, offset); offset += kemCt.Length;
    nonce.CopyTo(packet, offset); offset += nonce.Length;
    tag.CopyTo(packet, offset); offset += tag.Length;
    aeadCt.CopyTo(packet, offset);
    return packet;
}

static byte[] OpenCryptoAgileEnvelope(in KemKeyPair recipient, ReadOnlySpan<byte> packet)
{
    if (packet.IsEmpty)
        throw new CryptographicException("Envelope packet is empty.");

    var alg = (KemAlgorithm)packet[0];
    if (!KemFactory.TryCreate(alg, out IKeyEncapsulationMechanism? kem))
        throw new CryptographicException($"Unsupported KEM algorithm ID {packet[0]}.");

    int minLength = 1 + kem.CiphertextSizeInBytes + 12 + CommittingAead.TagSize;
    if (packet.Length < minLength)
        throw new CryptographicException("Truncated envelope packet.");

    int offset = 1;
    ReadOnlySpan<byte> kemCt = packet.Slice(offset, kem.CiphertextSizeInBytes); offset += kem.CiphertextSizeInBytes;
    ReadOnlySpan<byte> nonce = packet.Slice(offset, 12); offset += 12;
    ReadOnlySpan<byte> tag = packet.Slice(offset, CommittingAead.TagSize); offset += CommittingAead.TagSize;
    ReadOnlySpan<byte> aeadCt = packet[offset..];

    byte[] sharedSecret = new byte[kem.SharedSecretSizeInBytes];
    Span<byte> aeadKey = stackalloc byte[32];
    byte[] plaintext = new byte[aeadCt.Length];
    bool ok;

    try
    {
        recipient.Decapsulate(kemCt, sharedSecret);
        Blake3Hasher.HashKeyed(sharedSecret, "Glacier.PqcEnvelope.KeyWrap.v1__"u8, aeadKey);
        ok = CommittingAead.Decrypt(aeadKey, nonce, aeadCt, tag, plaintext, packet[..1], CommittingAeadAlgorithm.Aes256GcmSiv);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(sharedSecret);
        CryptographicOperations.ZeroMemory(aeadKey);
    }

    if (!ok)
    {
        CryptographicOperations.ZeroMemory(plaintext);
        throw new CryptographicException("Envelope authentication failed.");
    }

    return plaintext;
}
