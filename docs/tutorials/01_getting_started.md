# Getting Started with Glacier.Codec

This tutorial walks you through installing `Glacier.Codec`, running a zero-allocation encrypt-hash-compress roundtrip over `Span<byte>`, and sealing a signed post-quantum `GlacierEnvelope` (`.gpqc` v1).

## Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/) (`net10.0` target framework)
- Optional: NVIDIA CUDA driver or Windows Direct3D 12 GPU if you also install `Glacier.Codec.Gpu`

## 1. Install the Package

Create a console project or add the package to an existing `.NET 10` project:

```powershell
dotnet new console -n CodecQuickstart -f net10.0
cd CodecQuickstart
dotnet add package Glacier.Codec
```

## 2. Encrypt, Hash, and Compress Over `Span<byte>`

The hot-path primitives operate directly over stack or pooled spans without heap allocations. Replace `Program.cs` with the snippet below:

```csharp
using System.Security.Cryptography;
using Glacier.Codec.Compression.Lz4;
using Glacier.Codec.Cryptography.AesGcm;
using Glacier.Codec.Hashing.Blake3;

ReadOnlySpan<byte> key = stackalloc byte[32];
ReadOnlySpan<byte> nonce = stackalloc byte[12];
ReadOnlySpan<byte> plaintext = "Glacier wire-speed payload"u8;

Span<byte> ciphertext = stackalloc byte[plaintext.Length];
Span<byte> tag = stackalloc byte[16];
Span<byte> decrypted = stackalloc byte[plaintext.Length];

Aes256Gcm.Encrypt(key, nonce, plaintext, ciphertext, tag);
if (!Aes256Gcm.Decrypt(key, nonce, ciphertext, tag, decrypted))
{
    throw new CryptographicException("Authentication tag check failed.");
}

Span<byte> blake3Digest = stackalloc byte[32];
Blake3Hasher.Hash(decrypted, blake3Digest);

Span<byte> compressed = stackalloc byte[Lz4Codec.MaximumCompressedSize(decrypted.Length)];
int compressedBytes = Lz4Codec.Compress(decrypted, compressed);

Console.WriteLine($"Decrypted={decrypted.Length} B, LZ4={compressedBytes} B, BLAKE3={Convert.ToHexString(blake3Digest[..8])}");
```

Run it with `dotnet run -c Release`. On x86-64 hosts with AVX-512/AES-NI or ARM64 hosts with cryptographic extensions, `CpuCapabilities` dispatches automatically to vector kernels.

## 3. Seal and Verify a Post-Quantum `GlacierEnvelope`

When you need multi-recipient encryption with post-quantum forward secrecy and sender signatures, use `GlacierEnvelope`:

```csharp
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.PostQuantum;

using KemKeyPair recipientKem = GlacierEnvelope.CreateKeyPair(); // MlKem1024Hqc256
using SignatureKeyPair senderSig = GlacierEnvelope.CreateSigningKeyPair(); // MlDsa87SlhDsaShake256s
using var signingCreds = new EnvelopeSigningCredentials(in senderSig);
using var verifiers = new EnvelopeVerifierSet().AddSigner(in senderSig);

using var recipients = new EnvelopeRecipientSet()
    .AddKem(in recipientKem)
    .AddPassphrase("replace-with-local-passphrase"u8);

byte[] sealedEnvelope = GlacierEnvelope.Encrypt(
    "confidential ledger snapshot"u8,
    recipients,
    "tenant:alpha|v1"u8,
    new EnvelopeEncryptionOptions { SigningCredentials = signingCreds });

bool sigOk = GlacierEnvelope.VerifySignature(sealedEnvelope, verifiers);
using var creds = new EnvelopeCredentialSet().AddKem(in recipientKem);
byte[] opened = GlacierEnvelope.Decrypt(
    sealedEnvelope,
    creds,
    "tenant:alpha|v1"u8,
    EnvelopeDecryptionOptions.CreateStrictSigned(verifiers));

Console.WriteLine($"Signature valid={sigOk}, Opened={System.Text.Encoding.UTF8.GetString(opened)}");
```

You can also run the full crypto-agility sample project in the repository:

```powershell
dotnet run --project examples/Glacier.Codec.PqcExamples/Glacier.Codec.PqcExamples.csproj -c Release
```

## Next Steps

- [User Manual](../manual.md) — API reference for AEAD ciphers, `Argon2id`, `ML-KEM`, `ML-DSA`, `SLH-DSA`, `ZstdCodec`, and `UnmanagedSlabPool`
- [Architecture](../architecture.md) — Hardware capability tiers, slab pool lifetimes, and GPU offload design
- [GlacierEnvelope Specification](../envelope-spec.md) — Binary `.gpqc` v1 wire format and rotation semantics
- [Benchmarks](../benchmarks.md) — Reproducible CPU and GPU throughput numbers across four test hosts
