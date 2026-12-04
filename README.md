![Glacier.Codec Banner](assets/banner.jpg)

# Glacier.Codec

[![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4?style=flat&logo=dotnet)](https://dotnet.microsoft.com/)
[![NuGet](https://img.shields.io/nuget/v/Glacier.Codec.svg)](https://www.nuget.org/packages/Glacier.Codec/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Native AOT](https://img.shields.io/badge/Native%20AOT-Compatible-success)](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/)
[![Website](https://img.shields.io/badge/Website-glaciersoftware.dev-66fcf1.svg)](https://glaciersoftware.dev/)

`Glacier.Codec` is a pure C# cryptography and compression library for .NET 10, paired with an optional GPU hashing companion package (`Glacier.Codec.Gpu`). It handles authenticated encryption, streaming and tree hashing, password key derivation, post-quantum key encapsulation, LZ4, and Zstandard directly over `Span<byte>` and unmanaged slab buffers.

It targets storage engines, wire protocols, and backend services that need predictable latency and Native AOT compilation without C++ bindings or steady-state GC allocations. You can run every primitive through CPU vector fallbacks down to scalar code, or offload 64-byte single-block BLAKE3 and SHA-256 nonce search onto NVIDIA CUDA and Windows Direct3D 12 GPUs.

## Install

```powershell
dotnet add package Glacier.Codec
```

For optional GPU single-block hashing and nonce search (`NVIDIA CUDA` and `Direct3D 12`):

```powershell
dotnet add package Glacier.Codec.Gpu
```

## Quick Start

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
    throw new CryptographicException("Tag verification failed.");
}

Span<byte> digest = stackalloc byte[32];
Blake3Hasher.Hash(plaintext, digest);

Span<byte> compressed = stackalloc byte[Lz4Codec.MaximumCompressedSize(plaintext.Length)];
int written = Lz4Codec.Compress(plaintext, compressed);
```

## What You Can Do

- **Symmetric AEAD encryption:** Encrypt and verify payloads with `Aes256Gcm` / `Aes256GcmCipher` (NIST SP 800-38D), `Aes256GcmSiv` (RFC 8452 nonce-misuse resistant), `ChaCha20Poly1305` (RFC 8439), `XChaCha20Poly1305` (192-bit nonces), and BLAKE3 CMT-4 `CommittingAead`.
- **Multi-recipient PQC envelope (`GlacierEnvelope`):** Seal and stream-decrypt `.gpqc` v1 envelopes combining dual-PQC KEMs (`MlKem1024Hqc256` default), RFC 9106 `Argon2id` passphrase slots, and BLAKE3 CMT-4 key-committing chunked AEAD with `HeaderMac` binding, `RewrapRecipients`, and `RotateDataKey`.
- **Cryptographic & non-cryptographic hashes:** Hash one-shot spans or incremental streams with `Blake3Hasher` (standard, keyed MAC, and KDF context modes), `Sha256` / `Sha256Hasher`, `XxHash3` (64-bit and 128-bit), and `XxHash32`.
- **Key derivation & post-quantum crypto-agility:** Derive password keys with `Argon2id` (RFC 9106), negotiate post-quantum key exchange across `MlKem768` / `MlKem1024`, `FrodoKem976Aes` / `FrodoKem1344Aes`, `Hqc128` / `Hqc192` / `Hqc256`, `X25519`, `XWing`, and composable `HybridKem` presets (`KemAlgorithm` / `KemFactory`), and sign/verify with pure C# FIPS 204 `MlDsa65` / `MlDsa87`, FIPS 205 `SlhDsaShake128f` / `SlhDsaShake256f` / `SlhDsaShake256s`, and `HybridSignature` (`MlDsa87SlhDsaShake256s` default L5) via `SignatureAlgorithm` and `SignatureFactory`.
- **Block & streaming compression:** Compress and decompress payloads with `Lz4Codec` / `Lz4FrameCodec` and RFC 8878 `ZstdCodec`, including reusable `IStreamingCompressor` and `IStreamingDecompressor` instances.
- **Zero-allocation memory management:** Lease 64-byte aligned buffers from `UnmanagedSlabPool` and zero-wipe key material on disposal with `SecureMemory`.
- **GPU single-block hashing & nonce search:** Run 64-byte batch hashing and 60-byte header nonce search on CUDA (`nvcuda.dll` / `libcuda.so.1`) or Windows Direct3D 12 via `Glacier.Codec.Gpu` and `Glacier.Codec.Gpu.Cli`.

## GlacierEnvelope (`.gpqc` v1)

`GlacierEnvelope` (`Glacier.Codec.Cryptography.Envelope`) provides a streaming, multi-recipient, key-committing post-quantum envelope format:

- **Dual-PQC + Memory-Hard Slots:** Defaults to `KemAlgorithm.MlKem1024Hqc256` (ML-KEM-1024 + HQC-256) alongside RFC 9106 `Argon2id` passphrase slots (`>= 64 MiB`, `>= 3` passes enforced in production).
- **CMT-4 Chunked Streaming:** Encrypts 4 KiB–4 MiB chunks with BLAKE3 CMT-4 `CommittingAeadCipher` (`Aes256GcmSiv` default), domain-separated `HeaderMac`, tag-before-release staging in `SecureMemory`, and oracle-free error handling.
- **Embedded PQC Signature Trailers (`"GSIG"`):** Optional sender authentication (`EnvelopeSigningCredentials`, `EnvelopeVerifierSet`, `GlacierEnvelope.VerifySignature`) bound across `HeaderMac`, all chunk indices/flags/nonces/ciphertexts/tags, and verified fail-closed without requiring a DEK.
- **Rotation Primitives:** `RewrapRecipients` updates recipient access under the existing DEK (unsigned envelopes); `RotateDataKey` generates a fresh DEK and `EnvelopeId`, re-encrypts the stream, and supports re-signing.

```csharp
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.PostQuantum;

using KemKeyPair kp = GlacierEnvelope.CreateKeyPair(); // KemAlgorithm.MlKem1024Hqc256
using SignatureKeyPair sigKp = GlacierEnvelope.CreateSigningKeyPair(); // MlDsa87SlhDsaShake256s
using var signingCreds = new EnvelopeSigningCredentials(in sigKp);
using var verifiers = new EnvelopeVerifierSet().AddSigner(in sigKp);
using var recipients = new EnvelopeRecipientSet()
    .AddKem(in kp)
    .AddPassphrase("correct horse battery staple".AsSpan());

byte[] sealedBytes = GlacierEnvelope.Encrypt(
    "classified payload"u8,
    recipients,
    "doc-v1"u8,
    new EnvelopeEncryptionOptions { SigningCredentials = signingCreds });

bool sigValid = GlacierEnvelope.VerifySignature(sealedBytes, verifiers);

using var creds = new EnvelopeCredentialSet().AddKem(in kp);
byte[] plaintext = GlacierEnvelope.Decrypt(
    sealedBytes,
    creds,
    "doc-v1"u8,
    new EnvelopeDecryptionOptions { ExpectedSigners = verifiers });
```

See the full wire format and security model in [docs/envelope-spec.md](docs/envelope-spec.md) and [docs/pqc-signatures-spec.md](docs/pqc-signatures-spec.md).

## Platform & Compatibility

`Glacier.Codec` targets `.NET 10` (`net10.0`), compiles cleanly under Native AOT (`<PublishAot>true</PublishAot>` on `Glacier.Codec.Gpu`), and dispatches at runtime across x86-64 (AVX-512, VAES, VPCLMULQDQ, SHA-NI, AVX2, AES-NI), ARM64 (AdvSimd, ARMv8 AES, SHA-256), and constant-time scalar paths (bitsliced AES-256 fallback with zero lookup tables).

## Benchmarks

Measured on this workstation (`.NET 10.0.15` Release x64, `AMD Ryzen AI 9 HX 370`, `NVIDIA GeForce RTX 4060 Laptop GPU`, `AMD Radeon 890M`):

| Primitive / Kernel | Payload / Mode | Measured Rate | Steady Alloc | Target |
| :--- | :--- | ---: | ---: | :--- |
| `xxHash3` (64-bit / 128-bit) | 1 MB | 14.16 GB/s / 5.87 GB/s | 0 B | CPU SIMD |
| `Lz4Codec` Compress / Decompress | 1 MB block | 15.17 GB/s / 15.04 GB/s | 0 B | CPU SIMD |
| `Blake3Hasher` Parallel Tree | 64 MB | 3.97 GB/s | 0 B | CPU AVX-512 |
| `Aes256GcmSiv` Encrypt | 1 MB | 1.63 GB/s | 0 B | CPU AES-NI |
| `ZstdCodec` Compress / Decompress | 1 MB frame | 1.74 GB/s / 1.44 GB/s | 0 B | CPU SIMD/FSE |
| `MlKem768` KeyGen / Encap / Decap | FIPS 203 | 44.3 us / 47.4 us / 61.8 us | 0 B | CPU AVX-512 NTT |
| `HybridKem.MlKem1024X25519` Encap / Decap | Hybrid L5 | 402.7 us / 227.6 us | 0 B | CPU AVX-512 + X25519 |
| `FrodoKem1344Aes` Encap / Decap | Unstructured L5 | 1.50 ms / 1.48 ms | 0 B | CPU AES-NI + AVX-512 |
| `Hqc256` Encap / Decap | Code-based L5 | 1.27 ms / 3.03 ms | 0 B | CPU PCLMULQDQ + RM/RS |
| `GpuBlake3Engine` / `GpuSha256Engine` | Nonce search | 3,095.40 MH/s / 985.27 MH/s | Device | RTX 4060 CUDA |
| `GpuD3D12Engine` BLAKE3 / SHA-256 | Nonce search | 1,845.02 MH/s / 304.56 MH/s | Device | Radeon 890M D3D12 |

See [docs/benchmarks.md](docs/benchmarks.md) for the complete CPU table, exact commands, and hardware topology.

## Documentation

- [GlacierEnvelope Specification](docs/envelope-spec.md) — `.gpqc` v1 binary wire format, key schedule, CMT-4 chunked streaming, and rotation semantics
- [User Manual](docs/manual.md) — Complete API reference and code examples for all codecs, hashes, KDF, PQC KEMs, crypto-agility, memory pools, and GPU CLI commands
- [PQC Examples](examples/Glacier.Codec.PqcExamples/Program.cs) — Runnable crypto-agile wire envelope, composable `HybridKem`, `FrodoKEM`, and `HQC` examples
- [Architecture](docs/architecture.md) — Hardware capability tiering, slab pool lifecycle, BLAKE3 tree reduction, bitsliced AES fallback, PQC kernels, and GPU shader pipeline
- [Benchmarks](docs/benchmarks.md) — Reproducible CPU and GPU telemetry and workstation specs
- [GPU Companion Package](src/Glacier.Codec.Gpu/README.md) — `Glacier.Codec.Gpu` package scope and backend notes

## License & Credits

Licensed under the [MIT License](LICENSE).

Developed by Ian Cowley, Antigravity (Google DeepMind) and Claude.
