![Glacier.Codec Banner](assets/banner.jpg)

# Glacier.Codec

[![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4?style=flat&logo=dotnet)](https://dotnet.microsoft.com/)
[![NuGet](https://img.shields.io/nuget/v/Glacier.Codec.svg)](https://www.nuget.org/packages/Glacier.Codec/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Native AOT](https://img.shields.io/badge/Native%20AOT-Compatible-success)](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/)
[![Website](https://img.shields.io/badge/Website-glaciersoftware.dev-66fcf1.svg)](https://glaciersoftware.dev/)

`Glacier.Codec` (`v1.6.0`) is a pure C# cryptography and compression library for .NET 10, paired with an optional GPU hashing companion package (`Glacier.Codec.Gpu`). It handles authenticated encryption, streaming and tree hashing, password key derivation, post-quantum key encapsulation and digital signatures, LZ4, and Zstandard directly over `Span<byte>` and unmanaged slab buffers.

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

- **Symmetric AEAD encryption:** Encrypt and verify payloads with `Aes256Gcm` / `Aes256GcmCipher` (NIST SP 800-38D), `Aes256GcmSiv` (RFC 8452 nonce-misuse resistant), `ChaCha20Poly1305` (RFC 8439), `XChaCha20Poly1305` (192-bit nonces), and BLAKE3 CMT-1 `CommittingAead`.
- **Multi-recipient PQC envelope (`GlacierEnvelope`):** Seal and stream-decrypt `.gpqc` v1 envelopes combining dual-PQC KEMs (`MlKem1024Hqc256` default), RFC 9106 `Argon2id` passphrase slots, and BLAKE3 CMT-1 key-committing chunked AEAD with `HeaderMac` binding, `SignatureCoversHeader`, `VerifiedPlaintextSpool`, `RewrapRecipients`, and `RotateDataKey`.
- **Cryptographic & non-cryptographic hashes:** Hash one-shot spans or incremental streams with `Blake3Hasher` (standard, keyed MAC, and KDF context modes), `Sha256` / `Sha256Hasher`, `XxHash3` (64-bit and 128-bit), and `XxHash32` (32-bit and 64-bit).
- **Key derivation & post-quantum crypto-agility:** Derive password keys with `Argon2id` (RFC 9106), negotiate post-quantum key exchange across `MlKem768` / `MlKem1024`, `FrodoKem976Aes` / `FrodoKem1344Aes`, `Hqc128` / `Hqc192` / `Hqc256`, `X25519`, `XWing`, and composable `HybridKem` presets (`KemAlgorithm` / `KemFactory`), and sign/verify with pure C# FIPS 204 `MlDsa65` / `MlDsa87`, FIPS 205 `SlhDsaShake128f` / `SlhDsaShake256f` / `SlhDsaShake256s`, and `HybridSignature` (`MlDsa87SlhDsaShake256s` default L5) via `SignatureAlgorithm` and `SignatureFactory`.
- **Block & stateful streaming compression:** Compress and decompress payloads with `Lz4Codec` / `Lz4FrameCodec` (`Lz4CompressionLevel`: `Fast`, `Default`, `High`), RFC 8878 `ZstdCodec` (`ZstdCompressionLevel`: `Fast`, `Default`, `High`), true stateful incremental streams (`Lz4FrameEncoderStream`, `Lz4FrameDecoderStream`, `ZstdEncoderStream`, `ZstdDecoderStream`), and stateless chunked `IStreamingCompressor` / `IStreamingDecompressor` adapters.
- **Zero-allocation memory management:** Lease 64-byte aligned buffers from `UnmanagedSlabPool` and zero-wipe key material on disposal with `SecureMemory`.
- **Zero-dependency Native AOT GPU hashing & nonce search:** Run 64-byte batch hashing and 60-byte header nonce search on NVIDIA CUDA (`nvcuda.dll` / `libcuda.so.1`, PTX ISA `.version 8.4`, `.target sm_75+`) or Windows Direct3D 12 (direct COM vtable bindings via `D3D12Native`, zero external reflection/trim packages) via `Glacier.Codec.Gpu` and `Glacier.Codec.Gpu.Cli`.

## GlacierEnvelope (`.gpqc` v1)

`GlacierEnvelope` (`Glacier.Codec.Cryptography.Envelope`) provides a streaming, multi-recipient, key-committing post-quantum envelope format:

- **Dual-PQC + Memory-Hard Slots:** Defaults to `KemAlgorithm.MlKem1024Hqc256` (ML-KEM-1024 + HQC-256) alongside RFC 9106 `Argon2id` passphrase slots (`>= 64 MiB`, `>= 3` passes enforced in production).
- **CMT-1 Chunked Streaming:** Encrypts 4 KiB–4 MiB chunks with BLAKE3 CMT-1 `CommittingAeadCipher` (`Aes256GcmSiv` default), domain-separated `HeaderMac`, `SignatureCoversHeader` (`0x0002`), bounded `VerifiedPlaintextSpool` staging (4 MiB unmanaged `SecureBuffer` cap + `Aes256GcmSiv` encrypted ephemeral spill for multi-GB `RequireSignatureBeforeRelease` streams), and oracle-free error handling.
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

`Glacier.Codec` targets `.NET 10` (`net10.0`), compiles cleanly under Native AOT (`<IsAotCompatible>true</IsAotCompatible>` on `Glacier.Codec`; `<PublishAot>true</PublishAot>` on `Glacier.Codec.Gpu` and `Glacier.Codec.Gpu.Cli` using zero-dependency direct COM vtable D3D12 bindings), and dispatches at runtime across:

- **x86-64:** AVX-512F/BW (16-way BLAKE3, 8-way `KeccakBatched`, 16-block `ChaCha20`, ML-KEM/ML-DSA NTT, xxHash3), AES-NI + VPCLMULQDQ stitched 8-way AES-GCM (with multi-core parallel dispatch at `>= 8 MB`), AVX2 (`Argon2id`, BLAKE3 8-way, ChaCha20 8-block, NTT), and unrolled 64-round scalar SHA-256 (`.NET 10` does not expose x86 SHA-NI intrinsics under `System.Runtime.Intrinsics.X86`, so x86-64 routes directly to unrolled scalar SHA-256).
- **ARM64:** AdvSimd, ARMv8 `Aes` (AES-GCM / FrodoKEM), and ARMv8 `Sha256` cryptographic extensions.
- **Constant-Time Scalar Fallback:** Algebraic bitsliced AES-256 with zero lookup tables, unrolled SHA-256, and scalar NTT/KDF paths.

## Benchmarks

Measured with `DirectBenchmarkRunner --direct --strict` and `Glacier.Codec.Gpu.Cli bench` in `Release` x64 (`.NET 10.0.15` / `.NET SDK 11.0.100`, `AMD Ryzen AI 9 HX 370`, `NVIDIA GeForce RTX 4060 Laptop GPU`, `AMD Radeon 890M`; SI units `GB/s = 10^9 B/s`, `MB/s = 10^6 B/s`):

| Primitive / Kernel | Payload / Mode | Measured Rate | Steady Alloc | Target |
| :--- | :--- | ---: | ---: | :--- |
| `xxHash3` (64-bit / 128-bit) | 1 MB | 48.45 GB/s / 48.02 GB/s | 0 B | CPU AVX-512 |
| `Lz4Codec` Compress (Default / Incompressible) / Decompress | 1 MB block | 81.68 GB/s / 35.88 GB/s / 25.98 GB/s | 0 B | CPU SIMD |
| `ZstdCodec` Compress (Default / Incompressible) / Decompress | 1 MB frame | 12.68 GB/s / 5.34 GB/s / 13.89 GB/s | 0 B | CPU SIMD / Huffman / FSE |
| `Aes256GcmCipher` Encrypt / Decrypt | 1 MB | 6.73 GB/s / 5.51 GB/s | 0 B | CPU AES-NI + VPCLMULQDQ |
| `ChaCha20Cipher` / `ChaCha20Poly1305` Encrypt | 1 MB | 6.60 GB/s / 367.52 MB/s | 0 B | CPU AVX-512 |
| `Aes256GcmSiv` / `CommittingAead` (CMT-1 AES-GCM) Enc | 1 MB | 1.96 GB/s / 6.60 GB/s | 0 B | CPU AES-NI + VPCLMULQDQ |
| `Blake3Hasher` One-Shot / Parallel Tree | 1 MB / 64 MB | 1.58 GB/s / 4.24 GB/s | 0 B | CPU AVX-512 |
| `Argon2id` RFC 9106 Prod (`t=3, m=64 MiB, p=4`) | 64 MB Matrix | 172.34 ms (36.60 ms Linux) | 0 B | CPU AVX2 Pool |
| `MlKem768` KeyGen / Encap / Decap | FIPS 203 | 14.68 us / 12.87 us / 19.69 us | 0 B | CPU AVX-512 NTT + Keccak8x |
| `MlDsa65` / `MlDsa87` Sign / Verify | FIPS 204 | 315.21 us / 45.34 us \| 349.11 us / 78.52 us | 0 B | CPU AVX-512 NTT + Keccak8x |
| `SlhDsaShake256s` / `MlDsa87SlhDsaShake256s` Sign / Verify | FIPS 205 / Hybrid L5 | 316.94 ms / 1.27 ms \| 330.06 ms / 1.42 ms | 0 B | CPU AVX-512 Keccak8x |
| `GlacierEnvelope` Span Enc / Dec (`ML-KEM-768`) | 1 MB | 1.72 GB/s / 1.53 GB/s | 6,008 B / 7,657 B* | CPU AES-NI + PQC |
| `GpuBlake3Engine` / `GpuSha256Engine` | Nonce search | 5,162.89 MH/s / 1,114.70 MH/s | Pooled Device | RTX 4060 CUDA (AOT) |
| `GpuD3D12Engine` BLAKE3 / SHA-256 | Nonce search | 1,964.25 MH/s / 378.11 MH/s | Pooled Device | Radeon 890M D3D12 (AOT) |

*\*`GlacierEnvelope` one-shot byte-array APIs allocate the returned envelope/plaintext `byte[]` and managed stream/option wrappers; all underlying cryptographic kernels execute with `0 B` steady-state heap allocation.*

See [docs/benchmarks.md](docs/benchmarks.md) for the complete 4-host matrix (`local`, `beast`, `minisforum64`, `fedora200`), compression ratios, exact commands, and hardware topology.

## Documentation

- [GlacierEnvelope Specification](docs/envelope-spec.md) — `.gpqc` v1 binary wire format, key schedule, CMT-1 chunked streaming, and rotation semantics
- [PQC Signatures & Trailer Specification](docs/pqc-signatures-spec.md) — FIPS 204 `ML-DSA`, FIPS 205 `SLH-DSA`, `HybridSignature`, and `"GSIG"` signature trailers
- [User Manual](docs/manual.md) — Complete API reference and code examples for all codecs, hashes, KDF, PQC KEMs & signatures, `GlacierEnvelope`, memory pools, and GPU CLI commands
- [PQC Examples](examples/Glacier.Codec.PqcExamples/Program.cs) — Runnable crypto-agile wire envelope, composable `HybridKem`, `FrodoKEM`, `HQC`, and `GlacierEnvelope` examples
- [Architecture](docs/architecture.md) — Hardware capability tiering, slab pool lifecycle, BLAKE3 tree reduction, bitsliced AES fallback, PQC kernels, and GPU shader pipeline
- [Benchmarks](docs/benchmarks.md) — Reproducible 4-host CPU and GPU telemetry, compression ratios, and hardware specs
- [Adversarial Review Backlog](docs/adversarial-review-backlog.md) — Hardening history across Waves A–G and open tracking items
- [Changelog](CHANGELOG.md) — Release history from `v1.0.1` through `v1.6.0`
- [GPU Companion Package](src/Glacier.Codec.Gpu/README.md) — `Glacier.Codec.Gpu` package scope, direct COM D3D12, and CUDA PTX notes

## License & Credits

Licensed under the [MIT License](LICENSE).

Developed by Ian Cowley, Antigravity (Google DeepMind) and Claude.
