![Glacier.Codec Banner](assets/banner.jpg)

# Glacier.Codec

[![.NET 10+](https://img.shields.io/badge/.NET-10%2B-512bd4.svg)](https://dotnet.microsoft.com/)
[![NuGet](https://img.shields.io/nuget/v/Glacier.Codec.svg)](https://www.nuget.org/packages/Glacier.Codec/)
[![License: MIT](https://img.shields.io/badge/License-MIT-0891b2.svg)](LICENSE)
[![Native AOT](https://img.shields.io/badge/Native%20AOT-Compatible-10b981.svg)](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/)
[![Glacier Ecosystem](https://img.shields.io/badge/Glacier-Ecosystem-06b6d4.svg)](https://github.com/ian-cowley/Glacier.Ecosystem)
[![Website](https://img.shields.io/badge/Website-glaciersoftware.dev-06b6d4.svg)](https://glaciersoftware.dev/)

`Glacier.Codec` (`v1.8.0`) is a pure C# cryptography and compression library for `.NET 10+`, paired with an optional GPU hashing companion package (`Glacier.Codec.Gpu`). It runs authenticated encryption, streaming and tree hashing, password key derivation, post-quantum key encapsulation and digital signatures, adaptive entropy coding, LZ4, and Zstandard directly over `Span<byte>` and 64-byte aligned unmanaged slabs.

Built for storage engines, wire protocols, and services that need predictable latency and Native AOT compilation without C++ bindings or steady-state GC allocations, every primitive dispatches across AVX-512, AVX2, AES-NI/VPCLMULQDQ, ARMv8 Crypto (`Aes` + `PMULL`), or constant-time scalar fallbacks, with optional CUDA, Direct3D 12, and Apple Silicon Metal 4 GPU offload for batch hashing and nonce search.

![Glacier.Codec Overview](assets/overview.jpg)

## Quick Start

Install the core package (and optionally `Glacier.Codec.Gpu` for CUDA, Direct3D 12, and Apple Metal 4 batch hashing):

```powershell
dotnet add package Glacier.Codec
dotnet add package Glacier.Codec.Gpu
```

Encrypt, authenticate, hash, and compress in-memory spans with zero steady-state heap allocations:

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

## Highlights

- **Symmetric & Key-Committing AEAD:** `Aes256Gcm` / `Aes256GcmCipher` (8-way stitched AES-NI + `VPCLMULQDQ` on x86-64 and stitched ARMv8 `Aes` + 2-`PMULL` Montgomery GHASH with dynamic work-stealing on Apple Silicon: **`61.89 GB/s`** encrypt / **`43.98 GB/s`** decrypt SI at `16 MiB` [`59,022.5 / 41,944.3 MiB/s`], **`42.26 / 32.80 GB/s`** at `1 MB`, and **`9.87 / 8.73 GB/s`** single-core at `64 KB` on Apple M6; `6.73 / 5.51 GB/s` at `1 MB` on Ryzen AI 9 HX 370), `Aes256GcmSiv` (RFC 8452 nonce-misuse resistant), `ChaCha20Poly1305` (RFC 8439), `XChaCha20Poly1305`, and BLAKE3 CMT-1 `CommittingAead`.
- **Multi-Recipient PQC `GlacierEnvelope` (`.gpqc` v1):** Combines dual-PQC KEMs (`MlKem1024Hqc256` default), RFC 9106 `Argon2id` passphrase slots, BLAKE3 CMT-1 chunked streaming, `HeaderMac`, bounded `VerifiedPlaintextSpool` staging, `"GSIG"` sender signatures, `RewrapRecipients`, and `RotateDataKey`.
- **Post-Quantum KEMs & Signatures:** Pure C# FIPS 203 `ML-KEM`, `FrodoKEM`, Round-4 `HQC`, `X25519`, `XWing`, composable `HybridKem`, FIPS 204 `ML-DSA`, FIPS 205 `SLH-DSA`, and `HybridSignature` verified with `dudect` constant-time tests.
- **SIMD Hashing & Compression (`0 B` Steady Alloc):** `Blake3Hasher` (`1.58 GB/s` 1 MB, `4.24 GB/s` 64 MB tree), `XxHash3` (`48.45 GB/s`), `Sha256`, `Lz4Codec` / `Lz4FrameEncoderStream` (`81.68 GB/s` compress), `ZstdCodec` / `ZstdEncoderStream` (`12.68 GB/s` compress), and 56-bit `RangeEncoder` / `AdaptiveRangeCodec` (`v1.7.0`).
- **Unmanaged Memory & Native AOT GPU:** 64-byte aligned `UnmanagedSlabPool` (`SlabLease`), `SecureMemory` zero-wipe leases, and zero-dependency `Glacier.Codec.Gpu` (`5,162.89 MH/s` CUDA BLAKE3 on RTX 4060; `1,964.25 MH/s` D3D12 on Radeon 890M; `354.78 MH/s` BLAKE3 and `257.71 MH/s` SHA-256 on Apple M6 Metal 4).

## Go Deeper

- [Getting Started Tutorial](docs/tutorials/01_getting_started.md) — First span roundtrip and signed `.gpqc` envelope walkthrough
- [User Manual](docs/manual.md) — API reference for AEAD, PQC KEMs/signatures, `GlacierEnvelope`, compression streams, and GPU CLI
- [Architecture](docs/architecture.md) — Capability tiering, `UnmanagedSlabPool` lifecycle, side-channel invariants, and shader offload
- [GlacierEnvelope Specification](docs/envelope-spec.md) & [PQC Signatures Spec](docs/pqc-signatures-spec.md) — Wire format and trailer details
- [Benchmarks](docs/benchmarks.md) — Full 5-host CPU/GPU telemetry and commands · [PQC Examples](examples/Glacier.Codec.PqcExamples/Program.cs) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## Part of the Glacier Ecosystem

`Glacier.Codec` supplies cryptographic primitives, compression codecs, and vault encryption across the [Glacier.Ecosystem](https://github.com/ian-cowley/Glacier.Ecosystem):

- [Glacier.Remote](https://github.com/ian-cowley/Glacier.Remote) — Uses `HybridKem.MlKem1024Hqc256`, `Argon2id`, BLAKE3, and LZ4 for LAN desktop transport
- [Glacier.Shield](https://github.com/ian-cowley/Glacier.Shield) — Audits systems for post-quantum readiness using matching FIPS 203/204/205 baselines
- [Glacier.Storage](https://github.com/ian-cowley/Glacier.Storage) — Managed embedded database kernel using pure C# hashing and compression
- [Glacier.Cluster](https://github.com/ian-cowley/Glacier.Cluster) — Encrypts multi-node DAG and Arrow IPC transport with `ML-KEM-1024 + HQC-256` and `AES-256-GCM`

## Credits & Support

Developed by **Ian Cowley**, Antigravity (Google DeepMind), and Claude — **[Glacier Software](https://glaciersoftware.dev/)** · MIT License ([LICENSE](LICENSE))

- **Website & Docs:** [glaciersoftware.dev](https://glaciersoftware.dev/)
- **Ecosystem Hub:** [Glacier.Ecosystem](https://github.com/ian-cowley/Glacier.Ecosystem)
- **All Repositories:** [github.com/ian-cowley](https://github.com/ian-cowley)
- **GitHub Sponsors:** [github.com/sponsors/ian-cowley](https://github.com/sponsors/ian-cowley)
- **Buy Me a Coffee:** [buymeacoffee.com/glaciersoftware](https://buymeacoffee.com/glaciersoftware)
