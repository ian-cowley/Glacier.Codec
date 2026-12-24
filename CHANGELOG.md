# Changelog

All notable changes to `Glacier.Codec` and `Glacier.Codec.Gpu` are documented here.

## v1.8.0 (2026-12-21)

- **Package Versions:** `Glacier.Codec` `1.8.0`, `Glacier.Codec.Gpu` `1.4.0`, `Glacier.Codec.Gpu.Cli` `1.3.0`.
- **Zero-Dependency Apple Silicon Metal 4 Backend (`Glacier.Codec.Gpu`):** Added `MetalNative.cs` and `GpuMetalEngine.cs` for BLAKE3 and SHA-256 GPU hashing, wired into `GpuCryptographer.cs` and `GpuDevice.cs`, with `MetalCodecGpuTests.cs` (Native AOT and trim compliant).
- **Testing & Fuzzing Since `v1.7.0`:** Added SharpFuzz harnesses (`fuzz/Glacier.Codec.Fuzz/`, LZ4/Zstd seeds, `.github/workflows/fuzz.yml`), Stryker.NET Tier-0 mutation testing (`stryker-config.json`, `.github/workflows/mutation-testing.yml`, `MutationHardeningTests.cs`), and CsCheck SIMD/NTT/AEAD/codec property suites.
- **Verified Apple M6 Benchmarks** (`MTLGPUFamilyApple11`, `macOS 27.3.0`, `.NET 10.0.16`, Release, `DOTNET_GCHeapHardLimit=0x200000000`):
  - `blake3_batch_metal` (`262144 x 64B`, `16 MiB`): `348.23 MH/s` (`22.29 GB/s`, median `0.7528 ms`).
  - `sha256_batch_metal` (`262144 x 64B`, `16 MiB`): `258.63 MH/s` (`16.55 GB/s`, median `1.0136 ms`).
  - `aes_256_gcm_encrypt` / `aes_256_gcm_decrypt` (`16 MiB`, `Aes.Arm64=True`): `152.07 MB/s` (median `105.2120 ms`) / `152.19 MB/s` (median `105.1347 ms`). ARM64 AES block acceleration is active; GHASH currently falls back to scalar outside x86-64 `PCLMULQDQ` (ARM64 `PMULL` GHASH is not yet implemented).

## v1.7.0 (2026-12-09)

Added carry-safe 56-bit arithmetic range coding and adaptive entropy models for neural and archival compression (`Glacier.Codec.Compression.Entropy`).

- **`RangeEncoder` / `RangeDecoder`**: Carry-safe 56-bit arithmetic range coder supporting both fixed-bit (`totalBits <= 31`) and arbitrary `uint` total-frequency CDFs with zero-allocation span APIs.
- **`QuantizedCdf`**: Monotonic probability-to-CDF quantizer with strict non-zero floor clamping for neural and statistical probability distributions.
- **`AdaptiveByteModel` & `AdaptiveRangeCodec`**: Order-0 and Order-1 adaptive byte frequency models with 16x16 block-sum rescaling and automatic raw-fallback headroom.
- **Verification**: Full `Glacier.Codec.Tests` suite passing in Release with zero warnings and full Native AOT compatibility.

## v1.6.0 (2026-12-05)

Deep adversarial review, Wave A–G hardening, SIMD throughput optimizations, zero-dependency Native AOT Direct3D 12, and 4-host verification.

### Security & Adversarial Hardening (Waves A–G)
- **`GlacierEnvelope` (`.gpqc` v1):**
  - Added `EnvelopeFlags.SignatureCoversHeader` (`0x0002`) with domain-separated `"Glacier.Envelope.v2.HeaderDigest"` and `"Glacier.Envelope.v2.ChunkTranscript"` so DEK-less `VerifySignature` authenticates raw headers alongside chunk frames and `"GSIG"` trailers, while keeping legacy `v1.5.0` fixture compatibility.
  - Closed the seekable stream double-fetch gap in sync/async `Decrypt` and `RotateDataKey` / `RekeyStream` by hashing and re-verifying chunks during the decryption pass.
  - Replaced unbounded `MemoryStream` buffering for `RequireSignatureBeforeRelease` with `VerifiedPlaintextSpool` (4 MiB unmanaged `SecureBuffer` cap plus per-chunk `Aes256GcmSiv` encrypted ephemeral spill), and honored `RequireSignatureBeforeRelease` inside `RotateDataKeyAsyncCore`.
  - Added `MaxArgon2idSlots = 4`, `MaxTotalArgon2idWorkKbIterations`, `AllowResignUnauthenticatedSource` guard, empty-passphrase rejection, and `EnvelopeDecryptionOptions.CreateStrictSigned`.
- **Memory & Lifetime:**
  - Replaced `_disposed` flags in `SecureMemory`, AEAD ciphers, `KemKeyPair`, `SignatureKeyPair`, and envelope codecs with lock-free packed reference-count state and `AcquireLease()` (`SecureMemoryLease`), plus `AcquirePin`/`ReleasePin` on `SecureMemory` and `SecureBuffer`.
  - Added pool-side atomic `_activeLeaseToken` tracking in `UnmanagedSlabPool` and `CachelineAlignedBuffer` to prevent double-returns and stale-span access across copied `SlabLease` values, and protected `UnmanagedSlabPool.Shared` against disposal.
- **AEAD, Hashing & KDF:**
  - Clarified `CommittingAeadCipher` and specifications as BLAKE3 CMT-1 key-and-nonce committing (`commitment[32] || innerTag[16]`).
  - Added `AeadValidation.ThrowIfPartialOverlap` across all AEAD ciphers and `ChaCha20Cipher.Crypt`, enforced 32-bit ChaCha20 block counter wrap checks, fixed `TryEncrypt` overlap/length handling, and scrubbed stack temporaries in `AesGcmKernel`, `PolyvalKernel`, and `Aes256GcmSivKernel`.
  - Hardened `Argon2id` (`salt.Length >= 8`, `parallelism <= 0x00FF_FFFF`, `Blake2bCore.Clear()` in `finally`), fixed `Sha256Kernel.Arm64` schedule/byte-order handling and unrolled register-resident `Sha256Kernel.Scalar`, fixed `Blake3Hasher.SetKey`, restricted `XxHash3Stream.SetKey` to `{0, 8, 192}` bytes, and hardened parallel worker pools against worker exceptions and shutdown races.
- **Post-Quantum Cryptography:**
  - Replaced secret-dependent branches/divisions in `MlDsaEngine` (`ModQ`, `CenterModQ`, `Power2Round`, `Decompose`, `MakeHint`, `TryMapBoundedS`, `SignFromMu`) with branchless arithmetic and slab-backed scratch buffers.
  - Masked padding bits and compared raw `ct.u` bytes in Round-4 `HqcEngine` (`Hqc128`/`Hqc192`/`Hqc256`), added `SecureMemory` cleanup and `FieldElement25519.Wipe` across `MlKemEngine`, `XWing`, and `X25519`, made `X25519Kem` and `*Derand` helpers internal, and length-delimited `HybridKem` / `HybridSignature` domain contexts (eliminating 3,792 B heap allocations in `HybridSignature.DeriveComponentContext`).

### SIMD, Compression & Native AOT GPU
- **CPU SIMD:** Added single-threaded stitched 8-way AES-NI + `Vector512` VPCLMULQDQ (`AesGcmKernel.Pclmul512`), 16-block AVX-512 / 8-block AVX2 `ChaCha20Kernel`, 16-way AVX-512 / 8-way AVX2 single-threaded `Blake3Hasher`, register-resident `XxHash3Kernel`, `Avx2.Permute2x128` column pass in `Argon2idKernelAvx2`, 4x/8x `KeccakBatched` across ML-KEM/ML-DSA/SLH-DSA, AVX-512/AVX2 `MlDsaNtt`, and vectorized HQC Karatsuba / FrodoKEM `SampleN`.
- **Compression:** Added `Lz4CompressionLevel` and `ZstdCompressionLevel` (`Fast`, `Default`, `High`), Huffman/RLE literals and repeat-offset tracking in `ZstdCodec.Encoder`, true stateful incremental streams (`Lz4FrameEncoderStream`, `Lz4FrameDecoderStream`, `ZstdEncoderStream`, `ZstdDecoderStream`), and concatenated/skippable frame handling with strict header and bounds validation.
- **Native AOT GPU (`Glacier.Codec.Gpu`):** Replaced `Vortice.*` / `SharpGen.Runtime` with zero-dependency direct COM vtable bindings (`D3D12Native`), recompiled CUDA PTX to ISA `.version 8.4` (`sm_75`), added CUDA buffer/stream pooling, chunked dispatch (`MaxChunkEvaluations = 4,194,304`), WDDM device-reset retries, and driver-loading hardening (`CuDriver`).

### Verification
- Verified across 4 physical hosts (`local`, `fedora200`, `beast`, `minisforum64`) with zero build/AOT warnings, OpenSSL 3.5.7 / 4.0.3 interop, NIST ACVP `ML-DSA`/`SLH-DSA`, `FrodoKEM`/`HQC`/`X-Wing`/`X25519`, `zstd` 1.5.7 / `lz4`, `argon2-cffi`, and `DirectBenchmarkRunner --direct --strict` (`142/142 PASS`).

## v1.5.0 (2026-12-04)

Added pure C# post-quantum digital signatures and signed `GlacierEnvelope` trailers.

- Implemented NIST FIPS 204 `ML-DSA` (`MlDsa65`, `MlDsa87`, `MlDsaEngine`) with pure context framing (`ctx.Length <= 255`), hedged default signing, `SignDeterministic`, and strict canonical `sigDecode` / `HintBitUnpack` validation.
- Implemented NIST FIPS 205 `SLH-DSA` (`SlhDsaShakeEngine`: `SlhDsaShake128f`, `SlhDsaShake256f`, `SlhDsaShake256s`).
- Added crypto-agile signature types (`SignatureAlgorithm`, `ISignatureAlgorithm`, `SignatureKeyPair`, `SignatureFactory`) and composable `HybridSignature` (`MlDsa87SlhDsaShake256s` default L5 dual-assumption hybrid).
- Implemented `"GSIG"` signature trailers in `EnvelopeTrailerCodec` (`EnvelopeSigningCredentials`, `EnvelopeVerifierSet`, `GlacierEnvelope.VerifySignature`, `HasSignatureTrailer`), `RewrapRecipients` guard on signed envelopes, and `RotateDataKey` re-signing support, documented in [docs/pqc-signatures-spec.md](docs/pqc-signatures-spec.md).

## v1.4.0 (2026-12-04)

Added the `GlacierEnvelope` (`.gpqc` v1) streaming post-quantum container format.

- Implemented `GlacierEnvelope`, `EnvelopeHeaderCodec`, `EnvelopeKeySchedule`, `EnvelopeRecipientSet`, `EnvelopeTypes`, and `SecureBuffer` supporting multi-recipient dual-PQC KEM wrapping (`MlKem1024Hqc256` default), RFC 9106 `Argon2id` passphrase slots, chunked BLAKE3 CMT-1 `CommittingAeadCipher` encryption, `HeaderMac`, `InspectHeader`, `RewrapRecipients`, and `RotateDataKey`.
- Added wire specification in [docs/envelope-spec.md](docs/envelope-spec.md).

## v1.3.0 (2026-12-01)

Expanded post-quantum KEM coverage and added crypto-agility abstractions.

- Added `KemAlgorithm`, `KemKeyPair`, `KemFactory`, `X25519Kem`, and composable `HybridKem` (`MlKem1024X25519`, `MlKem1024FrodoKem1344`, `MlKem1024Hqc256`).
- Added unstructured-lattice `FrodoKemEngine` (`FrodoKem976Aes`, `FrodoKem1344Aes`) and code-based `HqcEngine` (`Hqc128`, `Hqc192`, `Hqc256`).
- Added `examples/Glacier.Codec.PqcExamples` and updated manual and benchmark coverage.

## v1.2.3 (2026-11-27)

- Applied adversarial audit fixes across `CuDriver`, `ZstdCodec` / `HuffmanDecoder` boundary validation, and `SecureMemory` zeroization.

## v1.2.2 (2026-11-26)

- Removed `WaitHandle.WaitOne` hot-path allocations in parallel execution engines and prewarmed `UnmanagedSlabPool` slab shells.

## v1.2.1 (2026-11-26)

- Eliminated lazy lock allocation in parallel engines and isolated paired `dudect` constant-time tests.

## v1.2.0 (2026-11-26)

- Added bitsliced constant-time scalar AES-256 (`AesGcmKernel.Scalar`), AVX-512 / AVX2 ML-KEM NTT acceleration (`NttTransform`), and `ModernAeadBenchmarks` / `XWingBenchmarks`.

## v1.1.0 (2026-11-26)

- Added `XWing` hybrid KEM, `X25519`, `Aes256GcmSiv` (RFC 8452), `XChaCha20Poly1305`, `CommittingAead`, and `ConstantTimeTests` (`dudect`) / scalar fallback hardening.

## v1.0.1 (2026-11-01)

- Hardened FIPS 203 ML-KEM validation, two-pass parallel AES-GCM, RFC 8878 Zstd encoder, deferred slab pool cleanup, and NuGet Trusted Publishing OIDC workflows.
