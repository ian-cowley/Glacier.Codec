# Glacier.Codec Architecture

`Glacier.Codec` is structured around four runtime invariants: static hardware-capability dispatch, zero steady-state heap allocation on core primitive hot paths, 64-byte cacheline-aligned unmanaged scratch slabs, and constant-time handling of secret material.

## 1. Subsystem Topology

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {
  'background': '#0f1014',
  'primaryColor': '#181a20',
  'primaryTextColor': '#e5e7eb',
  'primaryBorderColor': '#06b6d4',
  'lineColor': '#8b93a3',
  'secondaryColor': '#131419',
  'tertiaryColor': '#1e2028',
  'fontFamily': 'Inter, Segoe UI, sans-serif'
}}}%%
flowchart TD
    Caller["Caller Span&lt;byte&gt; / Stream API"] --> Arbiter["HardwareArbiter & CpuCapabilities"]
    Arbiter --> Aead["AEAD & KDF Engine\n(Aes256Gcm, Aes256GcmSiv, ChaCha20, CommittingAead, Argon2id)"]
    Arbiter --> Pqc["PQC & Envelope Engine\n(MlKem, MlDsa, SlhDsa, FrodoKEM, HQC, X25519, XWing, GlacierEnvelope)"]
    Arbiter --> Hash["Hashing Engine\n(Blake3, Sha256, XxHash3, XxHash32)"]
    Arbiter --> Comp["Compression Engine\n(Lz4Codec, Lz4FrameCodec/Stream, ZstdCodec/Stream)"]
    Aead --> Slab["UnmanagedSlabPool & SecureMemory\n(64B aligned, zero-wipe on dispose)"]
    Pqc --> Slab
    Hash --> Slab
    Comp --> Slab
    Arbiter -. "Optional 64B batch / nonce search" .-> Gpu["Glacier.Codec.Gpu\n(CUDA Driver PTX & Direct COM D3D12 HLSL)"]
```

## 2. Hardware Capability Tiering

At process startup, `CpuCapabilities` inspects hardware intrinsics once and classifies the host into three tiers (`HardwareTier`):

| Tier | x86-64 / ARM64 Capabilities | Primary Dispatch |
| :--- | :--- | :--- |
| `Tier0_UltrawideVector` | **x86-64:** `AVX-512F/BW` + (`VAES` or `AES-NI`)<br/>**ARM64:** `AdvSimd` + `Aes` + `Sha256` | 16-way BLAKE3 & 8-way `KeccakBatched`, 8-way AES-NI + `VPCLMULQDQ` stitched AES-GCM (parallel `>= 8 MB`), 16-block `Vector512` ChaCha20, AVX-512 ML-KEM/ML-DSA NTT & xxHash3, ARMv8 AES/SHA-256 |
| `Tier1_MainstreamVector` | **x86-64:** `AVX2` + `AES-NI`<br/>**ARM64:** `AdvSimd` | 8-way BLAKE3 & 4-way `KeccakBatched`, 8-block `Vector256` ChaCha20, AVX2 `Argon2id`, AVX2 NTT & xxHash3, AES-NI + Karatsuba `PCLMULQDQ`, ARM64 AdvSimd |
| `Tier2_ScalarFallback` | No vector crypto extensions (or intrinsics masked) | Bitsliced constant-time AES-256 scalar kernel, 16-register unrolled SHA-256, scalar NTT & KDF |

*Note on x86-64 SHA-256:* Although `CpuCapabilities.HasShaNi` probes CPUID bit 29, `.NET 10` does not expose x86 SHA-NI instructions under `System.Runtime.Intrinsics.X86`. `Sha256Kernel` therefore routes x86-64 workloads directly to the register-resident 16-word unrolled `Sha256KernelScalar` kernel, and dispatches ARM64 hosts to `Sha256KernelArm64` (`AdvSimd.ReverseElement32` + ARMv8 `Sha256` intrinsics). Similarly, `Argon2idKernel` dispatches across `Argon2idKernelAvx2` (vectorized column pass via `Avx2.Permute2x128`) and `Argon2idKernelScalar`.

The test matrix verifies identical output across default intrinsics, `DOTNET_EnableAVX512=0`, `DOTNET_EnableAES=0`, and `DOTNET_EnableHWIntrinsic=0`.

## 3. Unmanaged Memory & Secret Lifecycle

- **`UnmanagedSlabPool`** pre-registers fixed slot descriptors with deferred native allocation (`PrewarmShells`, consuming 0 B native RAM until first lease). Slabs are grouped into three 64-byte cacheline-aligned tiers (`64 KB`, `1 MB`, `4 MB`). Renting returns a stack-only `SlabLease` `ref struct` backed by an atomic pool-side `_activeLeaseToken` preventing double-return or use-after-return on copied leases; disposing it wipes pooled slabs with `CryptographicOperations.ZeroMemory` before returning the slot to the free list.
- **`SecureMemory`** backs expanded AES round keys, GHASH $H$-tables, Argon2id secrets, KEM decapsulation keys, signing keys, and `GlacierEnvelope` staging buffers in 64-byte aligned unmanaged memory with lock-free reference-counted `SecureMemoryLease` / pin lifetimes and deterministic zeroization on `Dispose()`.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {
  'background': '#0f1014',
  'primaryColor': '#181a20',
  'primaryTextColor': '#e5e7eb',
  'primaryBorderColor': '#06b6d4',
  'lineColor': '#8b93a3',
  'secondaryColor': '#131419',
  'tertiaryColor': '#1e2028',
  'fontFamily': 'Inter, Segoe UI, sans-serif'
}}}%%
flowchart LR
    Rent["UnmanagedSlabPool.Shared.Rent(size)"] --> Work["Kernel Execution over Span&lt;byte&gt;"]
    Work --> Zero["CryptographicOperations.ZeroMemory"]
    Zero --> Free["Return slot to pool"]
```

## 4. Cryptography & Side-Channel Invariants

- **Bitsliced Scalar AES-256 (`AesGcmKernel.Scalar.cs`):** When hardware AES-NI / ARMv8 Crypto is unavailable or disabled, encryption computes algebraic $GF(2^8)$ inversion ($x^{254}$) and the FIPS 197 affine transform across 16 bytes in parallel registers with no S-box lookup tables.
- **Stitched & Tag-Before-Reveal AES-GCM (`AesGcmKernel.cs`, `AesGcmParallelEngine.cs`):** Single-threaded payloads `>= 128 B` on `AES-NI + VPCLMULQDQ` execute an 8-way stitched AES-NI + `Vector512` VPCLMULQDQ pipeline (`EncryptStitchedV512`); payloads `>= 8 MB` distribute across `AesGcmParallelEngine` worker threads, completing constant-time GHASH tag verification (`CryptographicOperations.FixedTimeEquals`) before decrypting into caller buffers. Single-threaded decryption zeroes the destination buffer on tag mismatch.
- **Stack-Allocated NTT & Batched Keccak (`NttTransform`, `MlDsaNtt`, `KeccakBatched`):** `MlKemEngine`, `MlDsaEngine`, and `SlhDsaShakeEngine` execute AVX-512 / AVX2 / scalar NTT reductions ($q = 3329$ and $q = 8380417$) alongside 8-way AVX-512 / 4-way AVX2 batched Keccak (`KeccakBatched`) over stack/slab buffers with branchless FO implicit rejection and FIPS 204/205 strict canonical decoding.
- **Streaming Unstructured LWE (`FrodoKemEngine` & `FrodoAes128`):** `FrodoKEM-976-AES` and `FrodoKEM-1344-AES` expand matrix $A$ in 4-row stripes using pipelined `AES-NI` / `ARM64` / bitsliced scalar `FrodoAes128` and SIMD `SampleN` / matrix-vector products over rented `UnmanagedSlabPool` slabs (zero steady-state GC allocation).
- **Constant-Time Code-Based HQC (`HqcEngine`, `HqcGf2x`, `HqcCoding`):** `HQC-128`, `HQC-192`, and `HQC-256` Round-4 run $\mathbb{F}_2[X]/(X^n - 1)$ polynomial multiplication via Karatsuba over `Pclmulqdq.V256` / `PCLMULQDQ` (or constant-time scalar fallback), SIMD `VectSetRandomFixedWeight`, padding-bit rejection, and constant-time Reed-Muller / Reed-Solomon decoding.
- **Zero-Alloc Hybrid Combiners (`HybridKem` & `HybridSignature`):** `HybridKem` combines any two KEMs with a stack-allocated `KeccakSponge` (`struct`) SHA3-256 combiner over `ss1 || ss2 || ct1 || ct2 || SHA3-256(pk1 || pk2) || domainLabel` (length-delimiting custom algorithm names). `HybridSignature` combines any two `ISignatureAlgorithm` engines with stack/slab-backed BLAKE3 domain-separated component contexts and fails closed unless both signatures verify.
- **Bounded-Memory Signed Envelope Staging (`VerifiedPlaintextSpool`):** When `GlacierEnvelope` decrypts streams with `RequireSignatureBeforeRelease = true`, up to 4 MiB of plaintext is staged in unmanaged `SecureBuffer`s and larger payloads transparently spill into an ephemerally `Aes256GcmSiv`-encrypted `FileOptions.DeleteOnClose` temp file until `"GSIG"` authentication completes.
- **Statistical Timing Verification:** `Category=ConstantTime` paired randomized `dudect` Welch *t*-tests in `Glacier.Codec.Tests` cover `ML-KEM-768`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHAKE-128f`, `FrodoKEM-976-AES`, `HQC-128`, `X25519`, `KeccakSponge.SamplePolyCBD_2`, `AES-256-GCM`, bitsliced scalar AES, and `Argon2id`.

## 5. BLAKE3 Tree Hashing & Compression Framing

- **BLAKE3 (`Blake3Hasher` & `Blake3ParallelEngine`):** Input payloads are split into 1,024-byte chunks, processed via 16-way AVX-512 / 8-way AVX2 SIMD chunk compression (`Hash16Chunks`/`Hash8Chunks`) and parallelized across workers at `>= 4 MB`, then reduced across a fixed stack-allocated Merkle chaining-value stack (`MaxTreeDepth * 8` `uint`s, avoiding managed allocations).
- **LZ4 & Zstandard:**
  - `Lz4Codec` & `Lz4FrameCodec` support `Lz4CompressionLevel` (`Fast`, `Default`, `High` hash-chain + lazy matching) with SIMD match extension and adaptive skip-ahead. `Lz4FrameEncoderStream` / `Lz4FrameDecoderStream` provide true stateful incremental streaming across arbitrary read/write chunk sizes (1 B to multi-MB) with 64 KB history, concatenated/skippable frames, and `maxDecompressedBytes` limits.
  - `ZstdCodec` segments streams into bounded `<= 128 KB` blocks per RFC 8878 §3.1.1.2.3 across `ZstdCompressionLevel` (`Fast`, `Default`, `High`), emitting `Raw_Block`, `RLE_Block`, or `Compressed_Block` (LZ77 + repeat-offset tracking + RLE/1-stream/4-stream backward Huffman literals + predefined FSE sequence tables) with xxHash64 frame checksums. `ZstdEncoderStream` / `ZstdDecoderStream` provide true stateful incremental streaming with a 256 KB cross-block sliding window, `ArrayPool<T>` buffer reuse, concatenated/skippable frame handling, and `maxDecompressedBytes` bomb protection.

## 6. GPU Offload (`Glacier.Codec.Gpu`)

`Glacier.Codec.Gpu` and `Glacier.Codec.Gpu.Cli` compile cleanly to standalone Native AOT (`<PublishAot>true</PublishAot>`) with zero external NuGet dependencies:
- **CUDA Backend (`CuDriver`, `GpuBlake3Engine`, `GpuSha256Engine`):** Loads prebuilt PTX (`Shaders/blake3_kernel.ptx`, `Shaders/sha256_kernel.ptx`, PTX ISA `.version 8.4`, `.target sm_75`) via the CUDA driver API (`nvcuda.dll` / `libcuda.so.1`) using persistent pooled device buffers, non-blocking streams, and `stackalloc` kernel argument arrays.
- **Direct3D 12 Backend (`D3D12Native`, `GpuD3D12Engine`):** Uses Native AOT-safe direct COM vtable and P/Invoke bindings to `d3d12.dll`, `dxgi.dll`, and `d3dcompiler_47.dll` (no `Vortice`/`SharpGen.Runtime`), compiling `Shaders/blake3_compute.hlsl` and `Shaders/sha256_compute.hlsl` (`cs_5_0`) and chunking dispatches above 4,194,304 nonces per submission with WDDM device-reset retry logic.
