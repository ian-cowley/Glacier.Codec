# Glacier.Codec Architecture

`Glacier.Codec` is structured around four runtime invariants: static hardware-capability dispatch, zero heap allocation on hot paths, 64-byte cacheline-aligned unmanaged scratch slabs, and constant-time handling of secret material.

## 1. Subsystem Topology

```mermaid
flowchart TD
    Caller["Caller Span&lt;byte&gt; API"] --> Arbiter["HardwareArbiter & CpuCapabilities"]
    Arbiter --> Aead["AEAD & KDF Engine\n(Aes256Gcm, Aes256GcmSiv, ChaCha20, CommittingAead, Argon2id)"]
    Arbiter --> Pqc["KEM Engine & Crypto-Agility\n(KemFactory, MlKem, FrodoKEM, HQC, X25519, XWing, HybridKem)"]
    Arbiter --> Hash["Hashing Engine\n(Blake3, Sha256, XxHash3, XxHash32)"]
    Arbiter --> Comp["Compression Engine\n(Lz4, Lz4Frame, Zstd)"]
    Aead --> Slab["UnmanagedSlabPool & SecureMemory\n(64B aligned, zero-wipe on dispose)"]
    Pqc --> Slab
    Hash --> Slab
    Comp --> Slab
    Arbiter -. "Optional 64B batch / nonce search" .-> Gpu["Glacier.Codec.Gpu\n(CUDA Driver PTX & Direct3D 12 HLSL)"]
```

## 2. Hardware Capability Tiering

At process startup, `CpuCapabilities` inspects hardware intrinsics once and classifies the host into three tiers:

| Tier | x86-64 / ARM64 Capabilities | Primary Dispatch |
| :--- | :--- | :--- |
| `Tier0_UltrawideVector` | AVX-512F/BW, VAES, VPCLMULQDQ, SHA-NI | 16-way BLAKE3 compression, VAES + VPCLMULQDQ AES-GCM, AVX-512 NTT & Argon2id |
| `Tier1_Vectorized` | AVX2, AES-NI, PCLMULQDQ, ARMv8 `Aes`/`Sha256` | Vector256 ChaCha20/BLAKE3/xxHash3, AES-NI + Karatsuba PCLMULQDQ, ARM64 crypto blocks |
| `Tier2_ScalarFallback` | No vector crypto extensions (or intrinsics masked) | Bitsliced constant-time AES-256 scalar kernel, unrolled SHA-256, scalar NTT |

The test matrix verifies identical output across default intrinsics, `DOTNET_EnableAVX512=0`, `DOTNET_EnableAES=0`, and `DOTNET_EnableHWIntrinsic=0`.

## 3. Unmanaged Memory & Secret Lifecycle

- **`UnmanagedSlabPool`** pre-registers fixed slot descriptors without committing native RAM until first lease. Slabs are grouped into three cacheline-aligned tiers (`64 KB`, `1 MB`, `4 MB`). Renting returns a stack-only `SlabLease` `ref struct`; disposing it wipes the leased span with `CryptographicOperations.ZeroMemory` before returning the slot to the free list.
- **`SecureMemory`** backs expanded AES round keys, GHASH $H$-tables, Argon2id secrets, and KEM decapsulation keys in unmanaged memory cleared on `Dispose()`.

```mermaid
flowchart LR
    Rent["UnmanagedSlabPool.Shared.Rent(size)"] --> Work["Kernel Execution over Span&lt;byte&gt;"]
    Work --> Zero["CryptographicOperations.ZeroMemory"]
    Zero --> Free["Return slot to pool"]
```

## 4. Cryptography & Side-Channel Invariants

- **Bitsliced Scalar AES-256 (`AesGcmKernel.Scalar.cs`):** When hardware AES-NI / ARMv8 Crypto is unavailable or disabled, encryption computes algebraic $GF(2^8)$ inversion ($x^{254}$) and the FIPS 197 affine transform across 16 bytes in parallel registers with no S-box lookup tables.
- **Tag-Before-Reveal Decryption:** `AesGcmParallelEngine` completes full GHASH tag verification in constant time (`CryptographicOperations.FixedTimeEquals`) across parallel segments (`>= 256 KB`) before decrypting into caller buffers; single-threaded decryption zeroes the destination buffer on tag mismatch.
- **Stack-Allocated NTT Rings (`NttTransform`):** `MlKemEngine` stack-allocates 512-byte ring buffers ($256 \times 2$ bytes) and executes Montgomery modular reductions ($q = 3329$) in AVX-512 / AVX2 / scalar paths with branchless `KeccakSponge` sampling and branchless FIPS 203 FO implicit rejection.
- **Streaming Unstructured LWE (`FrodoKemEngine` & `FrodoAes128`):** `FrodoKEM-976-AES` and `FrodoKEM-1344-AES` expand matrix $A$ in 4-row stripes using pipelined `AES-NI` / `ARM64` / bitsliced scalar `FrodoAes128` and `Vector512<ushort>` / `Vector256<ushort>` matrix-vector products over rented `UnmanagedSlabPool` slabs (zero steady-state GC allocation, avoiding multi-megabyte matrix buffers).
- **Constant-Time Code-Based HQC (`HqcEngine`, `HqcGf2x`, `HqcCoding`):** `HQC-128`, `HQC-192`, and `HQC-256` perform $\mathbb{F}_2[X]/(X^n - 1)$ polynomial multiplication via Karatsuba over `PCLMULQDQ` (or 4-bit windowed constant-time scalar fallback), paired with constant-time Reed-Muller (Fast Hadamard Transform) and shortened Reed-Solomon (Berlekamp ELP + Gao-Mateer additive FFT) decoding.
- **Streaming Hybrid Combiner (`HybridKem`):** Combines any two `IKeyEncapsulationMechanism` primitives with a streaming `KeccakSponge` SHA3-256 combiner over `ss1 || ss2 || ct1 || ct2 || SHA3-256(pk1 || pk2) || domainLabel`, preserving IND-CCA2 implicit rejection and zero steady-state allocations.
- **Statistical Timing Verification:** Constant-time primitives (`dudect` Welch *t*-tests covering ML-KEM, FrodoKEM, HQC, X25519, AES-GCM, and bitsliced scalar AES) run in `Glacier.Codec.Tests`.

## 5. BLAKE3 Tree Hashing & Compression Framing

- **BLAKE3 (`Blake3Hasher` & `Blake3ParallelEngine`):** Input payloads are split into 1,024-byte chunks, compressed in parallel vector groups, and reduced across a fixed stack-allocated Merkle chaining-value stack (`MaxTreeDepth * 8` `uint`s, avoiding managed allocations).
- **LZ4 & Zstandard:** `Lz4Codec` uses a SIMD 4-byte hash match-finder with wild copies. `ZstdCodec` segments streams into bounded `<= 128 KB` blocks per RFC 8878 §3.1.1.2.3, selecting `Raw_Block`, `RLE_Block`, or `Compressed_Block` (LZ77 + 1/4-stream backward Huffman literals + predefined FSE sequence tables) with optional xxHash64 frame checksums.

## 6. GPU Offload (`Glacier.Codec.Gpu`)

`Glacier.Codec.Gpu` compiles to standalone Native AOT and loads prebuilt PTX (`Shaders/blake3_kernel.ptx`, `Shaders/sha256_kernel.ptx`) via the CUDA driver API (`CuDriver`) or compiles HLSL (`Shaders/blake3_compute.hlsl`, `Shaders/sha256_compute.hlsl`) at runtime through `GpuD3D12Engine`. Kernels target fixed 64-byte compression blocks for high-rate proof-of-work prefix search rather than variable-length host-to-device memory copies.
