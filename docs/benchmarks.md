# Glacier.Codec Benchmarks

All measurements below were collected in `v1.8.0` across five physical non-production machines in `Release` configuration using `DirectBenchmarkRunner --direct --strict`, `Glacier.Codec.Gpu.Cli bench`, and the Apple Silicon M6 Metal 4 / ARMv8 hardware crypto suite (`M6Bench`).

## Methodology & Units

- **Throughput units:** Metric SI (`1 GB/s = 10^9 bytes/s`, `1 MB/s = 10^6 bytes/s`, `1 MH/s = 10^6 hashes/s`).
- **Runner:** `DirectBenchmarkRunner --direct --strict` (`benchmarks/Glacier.Codec.Benchmarks/DirectBenchmarkRunner.cs`) runs adaptive TieredPGO warmup, multi-sample medians, anti-DCE sinks, and strict per-op steady-state GC heap allocation checks (`GC.GetAllocatedBytesForCurrentThread()`).
- **Compression payloads:** Compressible benchmarks use a 1 MB (`1,048,576 B`) structured log repeating a 113-byte record; incompressible benchmarks use 1 MB (`1,048,576 B`) PRNG bytes (`Random(1337)`).

## Reproducible Commands

```powershell
# Full CPU throughput & steady-state allocation certification suite
dotnet run --project benchmarks/Glacier.Codec.Benchmarks/Glacier.Codec.Benchmarks.csproj -c Release -- --direct --strict

# Optional filtered / quick / JSON export modes
dotnet run --project benchmarks/Glacier.Codec.Benchmarks/Glacier.Codec.Benchmarks.csproj -c Release -- --direct --strict --json bench.json

# Optional BenchmarkDotNet microbenchmark suite
dotnet run --project benchmarks/Glacier.Codec.Benchmarks/Glacier.Codec.Benchmarks.csproj -c Release -- --filter "*"

# GPU CUDA & Direct3D 12 nonce-search throughput suite
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- bench
```

## Fleet Hardware Matrix

| Host | OS | CPU & ISA Tier | GPUs | .NET SDK / Runtime |
| :--- | :--- | :--- | :--- | :--- |
| **`m6`** | macOS `27.3.0` Arm64 (`Darwin 27.3.0`) | Apple M6 (12c = 2 Super + 4P + 6E, `Tier0_UltrawideVector` `AdvSimd.Arm64`, `Aes.Arm64` + `PMULL`, `Sha256.Arm64`, 32 GiB UMA) | Apple M6 (12 GPU cores, Metal 4 `MTLGPUFamilyApple11`) | SDK `11.0.101` (`10.0.405`) / RT `10.0.16` |
| **`local`** | Windows 11 Home x64 (`10.0.26300`) | AMD Ryzen AI 9 HX 370 (12c/24t, `Tier0_UltrawideVector` AVX-512F/BW, AES-NI, VPCLMULQDQ) | RTX 4060 Laptop (8 GB, `sm_89`) + Radeon 890M | SDK `11.0.100` / RT `10.0.15` |
| **`fedora200`** | Fedora 45 Linux `x86_64` | AMD Ryzen AI 9 HX 370 (12c/24t, `Tier0_UltrawideVector` AVX-512F/BW, AES-NI, VPCLMULQDQ) | Radeon 890M (`gfx1150`) | SDK `10.0.115` / RT `10.0.15` |
| **`beast`** | Windows 11 Pro x64 | AMD Ryzen 5 5500 (6c/12t, `Tier1_MainstreamVector` AVX2, AES-NI, PCLMULQDQ) | NVIDIA RTX 3060 (12 GB, `sm_86`) | SDK `11.0.100` / RT `10.0.15` |
| **`minisforum64`** | Windows 11 Pro x64 | AMD Ryzen 9 6900HX (8c/16t, `Tier1_MainstreamVector` AVX2, AES-NI, PCLMULQDQ) | AMD Radeon 680M (RDNA2) | SDK `10.0.400` / RT `10.0.11` |

*All 5 hosts passed `DirectBenchmarkRunner --direct --strict` (`142/142 PASS`, `EXIT=0`, `0` skipped primitives on macOS Arm64).*

## CPU Throughput & Allocation Telemetry (`--direct --strict`)

### Hashing & Checksums

| Primitive | Payload | `m6` (Apple M6 macOS) | `local` (HX 370 Win11) | `beast` (R5 5500 Win11) | `minisforum64` (6900HX Win11) | `fedora200` (HX 370 Linux) | Steady Alloc |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| BLAKE3 One-Shot (Single-Chunk) | 64 B | **355.64 MB/s** | 283.78 MB/s | 91.66 MB/s | 102.58 MB/s | 289.43 MB/s | 0 B |
| BLAKE3 One-Shot (Single-Thread) | 64 KB | 358.07 MB/s | **960.45 MB/s** | 305.93 MB/s | 407.61 MB/s | 913.26 MB/s | 0 B |
| BLAKE3 One-Shot | 1 MB | 376.81 MB/s | **1.58 GB/s** | 434.30 MB/s | 654.84 MB/s | 1.28 GB/s | 0 B |
| BLAKE3 Parallel Tree | 16 MB | 1.17 GB/s | 1.05 GB/s | 1.07 GB/s | 1.05 GB/s | **2.82 GB/s** | 0 B |
| BLAKE3 Parallel Tree | 64 MB | 1.63 GB/s | **4.24 GB/s** | 2.15 GB/s | 2.12 GB/s | 3.93 GB/s | 0 B |
| BLAKE3 Keyed MAC | 1 MB | 376.69 MB/s | 1.25 GB/s | 460.27 MB/s | 681.90 MB/s | **1.59 GB/s** | 0 B |
| BLAKE3 Streaming (Single-Thread SIMD) | 1 MB | 373.21 MB/s | **1.22 GB/s** | 584.14 MB/s | 504.10 MB/s | 957.61 MB/s | 0 B |
| SHA-256 (ARMv8 / Unrolled Scalar) One-Shot | 64 B | **1.07 GB/s** | 222.08 MB/s | 79.27 MB/s | 90.96 MB/s | 104.22 MB/s | 0 B |
| SHA-256 (ARMv8 / Unrolled Scalar) One-Shot | 1 MB | **3.59 GB/s** | 474.80 MB/s | 165.48 MB/s | 189.88 MB/s | 225.28 MB/s | 0 B |
| SHA-256 (ARMv8 / Unrolled Scalar) Streaming | 1 MB | **2.15 GB/s** | 474.76 MB/s | 165.60 MB/s | 190.78 MB/s | 225.53 MB/s | 0 B |
| xxHash3 64-bit SIMD | 64 B | **23.96 GB/s** | 12.76 GB/s | 8.12 GB/s | 9.31 GB/s | 15.66 GB/s | 0 B |
| xxHash3 64-bit SIMD | 1 MB | 12.98 GB/s | 48.45 GB/s | 51.52 GB/s | **58.68 GB/s** | 18.25 GB/s | 0 B |
| xxHash3 128-bit SIMD | 1 MB | 13.08 GB/s | 48.02 GB/s | 51.37 GB/s | **58.61 GB/s** | 6.96 GB/s | 0 B |
| xxHash3 64-bit Streaming | 1 MB | **29.38 GB/s** | 18.85 GB/s | 19.54 GB/s | 20.84 GB/s | 19.16 GB/s | 0 B |
| xxHash32 (32-bit) | 1 MB | **14.89 GB/s** | 13.89 GB/s | 8.44 GB/s | 9.67 GB/s | 13.88 GB/s | 0 B |
| xxHash64 (RFC 8878) | 1 MB | **29.59 GB/s** | 23.32 GB/s | 16.78 GB/s | 19.16 GB/s | 23.45 GB/s | 0 B |

*\*`m6` dispatches `Sha256.Arm64` hardware instructions (`3.50 GB/s` at `4 KB`, `3.59 GB/s` at `1 MB`), whereas the four x86-64 hosts ran the unrolled scalar SHA-256 kernel.*

### Authenticated Encryption (AEAD) & Argon2id KDF

| Primitive | Payload / Spec | `m6` (Apple M6 macOS) | `local` (HX 370 Win11) | `beast` (R5 5500 Win11) | `minisforum64` (6900HX Win11) | `fedora200` (HX 370 Linux) | Steady Alloc |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| AES-256-GCM Encrypt (Steady) | 64 B | **959.69 MB/s** | 549.49 MB/s | 412.74 MB/s | 490.86 MB/s | 463.87 MB/s | 0 B |
| AES-256-GCM Encrypt (Steady) | 4 KB | **9.20 GB/s** | 5.83 GB/s | 3.06 GB/s | 3.65 GB/s | 5.68 GB/s | 0 B |
| AES-256-GCM Encrypt (Steady) | 1 MB | **42.26 GB/s*** | 6.73 GB/s | 3.15 GB/s | 3.71 GB/s | 6.49 GB/s | 0 B |
| AES-256-GCM Decrypt (Steady) | 1 MB | **32.80 GB/s*** | 5.51 GB/s | 3.34 GB/s | 3.99 GB/s | 5.57 GB/s | 0 B |
| AES-256-GCM-SIV Encrypt (RFC 8452) | 1 MB | 155.73 MB/s | 1.96 GB/s | 1.43 GB/s | 1.68 GB/s | **1.99 GB/s** | 0 B |
| ChaCha20 Raw Stream Crypt | 1 MB | 419.88 MB/s | 6.60 GB/s | 951.30 MB/s | 1.29 GB/s | **6.76 GB/s** | 0 B |
| ChaCha20-Poly1305 Encrypt | 1 MB | 304.80 MB/s | 367.52 MB/s | 236.79 MB/s | 283.79 MB/s | **994.43 MB/s** | 0 B |
| XChaCha20-Poly1305 Encrypt | 1 MB | 304.56 MB/s | 365.07 MB/s | 233.78 MB/s | 273.03 MB/s | **996.15 MB/s** | 0 B |
| CommittingAead CMT-1 (`Aes256Gcm`) Enc | 1 MB | **40.50 GB/s** | 6.60 GB/s | 3.14 GB/s | 3.69 GB/s | 6.50 GB/s | 0 B |
| CommittingAead CMT-1 (`Aes256GcmSiv`) Enc | 1 MB | 155.71 MB/s | 1.74 GB/s | 1.42 GB/s | 1.67 GB/s | **1.96 GB/s** | 0 B |
| Argon2id Fast (`t=1, m=1 MB, p=4`) | 1 MB Matrix | 595.25 us (1,680 op/s) | 347.06 us (2,881 op/s) | 508.14 us (1,968 op/s) | 437.97 us (2,283 op/s) | **303.88 us (3,291 op/s)** | 0 B |
| Argon2id Medium (`t=3, m=8 MB, p=4`) | 8 MB Matrix | 11.11 ms (90.0 op/s) | 142.23 ms (7.0 op/s) | 170.53 ms (5.9 op/s) | 177.71 ms (5.6 op/s) | **8.02 ms (124.6 op/s)** | 0 B |
| Argon2id RFC 9106 Prod (`t=3, m=64 MiB, p=4`) | 64 MB Matrix | 69.84 ms (14.3 op/s) | 172.34 ms (5.8 op/s) | 189.29 ms (5.3 op/s) | 161.57 ms (6.2 op/s) | **36.60 ms (27.3 op/s)** | 0 B |

*\*`m6` 1 MB AES-256-GCM Encrypt / Decrypt entries reflect the cross-host fleet parity run (`42.26 / 32.80 GB/s`); the standalone `v1.8.0` `DirectBenchmarkRunner --direct --strict` run on `m6` measured `42.37 / 32.81 GB/s` (`8.12 GB/s` Decrypt at `4 KB`, `725.42 MB/s` Decrypt at `64 B`, `0 B` steady alloc).*

#### Large-Payload Multi-Core AEAD (`16 MiB` — Apple M6 ARMv8 `Aes` + 2-`PMULL` GHASH)

On payloads `>= 256 KiB`, `AesGcmParallelEngine` pairs stitched 15-register `Aes.Arm64` CTR + 2-`PMULL` Montgomery reduction (`0xC200_0000_0000_0000UL`) with zero-sleep `Claimed`-spin barrier reuse, partitioning `256 KiB .. < 4 MiB` across 6 big cores and `>= 4 MiB` across 10 workers using `64 KiB` dynamic work-stealing tiles (Phase 1 `Output == null` tag authentication completes before any decrypted byte is exposed):

| Primitive | Payload (`16 MiB`) | Warmup / Iters | Median Latency | Mean / p95 Latency | Throughput (SI) | Throughput (`MiB/s`) | Steady Alloc |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| **AES-256-GCM Encrypt** (`Aes256GcmCipher`) | `16,777,216 B` | 5 / 25 | **0.2711 ms** | `0.2724 / 0.2828 ms` | **61.89 GB/s** | `59,022.5 MiB/s` | 0 B |
| **AES-256-GCM Decrypt** (`Aes256GcmCipher`) | `16,777,216 B` | 5 / 25 | **0.3815 ms** | `0.4048 / 0.5190 ms` | **43.98 GB/s** | `41,944.3 MiB/s` | 0 B |

### Post-Quantum KEMs, Signatures & `GlacierEnvelope`

| Primitive | Spec / Payload | `m6` (Apple M6 macOS) | `local` (HX 370 Win11) | `beast` (R5 5500 Win11) | `minisforum64` (6900HX Win11) | `fedora200` (HX 370 Linux) | Steady Alloc |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| X25519 ScalarMult | RFC 7748 | **38.40 us (26,042 op/s)** | 172.71 us (5,790 op/s) | 386.52 us (2,587 op/s) | 329.38 us (3,036 op/s) | 85.27 us (11,728 op/s) | 0 B |
| ML-KEM-768 KeyGen | FIPS 203 | 20.59 us (48,563 op/s) | **14.68 us (68,100 op/s)** | 21.39 us (46,746 op/s) | 18.65 us (53,622 op/s) | 15.67 us (63,824 op/s) | 0 B |
| ML-KEM-768 Encapsulate | FIPS 203 | 20.69 us (48,343 op/s) | **12.87 us (77,693 op/s)** | 20.22 us (49,465 op/s) | 17.09 us (58,505 op/s) | 13.23 us (75,611 op/s) | 0 B |
| ML-KEM-768 Decapsulate | FIPS 203 | 29.10 us (34,359 op/s) | 19.69 us (50,790 op/s) | 30.77 us (32,504 op/s) | 26.71 us (37,440 op/s) | **19.25 us (51,952 op/s)** | 0 B |
| ML-KEM-1024 Encapsulate | FIPS 203 | 30.61 us (32,666 op/s) | **16.86 us (59,318 op/s)** | 27.02 us (37,013 op/s) | 23.21 us (43,092 op/s) | 17.14 us (58,329 op/s) | 0 B |
| X-Wing Encapsulate | Hybrid PQC | **97.90 us (10,214 op/s)** | 358.39 us (2,790 op/s) | 806.50 us (1,240 op/s) | 679.86 us (1,471 op/s) | 188.03 us (5,318 op/s) | 0 B |
| FrodoKEM-1344-AES Encapsulate | Unstruct L5 | 4.14 ms (241.6 op/s) | 761.59 us (1,313 op/s) | 1.06 ms (940.0 op/s) | 1.02 ms (982.0 op/s) | **752.26 us (1,329 op/s)** | 0 B |
| HQC-256 Encapsulate | Code L5 | 13.45 ms (74.3 op/s) | 674.32 us (1,483 op/s) | 1.09 ms (916.4 op/s) | 945.44 us (1,058 op/s) | **661.00 us (1,513 op/s)** | 0 B |
| HQC-256 Decapsulate | Code L5 | 20.80 ms (48.1 op/s) | 1.77 ms (563.9 op/s) | 2.77 ms (361.2 op/s) | 2.40 ms (416.7 op/s) | **1.74 ms (576.1 op/s)** | 0 B |
| ML-DSA-65 Sign | FIPS 204 L3 | 511.45 us (1,955 op/s) | 315.21 us (3,173 op/s) | 449.41 us (2,225 op/s) | 368.99 us (2,710 op/s) | **278.18 us (3,595 op/s)** | 0 B |
| ML-DSA-65 Verify | FIPS 204 L3 | 82.61 us (12,105 op/s) | **45.34 us (22,056 op/s)** | 69.40 us (14,410 op/s) | 60.87 us (16,430 op/s) | 49.05 us (20,388 op/s) | 0 B |
| ML-DSA-87 Sign | FIPS 204 L5 | 571.33 us (1,750 op/s) | 349.11 us (2,864 op/s) | 496.09 us (2,016 op/s) | 426.98 us (2,342 op/s) | **313.25 us (3,192 op/s)** | 0 B |
| ML-DSA-87 Verify | FIPS 204 L5 | 133.92 us (7,467 op/s) | **78.52 us (12,735 op/s)** | 115.92 us (8,627 op/s) | 100.14 us (9,986 op/s) | 80.35 us (12,445 op/s) | 0 B |
| SLH-DSA-SHAKE-128f Sign | FIPS 205 L1f | 17.80 ms (56.2 op/s) | **11.02 ms (90.8 op/s)** | 17.35 ms (57.6 op/s) | 14.82 ms (67.5 op/s) | 12.23 ms (81.8 op/s) | 0 B |
| SLH-DSA-SHAKE-256f Sign | FIPS 205 L5f | 57.16 ms (17.5 op/s) | **32.99 ms (30.3 op/s)** | 51.31 ms (19.5 op/s) | 44.61 ms (22.4 op/s) | 35.47 ms (28.2 op/s) | 0 B |
| SLH-DSA-SHAKE-256s Sign | FIPS 205 L5s | 529.75 ms (1.9 op/s) | **316.94 ms (3.2 op/s)** | 718.70 ms (1.4 op/s) | 543.45 ms (1.8 op/s) | 351.78 ms (2.8 op/s) | 0 B |
| SLH-DSA-SHAKE-256s Verify | FIPS 205 L5s | **718.08 us (1,393 op/s)** | 1.27 ms (789.6 op/s) | 1.70 ms (588.2 op/s) | 1.43 ms (700.1 op/s) | 1.28 ms (778.6 op/s) | 0 B |
| `MlDsa87SlhDsaShake256s` (`HybridSignature`) KeyGen | Hybrid L5 | 44.13 ms (22.7 op/s) | **22.05 ms (45.3 op/s)** | 34.78 ms (28.7 op/s) | 30.32 ms (33.0 op/s) | 23.74 ms (42.1 op/s) | 0 B |
| `MlDsa87SlhDsaShake256s` (`HybridSignature`) Sign | Hybrid L5 | 530.16 ms (1.9 op/s) | **330.06 ms (3.0 op/s)** | 562.47 ms (1.8 op/s) | 472.62 ms (2.1 op/s) | 346.94 ms (2.9 op/s) | 0 B |
| `MlDsa87SlhDsaShake256s` (`HybridSignature`) Verify | Hybrid L5 | **834.58 us (1,198 op/s)** | 1.42 ms (706.6 op/s) | 1.80 ms (555.1 op/s) | 1.57 ms (636.5 op/s) | 1.35 ms (740.9 op/s) | 0 B |
| `GlacierEnvelope` Span Encrypt (`ML-KEM-768`) | 1 MB | 154.08 MB/s | 1.72 GB/s | 1.20 GB/s | 1.40 GB/s | **1.74 GB/s** | 6,008 B* |
| `GlacierEnvelope` Span Decrypt (`ML-KEM-768`) | 1 MB | 153.49 MB/s | 1.53 GB/s | 1.12 GB/s | 1.31 GB/s | **1.67 GB/s** | 7,657 B* |
| `GlacierEnvelope` Span Enc+Sign (`ML-DSA-65`) | 1 MB | 104.14 MB/s | 234.75 MB/s | 81.71 MB/s | 95.24 MB/s | **236.30 MB/s** | 11,664 B* |
| `GlacierEnvelope` VerifySignature (No DEK) | 1 MB | **356.68 MB/s** | 293.94 MB/s | 90.72 MB/s | 104.72 MB/s | 291.30 MB/s | 7,576 B* |
| `GlacierEnvelope` Stream Decrypt (`StrictSigned`) | 1 MB | 82.48 MB/s | 127.65 MB/s | 42.86 MB/s | 49.28 MB/s | **132.92 MB/s** | 27,624 B* |
| `GlacierEnvelope` Stream `RotateDataKey` | 1 MB | 76.70 MB/s | 783.83 MB/s | 568.29 MB/s | 664.88 MB/s | **842.12 MB/s** | 15,512 B* |
| `GlacierEnvelope` Passphrase Seal (`64M t=3`) | 64 KB | 66.32 ms (15.1 op/s) | 142.19 ms (7.0 op/s) | 64.91 ms (15.4 op/s) | 157.93 ms (6.3 op/s) | **47.17 ms (21.2 op/s)** | 4,024 B* |
| `GlacierEnvelope` Passphrase Open (`64M t=3`) | 64 KB | 67.29 ms (14.9 op/s) | 143.68 ms (7.0 op/s) | 100.51 ms (9.9 op/s) | 134.85 ms (7.4 op/s) | **45.12 ms (22.2 op/s)** | 4,600 B* |

*\*Envelope high-level `byte[]` / `Stream` orchestrators allocate small managed wrapper objects and returned arrays (`7,656 B*` on `m6` for `Span Decrypt`); all underlying cipher, KDF, KEM, signature, and staging slab operations execute without heap leaks. Default `GlacierEnvelope` chunk payloads use `CommittingAeadAlgorithm.Aes256GcmSiv`.*

### Compression Codecs & Stateful Streams

| Primitive / Stream | Payload | `m6` (Apple M6 macOS) | `local` (HX 370 Win11) | `beast` (R5 5500 Win11) | `minisforum64` (6900HX Win11) | `fedora200` (HX 370 Linux) | Steady Alloc |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| LZ4 Compress Block (`Fast`) | 1 MB (Log) | 30.67 GB/s | **80.29 GB/s** | 46.27 GB/s | 53.21 GB/s | 79.07 GB/s | 0 B |
| LZ4 Compress Block (`Default`) | 1 MB (Log) | 30.64 GB/s | **81.68 GB/s** | 46.50 GB/s | 53.08 GB/s | 78.85 GB/s | 0 B |
| LZ4 Compress Block (`High`) | 1 MB (Log) | 23.39 GB/s | 29.01 GB/s | 29.30 GB/s | 33.43 GB/s | **50.96 GB/s** | 0 B |
| LZ4 Compress Block (Incompressible) | 1 MB (PRNG) | 37.81 GB/s | 35.88 GB/s | 10.94 GB/s | 30.88 GB/s | **38.27 GB/s** | 0 B |
| LZ4 Decompress Block | 1 MB (Log) | **36.80 GB/s** | 25.98 GB/s | 17.86 GB/s | 20.14 GB/s | 26.99 GB/s | 0 B |
| `Lz4FrameEncoderStream` | 1 MB (Log) | 7.66 GB/s | 5.90 GB/s | 5.62 GB/s | 6.43 GB/s | **8.21 GB/s** | 120 B* |
| `Lz4FrameDecoderStream` | 1 MB (Log) | **9.50 GB/s** | 6.26 GB/s | 5.14 GB/s | 5.92 GB/s | 7.35 GB/s | 224 B* |
| Zstd Compress Frame (`Fast`) | 1 MB (Log) | 13.70 GB/s | 14.09 GB/s | 11.09 GB/s | 12.82 GB/s | **15.53 GB/s** | 0 B |
| Zstd Compress Frame (`Default`) | 1 MB (Log) | 13.39 GB/s | 12.68 GB/s | 10.68 GB/s | 12.37 GB/s | **14.96 GB/s** | 0 B |
| Zstd Compress Frame (`High`) | 1 MB (Log) | 8.05 GB/s | 7.90 GB/s | 4.93 GB/s | 6.28 GB/s | **10.24 GB/s** | 0 B |
| Zstd Compress Frame (Incompressible) | 1 MB (PRNG) | **7.37 GB/s** | 5.34 GB/s | 2.71 GB/s | 3.15 GB/s | 5.76 GB/s | 0 B |
| Zstd Decompress Frame (RFC 8878) | 1 MB (Log) | **16.12 GB/s** | 13.89 GB/s | 10.39 GB/s | 12.12 GB/s | 15.31 GB/s | 0 B |
| `ZstdEncoderStream` (`Default`) | 1 MB (Log) | **6.66 GB/s** | 4.77 GB/s | 4.48 GB/s | 5.32 GB/s | 6.04 GB/s | 200 B* |
| `ZstdDecoderStream` | 1 MB (Log) | **15.21 GB/s** | 10.35 GB/s | 7.22 GB/s | 8.37 GB/s | 12.25 GB/s | 344 B* |

*\*`Stream` wrappers allocate the managed `Stream` wrapper instance itself per instantiation while renting all working buffers from `ArrayPool<T>.Shared`.*

#### Compression Ratios on Benchmark 1 MB (`1,048,576 B`) Payloads (`local`)

| Codec & Level | Payload | Compressed Size | Compression Ratio | Output % |
| :--- | :--- | ---: | ---: | ---: |
| `Lz4Codec` (`Fast`) | 1 MB Structured Log | 4,246 B | 246.96x | 0.405% |
| `Lz4Codec` (`Default`) | 1 MB Structured Log | 4,245 B | 247.01x | 0.405% |
| `Lz4Codec` (`High`) | 1 MB Structured Log | 4,245 B | 247.01x | 0.405% |
| `Lz4Codec` (`Default`) | 1 MB PRNG (Incompressible) | 1,052,690 B | 0.9961x | 100.392% |
| `ZstdCodec` (`Fast`) | 1 MB Structured Log | 283 B | 3,705.22x | 0.027% |
| `ZstdCodec` (`Default`) | 1 MB Structured Log | 281 B | 3,731.59x | 0.027% |
| `ZstdCodec` (`High`) | 1 MB Structured Log | 279 B | 3,758.34x | 0.027% |
| `ZstdCodec` (`Default`) | 1 MB PRNG (Incompressible) | 1,048,613 B | 1.0000x | 100.004% |

## GPU Batch Hashing & Nonce-Search Telemetry (`Glacier.Codec.Gpu`)

### Apple Silicon Metal 4 Single-Block Batch Hashing (`GpuMetalEngine` / `GpuCryptographer`)

Measured on **`m6`** (`Apple M6`, `MTLGPUFamilyApple11` Metal 4, 12 GPU cores, 32 GiB UMA, `macOS 27.3.0`, `.NET 10.0.16`, 5 warmup / 25 timed iterations) across `262,144` independent 64-byte blocks (`16 MiB` input, including host-span staging into and out of pooled `MTLResourceStorageModeShared` UMA buffers):

| Host & Mode | Device | Algorithm | Batch Size (`64 B` Blocks) | Measured Throughput | Median / p95 Latency | Backend |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| **`m6`** (JIT) | Apple M6 (`Apple11`, 12 GPU cores, 32 GiB UMA) | BLAKE3 (`Blake3Batch`) | `262,144` (`16 MiB`) | **354.78 MH/s (`22.71 GB/s`)** | `0.7389 ms` / `1.0392 ms` | Apple Metal 4 (`GpuMetalEngine`) |
| **`m6`** (JIT) | Apple M6 (`Apple11`, 12 GPU cores, 32 GiB UMA) | SHA-256 (`Sha256Batch`) | `262,144` (`16 MiB`) | **257.71 MH/s (`16.49 GB/s`)** | `1.0172 ms` / `1.1636 ms` | Apple Metal 4 (`GpuMetalEngine`) |

### CUDA & Direct3D 12 Nonce-Search Telemetry (`Glacier.Codec.Gpu.Cli bench`)

| Host & Mode | Device | Algorithm | Batch Size | Measured Throughput | Elapsed | Backend |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| **`beast`** (JIT) | NVIDIA GeForce RTX 3060 (`sm_86`, 12 GB) | BLAKE3 | 10,000,000 | 5,658.99 MH/s (5.659 GH/s) | 1 ms | CUDA Driver API |
| **`beast`** (JIT) | NVIDIA GeForce RTX 3060 (`sm_86`, 12 GB) | SHA-256 | 10,000,000 | 1,232.62 MH/s (1.233 GH/s) | 8 ms | CUDA Driver API |
| **`local`** (Native AOT) | NVIDIA GeForce RTX 4060 Laptop (`sm_89`) | BLAKE3 | 10,000,000 | 5,162.89 MH/s (5.163 GH/s) | 1 ms | CUDA Driver API |
| **`local`** (Native AOT) | NVIDIA GeForce RTX 4060 Laptop (`sm_89`) | SHA-256 | 10,000,000 | 1,114.70 MH/s (1.115 GH/s) | 8 ms | CUDA Driver API |
| **`local`** (JIT) | NVIDIA GeForce RTX 4060 Laptop (`sm_89`) | BLAKE3 | 10,000,000 | 5,142.45 MH/s (5.142 GH/s) | 1 ms | CUDA Driver API |
| **`local`** (JIT) | NVIDIA GeForce RTX 4060 Laptop (`sm_89`) | SHA-256 | 10,000,000 | 1,110.58 MH/s (1.111 GH/s) | 9 ms | CUDA Driver API |
| **`beast`** (JIT) | NVIDIA GeForce RTX 3060 | BLAKE3 | 5,000,000 | 3,048.59 MH/s (3.049 GH/s) | 1 ms | Direct3D 12 |
| **`beast`** (JIT) | NVIDIA GeForce RTX 3060 | SHA-256 | 5,000,000 | 870.97 MH/s (0.871 GH/s) | 5 ms | Direct3D 12 |
| **`local`** (Native AOT) | AMD Radeon 890M Graphics | BLAKE3 | 5,000,000 | 1,964.25 MH/s (1.964 GH/s) | 2 ms | Direct3D 12 |
| **`local`** (Native AOT) | AMD Radeon 890M Graphics | SHA-256 | 5,000,000 | 378.11 MH/s (0.378 GH/s) | 13 ms | Direct3D 12 |
| **`local`** (JIT) | AMD Radeon 890M Graphics | BLAKE3 | 5,000,000 | 1,729.33 MH/s (1.729 GH/s) | 2 ms | Direct3D 12 |
| **`local`** (JIT) | AMD Radeon 890M Graphics | SHA-256 | 5,000,000 | 366.87 MH/s (0.367 GH/s) | 13 ms | Direct3D 12 |
| **`minisforum64`** (JIT) | AMD Radeon 680M Graphics | BLAKE3 | 5,000,000 | 1,417.31 MH/s (1.417 GH/s) | 3 ms | Direct3D 12 |
| **`minisforum64`** (JIT) | AMD Radeon 680M Graphics | SHA-256 | 5,000,000 | 324.74 MH/s (0.325 GH/s) | 15 ms | Direct3D 12 |
