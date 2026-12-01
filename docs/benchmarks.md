# Glacier.Codec Benchmarks

All measurements below were collected on the reference workstation in `Release` x64 configuration during this audit.

## Test Workstation

- **CPU:** AMD Ryzen AI 9 HX 370 (12 cores / 24 logical threads, AVX-512F/BW, VAES, VPCLMULQDQ, SHA-NI)
- **Discrete GPU:** NVIDIA GeForce RTX 4060 Laptop GPU (8 GB VRAM, `sm_89`)
- **Integrated GPU:** AMD Radeon 890M Graphics (RDNA 3.5, Direct3D 12)
- **Memory & OS:** 31 GB RAM, Windows 11 (`10.0.26300.0`)
- **Runtime:** `.NET 10.0.15` (`.NET SDK 11.0.100`, Release x64)

## Commands

```powershell
# CPU throughput & 0 B steady-state allocation suite
dotnet run --project benchmarks/Glacier.Codec.Benchmarks/Glacier.Codec.Benchmarks.csproj -c Release -- --direct

# Optional BenchmarkDotNet detailed suite (per-benchmark filter)
dotnet run --project benchmarks/Glacier.Codec.Benchmarks/Glacier.Codec.Benchmarks.csproj -c Release -- --filter "*"

# GPU CUDA & Direct3D 12 nonce-search throughput suite
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- bench
```

## CPU Throughput & Allocation Telemetry (`--direct`)

| Primitive | Payload / Spec | Throughput / Latency | Steady-State Alloc |
| :--- | :--- | ---: | ---: |
| BLAKE3 Parallel Tree | 16 MB | 0.99 GB/s | 0 B |
| BLAKE3 Parallel Tree | 64 MB | 3.97 GB/s | 0 B |
| AES-256-GCM Encrypt (Steady) | 1 MB | 0.15 GB/s | 0 B |
| AES-256-GCM Decrypt (Steady) | 1 MB | 0.06 GB/s | 0 B |
| SHA-256 (Unrolled Scalar) | 1 MB | 0.33 GB/s | 0 B |
| xxHash3 64-bit SIMD Stripes | 1 MB | 14.16 GB/s | 0 B |
| xxHash3 128-bit SIMD Stripes | 1 MB | 5.87 GB/s | 0 B |
| ChaCha20-Poly1305 Encrypt | 1 MB | 0.15 GB/s | 0 B |
| ChaCha20-Poly1305 Decrypt | 1 MB | 0.19 GB/s | 0 B |
| XChaCha20-Poly1305 Encrypt | 1 MB | 0.20 GB/s | 0 B |
| AES-256-GCM-SIV Encrypt (RFC 8452) | 1 MB | 1.63 GB/s | 0 B |
| CommittingAead (CMT-4 AES-GCM) | 1 MB | 0.15 GB/s | 0 B |
| Argon2id RFC 9106 (`t=1, m=1MB, p=4`) | 1 MB Matrix | 50.98 ms/hash | 0 B |
| ML-KEM-768 KeyGen | FIPS 203 | 44.3 us (22,577 op/s) | 0 B |
| ML-KEM-768 Encapsulate | FIPS 203 | 47.4 us (21,089 op/s) | 0 B |
| ML-KEM-768 Decapsulate | FIPS 203 | 61.8 us (16,179 op/s) | 0 B |
| X25519 ScalarMult | RFC 7748 | 185.0 us (5,405 op/s) | 0 B |
| X-Wing Encapsulate | Hybrid PQC | 405.7 us (2,465 op/s) | 0 B |
| X-Wing Decapsulate | Hybrid PQC | 417.4 us (2,396 op/s) | 0 B |
| ML-KEM-1024 Encapsulate | FIPS 203 | 32.2 us (31,050 op/s) | 0 B |
| ML-KEM-1024 Decapsulate | FIPS 203 | 46.4 us (21,575 op/s) | 0 B |
| ML-KEM-1024+X25519 Encap / Decap | Hybrid L5 | 402.7 us / 227.6 us | 0 B |
| FrodoKEM-976-AES Encap / Decap | Unstruct L3 | 979.3 us / 956.4 us | 0 B |
| FrodoKEM-1344-AES Encap / Decap | Unstruct L5 | 1.50 ms / 1.48 ms | 0 B |
| HQC-128 Encap / Decap | Code L1 | 265.5 us / 817.3 us | 0 B |
| HQC-192 Encap / Decap | Code L3 | 666.0 us / 1.53 ms | 0 B |
| HQC-256 Encap / Decap | Code L5 | 1.27 ms / 3.03 ms | 0 B |
| ML-KEM-1024+FrodoKEM-1344 Encap / Decap | Dual-PQC | 1.54 ms / 1.48 ms | 0 B |
| ML-KEM-1024+HQC-256 Encap / Decap | Dual-PQC | 1.32 ms / 3.20 ms | 0 B |
| LZ4 Compress Block | 1 MB | 15.17 GB/s | 0 B |
| LZ4 Decompress Block | 1 MB | 15.04 GB/s | 0 B |
| Zstandard Compress Frame | 1 MB | 1.74 GB/s | 0 B |
| Zstandard Decompress Frame | 1 MB | 1.44 GB/s | 0 B |

## GPU Nonce-Search Telemetry (`Glacier.Codec.Gpu.Cli bench`)

| Device | Algorithm | Batch Size | Measured Throughput | Elapsed | Backend |
| :--- | :--- | ---: | ---: | ---: | :--- |
| NVIDIA GeForce RTX 4060 Laptop GPU (`sm_89`) | BLAKE3 | 10,000,000 | 3,095.40 MH/s (3.095 GH/s) | 3 ms | CUDA Driver API |
| NVIDIA GeForce RTX 4060 Laptop GPU (`sm_89`) | SHA-256 | 10,000,000 | 985.27 MH/s (0.985 GH/s) | 10 ms | CUDA Driver API |
| AMD Radeon 890M Graphics | BLAKE3 | 5,000,000 | 1,845.02 MH/s (1.845 GH/s) | 2 ms | Direct3D 12 |
| AMD Radeon 890M Graphics | SHA-256 | 5,000,000 | 304.56 MH/s (0.305 GH/s) | 16 ms | Direct3D 12 |
