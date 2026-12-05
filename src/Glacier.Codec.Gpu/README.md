# Glacier.Codec.Gpu

Zero-dependency Native AOT GPU single-block cryptographic hashing and nonce-search engine for the Glacier ecosystem.

## Supported Backends & Scope

* **NVIDIA CUDA Driver API** (`nvcuda.dll` on Windows, `libcuda.so.1` on Linux): executes precompiled PTX kernels (`Shaders/*.ptx`, PTX ISA `.version 8.4`, `.target sm_75`, compatible with CUDA 12.4–13.5+ drivers) with persistent pooled device buffers, non-blocking CUDA streams, and zero-allocation kernel dispatch.
* **Windows Direct3D 12 DirectCompute** (`cs_5_0` HLSL shaders in `Shaders/*.hlsl`, compiled via `d3dcompiler_47.dll`): executes nonce search across Windows DXGI adapters (AMD Radeon, Intel, and NVIDIA) using direct Native AOT-safe COM vtable bindings (`Drivers/D3D12Native.cs`) with zero external reflection or trim dependencies (`Vortice`/`SharpGen.Runtime` removed). Automatically chunks dispatches beyond 16,776,960 nonces (`MaxChunkEvaluations = 4,194,304` per dispatch) and retries transient WDDM initialization resets cleanly.
* **Availability & Automatic Fallback (`GpuCryptographer`)**: Exposes `IsCudaAvailable`, `IsD3D12Available`, and `IsHardwareAccelerated` (`IsCudaAvailable || IsD3D12Available`). `SearchBlake3Nonce` and `SearchSha256Nonce` prefer CUDA and automatically fall back to Windows Direct3D 12 when CUDA is unavailable.
* **Kernel Scope**: Fixed **64-byte single-block** batch hashing (`HashBatch` via CUDA) and **60-byte header + 4-byte nonce** proof-of-work prefix search (`SearchNonce` / `SearchNonceBlake3` / `SearchNonceSha256`) for BLAKE3 and SHA-256. Multi-chunk GPU streaming and GPU AEAD (`AES-GCM` / `ChaCha20`) are not part of this package; use `Glacier.Codec` CPU SIMD pipelines for arbitrary-length streams.
* **Standalone C++ ROCm Reference (`Shaders/890m_miner.cpp`)**: An external Linux ROCm/HIP C++ reference file not compiled or invoked by the .NET `Glacier.Codec.Gpu` library or `.csproj`.

## Multi-GPU Benchmarks (`Glacier.Codec.Gpu.Cli bench`)

Measured in `Release` x64 (`.NET 10.0.15` / `.NET SDK 11.0.100`, Native AOT & JIT):

| Hardware & Backend | Mode | BLAKE3 Nonce Search | SHA-256 Nonce Search |
| :--- | :--- | ---: | ---: |
| **NVIDIA GeForce RTX 3060 12 GB** (`sm_86`, CUDA Driver API) | JIT | **5,658.99 MH/s** (1 ms) | **1,232.62 MH/s** (8 ms) |
| **NVIDIA GeForce RTX 4060 Laptop GPU** (`sm_89`, CUDA Driver API) | Native AOT | **5,162.89 MH/s** (1 ms) | **1,114.70 MH/s** (8 ms) |
| **NVIDIA GeForce RTX 4060 Laptop GPU** (`sm_89`, CUDA Driver API) | JIT | **5,142.45 MH/s** (1 ms) | **1,110.58 MH/s** (9 ms) |
| **NVIDIA GeForce RTX 3060 12 GB** (Direct3D 12 DirectCompute) | JIT | **3,048.59 MH/s** (1 ms) | **870.97 MH/s** (5 ms) |
| **AMD Radeon 890M Graphics** (Direct3D 12 DirectCompute) | Native AOT | **1,964.25 MH/s** (2 ms) | **378.11 MH/s** (13 ms) |
| **AMD Radeon 890M Graphics** (Direct3D 12 DirectCompute) | JIT | **1,729.33 MH/s** (2 ms) | **366.87 MH/s** (13 ms) |
| **AMD Radeon 680M Graphics** (Direct3D 12 DirectCompute) | JIT | **1,417.31 MH/s** (3 ms) | **324.74 MH/s** (15 ms) |

See the [User Manual](../../docs/manual.md) for CLI commands and [Benchmarks](../../docs/benchmarks.md) for full details.
