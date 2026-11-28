# Glacier.Codec.Gpu

Bare-metal GPU single-block cryptographic hashing and nonce-search engine for the Glacier ecosystem.

## Supported Backends & Scope

* **NVIDIA CUDA Driver API** (`nvcuda.dll` on Windows, `libcuda.so.1` on Linux): executes precompiled PTX kernels (`Shaders/*.ptx`, PTX ISA `.version 9.3`, `.target sm_75+`, requiring an NVIDIA CUDA 13.3+ driver).
* **Windows Direct3D 12 DirectCompute** (`cs_5_0` HLSL shaders in `Shaders/*.hlsl`): executes nonce search across Windows DXGI adapters (AMD Radeon, Intel, and NVIDIA).
* **Kernel Scope**: Fixed **64-byte single-block** batch hashing (`HashBatch` via CUDA) and **60-byte header + 4-byte nonce** proof-of-work prefix search (`SearchNonce` / `SearchNonceBlake3` / `SearchNonceSha256`) for BLAKE3 and SHA-256. Multi-chunk GPU streaming and GPU AEAD (`AES-GCM` / `ChaCha20`) are not part of this package; use `Glacier.Codec` CPU SIMD pipelines for arbitrary-length streams.
* **Standalone C++ ROCm Reference (`Shaders/890m_miner.cpp`)**: An external Linux ROCm/HIP C++ reference file not compiled or invoked by the .NET `Glacier.Codec.Gpu` library.

## Workstation Benchmarks (`Glacier.Codec.Gpu.Cli bench`)

Measured on `.NET 10.0.15` Release x64 (Windows 11, Ryzen AI 9 HX 370):

| Hardware & Backend | BLAKE3 Nonce Search | SHA-256 Nonce Search |
| :--- | ---: | ---: |
| **NVIDIA GeForce RTX 4060 Laptop GPU** (`sm_89`, CUDA Driver API) | **3,095.40 MH/s (3.095 GH/s)** | **985.27 MH/s (0.985 GH/s)** |
| **AMD Radeon 890M Graphics** (Direct3D 12 DirectCompute) | **1,845.02 MH/s (1.845 GH/s)** | **304.56 MH/s (0.305 GH/s)** |

See the [User Manual](../../docs/manual.md) for CLI commands and [Benchmarks](../../docs/benchmarks.md) for full details.
