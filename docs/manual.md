# Glacier.Codec User Manual

This manual documents every public API in `Glacier.Codec` and `Glacier.Codec.Gpu` as implemented in `src/`.

## 1. Hardware Capability Probing & Dispatch

Query host SIMD and crypto extensions via `Glacier.Codec.Hardware.CpuCapabilities`:

```csharp
using Glacier.Codec.Hardware;

HardwareTier tier = CpuCapabilities.DetectedTier;
bool hasAvx512 = CpuCapabilities.HasAvx512F;
bool hasVaes = CpuCapabilities.HasVectorAes;
bool hasShaNi = CpuCapabilities.HasShaNi;
bool hasArmAes = CpuCapabilities.HasArm64Aes;
```

`HardwareArbiter` routes workloads between `ExecutionTarget.CpuScalar`, `ExecutionTarget.CpuVectorized`, and `ExecutionTarget.GpuAccelerated`:

```csharp
ExecutionTarget target = HardwareArbiter.RouteWorkload(payloadBytes: 4 * 1024 * 1024, batchCount: 1, gpuAvailable: true);
```

Default thresholds (`HardwareArbiterOptions`) vectorize CPU payloads at `1 MB` and recommend GPU offload starting at `4 MB` or batches of `16` items.

---

## 2. Authenticated Encryption (AEAD)

All AEAD ciphers implement `IAeadCipher` (`IDisposable`) on stateful cipher objects and expose static one-shot helpers. Decryption verifies authentication tags in constant time and zeroes or avoids exposing unauthenticated plaintext on mismatch.

### 2.1 AES-256-GCM (`Aes256Gcm` & `Aes256GcmCipher`)

- **Key:** 32 bytes | **Nonce:** 12 bytes | **Tag:** 16 bytes
- Stateful `Aes256GcmCipher` pre-expands round keys and precomputes $H^1 \dots H^8$ GHASH powers into `SecureMemory` for repeated encrypt/decrypt calls, automatically dispatching payloads `>= 256 KB` across `AesGcmParallelEngine` on multi-core x86-64 hosts with `PCLMULQDQ`.

```csharp
using Glacier.Codec.Cryptography.AesGcm;

using var cipher = new Aes256GcmCipher(key);
cipher.Encrypt(plaintext, associatedData, nonce, ciphertext, tag);
bool ok = cipher.Decrypt(ciphertext, associatedData, nonce, tag, decrypted);

// Static one-shot helpers:
Aes256Gcm.Encrypt(key, nonce, plaintext, ciphertext, tag, associatedData);
bool okOneShot = Aes256Gcm.Decrypt(key, nonce, ciphertext, tag, decrypted, associatedData);
```

### 2.2 AES-256-GCM-SIV (`Aes256GcmSiv` & `Aes256GcmSivCipher`)

RFC 8452 deterministic nonce-misuse-resistant AEAD (32-byte key, 12-byte nonce, 16-byte tag) using POLYVAL in $GF(2^{128})$ and AES-256 CTR:

```csharp
using Glacier.Codec.Cryptography.AesGcmSiv;

Aes256GcmSiv.Encrypt(key, nonce, plaintext, ciphertext, tag, associatedData);
bool ok = Aes256GcmSiv.Decrypt(key, nonce, ciphertext, tag, decrypted, associatedData);
```

### 2.3 ChaCha20-Poly1305 & XChaCha20-Poly1305

- `ChaCha20Poly1305` / `ChaCha20Poly1305Cipher`: RFC 8439 (32-byte key, 12-byte nonce, 16-byte tag).
- `XChaCha20Poly1305` / `XChaCha20Poly1305Cipher`: 192-bit (24-byte) nonce variant with `HChaCha20` subkey derivation for safe random nonces without sequence counters.
- `ChaCha20Cipher` and `Poly1305` are also exposed directly for custom protocols.

```csharp
using Glacier.Codec.Cryptography.ChaCha20Poly1305;

XChaCha20Poly1305.Encrypt(key32, nonce24, plaintext, ciphertext, tag16, associatedData);
bool ok = XChaCha20Poly1305.Decrypt(key32, nonce24, ciphertext, tag16, decrypted, associatedData);
```

### 2.4 Key-Committing AEAD (`CommittingAead` & `CommittingAeadCipher`)

CMT-4 key-committing wrapper producing a 48-byte tag (`commitment[32] || innerTag[16]`) keyed through BLAKE3 so ciphertext cannot validate under two distinct keys or nonces. Supported inner algorithms (`CommittingAeadAlgorithm`):

- `CommittingAeadAlgorithm.Aes256Gcm` (12-byte nonce)
- `CommittingAeadAlgorithm.Aes256GcmSiv` (12-byte nonce)
- `CommittingAeadAlgorithm.ChaCha20Poly1305` (12-byte nonce)
- `CommittingAeadAlgorithm.XChaCha20Poly1305` (24-byte nonce)

```csharp
using Glacier.Codec.Cryptography.CommittingAead;

Span<byte> tag = stackalloc byte[CommittingAead.TagSize]; // 48 bytes
CommittingAead.Encrypt(
    masterKey,
    nonce12,
    plaintext,
    ciphertext,
    tag,
    associatedData: "tenant-42"u8,
    algorithm: CommittingAeadAlgorithm.Aes256GcmSiv);
```

---

## 3. Hashing & XOF

### 3.1 BLAKE3 (`Blake3Hasher`)

Supports one-shot hashing, keyed MAC (`HashKeyed`), key derivation (`CreateKeyDerivation(string context)`), incremental `IStreamingHasher` appends, and seekable extended output (`FinalizeSeek(ulong seekOffset, Span<byte> destination)`):

```csharp
using Glacier.Codec.Hashing.Blake3;

Span<byte> digest = stackalloc byte[32];
Blake3Hasher.Hash(data, digest);
Blake3Hasher.HashKeyed(data, key32, digest);

using var hasher = new Blake3Hasher();
hasher.Append(chunk1);
hasher.Append(chunk2);
hasher.Finalize(digest);
```

### 3.2 SHA-256 (`Sha256` & `Sha256Hasher`)

```csharp
using Glacier.Codec.Hashing.Sha256;

Span<byte> digest = stackalloc byte[Sha256.HashSizeInBytes]; // 32 bytes
Sha256.Hash(data, digest);
bool valid = Sha256.VerifyHash(data, digest);
```

For streaming chunks, instantiate `Sha256Hasher` (`Append`, `Finalize`, `Reset`).

### 3.3 Non-Cryptographic Hashes (`XxHash3` & `XxHash32`)

```csharp
using Glacier.Codec.Hashing.XxHash3;
using Glacier.Codec.Hashing.XxHash32;

ulong h64 = XxHash3.Hash64(data, seed: 0);
UInt128 h128 = XxHash3.Hash128(data, seed: 0);
uint h32 = XxHash32.Hash(data, seed: 0);
ulong h32_64 = XxHash32.Hash64(data, seed: 0);
```

Streaming `XxHash3Hasher` is available when hashing chunked buffers incrementally.

---

## 4. Key Derivation & Post-Quantum Key Exchange

### 4.1 Argon2id (`Glacier.Codec.Cryptography.Kdf.Argon2id`)

Implements RFC 9106 memory-hard KDF (`DefaultIterations = 3`, `DefaultMemoryKb = 65536`, `DefaultParallelism = 4`):

```csharp
using Glacier.Codec.Cryptography.Kdf;

Span<byte> derivedKey = stackalloc byte[32];
Argon2id.DeriveKey(password, salt, derivedKey, iterations: 3, memoryKb: 65536, parallelism: 4);
```

Reuse a stateful `new Argon2id(iterations, memoryKb, parallelism)` instance across repeated derivations so matrix memory stays pooled and zero-wiped on disposal.

### 4.2 ML-KEM-768 & ML-KEM-1024 (`MlKemEngine`)

Clean-room NIST FIPS 203 implementation with §7.2 encapsulation modulus checks, §7.3 decapsulation key hash validation, and constant-time FO implicit rejection:

```csharp
using Glacier.Codec.Cryptography.PostQuantum;

MlKemEngine kem = MlKemEngine.MlKem768; // or MlKemEngine.MlKem1024
Span<byte> pk = stackalloc byte[MlKem768.PublicKeyBytes];   // 1184 B (1568 B for 1024)
Span<byte> sk = stackalloc byte[MlKem768.SecretKeyBytes];   // 2400 B (3168 B for 1024)
Span<byte> ct = stackalloc byte[MlKem768.CiphertextBytes];  // 1088 B (1568 B for 1024)
Span<byte> ssSender = stackalloc byte[32];
Span<byte> ssReceiver = stackalloc byte[32];

kem.GenerateKeyPair(pk, sk);
kem.Encapsulate(pk, ct, ssSender);
kem.Decapsulate(sk, ct, ssReceiver);
```

Calling `kem.CreateKeyPair()` returns an `IDisposable` `MlKemKeyPair` backed by `SecureMemory`.

### 4.3 X25519 & Hybrid X-Wing

```csharp
using Glacier.Codec.Cryptography.EllipticCurve;
using Glacier.Codec.Cryptography.PostQuantum;

// Classical RFC 7748 X25519
Span<byte> alicePk = stackalloc byte[X25519.KeySize];
Span<byte> aliceSk = stackalloc byte[X25519.KeySize];
X25519.GenerateKeyPair(alicePk, aliceSk);
bool nonZero = X25519.TrySharedSecret(aliceSk, peerPk, sharedSecret);

// Hybrid X-Wing (ML-KEM-768 + X25519, 1216 B pk, 1120 B ct, 32 B seed sk)
using XWingKeyPair xwKeys = XWing.Instance.CreateKeyPair();
Span<byte> xwCt = stackalloc byte[XWing.CiphertextBytes];
Span<byte> xwSecretA = stackalloc byte[XWing.SharedSecretBytes];
Span<byte> xwSecretB = stackalloc byte[XWing.SharedSecretBytes];

XWing.EncapsulateSecret(xwKeys.PublicKey, xwCt, xwSecretA);
xwKeys.Decapsulate(xwCt, xwSecretB);
```

---

## 5. Compression Codecs

### 5.1 LZ4 (`Lz4Codec` & `Lz4FrameCodec`)

- `Lz4Codec.Compress` / `Lz4Codec.Decompress`: Raw block codec (`ICompressionCodec`).
- `Lz4FrameCodec.EncodeFrame` / `Lz4FrameCodec.DecodeFrame`: Standard LZ4 frame format with block/content xxHash32 checksums.
- `Lz4StreamCompressor` / `Lz4StreamDecompressor`: Chunked streaming wrappers (`IStreamingCompressor`, `IStreamingDecompressor`).

```csharp
using Glacier.Codec.Compression.Lz4;

Span<byte> dst = new byte[Lz4Codec.MaximumCompressedSize(src.Length)];
int compressedLen = Lz4Codec.Compress(src, dst);
int restoredLen = Lz4Codec.Decompress(dst[..compressedLen], restored);
```

### 5.2 Zstandard (`ZstdCodec`, `ZstdStreamCompressor`, `ZstdStreamDecompressor`)

RFC 8878 multi-block encoder/decoder supporting `Compressed_Block`, `RLE_Block`, and `Raw_Block`, 1-stream and 4-stream Huffman literals, predefined FSE sequences, 3-entry repeat offsets, skippable frames, and xxHash64 content checksums:

```csharp
using Glacier.Codec.Compression.Zstd;

Span<byte> dst = new byte[ZstdCodec.MaximumCompressedSize(src.Length)];
int written = ZstdCodec.Compress(src, dst);
int restoredBytes = ZstdCodec.Decompress(dst[..written], restored);
```

---

## 6. Memory Pools & Secret Handling

- **`UnmanagedSlabPool`:** Leases 64-byte cacheline-aligned unmanaged slabs across `64 KB`, `1 MB`, and `4 MB` tiers (`SlabLease` ref struct). Always dispose via `using` so `CryptographicOperations.ZeroMemory` scrubs the slab on return.
- **`SecureMemory`:** Wraps pinned unmanaged secret buffers with `CreateAndWipeSource(Span<byte>)`, `ConstantTimeEquals(ReadOnlySpan<byte>)`, and guaranteed zero-wipe on `Dispose()`.

```csharp
using Glacier.Codec.Memory;

using SlabLease lease = UnmanagedSlabPool.Shared.Rent(65536);
Span<byte> scratch = lease.Span;

using SecureMemory secret = SecureMemory.CreateAndWipeSource(rawKeyBytes);
```

---

## 7. GPU Acceleration (`Glacier.Codec.Gpu` & CLI)

`Glacier.Codec.Gpu` accelerates fixed **64-byte single-block** batch hashing (CUDA) and **60-byte header + 4-byte nonce** proof-of-work prefix search for BLAKE3 and SHA-256 across NVIDIA CUDA (`nvcuda.dll` / `libcuda.so.1`, `.ptx` PTX ISA 9.3, `sm_75+`) and Windows Direct3D 12 DirectCompute (`cs_5_0` HLSL). Multi-block arbitrary-length GPU streaming is intentionally omitted; use `Glacier.Codec` CPU SIMD paths for large buffers.

```csharp
using Glacier.Codec.Gpu;

if (GpuCryptographer.IsHardwareAccelerated)
{
    uint[] matches = GpuCryptographer.SearchBlake3Nonce(header60Bytes, startNonce: 0, difficultyMask: 0x0000FFFF, nonceCount: 10_000_000);
}
```

### CLI Commands (`Glacier.Codec.Gpu.Cli`)

```powershell
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- info
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- search blake3 16 cuda
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- search sha256 16 d3d
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- bench
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- bench-amd
```
