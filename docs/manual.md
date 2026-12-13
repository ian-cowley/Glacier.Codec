# Glacier.Codec User Manual

This manual documents the public APIs in `Glacier.Codec` (`v1.6.0`) and `Glacier.Codec.Gpu` as implemented in `src/`.

## 1. Hardware Capability Probing & Dispatch

Query host SIMD and crypto extensions via `Glacier.Codec.Hardware.CpuCapabilities`:

```csharp
using Glacier.Codec.Hardware;

HardwareTier tier = CpuCapabilities.DetectedTier; // Tier0_UltrawideVector, Tier1_MainstreamVector, Tier2_ScalarFallback
bool hasAvx512 = CpuCapabilities.HasAvx512F;
bool hasVaes = CpuCapabilities.HasVectorAes;
bool hasShaNi = CpuCapabilities.HasShaNi;
bool hasArmAes = CpuCapabilities.HasArm64Aes;
```

`HardwareArbiter` routes workloads between `ExecutionTarget.CpuVector`, `ExecutionTarget.CpuParallelPool`, and `ExecutionTarget.GpuCompute`:

```csharp
ExecutionTarget target = HardwareArbiter.RouteWorkload(payloadBytes: 4 * 1024 * 1024, batchCount: 1, gpuAvailable: true);
```

Default thresholds (`HardwareArbiterOptions`) keep small streams (`< 1 MB` and `batchCount < 16`) on single-threaded CPU vector registers (`ExecutionTarget.CpuVector`), route intermediate sizes (`1 MB` to `< 4 MB`) to `ExecutionTarget.CpuParallelPool`, and recommend `ExecutionTarget.GpuCompute` starting at `4 MB` or batches of `16` items.

---

## 2. Authenticated Encryption (AEAD)

All AEAD ciphers implement `IAeadCipher` (`IDisposable`) on stateful cipher objects and expose static one-shot helpers. Decryption verifies authentication tags in constant time and zeroes or avoids exposing unauthenticated plaintext on mismatch. Callers must verify that input spans passed to `Decrypt` are not concurrently mutated and do not partially overlap output buffers.

### 2.1 AES-256-GCM (`Aes256Gcm` & `Aes256GcmCipher`)

- **Key:** 32 bytes | **Nonce:** 12 bytes | **Tag:** 16 bytes
- Stateful `Aes256GcmCipher` pre-expands round keys and precomputes $H^1 \dots H^8$ GHASH powers into `SecureMemory` for repeated encrypt/decrypt calls, executing stitched 8-way AES-NI + `VPCLMULQDQ` on `>= 128 B` payloads and dispatching across `AesGcmParallelEngine` at `>= 8 MB` on multi-core x86-64 hosts with `PCLMULQDQ`.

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

CMT-1 key-and-nonce committing wrapper producing a 48-byte tag (`commitment[32] || innerTag[16]`) keyed through BLAKE3 so ciphertext cannot validate under two distinct keys or nonces. Supported inner algorithms (`CommittingAeadAlgorithm`):

- `CommittingAeadAlgorithm.Aes256Gcm` (12-byte nonce)
- `CommittingAeadAlgorithm.XChaCha20Poly1305` (24-byte nonce)
- `CommittingAeadAlgorithm.Aes256GcmSiv` (12-byte nonce)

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

Streaming `XxHash3Hasher` / `XxHash3Stream` is available when hashing chunked buffers incrementally.

---

## 4. Key Derivation & Post-Quantum Cryptography

### 4.1 Argon2id (`Glacier.Codec.Cryptography.Kdf.Argon2id`)

Implements RFC 9106 memory-hard KDF (`DefaultIterations = 3`, `DefaultMemoryKb = 65536`, `DefaultParallelism = 4`). Each call rents a 64-byte aligned matrix slab from `UnmanagedSlabPool.Shared` (or aligned native memory when `> 2 GiB - 1`), zero-wiping and returning it on completion:

```csharp
using Glacier.Codec.Cryptography.Kdf;

Span<byte> derivedKey = stackalloc byte[32];
Argon2id.DeriveKey(password, salt, derivedKey, iterations: 3, memoryKb: 65536, parallelism: 4);

// Optional stateful wrapper implementing IKeyDerivationFunction:
using var kdf = new Argon2id(iterations: 3, memoryKb: 65536, parallelism: 4);
kdf.DeriveKey(password, salt, derivedKey);
```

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

### 4.4 Crypto-Agility (`KemAlgorithm`, `KemFactory`, `KemKeyPair`)

All KEM primitives implement `IKeyEncapsulationMechanism` with a stable `KemAlgorithm` wire identifier (`byte`), canonical `AlgorithmName`, and zero-reflection `KemFactory` lookup so wire protocols and storage envelopes can negotiate or upgrade algorithms without changing caller code:

```csharp
using Glacier.Codec.Cryptography.PostQuantum;

KemAlgorithm negotiated = KemAlgorithm.MlKem1024Hqc256;
using KemKeyPair recipient = KemFactory.CreateKeyPair(negotiated);

byte[] ct = new byte[recipient.CiphertextSizeInBytes];
byte[] ssSender = new byte[recipient.SharedSecretSizeInBytes];
byte[] ssReceiver = new byte[recipient.SharedSecretSizeInBytes];

IKeyEncapsulationMechanism kem = KemFactory.Create(negotiated);
kem.Encapsulate(recipient.PublicKey, ct, ssSender);
recipient.Decapsulate(ct, ssReceiver);
```

Resolve algorithms dynamically from configuration or protocol headers using `KemFactory.TryCreateByName("ML-KEM-1024+X25519", out var resolved)`.

### 4.5 Composable Hybrid KEM (`HybridKem`)

`HybridKem` combines any two `IKeyEncapsulationMechanism` instances with a streaming domain-separated SHA3-256 combiner over `ss1 || ss2 || ct1 || ct2 || SHA3-256(pk1 || pk2) || domainLabel` and zero steady-state heap allocation:

- `HybridKem.MlKem1024X25519`: NIST Level 5 Module-LWE + classical X25519 (`1,600 B` pk, `3,232 B` sk, `1,600 B` ct, `32 B` ss).
- `HybridKem.MlKem1024FrodoKem1344`: Dual-lattice hybrid pairing structured Module-LWE (`ML-KEM-1024`) with unstructured LWE (`FrodoKEM-1344-AES`).
- `HybridKem.MlKem1024Hqc256`: Zero-shared-assumption hybrid pairing lattice (`ML-KEM-1024`) with code-based Quasi-Cyclic Syndrome Decoding (`HQC-256`).

```csharp
// Built-in Level 5 hybrid preset:
using KemKeyPair kp = HybridKem.MlKem1024X25519.CreateKeyPair();

// Or compose a custom domain-separated dual-assumption hybrid:
var custom = KemFactory.Combine(
    FrodoKemEngine.FrodoKem976Aes,
    HqcEngine.Hqc192,
    "MyApp.ArchiveKeyWrap.v1"u8);
```

### 4.6 Unstructured-Lattice KEM (`FrodoKemEngine`)

`FrodoKem976Aes` (NIST Level 3, $n=976$) and `FrodoKem1344Aes` (NIST Level 5, $n=1344$) implement salted ISO/IEC 18033-2 FrodoKEM-AES using streaming row-batched AES-128 matrix expansion (`AES-NI` / `ARM64` / bitsliced scalar fallback) and `UnmanagedSlabPool` scratch:

```csharp
FrodoKem1344Aes frodo = FrodoKemEngine.FrodoKem1344Aes;
using KemKeyPair kp = frodo.CreateKeyPair();
byte[] ct = new byte[FrodoKem1344Aes.CiphertextBytes]; // 21,696 B
byte[] ss = new byte[FrodoKem1344Aes.SharedSecretBytes]; // 32 B
frodo.Encapsulate(kp.PublicKey, ct, ss);
```

### 4.7 Code-Based KEM (`HqcEngine`)

`Hqc128` (Level 1), `Hqc192` (Level 3), and `Hqc256` (Level 5) implement Round-4 Hamming Quasi-Cyclic (HQC) over $\mathbb{F}_2[X]/(X^n - 1)$ with `PCLMULQDQ` Karatsuba multiplication, constant-time Reed-Muller / Reed-Solomon decoding, and Fujisaki-Okamoto implicit rejection:

```csharp
Hqc256 hqc = HqcEngine.Hqc256;
using KemKeyPair kp = hqc.CreateKeyPair();
byte[] ct = new byte[Hqc256.CiphertextBytes]; // 14,421 B
byte[] ss = new byte[Hqc256.SharedSecretBytes]; // 64 B
hqc.Encapsulate(kp.PublicKey, ct, ss);
```

### 4.8 Post-Quantum KEM Selection Guide

| Algorithm (`KemAlgorithm`) | Hardness Assumption | NIST Level | Public Key | Secret Key | Ciphertext | Shared Secret | Best Use Case |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | :--- |
| `MlKem768` | Module-LWE | 3 | 1,184 B | 2,400 B | 1,088 B | 32 B | Fast general-purpose PQC |
| `MlKem1024` | Module-LWE | 5 | 1,568 B | 3,168 B | 1,568 B | 32 B | High-margin Module-LWE |
| `XWing` | Module-LWE + ECDH | 3 + ECC | 1,216 B | 32 B | 1,120 B | 32 B | Compact hybrid TLS / tunnels |
| `MlKem1024X25519` | Module-LWE + ECDH | 5 + ECC | 1,600 B | 3,232 B | 1,600 B | 32 B | Level 5 classical + PQC hybrid |
| `FrodoKem976Aes` | Unstructured LWE | 3 | 15,632 B | 31,296 B | 15,792 B | 24 B | Conservative non-algebraic LWE |
| `FrodoKem1344Aes` | Unstructured LWE | 5 | 21,520 B | 43,088 B | 21,696 B | 32 B | Archival unstructured LWE |
| `Hqc128` / `Hqc192` / `Hqc256` | Quasi-Cyclic Syndrome Decoding | 1 / 3 / 5 | 2,249–7,245 B | 2,305–7,317 B | 4,433–14,421 B | 64 B | Non-lattice code-based backup |
| `MlKem1024FrodoKem1344` | Module-LWE + Unstructured LWE | 5 + 5 | 23,088 B | 46,288 B | 23,264 B | 32 B | Dual-lattice long-term storage |
| `MlKem1024Hqc256` | Module-LWE + QCSD | 5 + 5 | 8,813 B | 10,517 B | 15,989 B | 32 B | Zero shared assumption dual-PQC |

### 4.9 Post-Quantum Digital Signatures (`ML-DSA`, `SLH-DSA`, `HybridSignature`, `SignatureFactory`)

All signature engines implement `ISignatureAlgorithm` with `SignatureAlgorithm` wire IDs, zero-reflection `SignatureFactory` lookup, `SignatureKeyPair` (`SecureMemory` secret keys), hedged `Sign` by default, deterministic `SignDeterministic`, and optional pure `context` (`<= 255` bytes):

```csharp
using Glacier.Codec.Cryptography.PostQuantum;

// Static helpers or crypto-agile factory:
using SignatureKeyPair kp = SignatureFactory.CreateKeyPair(SignatureAlgorithm.MlDsa87SlhDsaShake256s);
byte[] sig = kp.Sign("signed payload"u8, context: "MyApp.v1"u8);
bool valid = kp.Verify("signed payload"u8, sig, context: "MyApp.v1"u8);

// Direct span APIs (zero heap allocation):
ISignatureAlgorithm mldsa = MlDsaEngine.MlDsa65; // or MlDsa65 / MlDsa87 static helpers
Span<byte> pk = stackalloc byte[MlDsa65.PublicKeyBytes];   // 1,952 B
Span<byte> sk = stackalloc byte[MlDsa65.SecretKeyBytes];   // 4,032 B
Span<byte> sigSpan = stackalloc byte[MlDsa65.SignatureBytes]; // 3,309 B
MlDsa65.GenerateKeyPair(pk, sk);
MlDsa65.Sign(sk, "msg"u8, sigSpan, "ctx"u8);
bool ok = MlDsa65.Verify(pk, "msg"u8, sigSpan, "ctx"u8);

// Stateless hash-based SLH-DSA (FIPS 205) & custom hybrids:
ISignatureAlgorithm slh = SlhDsaShakeEngine.SlhDsaShake256s;
var customSig = SignatureFactory.Combine(MlDsaEngine.MlDsa65, SlhDsaShakeEngine.SlhDsaShake128f, "Custom.v1"u8);
```

| Algorithm (`SignatureAlgorithm`) | Standard / Hardness | NIST Level | Public Key | Secret Key | Signature |
| :--- | :--- | :---: | ---: | ---: | ---: |
| `MlDsa65` | FIPS 204 Module-LWE | 3 | 1,952 B | 4,032 B | 3,309 B |
| `MlDsa87` | FIPS 204 Module-LWE (CNSA 2.0) | 5 | 2,592 B | 4,896 B | 4,627 B |
| `SlhDsaShake128f` | FIPS 205 SHAKE256 Hash-Based (fast) | 1 | 32 B | 64 B | 17,088 B |
| `SlhDsaShake256f` | FIPS 205 SHAKE256 Hash-Based (fast) | 5 | 64 B | 128 B | 49,856 B |
| `SlhDsaShake256s` | FIPS 205 SHAKE256 Hash-Based (compact) | 5 | 64 B | 128 B | 29,792 B |
| `MlDsa87SlhDsaShake256s` | Dual-Assumption Hybrid (Default) | 5 | 2,656 B | 5,024 B | 34,419 B |

See [examples/Glacier.Codec.PqcExamples/Program.cs](../examples/Glacier.Codec.PqcExamples/Program.cs) for runnable samples.

---

## 5. Multi-Recipient PQC Envelope (`GlacierEnvelope`)

`GlacierEnvelope` (`Glacier.Codec.Cryptography.Envelope`) seals and streams `.gpqc` v1 envelopes with dual-PQC KEMs (`MlKem1024Hqc256` default), RFC 9106 `Argon2id` passphrase slots (`>= 64 MiB`, `>= 3` passes in production), BLAKE3 CMT-1 `CommittingAeadCipher`, `HeaderMac` binding, optional `"GSIG"` signature trailers (`SignatureCoversHeader`), and bounded-memory streaming.

```csharp
using Glacier.Codec.Cryptography.Envelope;
using Glacier.Codec.Cryptography.PostQuantum;

using KemKeyPair recipientKp = GlacierEnvelope.CreateKeyPair(); // MlKem1024Hqc256
using SignatureKeyPair signerKp = GlacierEnvelope.CreateSigningKeyPair(); // MlDsa87SlhDsaShake256s
using var signingCreds = new EnvelopeSigningCredentials(in signerKp);
using var trustedSigners = new EnvelopeVerifierSet().AddSigner(in signerKp);

using var recipients = new EnvelopeRecipientSet()
    .AddKem(in recipientKp)
    .AddPassphrase("correct horse battery staple".AsSpan());

// 1. Span or Stream encryption (sync & async):
byte[] sealedEnvelope = GlacierEnvelope.Encrypt(
    "classified payload"u8,
    recipients,
    associatedData: "doc-v1"u8,
    new EnvelopeEncryptionOptions { SigningCredentials = signingCreds });

// 2. DEK-less signature verification & unauthenticated header inspection:
EnvelopeHeaderInfo info = GlacierEnvelope.InspectHeader(sealedEnvelope);
bool sigOk = GlacierEnvelope.VerifySignature(sealedEnvelope, trustedSigners);

// 3. Strict signed decryption (buffers via VerifiedPlaintextSpool until GSIG verifies):
using var creds = new EnvelopeCredentialSet().AddKem(in recipientKp);
EnvelopeDecryptionOptions strictOpts = EnvelopeDecryptionOptions.CreateStrictSigned(trustedSigners);
byte[] plaintext = GlacierEnvelope.Decrypt(sealedEnvelope, creds, "doc-v1"u8, strictOpts);
```

Streaming and key-rotation methods:
- `Encrypt(Stream plaintext, Stream destination, ...)` / `EncryptAsync(...)`
- `Decrypt(Stream envelope, Stream destination, ...)` / `DecryptAsync(...)` (plus `TryDecrypt` on spans)
- `VerifySignature(Stream envelope, ...)` / `VerifySignatureAsync(...)`
- `RewrapRecipients(...)` / `RewrapRecipientsAsync(...)` — updates recipient slots under the existing DEK (unsigned envelopes only; throws `NotSupportedException` if signed)
- `RotateDataKey(...)` / `RotateDataKeyAsync(...)` (aliases `RekeyStream` / `RekeyStreamAsync`) — re-encrypts under a fresh CSPRNG `DEK` and `EnvelopeId`, supporting optional re-signing (`AllowDropSignatureOnRotate` / `AllowResignUnauthenticatedSource` policy guards).

See [docs/envelope-spec.md](envelope-spec.md) and [docs/pqc-signatures-spec.md](pqc-signatures-spec.md) for the complete specification.

---

## 6. Compression Codecs & Incremental Streams

### 6.1 LZ4 (`Lz4Codec`, `Lz4FrameCodec`, `Lz4FrameEncoderStream`, `Lz4FrameDecoderStream`)

- `Lz4Codec.Compress` / `Lz4Codec.Decompress`: Raw block codec (`ICompressionCodec`) with `Lz4CompressionLevel` (`Fast`, `Default`, `High`).
- `Lz4FrameCodec.EncodeFrame` / `Lz4FrameCodec.DecodeFrame` / `MaximumCompressedFrameSize`: Standard LZ4 Frame v1.6.2 format supporting concatenated/skippable frames and block/content xxHash32 checksums.
- `Lz4FrameEncoderStream` / `Lz4FrameDecoderStream`: True stateful incremental `Stream` codecs supporting arbitrary chunk sizes (1 B to multi-MB), cross-block history, and `maxDecompressedBytes` limits.
- `Lz4StreamCompressor` / `Lz4StreamDecompressor`: Stateless chunked `IStreamingCompressor` / `IStreamingDecompressor` adapters.

```csharp
using Glacier.Codec.Compression.Lz4;

Span<byte> dst = new byte[Lz4Codec.MaximumCompressedSize(src.Length)];
int compressedLen = Lz4Codec.Compress(src, dst, Lz4CompressionLevel.Default);
int restoredLen = Lz4Codec.Decompress(dst[..compressedLen], restored);

// True incremental LZ4 frame streaming:
using var ms = new MemoryStream();
using (var enc = new Lz4FrameEncoderStream(ms, contentChecksum: true, level: Lz4CompressionLevel.Default, leaveOpen: true))
{
    enc.Write(src);
    enc.Finish();
}
ms.Position = 0;
using var dec = new Lz4FrameDecoderStream(ms, maxDecompressedBytes: 64 * 1024 * 1024);
```

### 6.2 Zstandard (`ZstdCodec`, `ZstdEncoderStream`, `ZstdDecoderStream`)

RFC 8878 block/frame encoder and decoder (`ZstdCompressionLevel`: `Fast`, `Default`, `High`) supporting `Compressed_Block`, `RLE_Block`, and `Raw_Block`, RLE/1-stream/4-stream backward Huffman literals, predefined FSE sequences, 3-entry repeat offsets, concatenated/skippable frames, and xxHash64 content checksums:

```csharp
using Glacier.Codec.Compression.Zstd;

Span<byte> dst = new byte[ZstdCodec.MaximumCompressedSize(src.Length)];
int written = ZstdCodec.Compress(src, dst, ZstdCompressionLevel.Default);
int restoredBytes = ZstdCodec.Decompress(dst[..written], restored);

// True incremental Zstd streaming (256 KB sliding window, ArrayPool<T> buffer reuse):
using var outMs = new MemoryStream();
using (var zEnc = new ZstdEncoderStream(outMs, ZstdCompressionLevel.Default, contentChecksum: true, leaveOpen: true))
{
    zEnc.Write(src);
    zEnc.Finish();
}
outMs.Position = 0;
using var zDec = new ZstdDecoderStream(outMs, maxDecompressedBytes: 64 * 1024 * 1024);
```

`ZstdStreamCompressor` / `ZstdStreamDecompressor` remain available for stateless frame-per-chunk `IStreamingCompressor` / `IStreamingDecompressor` usage.

---

## 7. Memory Pools & Secret Handling

- **`UnmanagedSlabPool`:** Leases 64-byte cacheline-aligned unmanaged slabs across `64 KB`, `1 MB`, and `4 MB` tiers (`SlabLease` ref struct with pool-side lease token validation). Always dispose via `using` so `CryptographicOperations.ZeroMemory` scrubs the slab on return.
- **`SecureMemory`:** Wraps 64-byte aligned unmanaged secret buffers with `CreateAndWipeSource(Span<byte>)`, `ConstantTimeEquals(ReadOnlySpan<byte>)`, lock-free reference-counted leases, and guaranteed zero-wipe on `Dispose()`.

```csharp
using Glacier.Codec.Memory;

using SlabLease lease = UnmanagedSlabPool.Shared.Rent(65536);
Span<byte> scratch = lease.Span;

using SecureMemory secret = SecureMemory.CreateAndWipeSource(rawKeyBytes);
```

---

## 8. GPU Acceleration (`Glacier.Codec.Gpu` & CLI)

`Glacier.Codec.Gpu` accelerates fixed **64-byte single-block** batch hashing (CUDA) and **60-byte header + 4-byte nonce** proof-of-work prefix search for BLAKE3 and SHA-256 across NVIDIA CUDA (`nvcuda.dll` / `libcuda.so.1`, `.ptx` PTX ISA 8.4, `sm_75+`) and Windows Direct3D 12 DirectCompute (`cs_5_0` HLSL via direct COM vtable bindings `D3D12Native`, zero external trim dependencies). Multi-block arbitrary-length GPU streaming is intentionally omitted; use `Glacier.Codec` CPU SIMD paths for large buffers.

```csharp
using Glacier.Codec.Gpu;
using Glacier.Codec.Gpu.Engines;

if (GpuCryptographer.IsHardwareAccelerated) // IsCudaAvailable || IsD3D12Available
{
    uint[] matches = GpuCryptographer.SearchBlake3Nonce(
        header60Bytes,
        baseNonce: 0,
        targetZerosMask: 0x0000FFFF,
        searchCount: 10_000_000);
}

// Low-level backend control:
// - CUDA: GpuDevice, GpuBlake3Engine (HashBatch / SearchNonce), GpuSha256Engine (HashBatch / SearchNonce)
// - D3D12: GpuD3D12Engine (EnumerateAdapters / SearchNonceBlake3 / SearchNonceSha256)
```

### CLI Commands (`Glacier.Codec.Gpu.Cli`)

```powershell
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- info
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- search blake3 16 cuda
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- search sha256 16 d3d
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- bench
dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release -- bench-amd
```
