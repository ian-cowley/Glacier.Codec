# Security Policy

## Scope & Threat Model

`Glacier.Codec` implements symmetric authenticated encryption, hashing, memory-hard password key derivation, post-quantum KEMs/signatures, and container encryption in pure C# (`.NET 10.0`) with zero native C++ bindings.

- **Side-Channel & Constant-Time Discipline:**
  - `MlKemEngine`, `MlDsaEngine`, `SlhDsaShakeEngine`, `HqcEngine`, `X25519`, `XWing`, `Argon2id`, `Aes256Gcm`, and bitsliced scalar AES paths avoid secret-dependent branches and lookup tables, verified with paired `dudect` Welch *t*-tests (`Category=ConstantTime`).
  - All AEAD decrypt paths validate authentication tags in constant time (`CryptographicOperations.FixedTimeEquals`) before releasing plaintext and zero destination spans on mismatch.
- **Unmanaged Secret & Slab Lifetimes:**
  - `SecureMemory` and `SecureBuffer` hold expanded keys, `Argon2id` secrets, KEM/signature private keys, and signed-envelope staging in 64-byte aligned unmanaged memory with lock-free reference counting (`AcquireLease`) and `CryptographicOperations.ZeroMemory` scrubbing on disposal.
  - `UnmanagedSlabPool` tracks atomic `_activeLeaseToken` values to block double-returns and stale `SlabLease` access across copies.
- **Container & Streaming Safety (`GlacierEnvelope` `.gpqc` v1):**
  - Binds headers via `HeaderMac` and `EnvelopeFlags.SignatureCoversHeader` (`0x0002`), caps `Argon2id` slot work factors (`MaxArgon2idSlots = 4`), validates chunk lengths and trailing EOF bytes, and isolates unverified plaintext in `VerifiedPlaintextSpool` (4 MiB `SecureBuffer` + ephemeral `Aes256GcmSiv` delete-on-close spill) when `RequireSignatureBeforeRelease = true`.
  - Compression decoders (`Lz4FrameDecoderStream`, `ZstdDecoderStream`) enforce explicit `maxDecompressedBytes` limits against decompression bombs.
- **Zero Telemetry:** `Glacier.Codec` and `Glacier.Codec.Gpu` collect no metrics, make no network calls, and store no secrets.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.7.x` (.NET 10.0) | Yes |
| `1.6.x` (.NET 10.0) | Security fixes only |

## Reporting a Vulnerability

If you discover a cryptographic flaw, side-channel leak, parser bounds issue, or memory-lifetime bug in `Glacier.Codec`:

1. **Please do not open a public GitHub issue** with exploit details or failing key-recovery vectors.
2. Use **GitHub Private Vulnerability Reporting** under the **Security** tab of this repository to submit a confidential report.
3. Include reproduction steps, affected primitive or envelope version, and any suggested mitigation. We will acknowledge reports promptly and coordinate a fix before public disclosure.
