# GlacierEnvelope v1 (`.gpqc`) Cryptographic Specification

**Status:** Implemented (`v1.6.0`)

**Target Assembly:** `Glacier.Codec` (`net10.0`, `IsAotCompatible=true`, `IsTrimmable=true`, `TreatWarningsAsErrors=true`)  
**Namespace:** `Glacier.Codec.Cryptography.Envelope`

---

## 1. Design Goals & Threat Model

`GlacierEnvelope` (`.gpqc` v1) is a streaming, multi-recipient, crypto-agile post-quantum authenticated file/stream envelope built exclusively from `Glacier.Codec` primitives:

- **Post-Quantum & Hybrid KEMs:** Built-in `KemAlgorithm` variants (`1..11`) via `KemFactory`, defaulting to **`KemAlgorithm.MlKem1024Hqc256`** (pairing CNSA 2.0 `ML-KEM-1024` Module-LWE with HQC Round-4 `HQC-256` Quasi-Cyclic code-based hardness for zero shared mathematical assumptions; `KemAlgorithm.MlKem1024` is also available for pure CNSA 2.0 interop alongside 256-bit AEAD).
- **Memory-Hard Passphrase Slots:** RFC 9106 `Argon2id` with mandatory production cost floors (`>= 64 MiB`, `>= 3` passes, or `>= 2 GiB`, `>= 1` pass) and strict anti-DoS ceilings.
- **Key-Committing Streaming AEAD:** `CommittingAeadCipher` (BLAKE3 CMT-1 wrapping `Aes256GcmSiv` [default, RFC 8452], `Aes256Gcm`, or `XChaCha20Poly1305`), producing a 48-byte tag (`commitment[32] || innerTag[16]`) per chunk and per key-wrap slot.
- **Zero-Allocation / Zero-Retention Secrets:** `SecureMemory` and `UnmanagedSlabPool` for unmanaged secret handling (`SlabLease` on synchronous paths; `SecureBuffer : MemoryManager<byte>` backed by `SecureMemory` on `async` paths), `ReadOnlySpan<char>` / `ReadOnlySpan<byte>` passphrase inputs without `string` retention, and deterministic `CryptographicOperations.ZeroMemory` in `finally` blocks.

### Security Guarantees
1. **IND-CCA2 / INT-CTXT / CMT-1 Key Commitment:** Neither an external attacker nor a malicious sender can cause two distinct keys or recipient slots to decrypt the same ciphertext, nor forge/strip/downgrade header or chunk metadata. Note that in **unsigned** multi-recipient envelopes (`Flags = 0`), every authorized recipient unwraps the same `DEK`, so fellow recipients share the symmetric `PayloadKey`/`HeaderMacKey` and could forge chunks or headers; require a `"GSIG"` sender signature (`EnvelopeDecryptionOptions.CreateStrictSigned(...)` / `RequireSignature = true`) whenever multi-recipient insider forgery must be prevented.
2. **Tag-Before-Release:**
   - **Streaming (`Stream`):** No decrypted plaintext byte of chunk $i$ is written to the caller's `destination` stream until chunk $i$'s 48-byte CMT-1 tag has been verified in constant time inside an internal unmanaged staging buffer (and for the final chunk, until `"GSIG"` trailer / trailing-EOF has also been verified). When `EnvelopeDecryptionOptions.RequireSignatureBeforeRelease = true` (or `CreateStrictSigned(...)`), `VerifiedPlaintextSpool` stages up to `4 MiB` in unmanaged `SecureBuffer`s and transparently spills larger payloads to an ephemerally `Aes256GcmSiv`-encrypted temporary file (`FileOptions.DeleteOnClose`) until the `"GSIG"` signature authenticates cleanly before flushing plaintext to `destination`.
   - **In-Memory (`Span` / `TryDecrypt`):** All chunks (and any `"GSIG"` trailer) are verified into an internal unmanaged buffer (`SlabLease` or `SecureMemory`) and **zero bytes** are copied into caller `destination` (and no caller buffer-size exception or output array allocation occurs) until 100% of the envelope authenticates cleanly.
3. **Oracle-Free Error Handling:** All cryptographic, header-bound, KEM decapsulation, key-wrap, `HeaderMac`, chunk-tag, truncation, and trailing-byte failures surface as `CryptographicException` with a single uniform message (`"GlacierEnvelope authentication or decryption failed."`).
4. **Honest Rotation Semantics:** `RewrapRecipients` explicitly updates only the header access table under the **existing** DEK (and cannot revoke an adversary who captured the prior header/DEK). Full cryptographic revocation requires `RotateDataKey` / `RekeyStream`, which generates a fresh `DEK` and `EnvelopeId` and re-encrypts the entire stream.

---

## 2. Binary Wire Format (`.gpqc` v1)

All multi-byte integers are encoded in **Little-Endian (LE)** byte order.

### 2.1 Top-Level Layout

```text
+------------------------------------------+
| FixedHeader                    (36 B)    |
+------------------------------------------+
| RecipientSlot[0]               (var)     |
| ...                                      |
| RecipientSlot[RecipientCount-1](var)     |
+------------------------------------------+
| HeaderMac                      (32 B)    |
+------------------------------------------+
| ChunkFrame[0]                  (var)     |
| ...                                      |
| ChunkFrame[M-1] (isFinal=1)    (var)     |
+------------------------------------------+
| [Optional `"GSIG"` Signature Trailer if Flag bit 0] |  <-- See §7 (`EnvelopeFlags.HasSignatureTrailer`)
+------------------------------------------+
```

### 2.2 Fixed Header (36 Bytes)

| Offset | Size | Field | Type | Constraints / Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `0..3` | 4 | `Magic` | `byte[4]` | ASCII `"GPQC"` (`0x47, 0x50, 0x51, 0x43`) |
| `4..5` | 2 | `FormatVersion` | `uint16` | Must equal `1` (`0x0001`) |
| `6..7` | 2 | `Flags` | `uint16` | `EnvelopeFlags` bitmask. Bit `0` (`0x0001`): `HasSignatureTrailer`; Bit `1` (`0x0002`, v1.6.0+): `SignatureCoversHeader` (only valid with bit `0`; binds `FixedHeader \|\| AllRecipientSlots` into DEK-less signature verification). Bits `2..15` reserved (must be `0`). |
| `8` | 1 | `AeadAlgorithm` | `byte` | `1 = Aes256Gcm`, `2 = XChaCha20Poly1305`, `3 = Aes256GcmSiv` (default `3`). Any other value rejected. |
| `9..11` | 3 | `Reserved1` | `byte[3]` | Must be `0x00, 0x00, 0x00`. Non-zero rejected. |
| `12..15` | 4 | `ChunkSize` | `uint32` | Plaintext chunk size in bytes. Bounds: `[MinChunkSize, MaxChunkSize]` = `[4096, 4_194_304]` (4 KiB .. 4 MiB). Default: `65_536` (64 KiB). |
| `16..31` | 16 | `EnvelopeId` | `byte[16]` | 128-bit CSPRNG identifier generated fresh per `Encrypt` / `RotateDataKey`. Preserved across `RewrapRecipients`. |
| `32..33` | 2 | `RecipientCount` | `uint16` | Bounds: `[1, MaxRecipientCount]` = `[1, 64]`. `0` or `> 64` rejected. |
| `34..35` | 2 | `Reserved2` | `byte[2]` | Must be `0x00, 0x00`. Non-zero rejected. |

**Header Size DoS Limit:** Total header length (`36 + sum(slot lengths) + 32`) MUST NOT exceed `MaxHeaderBytes = 4_194_304` (4 MiB). Any header exceeding this bound is rejected immediately before allocating recipient buffers.

### 2.3 Recipient Slot Wire Format

Each of the `RecipientCount` slots has the following 6-byte outer prefix:

| Offset | Size | Field | Type | Constraints / Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `0` | 1 | `SlotType` | `byte` | `1 = PqcKem`, `2 = Argon2idPassphrase`. Any other value rejected before reading body. |
| `1` | 1 | `SlotFlags` | `byte` | Must be `0x00` in v1. Non-zero rejected before reading body. |
| `2..5` | 4 | `SlotBodyLength` | `uint32` | Exact byte length of the following slot body. Validated per-type (exact size check) AND against remaining `MaxHeaderBytes` budget **before** allocating or reading body bytes. |
| `6..` | `SlotBodyLength` | `SlotBody` | `byte[]` | Type-specific body. Parser MUST verify exact consumption of `SlotBodyLength` bytes. |

#### 2.3.1 SlotType `1`: `PqcKem` Body

- **Pre-Allocation Validation:** Read the 1-byte `KemAlgorithm` first (or validate `SlotBodyLength` against the exact range `[129 + MinKemCt .. 129 + MaxBuiltInKemCt]`, where `MaxBuiltInKemCt = 23_264` for `MlKem1024FrodoKem1344`), resolve `kem` via `KemFactory.TryCreate(kemAlg, out var kem)`, and verify `SlotBodyLength == 129 + kem.CiphertextSizeInBytes` **before** allocating the slot body buffer. (Eliminates unauthenticated 4 MiB slot allocations.)
- **Duplicate `KeyId` Rejection:** All `PqcKem` slots in a single envelope MUST have distinct `KeyId`s. Both `Encrypt` and `Decrypt`/`InspectHeader` MUST reject duplicate `KeyId`s within the same header (prevents 64x cloned-`KeyId` decapsulation DoS).

| Offset | Size | Field | Type | Constraints / Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `0` | 1 | `KemAlgorithm` | `byte` | Must resolve via `KemFactory.TryCreate` (`1..11`; `CustomHybrid = 255` rejected). Default: `11` (`MlKem1024Hqc256`). |
| `1..32` | 32 | `KeyId` | `byte[32]` | Envelope-salted recipient key identifier: `BLAKE3("Glacier.Envelope.v1.SlotKeyId" || EnvelopeId[16] || KemAlgorithm(1) || PublicKey)`. |
| `33..36` | 4 | `KemCiphertextLength` | `uint32` | Must equal `kem.CiphertextSizeInBytes` AND `SlotBodyLength` must equal `129 + KemCiphertextLength`. |
| `37..` | `KemCtLen` | `KemCiphertext` | `byte[]` | Output of `kem.Encapsulate(publicKey, ...)`. |
| `+0..+11` | 12 | `WrapNonce` | `byte[12]` | 96-bit CSPRNG nonce for `Aes256GcmSiv` CMT-1 key wrap. |
| `+12..+43` | 32 | `WrappedDek` | `byte[32]` | Encrypted 32-byte `DEK`. |
| `+44..+91` | 48 | `WrapTag` | `byte[48]` | BLAKE3 CMT-1 tag (`commitment[32] || gcmSivTag[16]`). |

*Note on `KeyId` Privacy & UKS Resistance:* Including `EnvelopeId` in `KeyId` makes recipient slots unlinkable across distinct envelopes to observers lacking the recipient's public key, while binding `KeyId` into the KEK and `WrapAad` prevents key-ID spoofing and unknown-key-share (UKS) transplantation.

#### 2.3.2 SlotType `2`: `Argon2idPassphrase` Body

- **Pre-Allocation Validation:** `SlotBodyLength` MUST equal **`137` bytes** (`4 + 4 + 4 + 1 + 32 + 12 + 32 + 48`). Any other length is rejected immediately without allocation.
- **Per-Envelope Argon2id Slot Cap & Cumulative Work Budget:** To prevent `64x` Argon2id CPU/RAM DoS amplification, an envelope MAY contain at most **`EnvelopeConstants.MaxArgon2idSlots = 8`** Type 2 slots on the wire (`Encrypt` enforces `<= 8`), while `EnvelopeDecryptionOptions.MaxArgon2idSlots` defaults to **`4`** (configurable up to `8`) and `EnvelopeDecryptionOptions.MaxTotalArgon2idWorkKbIterations` caps `sum(MemoryKb * Iterations)` across attempted derivations (default `524_288 * 16 = 8_388_608` KiB·iterations). Exceeding these bounds is rejected **before** running any Argon2id derivation.

| Offset | Size | Field | Type | Constraints / Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `0..3` | 4 | `Iterations` | `uint32` | Argon2id passes $t$. |
| `4..7` | 4 | `MemoryKb` | `uint32` | Argon2id memory $m$ in KiB. |
| `8..11` | 4 | `Parallelism` | `uint32` | Argon2id lanes $p$. |
| `12` | 1 | `SaltLength` | `byte` | Must equal `32` in v1. |
| `13..44` | 32 | `Salt` | `byte[32]` | 256-bit CSPRNG salt. |
| `45..56` | 12 | `WrapNonce` | `byte[12]` | 96-bit CSPRNG nonce for `Aes256GcmSiv` CMT-1 key wrap. |
| `57..88` | 32 | `WrappedDek` | `byte[32]` | Encrypted 32-byte `DEK`. |
| `89..136` | 48 | `WrapTag` | `byte[48]` | BLAKE3 CMT-1 tag (`commitment[32] || gcmSivTag[16]`). |

**Mandatory RFC 9106 Argon2id Floors & Anti-DoS Ceilings (Symmetric on Encrypt & Decrypt):**
- **Production Cost Floor** (enforced on **both** `Encrypt` and `Decrypt` / `RewrapRecipients` / `RotateDataKey` unless caller explicitly sets `AllowUnsafeWeakArgon2idForTesting = true`):
  - `Parallelism >= 1` and `MemoryKb >= 8 * Parallelism` (RFC 9106 structural invariant), AND
  - Either (`MemoryKb >= 65_536` [64 MiB] AND `Iterations >= 3`) [RFC 9106 §4.2 uniform memory profile], OR (`MemoryKb >= 2_097_152` [2 GiB] AND `Iterations >= 1`) [RFC 9106 §4.1 primary profile].
- **Testing Floor** (only when `AllowUnsafeWeakArgon2idForTesting = true`):
  - `Iterations >= 1`, `Parallelism >= 1`, `MemoryKb >= 8 * Parallelism`.
- **Anti-DoS Upper Ceilings** (enforced ALWAYS, configurable down on `EnvelopeDecryptionOptions` up to hard absolute caps):
  - `Iterations <= MaxArgon2idIterations` (default decrypt limit: `16`, absolute hard cap: `32`)
  - `MemoryKb <= MaxArgon2idMemoryKb` (default decrypt limit: `524_288` [512 MiB], absolute hard cap: `2_097_152` [2 GiB])
  - `Parallelism <= MaxArgon2idParallelism` (default & absolute hard cap: `16`)
  - *Note:* RFC 9106 §4.1 (`2 GiB, t = 1`) exceeds the default `512 MiB` decrypt DoS limit; callers deliberately using the 2 GiB profile MUST set `MaxArgon2idMemoryKb = 2_097_152` in `EnvelopeDecryptionOptions`.

### 2.4 Header Commitment MAC (`HeaderMac`, 32 Bytes)

Immediately after `RecipientSlot[RecipientCount - 1]`, the header ends with a 32-byte keyed BLAKE3 MAC (`HeaderMac`) authenticating the entire header, recipient table, and optional caller-supplied associated data (`CallerAad`):

```text
CallerAadDigest = BLAKE3("Glacier.Envelope.v1.CallerAad" || LE64(callerAad.Length) || callerAad)
HeaderMacKey    = BLAKE3_Keyed(key: DEK, input: "Glacier.Envelope.v1.HeaderMacKey" || EnvelopeId[16])
HeaderMac       = BLAKE3_Keyed(key: HeaderMacKey, input: FixedHeader[36] || AllRecipientSlotsBytes || CallerAadDigest[32])
```

Decoders **MUST** verify `HeaderMac` in constant time (`CryptographicOperations.FixedTimeEquals`) immediately after unwrapping `DEK` and **before** reading or allocating payload chunk buffers.

---

## 3. Key Hierarchy & Domain Separation

All key derivations use `Blake3Hasher.HashKeyed` (32-byte key -> 32-byte output) or unkeyed `Blake3Hasher.Hash` with distinct ASCII domain prefixes. No derived key is ever reused across distinct cryptographic purposes.

```text
CSPRNG (32B) -> DEK
  |-- BLAKE3_Keyed(DEK, "Glacier.Envelope.v1.PayloadKey.." || EnvelopeId[16]) -> PayloadKey (32B)
  |-- BLAKE3_Keyed(DEK, "Glacier.Envelope.v1.HeaderMacKey" || EnvelopeId[16]) -> HeaderMacKey (32B)

ImmutableHeaderParams = FixedHeader[0..32] || FixedHeader[34..36]
  (Magic || Version || Flags || AeadAlgorithm || Reserved1 || ChunkSize || EnvelopeId || Reserved2)
  Note: RecipientCount (offset 32..33) is authenticated by HeaderMac, NOT ImmutableHeaderDigest,
        so RewrapRecipients can alter the recipient list without invalidating existing payload chunks.

HeaderAadDigest = BLAKE3("Glacier.Envelope.v1.HeaderAad" || ImmutableHeaderParams[34] || CallerAadDigest[32])
```

### 3.1 PQC KEM Slot KEK & Wrap AAD

Note: Built-in KEMs produce shared secrets of varying lengths (`24 B` for `FrodoKem976Aes`, `32 B` for ML-KEM/X-Wing/Frodo-1344/Hybrid, `64 B` for `Hqc128/192/256`), whereas `Blake3Hasher.HashKeyed` requires an exact 32-byte key. Therefore, `ss` is first domain-separated and normalized to 32 bytes via unkeyed BLAKE3:

1. `kem.Encapsulate(recipientPk, kemCt, ss)` (or `keyPair.Decapsulate(kemCt, ss)`).
2. `ssKey[32] = BLAKE3("Glacier.Envelope.v1.KemSs" || LE32(ss.Length) || ss)`.
3. `KeyId[32] = BLAKE3("Glacier.Envelope.v1.SlotKeyId" || EnvelopeId[16] || (byte)kemAlg || recipientPk)`.
4. `KemCtDigest[32] = BLAKE3(kemCt)`.
5. `KEK[32] = BLAKE3_Keyed(key: ssKey, input: "Glacier.Envelope.v1.KemKek" || ImmutableHeaderParams[34] || CallerAadDigest[32] || LE32(slotIndex) || (byte)kemAlg || KeyId[32] || KemCtDigest[32])`.
6. `WrapAad = "Glacier.Envelope.v1.KemWrapAad" || ImmutableHeaderParams[34] || CallerAadDigest[32] || LE32(slotIndex) || SlotType(1) || SlotFlags(0) || (byte)kemAlg || KeyId[32] || KemCtDigest[32]`.
7. Wrap `DEK` using `CommittingAead.Encrypt(KEK, WrapNonce, DEK, WrappedDek, WrapTag, WrapAad, CommittingAeadAlgorithm.Aes256GcmSiv)`.
8. Scrub `ss`, `ssKey`, and `KEK` in `finally`.

### 3.2 Argon2id Passphrase Slot KEK & Wrap AAD

1. Convert `ReadOnlySpan<char>` passphrase to UTF-8 bytes inside `SecureMemory` (or read `ReadOnlySpan<byte>` directly), scrubbing immediately in `finally`.
2. `ArgonAd = "Glacier.Envelope.v1.Argon2idSlot" || EnvelopeId[16] || LE32(slotIndex) || LE32(iterations) || LE32(memoryKb) || LE32(parallelism) || ImmutableHeaderParams[34]`.
3. `argonKey[32] = Argon2id.DeriveKey(passwordUtf8, salt[32], secret: empty, associatedData: ArgonAd, iterations, memoryKb, parallelism)`.
4. `KEK[32] = BLAKE3_Keyed(key: argonKey, input: "Glacier.Envelope.v1.Argon2Kek" || ImmutableHeaderParams[34] || CallerAadDigest[32] || LE32(slotIndex) || salt[32])`.
5. `WrapAad = "Glacier.Envelope.v1.ArgonWrapAad" || ImmutableHeaderParams[34] || CallerAadDigest[32] || LE32(slotIndex) || SlotType(2) || SlotFlags(0) || LE32(iterations) || LE32(memoryKb) || LE32(parallelism) || salt[32]`.
6. Wrap `DEK` using `CommittingAead.Encrypt(KEK, WrapNonce, DEK, WrappedDek, WrapTag, WrapAad, CommittingAeadAlgorithm.Aes256GcmSiv)`.
7. Scrub `argonKey` and `KEK` in `finally`.

---

## 4. Streaming Chunked AEAD Framing

### 4.1 Chunk Frame Layout

Each payload chunk `i` (`0, 1, 2, ...`, checked `uint64`) has wire layout:

```text
+--------------------+------------------------+------------------+------------------+
| ChunkFlags (1 B)   | PlaintextLength (4 B)  | Ciphertext (L B) | CMT-1 Tag (48 B) |
+--------------------+------------------------+------------------+------------------+
```

- `ChunkFlags`:
  - `0x00`: Non-final chunk. **MUST** satisfy `PlaintextLength == Header.ChunkSize`.
  - `0x01`: Final chunk. **MUST** satisfy `0 <= PlaintextLength <= Header.ChunkSize`.
  - Any value other than `0x00` or `0x01` is rejected immediately.
- `PlaintextLength` (`uint32` LE): exact byte length $L$ of `Ciphertext` (never exceeds `Header.ChunkSize <= 4 MiB`).

### 4.2 Deterministic Per-Chunk Nonce & AAD

- **12-byte Nonce** (`Aes256GcmSiv` / `Aes256Gcm`):
  - `nonce[0..7]`  = `LE64(chunkIndex)`
  - `nonce[8]`     = `isFinal ? 0x01 : 0x00`
  - `nonce[9..11]` = `EnvelopeId[0..2]`
- **24-byte Nonce** (`XChaCha20Poly1305`):
  - `nonce[0..11]`  = `EnvelopeId[0..11]`
  - `nonce[12..19]` = `LE64(chunkIndex)`
  - `nonce[20]`     = `isFinal ? 0x01 : 0x00`
  - `nonce[21..23]` = `EnvelopeId[12..14]`

- **Chunk AAD (45 bytes):**
  - `aad[0..31]`  = `HeaderAadDigest` (32 bytes, binding `ImmutableHeaderParams` and `CallerAadDigest`)
  - `aad[32..39]` = `LE64(chunkIndex)` (8 bytes)
  - `aad[40]`     = `ChunkFlags` (`0x00` or `0x01`)
  - `aad[41..44]` = `LE32(PlaintextLength)` (4 bytes)

### 4.3 Boundary Conditions & Stream Reading Invariants

1. **Empty Payload (`0` bytes):**
   - Encoder emits exactly **1** chunk (`chunkIndex = 0`, `ChunkFlags = 0x01`, `PlaintextLength = 0`, `Ciphertext = 0 B`, `Tag = 48 B`).
2. **Exact Chunk Boundary (`k * ChunkSize` bytes, $k \ge 1$):**
   - Encoder performs a **1-byte lookahead** using a separate 1-byte stack/local buffer (`stackalloc byte[1]` or local `byte`), NEVER inflating the `UnmanagedSlabPool.Shared.Rent(chunkSize)` rental to `chunkSize + 1` (so `MaxChunkSize == HugeSlabSize` stays within the 4 MiB pool tier):
     - If EOF (`0` lookahead bytes), `isFinal = true` on chunk `k - 1` (`L = ChunkSize`, no trailing 0-byte chunk).
     - If `1` lookahead byte exists, `isFinal = false` on chunk `k - 1` and the carried byte starts chunk `k`.
   - Guarantees `Span`-based and `Stream`-based `Encrypt` produce **byte-for-byte identical** envelopes across `0`, `ChunkSize - 1`, `ChunkSize`, and `ChunkSize + 1` payloads.
   - Decoder accepts `0 <= L <= ChunkSize` on any `ChunkFlags == 0x01` chunk and requires `L == ChunkSize` on any `ChunkFlags == 0x00` chunk.
3. **Strict `Stream.ReadExactly` & Trailing Bytes:**
   - All fixed reads (header prefix, slot body, header MAC, chunk header, ciphertext, tag) MUST use `Stream.ReadExactly` (looping until all requested bytes arrive or EOF, throwing `CryptographicException` on premature EOF).
   - After reading the final chunk (`ChunkFlags == 0x01`), decoder MUST probe 1 byte from the input stream **before** releasing the final chunk's plaintext to `destination`: if the stream is NOT at EOF (`bytesRead > 0`), decoder MUST throw `CryptographicException` without writing the final chunk.
4. **Tag-Before-Release & Buffer Isolation Invariants:**
   - **Synchronous `Stream`:** Uses `UnmanagedSlabPool.Shared.Rent(chunkSize)` (`SlabLease`) for ciphertext and plaintext staging; plaintext is written to `destination` only after `CommittingAeadCipher.Decrypt` returns `true` (and EOF verified on the final chunk).
   - **Asynchronous `Stream` (`*Async`):** Since `SlabLease` is a `ref struct` and cannot cross `await`, async paths use an internal `SecureBuffer : MemoryManager<byte>` backed by `SecureMemory` (64B-aligned unmanaged RAM), wiping and freeing via `CryptographicOperations.ZeroMemory` in `finally` — zero managed `byte[]` plaintext/key retention.
   - **In-Memory `Span` (`Decrypt` / `TryDecrypt`):**
     - Rejects `envelope.Overlaps(destination)` (`ArgumentException`).
     - Pre-scans chunk frame headers (`ChunkFlags`, `PlaintextLength`) to validate structural framing, exact `envelope.Length` match (zero trailing bytes), and compute `totalPlaintextLength` in `O(numChunks)` without decrypting.
     - For `TryDecrypt`: if `destination.Length < totalPlaintextLength`, returns `false` (`bytesWritten = 0`) with 0 bytes touched in `destination`. For `Decrypt`: throws `ArgumentException` if `destination.Length < totalPlaintextLength`.
     - Decrypts all chunks into an internal unmanaged staging buffer (`SlabLease` for `<= 4 MiB`, `SecureMemory` for `> 4 MiB`), and **only after every chunk tag succeeds** copies `staging[..totalPlaintextLength]` to `destination`. On any authentication failure, `TryDecrypt` returns `false` (`bytesWritten = 0`) and `Decrypt` throws `CryptographicException`, with **zero plaintext bytes ever written to `destination`**.

---

## 5. Multi-Recipient Semantics, Oracles, & Key Rotation

### 5.1 Multi-Recipient Slot Resolution (Oracle-Free & DoS-Ordered)

- **Try Order:** PQC KEM credentials are ALWAYS evaluated across matching KEM slots **before** any Argon2id passphrase slot is evaluated, so KEM recipients never incur Argon2id cost.
- **KEM Credentials (`KemKeyPair`):**
  - Compute `expectedKeyId = ComputeSlotKeyId(envelopeId, keyPair.Algorithm, keyPair.PublicKey)`.
  - Match the unique slot where `slot.Type == PqcKem && slot.KemAlgorithm == keyPair.Algorithm && FixedTimeEquals(slot.KeyId, expectedKeyId)` (duplicates already rejected).
  - Run `keyPair.Decapsulate(slot.KemCiphertext, ss)` -> `ssKey` -> `KEK` -> `CommittingAead.Decrypt(..., candidateDek)`, always scrubbing `ss`, `ssKey`, `KEK` in `finally`.
- **Passphrase Credentials:**
  - Evaluate `Argon2idPassphrase` slots (at most `MaxArgon2idSlots = 8`); derive `argonKey`, `KEK`, and run `CommittingAead.Decrypt(..., candidateDek)`. Scrub all intermediates in `finally`.
- If a slot unwraps `candidateDek`, verify `HeaderMac(candidateDek)` before accepting. If `HeaderMac` fails or no credential unwraps a valid `DEK`, scrub `candidateDek` and throw `CryptographicException("GlacierEnvelope authentication or decryption failed.")`.

### 5.2 Honest Rotation: `RewrapRecipients` vs `RotateDataKey` / `RekeyStream`

| Operation | Generates Fresh DEK & EnvelopeId? | Re-encrypts Payload Chunks? | Revokes Adversary Who Captured Old Header/DEK? | Use Case |
| :--- | :---: | :---: | :---: | :--- |
| **`RewrapRecipients` / `RewrapRecipientsAsync`** | **No** (reuses existing `DEK` & `EnvelopeId`) | **No** (preserves `Flags`, `AeadAlgorithm`, `ChunkSize`, `EnvelopeId`, and `CallerAad`; verifies every chunk's CMT-1 tag + trailing EOF while copying chunks verbatim with new recipient table & `HeaderMac`) | **NO** — An adversary with the prior `.gpqc` header + prior key can still unwrap `DEK` and decrypt both old and new files. | Adding/updating authorized recipients without re-encrypting multi-GB payload. |
| **`RotateDataKey` / `RotateDataKeyAsync` (`RekeyStream`)** | **Yes** (fresh CSPRNG `DEK` + `EnvelopeId`) | **Yes** (streams-decrypts old chunks and streams-encrypts new chunks under fresh `DEK` & nonces) | **Yes** (for rotated ciphertext; prior ciphertext snapshots already captured by an adversary remain readable under the old DEK) | True key rotation / recipient revocation for newly encrypted data. |

- On non-seekable `Stream` destinations in `RewrapRecipients`, the new header is written first, followed by chunk-by-chunk verified ciphertext copies; if a corrupted chunk is encountered mid-stream, `destination` will contain only partial ciphertext and `CryptographicException` is thrown.
- API XML documentation MUST prominently state the security boundary of `RewrapRecipients`.

---

## 6. C# API Surface & Ergonomics

All public types reside in `Glacier.Codec.Cryptography.Envelope`, fully Native AOT & trimming compatible (zero reflection):

- `EnvelopeConstants` — wire constants, defaults (`DefaultKemAlgorithm = KemAlgorithm.MlKem1024Hqc256`, `DefaultAeadAlgorithm = CommittingAeadAlgorithm.Aes256GcmSiv`, `DefaultChunkSize = 65536`), and bounds (`MinChunkSize = 4096`, `MaxChunkSize = 4_194_304`, `MaxRecipientCount = 64`, `MaxArgon2idSlots = 8`, `MaxHeaderBytes = 4_194_304`, `MinArgon2idMemoryKb = 65_536`, `MinArgon2idIterations = 3`, `DefaultMaxArgon2idMemoryKb = 524_288`, `HardMaxArgon2idMemoryKb = 2_097_152`, `DefaultMaxArgon2idIterations = 16`, `HardMaxArgon2idIterations = 32`, `MaxArgon2idParallelism = 16`).
- `EnvelopeFlags : ushort` — `[Flags]` (`None = 0`, `HasSignatureTrailer = 1`, `SignatureCoversHeader = 2`).
- `EnvelopeRecipientType : byte` — `PqcKem = 1`, `Argon2idPassphrase = 2`.
- `EnvelopeArgon2idParameters` — `{ Iterations, MemoryKb, Parallelism }` with `EnvelopeArgon2idParameters.Default = (Iterations: 3, MemoryKb: 65_536, Parallelism: 4)` (RFC 9106 §4.2) and symmetric RFC 9106 validation.
- `EnvelopeEncryptionOptions` — `AeadAlgorithm`, `ChunkSize`, `AllowUnsafeWeakArgon2idForTesting` (`false` by default), `SigningCredentials`, `AllowDropSignatureOnRotate`, and `AllowResignUnauthenticatedSource`.
- `EnvelopeDecryptionOptions` — `MaxChunkSize`, `MaxRecipientCount`, `MaxHeaderBytes`, `MaxArgon2idSlots` (default `4`), `MaxTotalArgon2idWorkKbIterations` (default `8_388_608`), `MaxArgon2idMemoryKb`, `MaxArgon2idIterations`, `MaxArgon2idParallelism`, `AllowUnsafeWeakArgon2idForTesting`, `ExpectedSigners`, `RequireSignature`, `AllowUnverifiedSignatureTrailer`, `RequireSignatureBeforeRelease`, and `CreateStrictSigned(EnvelopeVerifierSet)`.
- `EnvelopeRecipientSet : IDisposable` — collects KEM public keys (`AddKem(KemAlgorithm, ReadOnlySpan<byte> publicKey)`) and passphrases (`AddPassphrase(ReadOnlySpan<char>)` / `AddPassphrase(ReadOnlySpan<byte>)`, encoded into `SecureMemory`, zeroed on `Dispose()`).
- `EnvelopeCredentialSet : IDisposable` — holds decryption credentials:
  - `AddKem(in KemKeyPair keyPair)` and `AddKem(KemAlgorithm algorithm, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> secretKey)` **copy** `publicKey` and `secretKey` into `EnvelopeCredentialSet`-owned `SecureMemory` (preventing use-after-dispose if caller disposes `KemKeyPair` early).
  - `AddPassphrase(ReadOnlySpan<char>)` / `AddPassphrase(ReadOnlySpan<byte>)` stored in `SecureMemory`, scrubbed on `Dispose()`.
- `EnvelopeHeaderInfo` & `EnvelopeRecipientInfo` — **unauthenticated** parsed header summary returned by `InspectHeader` (clearly documented as unauthenticated until `Decrypt` verifies `HeaderMac`).
- `GlacierEnvelope` (static class):
  - **Span / In-Memory**:
    - `Encrypt(ReadOnlySpan<byte> plaintext, Span<byte> destination, ...)` / `TryEncrypt(...)` / `byte[] Encrypt(...)` (checks `!plaintext.Overlaps(destination)`)
    - `Decrypt(ReadOnlySpan<byte> envelope, Span<byte> destination, ...)` / `TryDecrypt(...)` / `byte[] Decrypt(...)` (checks `!envelope.Overlaps(destination)`)
    - `GetMaxEncryptedLength(long plaintextLength, int headerByteLength, int chunkSize)`:
      Uses `Math.DivRem(plaintextLength, chunkSize, out long rem)` with `checked`:
      - `plaintextLength == 0`: `chunkCount = 1`, `frameBytes = 53`
      - `plaintextLength > 0`: `chunkCount = quot + (rem > 0 ? 1 : 0)`, `frameBytes = checked(plaintextLength + chunkCount * 53L)`
      - `total = checked((long)headerByteLength + frameBytes)`
  - **Streaming (Sync & Async)**:
    - `Encrypt(Stream plaintext, Stream destination, ...)` / `EncryptAsync(...)`
    - `Decrypt(Stream envelope, Stream destination, ...)` / `DecryptAsync(...)`
  - **Rotation**:
    - `RewrapRecipients(...)` / `RewrapRecipientsAsync(...)`
    - `RotateDataKey(...)` / `RotateDataKeyAsync(...)` (plus `RekeyStream` / `RekeyStreamAsync` delegating aliases)
  - **Inspection**:
    - `InspectHeader(ReadOnlySpan<byte> envelope, ...)` / `InspectHeader(Stream envelope, ...)` (enforces `MaxHeaderBytes`, slot bounds, and duplicate `KeyId` rejection; returns unauthenticated `EnvelopeHeaderInfo`)
  - Single-recipient convenience overloads for `in KemKeyPair` / `(KemAlgorithm, ReadOnlySpan<byte> publicKey)` and `ReadOnlySpan<char>` / `ReadOnlySpan<byte>` passphrases (zero `string` allocations).

---

## 7. Embedded Post-Quantum Signature Trailer (`"GSIG"`, Active in v1.5.0+)

Activated in `Glacier.Codec` v1.5.0 and hardened with DEK-less header binding in v1.6.0 (preserving 100% backward compatibility with `Flags = 0` unsigned envelopes and legacy v1.5.0 `Flags = 0x0001` envelopes):
- `EnvelopeFlags.HasSignatureTrailer = 0x0001` signals an embedded post-quantum `"GSIG"` trailer immediately following the final `ChunkFrame`; `EnvelopeFlags.SignatureCoversHeader = 0x0002` (set by all v1.6.0+ writers alongside `HasSignatureTrailer`) binds `FixedHeader || AllRecipientSlotsBytes` into the DEK-less verification transcript. Unknown flag bits `(flags & ~0x0003) != 0`, or `SignatureCoversHeader` without `HasSignatureTrailer`, remain fail-closed (`CryptographicException`).
- Supported wire algorithms: built-in NIST FIPS 204 `ML-DSA` (`MlDsa65`, `MlDsa87`), NIST FIPS 205 `SLH-DSA` (`SlhDsaShake128f`, `SlhDsaShake256f`, `SlhDsaShake256s`), and CNSA 2.0 hybrid `MlDsa87SlhDsaShake256s` (`CustomHybrid = 255` is rejected on wire headers).
- Trailer wire layout:
  `TrailerMagic("GSIG")[4] || TrailerVersion(1)[1] || SigAlgorithm[1] || SignerKeyId[32] || SigLen(LE32)[4] || SignatureBytes[SigLen]` (`SigLen <= 65536`, fixed overhead `42 B`, total `<= 65578 B`).
- **Signed Transcript:**
  - **v1.6.0+ (`SignatureCoversHeader` set):** `HeaderDigest[32] = BLAKE3("Glacier.Envelope.v2.HeaderDigest"u8 || FixedHeader[36] || AllRecipientSlotsBytes)` and `ChunkTranscriptDigest` is initialized with `"Glacier.Envelope.v2.ChunkTranscript"u8 || HeaderDigest[32] || HeaderMac[32]`, then absorbs every chunk's index, flags, plaintext length, deterministic nonce, ciphertext, and tag.
  - **Legacy v1.5.0 (`SignatureCoversHeader` unset):** `ChunkTranscriptDigest` is initialized with `"Glacier.Envelope.v1.ChunkTranscript"u8 || HeaderMac[32]` and absorbs the same per-chunk records.
  - Both paths sign `BLAKE3("Glacier.Envelope.v1.SignatureTranscript" || HeaderMac[32] || ChunkTranscriptDigest[32])` with pure context `"Glacier.Envelope.v1.Sig"u8`.
- Because `Flags` is covered by `ImmutableHeaderParams`, `HeaderMac`, `WrapAad`, and every chunk's `HeaderAadDigest`, an attacker cannot strip, downgrade, or inject `HasSignatureTrailer` or `SignatureCoversHeader` without breaking authentication.
- See [pqc-signatures-spec.md](pqc-signatures-spec.md) for full `VerifySignature`, fail-closed policy, `RewrapRecipients` refusal (`NotSupportedException` on signed envelopes), and `RotateDataKey` re-signing rules.
