# Glacier.Codec v1.5.0 Post-Quantum Signatures & Signed GlacierEnvelope Specification

**Status:** Implemented (`v1.6.0`)

**Target Assembly:** `Glacier.Codec` (`net10.0`, `v1.5.0 -> v1.6.0`, `TreatWarningsAsErrors=true`, `IsAotCompatible=true`, `IsTrimmable=true`, zero external NuGet dependencies)

**Primary Standards:** NIST FIPS 204 (ML-DSA), NIST FIPS 205 (SLH-DSA), NSA CNSA 2.0, BLAKE3, `GlacierEnvelope` v1 (`.gpqc` §7 trailer hook)

---

## 1. Design Goals & Security Invariants

1. **Dual-Assumption Post-Quantum Signatures:**
   - **Structured-Lattice (FIPS 204 `ML-DSA`):** `MlDsa65` (NIST Category 3) and `MlDsa87` (NIST Category 5 / NSA CNSA 2.0).
   - **Stateless Hash-Based (FIPS 205 `SLH-DSA`, zero lattice assumptions):** `SlhDsaShake128f` (Category 1), `SlhDsaShake256f` (Category 5 fast), and `SlhDsaShake256s` (Category 5 small / CNSA 2.0) built over a single parameterized `SlhDsaShakeEngine` reusing `Glacier.Codec.Cryptography.PostQuantum.KeccakSponge` (`SHAKE256`).
   - **Composable Hybrid (`MlDsa87SlhDsaShake256s` default L5 hybrid + `HybridSignature`):** Fails closed unless **BOTH** component signatures verify under distinct domain-separated contexts.
2. **Memory Hygiene & Side-Channel Discipline:**
   - All secret keys in `SignatureKeyPair` and `EnvelopeSigningCredentials` are stored in unmanaged zeroed `SecureMemory`.
   - All intermediate polynomials, seeds (`xi`, `rho'`, `K`, `rho''`, `y`, `z`, `s1`, `s2`, `t0`), and WOTS+/FORS/PRF secret buffers are allocated in `SecureMemory` or rented/stack buffers scrubbed via `CryptographicOperations.ZeroMemory` in `finally`.
   - Verification checks run canonical strict validation without leaking partial key/signature structure via oracle error messages.
3. **Zero Reflection / Native AOT & Cross-Implementation Interop:**
   - 100% pure C# `.NET 10`, zero external dependencies, full `IsAotCompatible=true` / `IsTrimmable=true` compliance, verified with `DOTNET_EnableHWIntrinsic=0` scalar parity AND bidirectional cryptographic interop against local **OpenSSL 3.5.7**.

---

## 2. NIST FIPS 204 `ML-DSA` (`MlDsa65` & `MlDsa87`)

### 2.1 Exact Parameters

Common constants: $n = 256$, $q = 8380417 = 2^{23} - 2^{13} + 1$, $d = 13$, primitive 512th root of unity $\zeta = 1753 \pmod q$, $n^{-1} \bmod q = 8347681$.

| Parameter Set | Security | $k$ | $l$ | $\eta$ | $\tau$ | $\beta$ | $\gamma_1$ | $\gamma_2$ | $\omega$ | $\lambda$ | `c_tilde` B | `Pk` B | `Sk` B | `Sig` B |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`MlDsa65`** | Cat 3 | 6 | 5 | 4 | 49 | 196 | $2^{19}$ (`524288`) | $(q-1)/32$ (`261888`) | 55 | 192 | 48 | **1,952** | **4,032** | **3,309** |
| **`MlDsa87`** | Cat 5 (CNSA 2.0) | 8 | 7 | 2 | 60 | 120 | $2^{19}$ (`524288`) | $(q-1)/32$ (`261888`) | 75 | 256 | 64 | **2,592** | **4,896** | **4,627** |

### 2.2 Pure ML-DSA Context Framing & Algorithms

- **Domain Separation (`FIPS 204 §5.2–5.3`):**
  - Context `ctx` MUST have `ctx.Length <= 255` (`ArgumentException` otherwise).
  - Message representative $M' = \text{0x00} \parallel (\text{byte})\text{ctx.Length} \parallel \text{ctx} \parallel M$.
- **Exact Modular & NTT Arithmetic (`MlDsaEngine`):**
  - Branchless 64-bit Barrett reduction modulo $q = 8380417$ (`floor(2^85 / q)`), branchless `CenterModQ`, `Power2Round(r, d)` (`d = 13`), `Decompose(r, 2*gamma2)` (exact corner case where $r_1 \cdot 2\gamma_2 + r_0 = q - 1 \implies r_1 = 0, r_0 = r_0 - 1$), `MakeHint`, `UseHint`, and precomputed bit-reversed `zetas[256]` table ($\zeta = 1753$).
- **Sampling & XOFs (`KeccakSponge`):**
  - `ExpandA(rho)` uses `SHAKE128` (`rate = 168`, pad `0x1F`) per $(i, j)$ matrix polynomial (`RejNTTPoly`).
  - `ExpandS(rho')` uses `SHAKE256` (`rate = 136`, pad `0x1F`) (`RejBoundedPoly`, $\eta \in \{2, 4\}$).
  - `ExpandMask(rho'', kappa)` uses `SHAKE256` with 20-bit signed coefficients in $[-\gamma_1 + 1, \gamma_1]$ ($\gamma_1 = 2^{19}$).
  - `SampleInBall(c_tilde)` uses `SHAKE256` Fisher–Yates shuffle of $\tau$ $\pm 1$ signs.
- **KeyGen (`Algorithm 1` / `Algorithm 6`):**
  - 32-byte CSPRNG `xi` -> `SHAKE256(xi || (byte)k || (byte)l, 128)` -> `(rho[32], rho'[64], K[32])`.
  - Compute $t = \text{NTT}^{-1}(\hat{A} \cdot \hat{s}_1) + s_2$, $(t_1, t_0) = \text{Power2Round}(t)$, `tr = SHAKE256(pk, 64)`.
  - `pk = pkEncode(rho, t1)`, `sk = skEncode(rho, K, tr, s1, s2, t0)` stored directly into `SecureMemory`.
- **Signing (`Algorithm 2` / `Algorithm 7`):**
  - Validates exact `sk.Length`, non-aliasing between `destination` and `sk`/`message`/`context`, and `ctx.Length <= 255`.
  - Validates decoded secret polynomials $s_1, s_2$ from `sk` satisfy coefficients in $[-\eta, \eta]$ (`CryptographicException` on corrupted/out-of-range `sk`, preventing rejection-loop DoS).
  - **Hedged by default** (`rnd = 32` CSPRNG bytes); deterministic opt-in `SignDeterministic` (`rnd = 0^32`).
  - `mu = SHAKE256(tr || M', 64)`; `rho'' = SHAKE256(K || rnd || mu, 64)`.
  - Rejection loop incrementing `kappa += l` checks `||z||_inf < gamma1 - beta`, `||r0||_inf < gamma2 - beta`, `||c*t0||_inf < gamma2`, and `HintWeight(h) <= omega`, bounded by deterministic `MaxRejectionAttempts = 1_000` (`CryptographicException` on exhaustion).
- **Strict Canonical Verification (`Algorithm 3` / `Algorithm 8`):**
  - Validates `ctx.Length <= 255` and exact `pk.Length` / `sig.Length` (no truncation or trailing bytes).
  - `sigDecode` MUST enforce:
    1. Every decoded coefficient satisfies strict inequality $\|z\|_\infty < \gamma_1 - \beta$ (rejecting any $z_i \ge \gamma_1 - \beta$).
    2. `HintBitUnpack` (`Algorithm 21`) enforces cumulative hint count $\le \omega$, non-decreasing cumulative counters $k \le \omega$, **strictly increasing** intra-polynomial hint positions, and **all remaining unused hint bytes MUST equal `0x00`** (rejecting non-canonical hint padding).
  - Computes $w'_{\text{approx}} = \text{UseHint}(h, \text{NTT}^{-1}(\hat{A} \cdot \text{NTT}(z) - \text{NTT}(c) \cdot \text{NTT}(t_1 \cdot 2^{13})))$, encodes $w'_1$, and compares $\tilde{c} == \text{SHAKE256}(\mu \parallel w'_1\text{Encode}(w'_1))$ using `CryptographicOperations.FixedTimeEquals`.
- Internal `KeyGenInternal`, `SignInternal`, `VerifyInternal` methods enable direct NIST ACVP Known-Answer-Test verification in `tests/`.

---

## 3. NIST FIPS 205 `SLH-DSA` (`SlhDsaShakeEngine`)

Single parameterized engine over `KeccakSponge` (`SHAKE256`, `rate = 136`, pad `0x1F`) shared across all 3 pure-hash SHAKE parameter sets (`lg_w = 4`, Winternitz `w = 16`, `len1 = 2n`, `len2 = 3`, `len = 2n + 3`):

| Parameter Set | Security | $n$ | $h$ | $d$ | $h'$ | $a$ | $k$ | $m$ | `Pk` B | `Sk` B | `Sig` B |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`SlhDsaShake128f`** | Cat 1 | 16 | 66 | 22 | 3 | 6 | 33 | 34 | **32** | **64** | **17,088** |
| **`SlhDsaShake256f`** | Cat 5 | 32 | 68 | 17 | 4 | 9 | 35 | 49 | **64** | **128** | **49,856** |
| **`SlhDsaShake256s`** | Cat 5 (CNSA 2.0) | 32 | 64 | 8 | 8 | 14 | 22 | 47 | **64** | **128** | **29,792** |

- **FIPS 205 `ADRS` (32 bytes, big-endian fields):** `layer_address[4] || tree_address[12] || type[4] || type_specific[12]`, supporting `WOTS_HASH (0)`, `WOTS_PK (1)`, `TREE (2)`, `FORS_TREE (3)`, `FORS_ROOTS (4)`, `WOTS_PRF (5)`, `FORS_PRF (6)`. Every transition MUST call `Adrs.SetTypeAndClear(type)` which writes `type` into bytes `[16..19]` and **explicitly zeroes bytes `[20..31]`** per FIPS 205 §4.2.
- **Exact `H_msg` Bit-Slicing (`FIPS 205 §10.1 / §11.1`):**
  - `digest = SHAKE256(R || PK.seed || PK.root || M', m)` (`m` bytes):
    - `md` = `digest[0 .. ceil(k * a / 8)]`
    - `idx_tree` = big-endian integer from next `ceil((h - h') / 8)` bytes reduced modulo $2^{h - h'}$
    - `idx_leaf` = big-endian integer from next `ceil(h' / 8)` bytes reduced modulo $2^{h'}$.
- **Pure SLH-DSA Framing:** $M' = \text{0x00} \parallel (\text{byte})\text{ctx.Length} \parallel \text{ctx} \parallel M$ (`ctx.Length <= 255`).
- **SHAKE256 Functions (`FIPS 205 §11.1`):**
  - `H_msg(R, PK.seed, PK.root, M') = SHAKE256(R || PK.seed || PK.root || M', 8m)`
  - `PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 8n)`
  - `PRF_msg(SK.prf, opt_rand, M') = SHAKE256(SK.prf || opt_rand || M', 8n)`
  - `F(PK.seed, ADRS, M1)` / `H(PK.seed, ADRS, M1 || M2)` / `T_l(PK.seed, ADRS, M_l) = SHAKE256(PK.seed || ADRS || M, 8n)`
- **Hedged Default + Deterministic Mode:** `Sign` fills `opt_rand` (`n` bytes) via `RandomNumberGenerator.Fill`; `SignDeterministic` sets `opt_rand = PK.seed` (`FIPS 205 §10.2.1`).
- **Exact `Pk`/`Sk`/`Sig` Size Validation:** Rejects any length mismatch; compares computed hypertree root against `PK.root` with `CryptographicOperations.FixedTimeEquals`.

---

## 4. Crypto-Agile Signature Registry & `GlacierEnvelope` Trailer Integration

### 4.1 Registry & Composable Hybrids (`Glacier.Codec.Cryptography.PostQuantum`)

```csharp
public enum SignatureAlgorithm : byte
{
    MlDsa65 = 1,
    MlDsa87 = 2,
    SlhDsaShake128f = 3,
    SlhDsaShake256f = 4,
    SlhDsaShake256s = 5,
    MlDsa87SlhDsaShake256s = 6, // Default L5 dual-assumption hybrid: Pk=2,656 B, Sk=5,024 B, Sig=34,419 B <= 65,536 B
    CustomHybrid = 255
}
```

- **`ISignatureAlgorithm`:** `Algorithm`, `AlgorithmName`, `PublicKeySizeInBytes`, `SecretKeySizeInBytes`, `SignatureSizeInBytes`, `GenerateKeyPair`, `Sign`, `SignDeterministic`, `Verify`.
- **`SignatureKeyPair : IDisposable`:** Stores `SecretKey` in `SecureMemory`; provides `PublicKey` (`ReadOnlySpan<byte>` / copy), `Sign(...)`, `Verify(...)`, and deterministic zeroing `Dispose()`.
- **`SignatureFactory`:** Native AOT zero-reflection singleton registry (`SupportedAlgorithms`, `Create`, `TryCreate`, `TryCreateByName`, `CreateKeyPair`, `Combine`).
- **`HybridSignature : ISignatureAlgorithm`:**
  - `Pk = pk1 || pk2`, `Sk = sk1 || sk2`, `Sig = sig1 || sig2`.
  - Component domain-separated contexts (always 32 bytes `<= 255`, supporting arbitrary caller `0..255`-byte `context` and binding component `Algorithm` IDs + names to prevent cross-pair confusion):
    - `comp1Ctx = BLAKE3("Glacier.HybridSig.v1.Primary" || (byte)Primary.Algorithm || LE32(pName.Length) || pName || (byte)Secondary.Algorithm || LE32(sName.Length) || sName || LE32(DomainLabel.Length) || DomainLabel || LE32(ctx.Length) || ctx)`
    - `comp2Ctx = BLAKE3("Glacier.HybridSig.v1.Secondary" || (byte)Primary.Algorithm || LE32(pName.Length) || pName || (byte)Secondary.Algorithm || LE32(sName.Length) || sName || LE32(DomainLabel.Length) || DomainLabel || LE32(ctx.Length) || ctx)`
  - v1 context derivation omits composite `pk1 || pk2` to preserve `.gpqc` v1 secret-key and signature wire compatibility; component public-key binding relies on FIPS 204 (`tr = H(pk)`) and FIPS 205 (`PK.seed || PK.root`). Composite public-key context binding is reserved for a future v2 algorithm ID.
  - Fails closed if **either** `Primary.Verify` OR `Secondary.Verify` returns `false` (evaluates both components consistently).

### 4.2 `GlacierEnvelope` `.gpqc v1` Signature Trailer (`EnvelopeFlags.HasSignatureTrailer = 0x0001`, `SignatureCoversHeader = 0x0002`)

Preserves 100% backward compatibility with `Flags = 0` unsigned envelopes and legacy v1.5.0 signed envelopes (`Flags = 0x0001`) while activating the `HasSignatureTrailer` trailer reserved in `Glacier.Codec/docs/envelope-spec.md` §7:

1. **Trailer Wire Format (immediately after the final `ChunkFrame`):**
   ```text
   +---------------------+-------------------+------------------+----------------+---------------+----------------------+
   | TrailerMagic (4 B)  | TrailerVer (1 B)  | SigAlg (1 B)     | SignerKeyId    | SigLen (4 B)  | SignatureBytes       |
   | "GSIG"              | 0x01              | 1..6 (built-in)  | (32 B BLAKE3)  | LE32 <= 65536 | (SigLen bytes)       |
   +---------------------+-------------------+------------------+----------------+---------------+----------------------+
   ```
   - `SignerKeyId = BLAKE3("Glacier.Envelope.v1.SignerKeyId"u8 || EnvelopeId[16] || (byte)SigAlgorithm || SignerPublicKey)`.
   - `SigLen` MUST match `SignatureFactory.Create(sigAlg).SignatureSizeInBytes` and `SigLen <= 65_536`. Fixed `"GSIG"` trailer overhead is `42` bytes (`4 + 1 + 1 + 32 + 4`), so total trailer size is `42 + SigLen` (`<= 65_578` B).
   - Note: `MlDsa87SlhDsaShake256s` (`34,419 B`) fits comfortably inside the `65,536 B` limit (`SlhDsaShake256f` `49,856 B` also fits!). `CustomHybrid` (`255`) is rejected on envelope wire headers (`ArgumentException`).
   - `GlacierEnvelope.GetMaxEncryptedLength(...)` adds `42 + SignatureFactory.Create(sigAlg).SignatureSizeInBytes` whenever `SigningCredentials != null` (plus explicit `GetMaxEncryptedLength(long plaintextLength, int headerByteLength, int chunkSize, SignatureAlgorithm? signatureAlgorithm = null)` overload) so `Span<byte>` callers size `destination` cleanly.
2. **Signed Transcript & Context:**
   - **v1.6.0+ writers (`SignatureCoversHeader = 0x0002` set alongside `HasSignatureTrailer`):**
     - `HeaderDigest[32] = BLAKE3("Glacier.Envelope.v2.HeaderDigest"u8 || FixedHeader[36] || AllRecipientSlotsBytes)` (same header bytes authenticated by `HeaderMac`, omitting only `CallerAadDigest`, so verification requires no DEK).
     - `ChunkTranscriptDigest`: Streaming `Blake3Hasher` initialized with `"Glacier.Envelope.v2.ChunkTranscript"u8 || HeaderDigest[32] || HeaderMac[32]`, absorbing for each chunk `0..N-1`:
       `LE64(chunkIndex) || ChunkFlags(1) || LE32(PlaintextLength) || Nonce(12 or 24) || Ciphertext[PlaintextLength] || Tag[48]`.
   - **Legacy v1.5.0 files (without `SignatureCoversHeader`):**
     - `ChunkTranscriptDigest`: Streaming `Blake3Hasher` initialized with `"Glacier.Envelope.v1.ChunkTranscript"u8 || HeaderMac[32]` and the same per-chunk records. For these legacy v1.5.0 envelopes, DEK-less `VerifySignature` does **not** authenticate raw header bytes (because `HeaderMac` verification requires the DEK during `Decrypt`); v1.6.0+ writers always set `SignatureCoversHeader`.
   - `SignatureTranscript[32] = BLAKE3("Glacier.Envelope.v1.SignatureTranscript"u8 || HeaderMac[32] || ChunkTranscriptDigest[32])`.
   - Signed with `ISignatureAlgorithm.Sign` using fixed context `"Glacier.Envelope.v1.Sig"u8` (23 bytes).
3. **API Additions (`Glacier.Codec.Cryptography.Envelope`):**
   - `EnvelopeSigningCredentials : IDisposable`: Defensively copies signing `PublicKey` and `SecretKey` into `SecureMemory`, validates exact key sizes against `SignatureFactory.Create(algorithm)`, and rejects `CustomHybrid` (`255`).
   - `EnvelopeVerifierSet : IDisposable`: Holds one or more trusted `(SignatureAlgorithm, PublicKey)` pairs (defensively copied; validates exact `PublicKeySizeInBytes` and rejects `CustomHybrid`).
   - `EnvelopeHeaderInfo`: Exposes `bool HasSignatureTrailer` (plus `EnvelopeFlags Flags`), explicitly documented as **unauthenticated** metadata until `Decrypt` or `VerifySignature` verifies it.
   - `EnvelopeEncryptionOptions`:
     - `SigningCredentials` (`EnvelopeSigningCredentials?`, default `null` -> `Flags = 0`; non-null -> sets `Flags |= HasSignatureTrailer | SignatureCoversHeader` and appends `"GSIG"` trailer)
     - `AllowDropSignatureOnRotate` (`bool`, default `false`)
     - `AllowResignUnauthenticatedSource` (`bool`, default `false` — blocks `RotateDataKey` / `RekeyStream` from signing unsigned or unverified source envelopes without explicit opt-in)
   - `EnvelopeDecryptionOptions`:
     - `ExpectedSigners` (`EnvelopeVerifierSet?`, default `null`)
     - `RequireSignature` (`bool`, default `false`)
     - `AllowUnverifiedSignatureTrailer` (`bool`, default `false`)
     - `RequireSignatureBeforeRelease` (`bool`, default `false` — stages streaming plaintext through `VerifiedPlaintextSpool` [4 MiB unmanaged `SecureBuffer` cap + `Aes256GcmSiv` encrypted ephemeral temp spill] until `"GSIG"` verifies cleanly)
     - `CreateStrictSigned(EnvelopeVerifierSet)` — factory setting `ExpectedSigners`, `RequireSignature = true`, and `RequireSignatureBeforeRelease = true`
   - `GlacierEnvelope.VerifySignature(...)` / `VerifySignatureAsync(...)`: Pre-decrypt cryptographic signature verification over header (when `SignatureCoversHeader` is set, which all v1.6.0+ signed envelopes set) + chunks + `"GSIG"` trailer **without needing any DEK or recipient credential**. On legacy v1.5.0 signed envelopes lacking `SignatureCoversHeader`, DEK-less verification binds `HeaderMac` + chunks + trailer and raw header bytes are authenticated once `HeaderMac` is checked with the DEK during `Decrypt`. Returns `true` only when `HasSignatureTrailer` is set, matches an `ExpectedSigner`, `ISignatureAlgorithm.Verify` returns `true`, and EOF is exact; returns `false` on unsigned envelopes (`Flags == 0`) or signature/signer mismatch; throws `CryptographicException` on truncated/corrupted `"GSIG"` trailers, unknown `EnvelopeFlags`, `SignatureCoversHeader` without `HasSignatureTrailer`, or trailing bytes after `SignatureBytes[SigLen]`.
4. **Fail-Closed Anti-Strip, Downgrade, & Rotation Invariants:**
   - `Flags == 0` with `ExpectedSigners != null` or `RequireSignature == true` -> throws `CryptographicException` (cannot strip signature!).
   - `Flags.HasFlag(HasSignatureTrailer)` with `ExpectedSigners == null` -> throws `CryptographicException` unless `AllowUnverifiedSignatureTrailer == true`!
   - Unknown `EnvelopeFlags` bits (`(flags & ~(HasSignatureTrailer | SignatureCoversHeader)) != 0`), or `SignatureCoversHeader` set without `HasSignatureTrailer`, -> rejected immediately (`CryptographicException`). Clearing `SignatureCoversHeader` in `FixedHeader` alters `FixedHeader` inside `HeaderMac` (and changes the transcript on v1.6.0+ signatures), defeating downgrade attacks.
   - Missing/truncated `"GSIG"` trailer when `Flags.HasFlag(HasSignatureTrailer)`, OR any trailing bytes after `SignatureBytes[SigLen]` -> throws `CryptographicException`.
   - **Span `Decrypt` / `TryDecrypt`:** Verifies `HeaderMac`, all CMT-1 chunk tags, AND the `"GSIG"` trailer signature (plus exact EOF) **BEFORE** copying plaintext into `destination` (`Tag-and-Signature-Before-Release`).
   - **Stream `Decrypt` / `DecryptAsync`:**
     - When `envelope.CanSeek` and (`ExpectedSigners != null || RequireSignature || (flags.HasFlag(HasSignatureTrailer) && !AllowUnverifiedSignatureTrailer)`), `Decrypt` / `DecryptAsync` pre-verifies `"GSIG"` + EOF and rewinds `envelope.Position` before decrypting chunk `0`, **and also hashes and re-verifies the chunks read during the decrypting pass** so a malicious seekable stream returning different bytes on pass 2 is rejected at the trailer before the final chunk is written (callers must discard `destination` output if `CryptographicException` is thrown).
     - For non-seekable streams (`!envelope.CanSeek`), single-chunk / `0 B` envelopes verify `"GSIG"` + EOF before flushing chunk `0`; multi-chunk streams CMT-1 authenticate each chunk as streamed and verify `"GSIG"` + EOF before flushing the final chunk (callers requiring chunk-0 sender auth on non-seekable pipes should buffer or invoke `VerifySignatureAsync` beforehand).
   - **`RewrapRecipients` / `RewrapRecipientsAsync`:** Rejects envelopes with `HasSignatureTrailer` (`NotSupportedException`), because modifying recipients changes `HeaderMac` and invalidates the sender's signature.
   - **`RotateDataKey` / `RekeyStream`:** Supports optional `EnvelopeSigningCredentials?` on options; rejects silently dropping a signature on a signed envelope unless `AllowDropSignatureOnRotate = true` is explicitly set, and rejects signing an unsigned or unverified source envelope unless `AllowResignUnauthenticatedSource = true` is explicitly set (`RotateDataKeyAsyncCore` also honors `RequireSignatureBeforeRelease` via `VerifiedPlaintextSpool`).

---

## 5. Verification & OpenSSL 3.5.7 Interop Plan

1. **NIST FIPS 204 & 205 Known-Answer Tests (`KATs`):** Verify `MlDsa65`/`MlDsa87` (`KeyGenInternal`, `SignInternal`, `VerifyInternal` + pure `ctx`) and `SlhDsaShake128f`/`256f`/`256s` deterministic & hedged signing + rejection of non-canonical encodings (hint padding, out-of-range $z$, truncated/extra bytes, corrupted `sk` rejection bound, wrong context, `ctx.Length > 255`).
2. **Bidirectional OpenSSL 3.5.7 Interop Test Suite (`openssl` verified on host):**
   - Generate all ephemeral test keys at runtime inside `Path.GetTempPath()` and delete/scrub in `finally` (zero static PEM private keys committed in `tests/`).
   - `Glacier.Codec` keys/signatures (`MlDsa65`, `MlDsa87`, `SlhDsaShake128f`, `SlhDsaShake256f`, `SlhDsaShake256s`) wrapped in minimal SPKI DER and verified by OpenSSL 3.5.7 `openssl pkeyutl -verify -rawin` across both empty context and non-empty `-pkeyopt context-string:...`.
   - OpenSSL 3.5.7 `openssl genpkey` + `openssl pkeyutl -sign -rawin` (empty and non-empty `context-string`) verified by `Glacier.Codec`.
3. **Envelope & Destruction Invariants:** Signed empty (`0 B`), exact-chunk (`ChunkSize`), multi-chunk (`> ChunkSize`), `HasSignatureTrailer` strip/inject/downgrade attempts, wrong-signer `SignerKeyId`, `Span` zero-leak verification, `Stream` trailing-byte rejection, `RewrapRecipients` rejection, `RotateDataKey` re-signing, `DOTNET_EnableHWIntrinsic=0` scalar fallback parity, `PublishAot` / trim analyzer zero warnings, and `scripts/security_check.py Glacier.Codec`.
