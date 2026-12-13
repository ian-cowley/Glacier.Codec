# Legacy v1 `.gpqc` Signed Envelope Fixture

Generated against `Glacier.Codec` v1.5.0 (`main` `2d8a26e`) before introducing `EnvelopeFlags.SignatureCoversHeader` (`0x02`) in v1.6.0.

## Parameters

- **Format:** `.gpqc` v1, flags `HasSignatureTrailer` (`0x0001`), AEAD `Aes256GcmSiv`
- **Passphrase:** `glacier-v1-fixture`
- **Argon2id parameters (test-only):** `iterations = 1`, `memoryKb = 64`, `parallelism = 1`
- **ChunkSize:** `4096`
- **Associated data:** empty
- **Plaintext:** `10000` bytes (`3` chunks: `4096`, `4096`, `1808`), `p[i] = (byte)(i * 31 + 7)`
- **Signer:** `SignatureAlgorithm.MlDsa65` (`v1_signed_passphrase.signer.pub`, `1952` bytes)

Used by `EnvelopeSignatureBindingTests.LegacyV1Fixture_StillDecryptsAndVerifies` to verify that v1.5.0 signed envelopes without `SignatureCoversHeader` remain verifiable and decryptable.
