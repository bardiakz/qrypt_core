## 0.5.2

- **Hardening & hygiene:**
  - Guarded Linux `linuxX64` / `linuxArm64` discovery in `OqsLoader.initialize` with `Abi.current()` so dual-architecture release archives do not assign the wrong library path.
  - Updated `TagManager._matchInSlotBuckets` to pick the longest token-count match across normalization buckets instead of returning the first iteration hit.
  - Added explicit `FormatException` guards in `CryptoStage` for invalid ML-KEM ciphertext lengths (`768`/`1088`/`1568`) and secret key lengths (`1632`/`2400`/`3168`) before calling native `liboqs`, and documented why `deCompressedText` is populated with the UTF-8 Base64 shared secret.
  - Updated `ObfuscationMethod.custom.detailedDescription` to mention both v2 maps and positional slot seeds.
- **Documentation:**
  - Documented upstream `pointycastle` maintenance status (no known vulnerabilities affecting `qrypt_core`'s current usage; future migration to `package:webcrypto` / BoringSSL planned) in `README.md`.
  - Documented AES-192 as legacy/decrypt-only guidance (preferring AES-128 or AES-256 for new encryption) in `README.md` and `generateRandomAesKey`.

## 0.5.1

- **Hardening & safety:**
  - Removed debug-mode CWD fallback and bare relative `'liboqs-0.17.0'` fallback from `Compression.setNativeLibPaths` and `OqsLoader.initialize` (keeping `FLUTTER_TEST` fallback for Flutter test suites).
  - Made `TagManager.updateCustomTags` atomic per profile for both `v2_map` and `slot_seed` profiles: any intra- or cross-profile tag clash logs once and skips the entire profile instead of leaving partial registrations.
  - Replaced the in-band `'BINARY_DATA_PLACEHOLDER'` sentinel with `Qrypt.hasVerifiedBinaryPayload` (cleared on consume in `CryptoStage.decryptPayload` and in `MemoryWiper.wipeQrypt`).
  - Restricted `CompressionStage.decompress` raw non-UTF-8 byte preservation to `CompressionMethod.none && EncryptionMethod.none`, throwing `FormatException` for invalid UTF-8 in encrypted text-mode decryption.
  - Documented `RsaCryptoService.assertMinKeySize` policy (`minKeyBits` is intentionally enforced on key generation, validation, and encryption, not on decrypt/sign/verify for manually imported legacy keys).
  - Validated `v: 1` maps via `ObfuscationService.validateV2Map` in `CustomObfuscationProfile.fromShareJson` (throwing `FormatException`), and preserved invalid stored `v2_map` records verbatim as `UnsupportedCustomPayload` in `fromStorageJson` (matching `slot_seed`).
  - Rejected embedded whitespace inside 24- and 44-character Base64 AES key candidates in `decodeFormattedAesKeyBytes`.
  - Aligned `InputHandler.handleDeProcessWithDelegate`'s `!useTag` branch with `useTag: true` key resolution and interactive-host checks (still bypassed for `HeadlessPipelinePromptDelegate`), and wrapped `base64Decode` errors for prompted ML-DSA verification keys in a clear `FormatException`.
  - Gated remaining release-mode `qryptLog` calls in `Aes.decryptAesGcm` and `KemCryptoService` behind `kQryptDebugMode`, removed raw `$e` from `SignatureStage.verify`'s `showStatusMessage`, and preserved typed `FormatException` / `MissingKeyException` in `SignatureStage.verify` and `CryptoStage` (retaining the `RSA+Sign decryption failed:` wrapper message prefix for consumer compatibility).
- **CI & packaging:**
  - Fixed Windows `native-test` CI extraction to use `pwsh` `Expand-Archive` for `liboqs` `.zip` archives and relative paths inside `$RUNNER_TEMP` for `tar -xzf`.
  - Added `/test/compatibility/aes_and_pem_migration_test.dart` to `pubspec.yaml` `false_secrets`.

## 0.5.0

- **BREAKING:** Removed `package:encrypt` (`^5.0.3`) and upgraded `pointycastle` from `^3.9.1` to `^4.0.0`.
- **BREAKING:** `parseAesKey` and `Aes` methods (`encryptAesCbc`, `decryptAesCbc`, `encryptAesGcm`, `decryptAesGcm`, `encryptAesCtr`, `decryptAesCtr`) now take and return `Uint8List` instead of `encrypt.Key` (same change in `CryptoStage` internals).
- Replaced `encrypt.Encrypter` / `AES` / `Key` / `IV` with direct `pointycastle` calls via internal helper `lib/src/services/aes/pc_aes_helper.dart` (not exported from `lib/qrypt_core.dart`), preserving exact wire-format parity:
  - `AES/CBC/PKCS7` (`Aes.encryptAesCbc` / `decryptAesCbc`)
  - `AES/CTR/PKCS7` (`Aes.encryptAesCtr` / `decryptAesCtr`)
  - Legacy hybrid `AES/SIC/PKCS7` (`RsaCryptoService.encryptLargeData` / `decryptLargeData`)
  - `GCMBlockCipher(AESEngine())` (`Aes.encryptAesGcm` / `decryptAesGcm`)
- Replaced `encrypt.RSAKeyParser` with an internal `asn1lib`-based parser (`lib/src/services/rsa/rsa_pem_parser.dart`, not exported from `lib/qrypt_core.dart`) supporting all 4 PKCS#1/PKCS#8 public and private RSA PEM headers, rejecting mismatched/nested/malformed/non-RSA PEMs, and validating private-key `publicExponent` consistency against Carmichael's totient `lcm(p-1, q-1)` (handling valid RFC 8017 / OpenSSL / Wycheproof keys where PointyCastle's pre-existing `RSAPrivateKey.publicExponent` formula diverges because it uses Euler's totient `(p-1)*(q-1)` in both `3.9.1` and `4.0.0`).
- Fixed legacy raw-text `parseAesKey` fallback to encode with `utf8.encode(trimmed)` (matching `encrypt.Key.fromUtf8`), removed now-redundant `RSAPublicKey`/`RSAPrivateKey` casts in `RsaCryptoService.createKeyPair`, and deterministically wiped temporary `aesKey`/`iv` buffers in `Aes` and `RsaCryptoService.encryptLargeData`/`decryptLargeData`.
- Added frozen `encrypt 5.0.3` / `pointycastle 3.9.1` compatibility fixture `test/compatibility/golden_vectors/pre_pointycastle4_encrypt5_vectors.json` (150 AES vectors + 4 RSA PEM formats, registered in `pubspec.yaml` `false_secrets`) and `test/compatibility/aes_and_pem_migration_test.dart`; removed `package:encrypt` from all test files.
- **Consumer note (`qrypt`):** When upgrading to `qrypt_core ^0.5.0`, remove `encrypt: ^5.0.3` from `pubspec.yaml` and update the 5 test files that import `package:encrypt` or access `.bytes` on `parseAesKey(...)` (`aes_hex_validation_test.dart`, `aes_random_iv_regression_test.dart`, `compression_hardening_test.dart`, `aes_key_generator_test.dart`, `ml_kem_pipeline_test.dart`).
- **Unchanged limitations:** Pure-Dart `RSAEngine` remains unblinded (Step 2 blinding is intentionally deferred); `pointycastle` `PaddedBlockCipherImpl` still throws `RangeError` on 0-byte plaintexts for `CBC`/`CTR`/`SIC` (0-byte `AES-GCM` works cleanly).

## 0.4.1

- **Hardening & safety:**
  - `TagManager.updateCustomTags` now wraps `buildV2Codec` in `try/catch`, skipping malformed custom v2 maps without breaking registration of subsequent profiles.
  - Added missing raw `startsWith` prefix checks (text-vs-text and text-vs-slot) in `TagManager.findPrefixConflicts` and `TagManager.checkCustomProfileCollisions`, sorted `matchCustomProfile` v2 map candidates longest-first, and bounded `TagManager._leadingNormalizedTokens` to scan only the first `maxTokens` tokens.
  - `CryptoStage` now deterministically disposes temporary `KemCryptoService` instances in `finally` blocks, wipes internally allocated `encrypt.Key.bytes` buffers, trims both sides during `savedKeys` lookup, and cleans up legacy `'n'` RSA placeholder checks (`'noPrivateKey'`).
  - `KemCryptoService` now wipes ephemeral keypair/shared-secret buffers in `validateKeyPair` / `isHealthy` and uses a constant-time comparison in `_listsEqual`.
  - `RsaCryptoService.normalizePem` now requires matching header/footer pairs and rejects nested/extra `-----BEGIN`/`-----END` markers; `verifyWithPublicKey` replaces unused `FortunaRandom` seeding with a lightweight sentinel `SecureRandom`.
  - `CustomObfuscationProfile.sanitizeName` now strips ASCII control chars (`\x00-\x1F`, `\x7F`), BiDi overrides/isolates (`\u202A-\u202E`, `\u2066-\u2069`), `\u200B`, and `\uFEFF` while preserving Persian ZWNJ (`\u200C`); `fromStorageJson` guards non-string `id` values.
  - `SignatureStage.verify` (`mlDsa`) validates that `signedPackage['message']` and `signedPackage['signature']` are `String`s before Base64 decoding; `InputHandler` rejects empty `dsaSenderPublicKey` prompt responses; `Compression` IO codecs enforce `maxBytes < 0` before empty-input short-circuits (matching Web); `hexToBytes` checks `hex.length.isOdd` explicitly; `Qrypt.withRSA` coerces `compression = none` for `mlKem`.
- **Logging:** Replaced raw `print()` calls across `lib/` with `qryptLog(...)`, removed debug logging of `tag removed text` payloads and `secretKey.length`, and gated `RsaCryptoService.signWithPrivateKey`'s error log behind `kQryptDebugMode`.
- **Internal cleanup, CI & docs:** Deduplicated internal helpers (`aes_key_codec.dart`, `compression_types.dart`, `executable_dir_io.dart`) without expanding the public API; removed dead odd-length branch in `encodeSignedPackageForObfuscation`; added `python3 tool/slot_pools.py --check` to CI; updated `README.md` with v0.4.0 slot-codec docs and security notes; removed stale `tool/v2_maps.py` references; added `test/services/audit_regression_test.dart`.

## 0.4.0

- **BREAKING (toolchain):** Bumped Dart SDK constraint from `^3.8.1` to `^3.11.0` and `obfuscate` from `^1.0.1` to `^1.3.0`.
- Added four new positional slot `ObfuscationMethod` presets (appended to preserve existing tag HMACs): `en2v3`, `fa2v3` (flat 1-slot compact words), `en3`, and `fa3` (rotating 4-slot English/Persian sentences). Existing `v1`, `v2`, `none`, `b64`, `rot13`, `xor`, and custom v2 map codecs stay unchanged (`defaultMethod` remains `en2v2`).
- Added `BinaryPayloadEnvelope` (`0x01` single hex, `0x02` colon-separated hex with canonical arithmetic LEB128 lengths, `0x03` UTF-8 fallback) and unified `ObfuscationDriver` (`TextObfuscationDriver` / `BinaryObfuscationDriver`).
- Added `SlotPoolRegistry`, `SlotPoolMetadata`, draft curated `r1` pools (`en-w1`, `fa-w1`, `en-s1`, `fa-s1`) generated from `tool/wordlists/*.json` via `tool/slot_pools.py`, and frozen `r1` seeds in `built_in_slot_seeds.dart`.
- Extended `CustomObfuscationProfile` with sealed `CustomObfuscationPayload` (`V2MapPayload`, `SlotSeedPayload` with optional `customTemplates`, and `UnsupportedCustomPayload` preserving unrecognized future storage records verbatim), `v: 2` share JSON, and `parseShareInput()` for bare `obfslot:` seeds.
- Added `Qrypt.customProfile` (cleared by `MemoryWiper.wipeQrypt`), keeping `Qrypt.customMap` source-compatible.
- Updated `TagManager` with normalized slot token-prefix matching (`matchBuiltInTag`, `matchCustomTag`, `matchCustomProfile`, `hasAnyKnownTagPrefix`, `hasAnyKnownCustomTagPrefix`, `checkCustomProfileCollisions`), keeping `matchedTag` / `matchedCustomTag` / `hasKnownTagPrefix` / `hasKnownCustomTagPrefix` strictly text-only.

## 0.3.0

- **BREAKING:** Migrated `oqs` dependency from `^4.3.0` to `^5.0.0` (aligned with `liboqs 0.17.0`). Consumers must upgrade bundled native `liboqs` binaries to `0.17.x`.
- Updated default `OqsLoader` release archive fallback directory from `liboqs-0.16.0` to `liboqs-0.17.0`.
- Verified cross-version `ML-KEM` and `ML-DSA` compatibility against frozen `liboqs 0.16.0` golden vectors.

## 0.2.0

- **BREAKING:** Relicensed from MIT to Apache License 2.0 (Apache-2.0) and added a `NOTICE` file.

## 0.1.1

- Added native binary download/setup documentation (`bardiakz/compression-binaries` and `bardiakz/liboqs-binaries`) and expected desktop/mobile setup instructions to `README.md`.
- Added diagnostic `qryptLog` warnings when native `es_compression` libraries (`LZ4`/`Brotli`/`Zstd`) or `liboqs` are missing/fail to initialize.
- Guarded repeated `Compression.setNativeLibPaths(...)` calls against `es_compression`'s single-init `StateError`.

## 0.1.0

- Initial release of Qrypt's pure-Dart, stateless cryptographic engine:
  - Symmetric encryption (`AES-GCM`, `AES-CBC`, `AES-CTR`) and AES key validation/generation utilities
  - Asymmetric cryptography (`RSA-OAEP-256`, hybrid large-data encryption, `RSASSA-PSS-SHA256`, legacy `rsaSign`)
  - Post-quantum cryptography (`ML-KEM` encapsulation/decapsulation, `ML-DSA` signing/verification) via `oqs` with Web stubs
  - Compression codecs (`GZip`, `Zstd`, `Brotli`, `LZ4`) with bounded decompression guards and configurable native library paths
  - Natural-language obfuscation (`EN1`/`EN2`/`FA1`/`FA2` v1 & v2, custom v2 map generation/validation, `Base64`, `ROT13`, `XOR`)
  - Deterministic HMAC routing tags (`TagManager`) and full forward/reverse `InputHandler` pipeline with `PipelinePromptDelegate` & `AesKeyResolver`
  - One-call stateless initialization via `QryptCore.initialize(...)` and in-memory buffer cleanup via `MemoryWiper`
