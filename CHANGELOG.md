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
