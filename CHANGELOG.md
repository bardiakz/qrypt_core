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
