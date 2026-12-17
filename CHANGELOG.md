## 0.1.0

- Initial release extracting Qrypt's pure-Dart, stateless cryptographic engine from `bardiakz/qrypt`:
  - Symmetric encryption (`AES-GCM`, `AES-CBC`, `AES-CTR`) and AES key validation/generation utilities
  - Asymmetric cryptography (`RSA-OAEP-256`, hybrid large-data encryption, `RSASSA-PSS-SHA256`, legacy `rsaSign`)
  - Post-quantum cryptography (`ML-KEM` encapsulation/decapsulation, `ML-DSA` signing/verification) via `oqs` with Web stubs
  - Compression codecs (`GZip`, `Zstd`, `Brotli`, `LZ4`) with bounded decompression guards and configurable native library paths
  - Natural-language obfuscation (`EN1`/`EN2`/`FA1`/`FA2` v1 & v2, custom v2 map generation/validation, `Base64`, `ROT13`, `XOR`)
  - Deterministic HMAC routing tags (`TagManager`) and full forward/reverse `InputHandler` pipeline with `PipelinePromptDelegate` & `AesKeyResolver`
  - One-call stateless initialization via `QryptCore.initialize(...)` and in-memory buffer cleanup via `MemoryWiper`
