# qrypt_core

[![pub package](https://img.shields.io/pub/v/qrypt_core.svg?style=for-the-badge&logo=dart)](https://pub.dev/packages/qrypt_core)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=for-the-badge)](LICENSE)

Pure-Dart, stateless cryptographic pipeline, post-quantum KEM/DSA, compression, and text obfuscation engine for [Qrypt](https://github.com/bardiakz/qrypt).

`qrypt_core` contains zero Flutter, Riverpod, UI, or persistent storage dependencies, making it suitable for Flutter apps, CLI tools (`qrypt_cli`), backend/tooling scripts, and messaging applications.

## Features

- **Symmetric Encryption**: `AES-GCM` (default authenticated encryption), `AES-CBC`, and `AES-CTR` with AES-128/192/256 key validation and cryptographic random key generation.
- **Asymmetric Encryption & Signatures**: `RSA-OAEP-256` (minimum 2048-bit keys, bounded payload guards), hybrid large-data encryption, and fail-closed `RSASSA-PSS-SHA256`.
- **Post-Quantum Cryptography**: `ML-KEM` (768/512/1024) key encapsulation and `ML-DSA` (44/65/87) digital signatures backed by `package:oqs` (`liboqs`) on native platforms, with safe Web stubs.
- **Compression**: `GZip`, `Zstandard`, `Brotli`, and `LZ4` with bounded decompression-bomb guards.
- **Text Obfuscation**: Deterministic `EN1`/`EN2`/`FA1`/`FA2` (v2 & legacy v1) word/character substitution, binary-native positional slot presets (`en2v3`/`fa2v3` compact words and `en3`/`fa3` rotating sentences backed by `SlotPoolRegistry` and `BinaryPayloadEnvelope`), extensible `CustomObfuscationProfile` (`v: 1` 17-entry maps and `v: 2` `slot_seed` / bare `obfslot:` share payloads with optional `customTemplates`), `V2MapGenerator`, `Base64`, `ROT13`, and `XOR`.
- **Tagged Auto-Detection Pipeline**: 6-character HMAC routing tags (`TagManager`, supporting both text prefixes and normalized slot token prefixes) and full forward/reverse `InputHandler` pipeline with pluggable `AesKeyResolver` and `PipelinePromptDelegate`.

## Getting Started

```dart
import 'package:qrypt_core/qrypt_core.dart';

Future<void> main() async {
  QryptCore.initialize();

  final key = generateRandomAesKey(length: 32);
  final handler = InputHandler();

  final encrypted = await handler.handleProcess(
    Qrypt.withTag(
      text: 'Hello from qrypt_core!',
      encryption: EncryptionMethod.aesGcm,
      compression: CompressionMethod.gZip,
      obfuscation: ObfuscationMethod.en2v2,
      sign: SignMethod.none,
      useTag: true,
    )
      ..customKey = key
      ..useCustomKey = true,
  );

  final decrypted = await handler.handleDeProcess(
    null,
    Qrypt.autoDecrypt(text: encrypted.text)
      ..customKey = key
      ..useCustomKey = true,
    true,
  );

  print(decrypted.text);
}
```

## Native Library Setup (Optional Features)

`qrypt_core` does **not** bundle compiled native binaries in the pub package.

- **Works out-of-the-box with zero native binaries:** `AES-GCM` / `AES-CBC` / `AES-CTR`, `RSA-OAEP-256` / `RSASSA-PSS-SHA256`, `GZip` compression, all obfuscation codecs & `V2MapGenerator`, and `TagManager`.
- **Requires native shared libraries you provide:**
  - **Native Compression (`LZ4`, `Brotli`, `Zstd`)** via [`es_compression`](https://pub.dev/packages/es_compression)
  - **Post-Quantum (`ML-KEM`, `ML-DSA`)** via [`oqs`](https://pub.dev/packages/oqs) ([`liboqs`](https://github.com/open-quantum-safe/liboqs))

### 1. Download or Build the Native Binaries

The recommended way to obtain prebuilt binaries is from the companion release repositories (or by building from upstream sources):

- **Compression (`LZ4`, `Brotli`, `Zstd`):** Download from [`bardiakz/compression-binaries`](https://github.com/bardiakz/compression-binaries/releases)
- **Post-Quantum (`liboqs`):** Download per-platform archives or the combined `liboqs-<version>-all-platforms.tar.gz` archive (and verify with `SHA256SUMS.txt`) from [`bardiakz/liboqs-binaries`](https://github.com/bardiakz/liboqs-binaries/releases)

Expected desktop shared library filenames:

| Feature | Linux (`x86_64` / `aarch64`) | macOS (`arm64` / `x86_64`) | Windows (`x86_64`) |
|---|---|---|---|
| **Compression** | `eslz4-linux64.so`, `esbrotli-linux64.so`, `eszstd-linux64.so` | `eslz4-mac64.dylib`, `esbrotli-mac64.dylib`, `eszstd-mac64.dylib` | `eslz4-win64.dll`, `esbrotli-win64.dll`, `eszstd-win64.dll` |
| **`liboqs` (PQC)** | `liboqs.so` | `liboqs.dylib` | `oqs.dll` |

*(For **Android / iOS**, copy `liboqs` and mobile compression libraries into `android/app/src/main/jniLibs/<abi>/` or Xcode's embedded frameworks; Flutter/native mobile apps cannot load directly from an arbitrary extracted folder.)*

### 2. Configure Paths at Startup

On desktop/CLI targets, either place the shared libraries in `<executable_dir>/lib/` (auto-discovered) or pass explicit paths to `QryptCore.initialize(...)`:

```dart
QryptCore.initialize(
  configureNativeCompression: true,
  nativeCompressionBasePath: '/path/to/compression/libs', // or nativeCompressionSearchPaths: [...]
  initializeLibOqs: true,
  libOqsLibraryPath: '/path/to/liboqs.so', // or libOqsReleaseArchiveRoot: '/path/to/liboqs-0.17.0'
);
```

- **Missing binaries behavior:** `Compression.setNativeLibPaths` and `OqsLoader.initialize` log a warning via `qryptLog(...)` (visible in debug builds or when `logSink` is set) if libraries are missing/fail to load, and calling `LZ4` / `Brotli` / `Zstd` / `ML-KEM` / `ML-DSA` at runtime will throw a dynamic library load error.
- **Web:** Native `liboqs` and desktop `es_compression` codecs are unavailable and safely stubbed (`GZip`, AES, RSA, and obfuscation remain available).

## Security Notes

- **Use `AES-GCM` for new messages:** `AES-CBC` and `AES-CTR` are unauthenticated modes kept for compatibility; `GZip`, `LZ4`, and `Zstd` codecs may return partial data on truncated streams when not protected by `AES-GCM` or a digital signature.
- **High-entropy AES keys required:** `parseAesKey` does not run a password KDF (e.g. Argon2id/scrypt). Generate keys with `generateRandomAesKey(...)` or derive them externally before passing raw UTF-8 strings.
- **Pure-Dart RSA timing characteristics:** RSA operations use `pointycastle` `BigInt` arithmetic (unblinded CRT exponentiation), which is not constant-time. Prefer `ML-KEM`/`ML-DSA` (backed by native `liboqs`) for timing-sensitive environments.
- **`pointycastle` maintenance status:** Upstream `pointycastle` is no longer actively maintained (no known vulnerabilities affect `qrypt_core`'s current usage). A future migration to a maintained crypto backend (such as `package:webcrypto` / BoringSSL) is planned.
- **AES-192 legacy compatibility:** `qrypt_core` still supports AES-192 for backward-compatible decryption and key validation, though new encryption should use **AES-128** or **AES-256** (the Web Crypto API and BoringSSL omit AES-192, so consumer apps should treat AES-192 as decrypt-only ahead of migrating off `pointycastle`).
- **Routing tags are deterministic and unauthenticated:** Routing tags (6 hex chars / 3 bytes, derived from method names with a fixed public namespace key) are convenience hints for auto-decrypt—not a security boundary. Signatures do not currently bind the tag/metadata, and messages sharing the same preset start with the same prefix. Disable tags (`useTag: false`) and use a custom `obfslot:` profile when avoiding repeated prefixes matters.
- **Obfuscation is not encryption:** Word/character/slot codecs provide format transformation only, never confidentiality or integrity. Always pair them with `AES-GCM`, `RSA-OAEP-256`, or `ML-KEM`.

## License

Licensed under the Apache License, Version 2.0 (`Apache-2.0`). See [LICENSE](LICENSE) and [NOTICE](NOTICE) for details.
