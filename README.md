# qrypt_core

Pure-Dart, stateless cryptographic pipeline, post-quantum KEM/DSA, compression, and text obfuscation engine for [Qrypt](https://github.com/bardiakz/qrypt).

`qrypt_core` contains zero Flutter, Riverpod, UI, or persistent storage dependencies, making it suitable for Flutter apps, CLI tools (`qrypt_cli`), backend/tooling scripts, and messaging applications.

## Features

- **Symmetric Encryption**: `AES-GCM` (default authenticated encryption), `AES-CBC`, and `AES-CTR` with AES-128/192/256 key validation and cryptographic random key generation.
- **Asymmetric Encryption & Signatures**: `RSA-OAEP-256` (minimum 2048-bit keys, bounded payload guards), hybrid large-data encryption, and fail-closed `RSASSA-PSS-SHA256`.
- **Post-Quantum Cryptography**: `ML-KEM` (768/512/1024) key encapsulation and `ML-DSA` (44/65/87) digital signatures backed by `package:oqs` (`liboqs`) on native platforms, with safe Web stubs.
- **Compression**: `GZip`, `Zstandard`, `Brotli`, and `LZ4` with bounded decompression-bomb guards.
- **Text Obfuscation**: Deterministic `EN1`/`EN2`/`FA1`/`FA2` (v2 & legacy v1) word/character substitution, validated 17-entry custom map generation (`V2MapGenerator`), `Base64`, `ROT13`, and `XOR`.
- **Tagged Auto-Detection Pipeline**: 6-character HMAC routing tags (`TagManager`) and full forward/reverse `InputHandler` pipeline with pluggable `AesKeyResolver` and `PipelinePromptDelegate`.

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

## Native Library Configuration

`qrypt_core` does not bundle native shared libraries inside pub assets. On desktop platforms, pass explicit paths when initializing if using native `es_compression` codecs (`LZ4`/`Brotli`/`Zstd`) or `liboqs` (`ML-KEM`/`ML-DSA`):

```dart
QryptCore.initialize(
  configureNativeCompression: true,
  nativeCompressionBasePath: '/path/to/compression/libs',
  initializeLibOqs: true,
  libOqsLibraryPath: '/path/to/liboqs.so',
);
```
