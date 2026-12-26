// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:typed_data';
import 'package:archive/archive.dart';

import 'compression_types.dart';

export 'compression_types.dart';

const String _kNativeCodecWebError =
    'LZ4, Brotli, and Zstd require native es_compression binaries and are unavailable in Flutter Web preview. Use GZip or None on web.';

class Compression {
  /// Default expansion ceiling for clipboard/text-fed payloads (25 MB).
  static const int defaultMaxDecompressedBytes = 25 * 1024 * 1024;

  /// Compresses data using GZip (pure Dart via package:archive).
  static Uint8List gZipCompress(List<int> data) {
    final encoder = GZipEncoder();
    return Uint8List.fromList(encoder.encode(data));
  }

  /// Decompresses data using GZip with streaming expansion limits on Flutter Web.
  ///
  /// Uses `package:archive`'s `maxOutputSize` (`LimitedOutputStream`) so
  /// decompression bombs abort immediately during inflation rather than
  /// decoding completely into memory before checking size.
  static List<int> gZipDeCompress(
    List<int> compressedData, {
    int maxBytes = defaultMaxDecompressedBytes,
  }) {
    if (maxBytes < 0) {
      throw DecompressionBombException(maxBytes, 0);
    }
    if (compressedData.isEmpty) return <int>[];
    try {
      final decoded = const GZipDecoder().decodeBytes(
        compressedData,
        maxOutputSize: maxBytes,
        throwOnError: true,
      );
      if (decoded.length > maxBytes) {
        throw DecompressionBombException(maxBytes, decoded.length);
      }
      return decoded;
    } on ArchiveLimitException {
      throw DecompressionBombException(maxBytes, maxBytes + 1);
    }
  }

  static Uint8List lz4Compress(List<int> data) {
    throw UnsupportedError(_kNativeCodecWebError);
  }

  static List<int> lz4DeCompress(
    List<int> compressedData, {
    int maxBytes = defaultMaxDecompressedBytes,
  }) {
    throw UnsupportedError(_kNativeCodecWebError);
  }

  static Uint8List brotliCompress(List<int> data) {
    throw UnsupportedError(_kNativeCodecWebError);
  }

  static List<int> brotliDeCompress(
    List<int> compressedData, {
    int maxBytes = defaultMaxDecompressedBytes,
  }) {
    throw UnsupportedError(_kNativeCodecWebError);
  }

  static Uint8List zstdCompress(List<int> data) {
    throw UnsupportedError(_kNativeCodecWebError);
  }

  static List<int> zstdDeCompress(
    List<int> compressedData, {
    int maxBytes = defaultMaxDecompressedBytes,
  }) {
    throw UnsupportedError(_kNativeCodecWebError);
  }

  static String getExecutableDir() => '';

  static void setNativeLibPaths({
    String? basePath,
    List<String> extraSearchPaths = const [],
  }) {
    // Native es_compression libraries are not loaded on Web.
  }
}
