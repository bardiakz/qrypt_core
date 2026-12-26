// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:typed_data';

class DecompressionBombException implements Exception {
  final int maxBytes;
  final int currentBytes;
  const DecompressionBombException(this.maxBytes, this.currentBytes);

  @override
  String toString() =>
      'DecompressionBombException: Exceeded maximum allowed uncompressed size of $maxBytes bytes (encountered $currentBytes bytes)';
}

class BoundedByteSink extends ByteConversionSinkBase {
  final int maxBytes;
  final BytesBuilder _builder = BytesBuilder();
  int _totalBytes = 0;

  BoundedByteSink({required this.maxBytes});

  @override
  void add(List<int> chunk) {
    _checkLimit(chunk.length);
    _builder.add(chunk);
  }

  @override
  void addSlice(List<int> chunk, int start, int end, bool isLast) {
    RangeError.checkValidRange(start, end, chunk.length);
    final sliceLen = end - start;
    _checkLimit(sliceLen);
    if (chunk is Uint8List) {
      _builder.add(
        Uint8List.view(chunk.buffer, chunk.offsetInBytes + start, sliceLen),
      );
    } else {
      _builder.add(chunk.sublist(start, end));
    }
  }

  void _checkLimit(int incoming) {
    _totalBytes += incoming;
    if (_totalBytes > maxBytes) {
      throw DecompressionBombException(maxBytes, _totalBytes);
    }
  }

  @override
  void close() {}

  Uint8List takeBytes() => _builder.takeBytes();
}
