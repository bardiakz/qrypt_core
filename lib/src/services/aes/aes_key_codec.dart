// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:typed_data';

final RegExp _hex48Pattern = RegExp(r'^[0-9a-fA-F]{48}$');
final RegExp _hex64Pattern = RegExp(r'^[0-9a-fA-F]{64}$');
final RegExp _whitespacePattern = RegExp(r'\s');

/// Decodes a trimmed AES key string if it matches one of Qrypt's encoded key
/// formats:
/// - 24-char Base64 ending in `==` (16 bytes / 128-bit)
/// - 48-char Hex (24 bytes / 192-bit)
/// - 44-char Base64 (32 bytes / 256-bit)
/// - 64-char Hex (32 bytes / 256-bit)
///
/// Returns `null` when [trimmed] does not match any encoded format (callers
/// treat it as a legacy raw UTF-8 key).
Uint8List? decodeFormattedAesKeyBytes(String trimmed) {
  if (trimmed.length == 24 &&
      trimmed.endsWith('==') &&
      !_whitespacePattern.hasMatch(trimmed)) {
    try {
      final bytes = base64.decode(trimmed);
      if (bytes.length == 16) return Uint8List.fromList(bytes);
    } catch (_) {}
  }
  if (trimmed.length == 48 && _hex48Pattern.hasMatch(trimmed)) {
    try {
      return Uint8List.fromList(
        List.generate(
          24,
          (i) => int.parse(trimmed.substring(i * 2, i * 2 + 2), radix: 16),
        ),
      );
    } catch (_) {}
  }
  if (trimmed.length == 44 && !_whitespacePattern.hasMatch(trimmed)) {
    try {
      final bytes = base64.decode(trimmed);
      if (bytes.length == 32) return Uint8List.fromList(bytes);
    } catch (_) {}
  }
  if (trimmed.length == 64 && _hex64Pattern.hasMatch(trimmed)) {
    try {
      return Uint8List.fromList(
        List.generate(
          32,
          (i) => int.parse(trimmed.substring(i * 2, i * 2 + 2), radix: 16),
        ),
      );
    } catch (_) {}
  }
  return null;
}
