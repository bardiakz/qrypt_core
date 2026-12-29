// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'aes_key_codec.dart';

/// Validates an AES key string across UTF-8 (16/24/32 bytes), 24-char Base64
/// (128-bit), 48-char Hex (192-bit), 44-char Base64 (256-bit), and 64-char Hex
/// (256-bit) encodings.
///
/// Note: Qrypt does not run a password KDF (such as Argon2id or scrypt). Raw
/// UTF-8 keys must already be high-entropy random key material, not human
/// passphrases.
///
/// Returns `null` when valid or empty, or a human-readable validation error.
String? validateAesKey(String key) {
  if (key.isEmpty) return null;

  final trimmed = key.trim();
  if (decodeFormattedAesKeyBytes(trimmed) != null) return null;

  final byteLength = utf8.encode(trimmed).length;
  if (byteLength != 16 && byteLength != 24 && byteLength != 32) {
    return 'AES key must be 16, 24, or 32 bytes (or 24-char Base64, 48-char Hex, 44-char Base64, or 64-char Hex)';
  }
  return null;
}

/// Generates a full-entropy cryptographic AES key for [length] raw bytes:
/// - 16 bytes (128-bit) -> 24-char Base64 (ends with '==')
/// - 24 bytes (192-bit) -> 48-char lowercase Hex (legacy/decrypt compatibility; prefer 128-bit or 256-bit for new keys because Web Crypto / BoringSSL omit AES-192)
/// - 32 bytes (256-bit) -> 44-char Base64 (ends with '=')
String generateRandomAesKey({int length = 32}) {
  if (length != 16 && length != 24 && length != 32) {
    throw ArgumentError.value(
      length,
      'length',
      'AES key byte length must be 16, 24, or 32',
    );
  }

  final random = Random.secure();
  final bytes = Uint8List(length);
  for (int i = 0; i < length; i++) {
    bytes[i] = random.nextInt(256);
  }

  if (length == 24) {
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }
  return base64.encode(bytes);
}
