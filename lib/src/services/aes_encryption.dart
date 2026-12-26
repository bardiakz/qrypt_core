// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:typed_data';
import 'aes/aes_key_codec.dart';
import 'aes/pc_aes_helper.dart';
import 'core_logger.dart';
import 'memory_wiper.dart';
import '../models/encryption_method.dart';

/// Converts any stored or entered key string into raw AES key bytes.
/// - 24-char Base64 ending in '==' decoding to 16 bytes -> 128-bit key
/// - 48-char Hex string decoding to 24 bytes -> 192-bit key
/// - 44-char Base64 string decoding to 32 bytes -> 256-bit key
/// - 64-char Hex string decoding to 32 bytes -> 256-bit key
/// - Otherwise -> UTF-8 bytes of trimmed input (legacy raw text key)
///
/// Note: No KDF is applied; raw UTF-8 keys must already be high-entropy key
/// material rather than human passwords.
Uint8List parseAesKey(String keyString) {
  final trimmed = keyString.trim();
  final formatted = decodeFormattedAesKeyBytes(trimmed);
  if (formatted != null) return formatted;
  return Uint8List.fromList(utf8.encode(trimmed));
}

class Aes extends Encryption {
  @override
  String get tag => 'aes';

  /// Encrypt AES-CBC (PKCS7 padding, random 16-byte IV)
  static Map<String, String> encryptAesCbc(
    Uint8List compressed,
    Uint8List key,
  ) {
    final iv = generateSecureRandomBytes(16);
    try {
      final encryptedBytes = encryptPaddedAes('CBC', compressed, key, iv);
      return {'ciphertext': _toHex(encryptedBytes), 'iv': _toHex(iv)};
    } finally {
      MemoryWiper.wipeBytes(iv);
    }
  }

  /// Decrypt AES-CBC (PKCS7 padding)
  static List<int> decryptAesCbc(
    String hexCiphertext,
    String hexIV,
    Uint8List key,
  ) {
    final encryptedBytes = _fromHex(hexCiphertext);
    final ivBytes = _fromHex(hexIV);
    return decryptPaddedAes('CBC', encryptedBytes, key, ivBytes);
  }

  /// AES-GCM - Encrypt (128-bit auth tag, random 12-byte nonce)
  static Map<String, String> encryptAesGcm(Uint8List data, Uint8List key) {
    final iv = generateSecureRandomBytes(12);
    try {
      final encryptedBytes = encryptAesGcmBytes(data, key, iv);
      return {
        'ciphertext': _toHex(encryptedBytes), // includes 16-byte auth tag
        'iv': _toHex(iv),
      };
    } finally {
      MemoryWiper.wipeBytes(iv);
    }
  }

  /// AES-GCM - Decrypt (128-bit auth tag)
  static List<int>? decryptAesGcm(
    String hexCiphertext,
    String hexIV,
    Uint8List key,
  ) {
    try {
      final encryptedBytes = _fromHex(hexCiphertext);
      final ivBytes = _fromHex(hexIV);
      return decryptAesGcmBytes(encryptedBytes, key, ivBytes);
    } catch (e) {
      if (kQryptDebugMode) {
        qryptLog('GCM decryption failed: $e');
      }
      return null;
    }
  }

  /// AES-CTR - Encrypt (PKCS7 padding matching legacy wire format, random 16-byte IV)
  static Map<String, String> encryptAesCtr(Uint8List data, Uint8List key) {
    final iv = generateSecureRandomBytes(16);
    try {
      final encryptedBytes = encryptPaddedAes('CTR', data, key, iv);
      return {'ciphertext': _toHex(encryptedBytes), 'iv': _toHex(iv)};
    } finally {
      MemoryWiper.wipeBytes(iv);
    }
  }

  /// AES-CTR - Decrypt (PKCS7 padding matching legacy wire format)
  static List<int> decryptAesCtr(
    String hexCiphertext,
    String hexIV,
    Uint8List key,
  ) {
    final encryptedBytes = _fromHex(hexCiphertext);
    final ivBytes = _fromHex(hexIV);
    return decryptPaddedAes('CTR', encryptedBytes, key, ivBytes);
  }

  //Utility methods
  static String _toHex(List<int> bytes) =>
      bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  /// Parse a hexadecimal string into bytes.
  /// Throws [FormatException] if the hex string has an odd length or contains invalid hex characters.
  static Uint8List fromHex(String hex) {
    if (hex.length.isOdd) {
      throw FormatException(
        'Hex string must have an even length (got length ${hex.length})',
      );
    }
    return Uint8List.fromList(
      List.generate(
        hex.length ~/ 2,
        (i) => int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16),
      ),
    );
  }

  static Uint8List _fromHex(String hex) => fromHex(hex);
}
