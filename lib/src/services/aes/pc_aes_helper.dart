// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/api.dart';
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/gcm.dart';

/// Generates [length] cryptographically secure random bytes.
Uint8List generateSecureRandomBytes(int length) {
  final random = Random.secure();
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    bytes[i] = random.nextInt(256);
  }
  return bytes;
}

/// Encrypts [plaintext] using a PKCS7-padded PointyCastle block cipher mode
/// (`'CBC'`, `'CTR'`, or `'SIC'`), preserving exact byte parity with legacy
/// `package:encrypt` defaults (`padding: 'PKCS7'`).
Uint8List encryptPaddedAes(
  String mode,
  Uint8List plaintext,
  Uint8List key,
  Uint8List iv,
) {
  final cipher = PaddedBlockCipher('AES/$mode/PKCS7')
    ..init(
      true,
      PaddedBlockCipherParameters(
        ParametersWithIV<KeyParameter>(KeyParameter(key), iv),
        null,
      ),
    );
  return cipher.process(plaintext);
}

/// Decrypts [ciphertext] using a PKCS7-padded PointyCastle block cipher mode
/// (`'CBC'`, `'CTR'`, or `'SIC'`), preserving exact byte parity with legacy
/// `package:encrypt` defaults (`padding: 'PKCS7'`).
Uint8List decryptPaddedAes(
  String mode,
  Uint8List ciphertext,
  Uint8List key,
  Uint8List iv,
) {
  final cipher = PaddedBlockCipher('AES/$mode/PKCS7')
    ..init(
      false,
      PaddedBlockCipherParameters(
        ParametersWithIV<KeyParameter>(KeyParameter(key), iv),
        null,
      ),
    );
  return cipher.process(ciphertext);
}

/// Encrypts [plaintext] with AES-GCM (128-bit auth tag, empty AAD).
/// Output bytes contain `ciphertext || tag`.
Uint8List encryptAesGcmBytes(Uint8List plaintext, Uint8List key, Uint8List iv) {
  final cipher = GCMBlockCipher(AESEngine())
    ..init(true, AEADParameters(KeyParameter(key), 128, iv, Uint8List(0)));
  return cipher.process(plaintext);
}

/// Decrypts [ciphertextWithTag] with AES-GCM (128-bit auth tag, empty AAD).
Uint8List decryptAesGcmBytes(
  Uint8List ciphertextWithTag,
  Uint8List key,
  Uint8List iv,
) {
  final cipher = GCMBlockCipher(AESEngine())
    ..init(false, AEADParameters(KeyParameter(key), 128, iv, Uint8List(0)));
  return cipher.process(ciphertextWithTag);
}
