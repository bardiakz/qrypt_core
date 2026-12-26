// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

// ignore_for_file: file_names
import 'dart:typed_data';

import 'compression_method.dart';
import 'custom_obfuscation_profile.dart';
import 'kem_key_pair.dart';
import 'rsa_key_pair.dart';
import 'sign_method.dart';

import '../services/memory_wiper.dart';
import '../services/tag_manager.dart';
import 'encryption_method.dart';
import 'ml_dsa_key_pair.dart';
import 'obfuscation_method.dart';

/// Core payload container encapsulating text, crypto algorithms, key materials,
/// and pipeline state across compression, encryption, signing, and obfuscation.
class Qrypt {
  String text = '';
  Uint8List compressedText = Uint8List(0);
  List<int> deCompressedText = const <int>[];

  EncryptionMethod encryption = EncryptionMethod.none;
  ObfuscationMethod obfuscation = ObfuscationMethod.none;
  CompressionMethod compression = CompressionMethod.none;
  SignMethod sign = SignMethod.none;

  RSAKeyPair rsaKeyPair = RSAKeyPair.empty;
  String rsaReceiverPublicKey = 'noPublicKey';
  String rsaSenderPublicKey = 'noPublicKey';
  String customKey = 'noCustomKey';
  bool useTag = false;
  bool useCustomKey = false;
  String tag = '';
  Map<String, String>? customMap;
  CustomObfuscationProfile? customProfile;

  // ML-KEM properties
  String inputCiphertext = '';
  Uint8List? ciphertext;
  Uint8List? kemSharedSecret;
  bool useKem = false;
  String kemReceiverPublicKey = 'noPublicKey';
  QryptKEMKeyPair? kemKeyPair;

  // ML-DSA properties
  Uint8List? dsaVerifyPublicKey;

  /// Backward-compatible alias for [dsaVerifyPublicKey].
  @Deprecated('Use dsaVerifyPublicKey instead')
  Uint8List? get dsaVerifyPublicKEy => dsaVerifyPublicKey;

  @Deprecated('Use dsaVerifyPublicKey instead')
  set dsaVerifyPublicKEy(Uint8List? value) => dsaVerifyPublicKey = value;

  QryptMLDSAKeyPair? dsaKeyPair;

  // RSA-PSS sign properties
  RSAKeyPair? rsaSignKeyPair;
  String? rsaVerifyPublicKey;

  /// Set after signature verification restores raw bytes into
  /// [deCompressedText] so [CryptoStage.decryptPayload] bypasses decoding
  /// without relying on an in-band sentinel string.
  bool hasVerifiedBinaryPayload = false;

  Qrypt({
    required this.text,
    required this.encryption,
    required this.obfuscation,
    required CompressionMethod compression,
    required this.sign,
    this.customMap,
    this.customProfile,
    this.kemReceiverPublicKey = 'noPublicKey',
    this.kemKeyPair,
  }) : compression = encryption == EncryptionMethod.mlKem
           ? CompressionMethod.none
           : compression;

  Qrypt.withTag({
    required this.text,
    required this.encryption,
    required this.obfuscation,
    required CompressionMethod compression,
    required this.useTag,
    required this.sign,
    this.customMap,
    this.customProfile,
    this.kemReceiverPublicKey = 'noPublicKey',
    this.kemKeyPair,
  }) : compression = encryption == EncryptionMethod.mlKem
           ? CompressionMethod.none
           : compression {
    if (useTag) {
      TagManager.setTag(this);
    }
  }

  Qrypt.withKem({
    required this.text,
    required this.obfuscation,
    required this.useTag,
    required this.kemReceiverPublicKey,
    this.kemKeyPair,
    required this.sign,
    this.customMap,
    this.customProfile,
  }) : encryption = EncryptionMethod.mlKem,
       compression = CompressionMethod.none {
    if (useTag) {
      TagManager.setTag(this);
    }
  }

  Qrypt.withRSA({
    required this.text,
    required this.encryption,
    required this.obfuscation,
    required CompressionMethod compression,
    required this.useTag,
    required this.rsaKeyPair,
    required this.rsaReceiverPublicKey,
    required this.sign,
    this.customMap,
    this.customProfile,
  }) : compression = encryption == EncryptionMethod.mlKem
           ? CompressionMethod.none
           : compression {
    if (encryption == EncryptionMethod.rsa) {
      if (rsaReceiverPublicKey.isEmpty ||
          rsaReceiverPublicKey == 'noPublicKey') {
        throw ArgumentError(
          'Valid RSA receiver public key is required for RSA encryption',
        );
      }
      if (!rsaReceiverPublicKey.contains('BEGIN PUBLIC KEY')) {
        throw ArgumentError('Invalid RSA public key format');
      }
    }

    if (useTag) {
      TagManager.setTag(this);
    }
  }

  Qrypt.autoDecrypt({required this.text, this.customMap, this.customProfile}) {
    useTag = true;
  }

  Qrypt.forKem({required this.ciphertext, required this.kemSharedSecret}) {
    useKem = true;
  }

  Qrypt.forKemDecrypt({required this.kemSharedSecret}) {
    useKem = true;
  }

  EncryptionMethod getEncryptionMethod() => encryption;
  ObfuscationMethod getObfuscationMethod() => obfuscation;
  CompressionMethod getCompressionMethod() => compression;
  SignMethod getSignMethod() => sign;

  /// Validates whether receiver public key parameters are valid for RSA encryption.
  bool isValidForRSAEncryption() {
    if (encryption != EncryptionMethod.rsa) {
      return true;
    }

    return rsaReceiverPublicKey.isNotEmpty &&
        rsaReceiverPublicKey != 'noPublicKey' &&
        rsaReceiverPublicKey.contains('BEGIN PUBLIC KEY');
  }

  /// Sets RSA key pair and receiver public key parameters with validation.
  void setRSAParameters(RSAKeyPair keyPair, String publicKey) {
    if (publicKey.isEmpty || publicKey == 'noPublicKey') {
      throw ArgumentError('Invalid public key provided');
    }
    if (!publicKey.contains('BEGIN PUBLIC KEY')) {
      throw ArgumentError('Invalid public key format');
    }

    rsaKeyPair = keyPair;
    rsaReceiverPublicKey = publicKey.trim();
  }

  /// Zeroes owned mutable byte buffers and clears all text and key references.
  void wipe() => MemoryWiper.wipeQrypt(this);

  @override
  String toString() =>
      'Qrypt(enc: ${encryption.name}, comp: ${compression.name}, sign: ${sign.name}, obf: ${obfuscation.name}, tag: $tag)';
}
