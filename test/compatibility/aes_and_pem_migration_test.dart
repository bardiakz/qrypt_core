// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';
import 'package:qrypt_core/qrypt_core.dart';
import 'package:qrypt_core/src/services/aes/pc_aes_helper.dart';
import 'package:qrypt_core/src/services/rsa/rsa_pem_parser.dart';
import 'package:test/test.dart';

String _toHex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void main() {
  final file = File(
    'test/compatibility/golden_vectors/pre_pointycastle4_encrypt5_vectors.json',
  );
  final fixture = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
  final aesVectors = (fixture['aes_vectors'] as List<dynamic>)
      .cast<Map<String, dynamic>>();
  final rsaPem = fixture['rsa_pem'] as Map<String, dynamic>;

  group('Pre-migration encrypt 5.0.3 / pointycastle 3.9.1 AES parity', () {
    test('contains 150 golden AES vectors covering cbc, ctr, sic, gcm', () {
      expect(aesVectors.length, equals(150));
      final modes = aesVectors.map((v) => v['mode'] as String).toSet();
      expect(modes, equals({'cbc', 'ctr', 'sic', 'gcm'}));
    });

    test('matches all 150 vectors byte-for-byte on encrypt and decrypt', () {
      for (var i = 0; i < aesVectors.length; i++) {
        final v = aesVectors[i];
        final mode = v['mode'] as String;
        final keyHex = v['key_hex'] as String;
        final ivHex = v['iv_hex'] as String;
        final ptHex = v['plaintext_hex'] as String;
        final expectedCtHex = v['ciphertext_hex'] as String;

        final key = Aes.fromHex(keyHex);
        final iv = Aes.fromHex(ivHex);
        final pt = Aes.fromHex(ptHex);
        final expectedCt = Aes.fromHex(expectedCtHex);

        final desc =
            'vector[$i] mode=$mode key=${key.length}B pt=${pt.length}B';

        if (mode == 'gcm') {
          final enc = encryptAesGcmBytes(pt, key, iv);
          expect(_toHex(enc), equals(expectedCtHex), reason: 'enc $desc');

          final dec = decryptAesGcmBytes(expectedCt, key, iv);
          expect(dec, equals(pt), reason: 'dec $desc');

          final publicDec = Aes.decryptAesGcm(expectedCtHex, ivHex, key);
          expect(publicDec, equals(pt), reason: 'Aes.decryptAesGcm $desc');
        } else {
          final upperMode = mode.toUpperCase();
          final enc = encryptPaddedAes(upperMode, pt, key, iv);
          expect(_toHex(enc), equals(expectedCtHex), reason: 'enc $desc');

          final dec = decryptPaddedAes(upperMode, expectedCt, key, iv);
          expect(dec, equals(pt), reason: 'dec $desc');

          if (mode == 'cbc') {
            expect(
              Aes.decryptAesCbc(expectedCtHex, ivHex, key),
              equals(pt),
              reason: 'Aes.decryptAesCbc $desc',
            );
          } else if (mode == 'ctr') {
            expect(
              Aes.decryptAesCtr(expectedCtHex, ivHex, key),
              equals(pt),
              reason: 'Aes.decryptAesCtr $desc',
            );
          }
        }
      }
    });

    test('negative and error paths across cbc, ctr, sic, and gcm', () {
      for (final mode in ['cbc', 'ctr', 'sic', 'gcm']) {
        final v = aesVectors.firstWhere(
          (entry) =>
              entry['mode'] == mode &&
              (entry['plaintext_hex'] as String).length >= 32,
        );
        final key = Aes.fromHex(v['key_hex'] as String);
        final wrongKey = Uint8List.fromList(key)..[0] ^= 0xFF;
        final iv = Aes.fromHex(v['iv_hex'] as String);
        final ct = Aes.fromHex(v['ciphertext_hex'] as String);
        final tamperedLast = Uint8List.fromList(ct)..[ct.length - 1] ^= 0x01;
        final truncated = ct.sublist(0, ct.length - 1);

        if (mode == 'gcm') {
          expect(
            () => decryptAesGcmBytes(ct, wrongKey, iv),
            throwsA(isA<InvalidCipherTextException>()),
          );
          expect(
            Aes.decryptAesGcm(
              v['ciphertext_hex'] as String,
              v['iv_hex'] as String,
              wrongKey,
            ),
            isNull,
          );
          expect(
            () => decryptAesGcmBytes(tamperedLast, key, iv),
            throwsA(isA<InvalidCipherTextException>()),
          );
          expect(
            () => decryptAesGcmBytes(truncated, key, iv),
            throwsA(isA<InvalidCipherTextException>()),
          );
        } else {
          final upper = mode.toUpperCase();
          expect(
            () => decryptPaddedAes(upper, tamperedLast, key, iv),
            throwsA(anything),
            reason: 'bad PKCS7 padding in $upper',
          );
          expect(
            () => decryptPaddedAes(upper, truncated, key, iv),
            throwsA(anything),
            reason: 'truncated ciphertext in $upper',
          );
          expect(
            () => decryptPaddedAes(upper, ct, wrongKey, iv),
            throwsA(anything),
            reason: 'wrong key padding failure in $upper',
          );
        }
      }

      expect(() => Aes.fromHex('abc'), throwsFormatException);
      expect(() => Aes.fromHex('zzzz'), throwsFormatException);
    });

    test('parseAesKey encodes non-ASCII legacy keys as UTF-8 bytes', () {
      const legacyKey = 'کلید-تست-فارسی-🔐';
      expect(
        parseAesKey('  $legacyKey  '),
        equals(Uint8List.fromList(utf8.encode(legacyKey))),
      );
      expect(
        parseAesKey(legacyKey),
        isNot(equals(Uint8List.fromList(legacyKey.codeUnits))),
      );
    });
  });

  group('asn1lib RSA PEM parser parity', () {
    final expectedModulus = BigInt.parse(
      rsaPem['modulus'] as String,
      radix: 16,
    );
    final expectedPubExp = BigInt.parse(
      rsaPem['public_exponent'] as String,
      radix: 16,
    );
    final expectedPrivExp = BigInt.parse(
      rsaPem['private_exponent'] as String,
      radix: 16,
    );
    final expectedP = BigInt.parse(rsaPem['p'] as String, radix: 16);
    final expectedQ = BigInt.parse(rsaPem['q'] as String, radix: 16);

    test('parses PKCS#8 and PKCS#1 public PEM formats identically', () {
      for (final format in ['public_pkcs8', 'public_pkcs1']) {
        final key = parseRsaPemKey(rsaPem[format] as String);
        expect(key, isA<RSAPublicKey>(), reason: format);
        final pub = key as RSAPublicKey;
        expect(pub.modulus, equals(expectedModulus), reason: format);
        expect(pub.exponent, equals(expectedPubExp), reason: format);
      }
    });

    test('parses PKCS#8 and PKCS#1 private PEM formats identically', () {
      for (final format in ['private_pkcs8', 'private_pkcs1']) {
        final key = parseRsaPemKey(rsaPem[format] as String);
        expect(key, isA<RSAPrivateKey>(), reason: format);
        final priv = key as RSAPrivateKey;
        expect(priv.modulus, equals(expectedModulus), reason: format);
        expect(priv.publicExponent, equals(expectedPubExp), reason: format);
        expect(priv.privateExponent, equals(expectedPrivExp), reason: format);
        expect(priv.p, equals(expectedP), reason: format);
        expect(priv.q, equals(expectedQ), reason: format);
      }
    });

    test(
      'RsaCryptoService hybrid encryptLargeData/decryptLargeData round-trips across PKCS#8 and PKCS#1',
      () async {
        const rsa = RsaCryptoService();
        const message =
            'Hybrid RSA-OAEP + AES-SIC/PKCS7 compatibility payload 🔒';
        final pkg = await rsa.encryptLargeData(
          message,
          rsaPem['public_pkcs1'] as String,
        );
        expect(
          await rsa.decryptLargeData(pkg, rsaPem['private_pkcs8'] as String),
          equals(message),
        );
        expect(
          await rsa.decryptLargeData(pkg, rsaPem['private_pkcs1'] as String),
          equals(message),
        );
        expect(
          rsa.validateKeyPair(
            rsaPem['public_pkcs8'] as String,
            rsaPem['private_pkcs1'] as String,
          ),
          isTrue,
        );
      },
    );

    test('rejects malformed, mismatched, nested, and non-RSA PEM inputs', () {
      expect(() => parseRsaPemKey(''), throwsFormatException);
      expect(() => parseRsaPemKey('not a pem'), throwsFormatException);
      expect(
        () => parseRsaPemKey(
          '-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PRIVATE KEY-----',
        ),
        throwsFormatException,
      );
      expect(
        () => parseRsaPemKey(
          '-----BEGIN PUBLIC KEY-----\nMIIB\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PUBLIC KEY-----',
        ),
        throwsFormatException,
      );
      expect(
        () => parseRsaPemKey(
          '-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----',
        ),
        throwsFormatException,
      );
      expect(
        () => parseRsaPemKey(
          '-----BEGIN PUBLIC KEY-----\n!!!invalid!!!\n-----END PUBLIC KEY-----',
        ),
        throwsFormatException,
      );
    });
  });
}
