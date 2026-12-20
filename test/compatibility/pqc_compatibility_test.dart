// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

@Tags(['native'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:qrypt_core/qrypt_core.dart';
import 'package:test/test.dart';

import '../support/native_test_paths.dart';

const _expectedKemSizes = <String, ({int pub, int sec, int ct})>{
  'ML-KEM-512': (pub: 800, sec: 1632, ct: 768),
  'ML-KEM-768': (pub: 1184, sec: 2400, ct: 1088),
  'ML-KEM-1024': (pub: 1568, sec: 3168, ct: 1568),
};

const _expectedDsaSizes = <String, ({int pub, int sec, int maxSig})>{
  'ML-DSA-44': (pub: 1312, sec: 2560, maxSig: 2420),
  'ML-DSA-65': (pub: 1952, sec: 4032, maxSig: 3309),
  'ML-DSA-87': (pub: 2592, sec: 4896, maxSig: 4627),
};

void main() {
  late final Map<String, dynamic> suite;
  late final InputHandler inputHandler;
  late final KemCryptoService kemService;

  setUpAll(() {
    initializeCoreForTests(initializeLibOqs: true);
    inputHandler = InputHandler();
    kemService = KemCryptoService();

    final file = File(
      'test/compatibility/golden_vectors/liboqs_0_16_0_pqc_vectors.json',
    );
    expect(
      file.existsSync(),
      isTrue,
      reason: 'Frozen liboqs 0.16.0 PQC vector fixture must exist',
    );
    suite = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    expect(suite['liboqs_version'], equals('0.16.0'));
  });

  group('Frozen liboqs 0.16.0 ML-KEM compatibility', () {
    test('all parameter sets decapsulate to the exact frozen shared secret', () {
      final vectors = (suite['ml_kem'] as List).cast<Map<String, dynamic>>();
      expect(vectors.length, equals(3));

      for (final v in vectors) {
        final alg = v['algorithm'] as String;
        final expected = _expectedKemSizes[alg]!;
        final pub = base64Decode(v['public_key'] as String);
        final sec = base64Decode(v['secret_key'] as String);
        final ct = base64Decode(v['ciphertext'] as String);
        final expectedSecret = base64Decode(v['shared_secret'] as String);

        expect(pub.length, equals(expected.pub), reason: '$alg public key');
        expect(sec.length, equals(expected.sec), reason: '$alg secret key');
        expect(ct.length, equals(expected.ct), reason: '$alg ciphertext');
        expect(expectedSecret.length, equals(32));

        final derived = kemService.decapsulateWithSecretKey(
          Uint8List.fromList(ct),
          Uint8List.fromList(sec),
        );
        expect(derived, equals(expectedSecret), reason: '$alg decapsulation');

        // FIPS 203 implicit rejection: a flipped ciphertext byte must derive a
        // different pseudo-random shared secret, never the original secret.
        final tamperedCt = Uint8List.fromList(ct)..[0] ^= 0x01;
        final tamperedDerived = kemService.decapsulateWithSecretKey(
          tamperedCt,
          Uint8List.fromList(sec),
        );
        expect(
          tamperedDerived,
          isNot(equals(expectedSecret)),
          reason: '$alg implicit rejection',
        );
      }
    });

    test(
      'frozen tagged EN2v2 ML-KEM-768 wire payload auto-decapsulates',
      () async {
        final wire = suite['ml_kem_wire'] as Map<String, dynamic>;
        final alg = wire['algorithm'] as String;
        final pub = base64Decode(wire['public_key'] as String);
        final sec = base64Decode(wire['secret_key'] as String);
        final expectedSecret = base64Decode(wire['shared_secret'] as String);
        final payload = wire['wire_payload'] as String;

        final q = Qrypt.autoDecrypt(text: payload);
        q.kemKeyPair = QryptKEMKeyPair.create(
          name: 'frozen-wire-$alg',
          algorithm: alg,
          kemKeyPair: KEMKeyPair(
            publicKey: Uint8List.fromList(pub),
            secretKey: Uint8List.fromList(sec),
          ),
        );

        final result = await inputHandler.handleDeProcess(null, q, true);
        expect(result.kemSharedSecret, equals(expectedSecret));
        expect(result.getEncryptionMethod(), equals(EncryptionMethod.mlKem));
        expect(result.getCompressionMethod(), equals(CompressionMethod.none));
        expect(result.getObfuscationMethod(), equals(ObfuscationMethod.en2v2));
      },
    );
  });

  group('Frozen liboqs 0.16.0 ML-DSA compatibility', () {
    test(
      'all parameter sets verify frozen signatures and reject tampering',
      () {
        final vectors = (suite['ml_dsa'] as List).cast<Map<String, dynamic>>();
        expect(vectors.length, equals(3));

        for (final v in vectors) {
          final alg = v['algorithm'] as String;
          final expected = _expectedDsaSizes[alg]!;
          final pub = Uint8List.fromList(
            base64Decode(v['public_key'] as String),
          );
          final sec = Uint8List.fromList(
            base64Decode(v['secret_key'] as String),
          );
          final msg = Uint8List.fromList(
            utf8.encode(v['message_utf8'] as String),
          );
          final sig = Uint8List.fromList(
            base64Decode(v['signature'] as String),
          );

          expect(pub.length, equals(expected.pub), reason: '$alg public key');
          expect(sec.length, equals(expected.sec), reason: '$alg secret key');
          expect(
            sig.length,
            lessThanOrEqualTo(expected.maxSig),
            reason: '$alg signature max length',
          );
          expect(
            MlDsaCryptoService.algorithmFromPublicKeyLength(pub.length),
            equals(alg),
          );
          expect(
            MlDsaCryptoService.algorithmFromSecretKeyLength(sec.length),
            equals(alg),
          );

          final dsa = MlDsaCryptoService(algorithm: alg);
          try {
            expect(dsa.verifySignature(msg, sig, pub), isTrue, reason: alg);

            final tamperedMsg = Uint8List.fromList(msg)..[0] ^= 0x01;
            expect(
              dsa.verifySignature(tamperedMsg, sig, pub),
              isFalse,
              reason: '$alg tampered message',
            );

            final tamperedSig = Uint8List.fromList(sig)..[0] ^= 0x01;
            expect(
              dsa.verifySignature(msg, tamperedSig, pub),
              isFalse,
              reason: '$alg tampered signature',
            );
          } finally {
            dsa.dispose();
          }
        }
      },
    );

    test(
      'frozen tagged EN2v2 ML-DSA-65 wire payload verifies cleanly',
      () async {
        final wire = suite['ml_dsa_wire'] as Map<String, dynamic>;
        final pub = Uint8List.fromList(
          base64Decode(wire['public_key'] as String),
        );
        final expectedPlaintext = wire['plaintext'] as String;
        final payload = wire['wire_payload'] as String;

        final q = Qrypt.autoDecrypt(text: payload);
        q.dsaVerifyPublicKey = pub;

        final result = await inputHandler.handleDeProcess(null, q, true);
        expect(result.text, equals(expectedPlaintext));
        expect(result.getSignMethod(), equals(SignMethod.mlDsa));
        expect(result.getObfuscationMethod(), equals(ObfuscationMethod.en2v2));
      },
    );
  });
}
