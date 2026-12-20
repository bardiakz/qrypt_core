// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

@Tags(['native'])
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:qrypt_core/qrypt_core.dart';
import 'package:test/test.dart';

import '../support/native_test_paths.dart';

void main() {
  setUpAll(() {
    initializeCoreForTests(initializeLibOqs: true);
  });

  group('MlDsaCryptoService multi-size invariants (44, 65, 87)', () {
    for (final alg in MlDsaCryptoService.supportedParameterSets) {
      test(
        '$alg key lengths, auto-detection, sign/verify, and guards',
        () async {
          final dsa = MlDsaCryptoService(algorithm: alg);
          try {
            final expected = dsa.getAlgorithmSizes(alg);
            final info = dsa.getAlgorithmInfo();

            expect(info['algorithm'], equals(alg));
            expect(info['isInitialized'], isTrue);
            expect(info['publicKeySize'], equals(expected['publicKeySize']));
            expect(info['secretKeySize'], equals(expected['secretKeySize']));
            expect(
              info['maxSignatureSize'],
              equals(expected['maxSignatureSize']),
            );

            final kp = dsa.createKeyPair('Test_$alg');
            expect(kp.publicKey.length, equals(expected['publicKeySize']));
            expect(kp.secretKey.length, equals(expected['secretKeySize']));
            expect(
              MlDsaCryptoService.algorithmFromPublicKeyLength(
                kp.publicKey.length,
              ),
              equals(alg),
            );
            expect(
              MlDsaCryptoService.algorithmFromSecretKeyLength(
                kp.secretKey.length,
              ),
              equals(alg),
            );
            expect(await dsa.validateKeyPair(kp.signatureKeyPair), isTrue);

            final message = Uint8List.fromList(
              utf8.encode('Verify $alg message'),
            );
            final signature = dsa.signMessage(message, kp.secretKey);
            expect(
              signature.length,
              lessThanOrEqualTo(expected['maxSignatureSize']!),
            );
            expect(
              dsa.verifySignature(message, signature, kp.publicKey),
              isTrue,
            );

            // Tampered message & signature must fail closed.
            final tamperedMessage = Uint8List.fromList(message)..[0] ^= 0x01;
            expect(
              dsa.verifySignature(tamperedMessage, signature, kp.publicKey),
              isFalse,
            );
            final tamperedSig = Uint8List.fromList(signature)..[0] ^= 0x01;
            expect(
              dsa.verifySignature(message, tamperedSig, kp.publicKey),
              isFalse,
            );

            // Truncated signature must not verify.
            final truncatedSig = signature.sublist(0, signature.length - 1);
            expect(
              dsa.verifySignature(message, truncatedSig, kp.publicKey),
              isFalse,
            );

            // Wrong key lengths must throw FormatException.
            expect(
              () =>
                  dsa.signMessage(message, Uint8List(kp.secretKey.length - 1)),
              throwsA(isA<FormatException>()),
            );
            expect(
              () => dsa.verifySignature(
                message,
                signature,
                Uint8List(kp.publicKey.length - 1),
              ),
              throwsA(isA<FormatException>()),
            );
          } finally {
            dsa.dispose();
          }
        },
      );
    }

    test('algorithm detection returns null for unknown key lengths', () {
      expect(MlDsaCryptoService.algorithmFromPublicKeyLength(0), isNull);
      expect(MlDsaCryptoService.algorithmFromPublicKeyLength(100), isNull);
      expect(MlDsaCryptoService.algorithmFromSecretKeyLength(0), isNull);
      expect(MlDsaCryptoService.algorithmFromSecretKeyLength(100), isNull);
    });
  });

  group('InputHandler ML-DSA Encrypt-then-Sign pipeline', () {
    final ih = InputHandler();
    const aesKey =
        '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';

    for (final alg in MlDsaCryptoService.supportedParameterSets) {
      test('AES-GCM + GZip + $alg + EN2v2 + Tag round-trip', () async {
        final dsa = MlDsaCryptoService(algorithm: alg);
        final kp = dsa.createKeyPair('Pipeline_$alg');
        dsa.dispose();

        final plaintext = 'Post-quantum signed message using $alg!';
        final encQ = Qrypt.withTag(
          text: plaintext,
          compression: CompressionMethod.gZip,
          encryption: EncryptionMethod.aesGcm,
          obfuscation: ObfuscationMethod.en2v2,
          sign: SignMethod.mlDsa,
          useTag: true,
        );
        encQ.customKey = aesKey;
        encQ.useCustomKey = true;
        encQ.dsaKeyPair = kp;

        final encrypted = await ih.handleProcess(encQ);

        final decQ = Qrypt.autoDecrypt(text: encrypted.text);
        decQ.customKey = aesKey;
        decQ.useCustomKey = true;
        decQ.dsaVerifyPublicKey = kp.publicKey;

        final decrypted = await ih.handleDeProcess(null, decQ, true);
        expect(decrypted.text, equals(plaintext));
        expect(decrypted.getSignMethod(), equals(SignMethod.mlDsa));
      });
    }

    test('missing or mismatched public key fails closed', () async {
      final dsa65 = MlDsaCryptoService(algorithm: 'ML-DSA-65');
      final kp65 = dsa65.createKeyPair('Signer65');
      final wrongKp65 = dsa65.createKeyPair('Wrong65');
      dsa65.dispose();

      final encQ = Qrypt.withTag(
        text: 'fail-closed check',
        compression: CompressionMethod.none,
        encryption: EncryptionMethod.aesGcm,
        obfuscation: ObfuscationMethod.none,
        sign: SignMethod.mlDsa,
        useTag: true,
      );
      encQ.customKey = aesKey;
      encQ.useCustomKey = true;
      encQ.dsaKeyPair = kp65;
      final encrypted = await ih.handleProcess(encQ);

      // Missing public key via full handleDeProcess fails closed before decrypt.
      final missingKeyQ = Qrypt.autoDecrypt(text: encrypted.text);
      missingKeyQ.customKey = aesKey;
      missingKeyQ.useCustomKey = true;
      await expectLater(
        () => ih.handleDeProcess(null, missingKeyQ, true),
        throwsA(
          isA<Exception>().having(
            (e) => e.toString(),
            'message',
            contains('No context to select ML-DSA key'),
          ),
        ),
      );

      // Missing public key via direct handleVerify also fails closed.
      final directMissingQ = Qrypt.withTag(
        text: 'dummy_payload',
        compression: CompressionMethod.none,
        encryption: EncryptionMethod.aesGcm,
        obfuscation: ObfuscationMethod.none,
        sign: SignMethod.mlDsa,
        useTag: false,
      );
      await expectLater(
        () => ih.handleVerify(directMissingQ),
        throwsA(
          isA<Exception>().having(
            (e) => e.toString(),
            'message',
            contains('ML-DSA public key is required'),
          ),
        ),
      );

      // Wrong public key of same parameter set.
      final wrongKeyQ = Qrypt.autoDecrypt(text: encrypted.text);
      wrongKeyQ.customKey = aesKey;
      wrongKeyQ.useCustomKey = true;
      wrongKeyQ.dsaVerifyPublicKey = wrongKp65.publicKey;
      await expectLater(
        () => ih.handleDeProcess(null, wrongKeyQ, true),
        throwsA(
          isA<Exception>().having(
            (e) => e.toString(),
            'message',
            contains('ML-DSA signature verification failed'),
          ),
        ),
      );

      // Invalid public key byte length.
      final badLenQ = Qrypt.autoDecrypt(text: encrypted.text);
      badLenQ.customKey = aesKey;
      badLenQ.useCustomKey = true;
      badLenQ.dsaVerifyPublicKey = Uint8List(42);
      await expectLater(
        () => ih.handleDeProcess(null, badLenQ, true),
        throwsA(
          isA<Exception>().having(
            (e) => e.toString(),
            'message',
            contains('Invalid ML-DSA public key length'),
          ),
        ),
      );
    });

    test(
      'hybrid ML-KEM-768 encapsulation signed with ML-DSA-65 round-trips',
      () async {
        final kemService = KemCryptoService();
        final recipientKem = kemService.createKeyPair('Bob_KEM');
        final dsa = MlDsaCryptoService(algorithm: 'ML-DSA-65');
        final senderDsa = dsa.createKeyPair('Alice_DSA');
        dsa.dispose();

        final encQ = Qrypt.withKem(
          text: '',
          obfuscation: ObfuscationMethod.en2v2,
          sign: SignMethod.mlDsa,
          useTag: true,
          kemReceiverPublicKey: base64Encode(recipientKem.publicKey),
        );
        encQ.dsaKeyPair = senderDsa;

        final encapsulated = await ih.handleProcess(encQ);
        expect(encapsulated.kemSharedSecret?.length, equals(32));

        final decQ = Qrypt.autoDecrypt(text: encapsulated.text);
        decQ.kemKeyPair = recipientKem;
        decQ.dsaVerifyPublicKey = senderDsa.publicKey;

        final decapsulated = await ih.handleDeProcess(null, decQ, true);
        expect(
          decapsulated.kemSharedSecret,
          equals(encapsulated.kemSharedSecret),
        );
      },
    );
  });
}
