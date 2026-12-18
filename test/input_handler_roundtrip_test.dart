// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'package:test/test.dart';
import 'package:qrypt_core/qrypt_core.dart';

void main() {
  QryptCore.initialize();

  final ih = InputHandler();
  const testAesKey = '0123456789abcdef0123456789abcdef'; // 32-character AES key

  final plaintexts = <String, String>{
    'ASCII': 'Hello, World! Testing Qrypt input handler symmetric pipeline.',
    'Persian':
        'این یک پیام آزمایشی به زبان فارسی برای سنجش سیستم رمزنگاری است.',
    'Emoji': '🚀🔐🛡️✨🎉',
    '2KB string':
        'The quick brown fox jumps over the lazy dog. 1234567890! ' * 36,
  };

  final compressions = [CompressionMethod.none, CompressionMethod.gZip];

  final encryptions = [
    EncryptionMethod.none,
    EncryptionMethod.aesCbc,
    EncryptionMethod.aesCtr,
    EncryptionMethod.aesGcm,
  ];

  final obfuscations = ObfuscationMethod.values
      .where((m) => ObfuscationService.isAvailable(m))
      .toList();

  group('InputHandler roundtrip matrix tests (Phase 4b)', () {
    for (final comp in compressions) {
      for (final enc in encryptions) {
        for (final obf in obfuscations) {
          final isAes = enc != EncryptionMethod.none;

          test('Roundtrip: ${comp.name} + ${enc.name} + ${obf.name}', () async {
            for (final entry in plaintexts.entries) {
              final label = entry.key;
              final sample = entry.value;

              // 1. Configure and process encrypt
              final inputQ = Qrypt.withTag(
                text: sample,
                encryption: enc,
                obfuscation: obf,
                compression: comp,
                sign: SignMethod.none,
                useTag: true,
              );
              if (isAes) {
                inputQ.customKey = testAesKey;
                inputQ.useCustomKey = true;
              }

              final processed = await ih.handleProcess(inputQ);
              final taggedPayload = processed.text;

              expect(
                taggedPayload,
                isNotEmpty,
                reason: '$label: payload is empty',
              );

              // 2. Configure and process decrypt
              final decryptQ = Qrypt.autoDecrypt(text: taggedPayload);
              if (isAes) {
                decryptQ.customKey = testAesKey;
                decryptQ.useCustomKey = true;
              }

              final recovered = await ih.handleDeProcess(null, decryptQ, true);

              // 3. Assert plaintext round-trip recovery
              expect(
                recovered.text,
                equals(sample),
                reason:
                    'Failed roundtrip for $label on ${comp.name} + ${enc.name} + ${obf.name}',
              );
            }
          });
        }
      }
    }
  });
}
