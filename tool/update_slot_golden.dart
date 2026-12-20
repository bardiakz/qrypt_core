// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:io';

import 'package:qrypt_core/qrypt_core.dart';

/// Generates `test/fixtures/slot_golden_vectors.json` using the real Dart
/// `qrypt_core` pipeline, and prints sample `en3` and `fa3` sentences.
Future<void> main() async {
  QryptCore.initialize();
  final handler = InputHandler();

  const samplePlaintext = 'Meet at the bakery garden at noon.';
  const samplePersian = 'قرار ما ساعت چهار کنار کتابفروشی است.';

  final vectors = <Map<String, dynamic>>[];

  for (final spec in const [
    (
      id: 'en2v3_none_gzip_tagged',
      obf: ObfuscationMethod.en2v3,
      comp: CompressionMethod.gZip,
      text: samplePlaintext,
    ),
    (
      id: 'fa2v3_none_gzip_tagged',
      obf: ObfuscationMethod.fa2v3,
      comp: CompressionMethod.gZip,
      text: samplePersian,
    ),
    (
      id: 'en3_none_none_tagged',
      obf: ObfuscationMethod.en3,
      comp: CompressionMethod.none,
      text: samplePlaintext,
    ),
    (
      id: 'fa3_none_none_tagged',
      obf: ObfuscationMethod.fa3,
      comp: CompressionMethod.none,
      text: samplePersian,
    ),
  ]) {
    final q = Qrypt.withTag(
      text: spec.text,
      encryption: EncryptionMethod.none,
      obfuscation: spec.obf,
      compression: spec.comp,
      useTag: true,
      sign: SignMethod.none,
    );
    final processed = await handler.handleProcess(q);
    vectors.add({
      'id': spec.id,
      'obfuscation': spec.obf.name,
      'compression': spec.comp.name,
      'encryption': EncryptionMethod.none.name,
      'sign': SignMethod.none.name,
      'useTag': true,
      'seed': builtInSlotSeedForMethod(spec.obf)!.encode(),
      'plaintext': spec.text,
      'ciphertext': processed.text,
    });
    if (spec.obf == ObfuscationMethod.en3 ||
        spec.obf == ObfuscationMethod.fa3) {
      stdout.writeln('=== ${spec.id} ===');
      stdout.writeln(processed.text);
      stdout.writeln();
    }
  }

  final outFile = File('test/fixtures/slot_golden_vectors.json');
  outFile.parent.createSync(recursive: true);
  final doc = {
    'schemaVersion': 1,
    'seeds': {
      'en2v3': builtInEn2V3Seed.encode(),
      'fa2v3': builtInFa2V3Seed.encode(),
      'en3': builtInEn3Seed.encode(),
      'fa3': builtInFa3Seed.encode(),
    },
    'vectors': vectors,
  };
  outFile.writeAsStringSync(
    '${const JsonEncoder.withIndent('  ').convert(doc)}\n',
  );
  stdout.writeln('Wrote ${outFile.path} (${vectors.length} vectors).');
}
