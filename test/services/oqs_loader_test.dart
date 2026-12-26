// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:qrypt_core/qrypt_core.dart';
import 'package:test/test.dart';

void main() {
  group('OqsLoader diagnostics', () {
    test('getExecutableDir returns an existing directory path', () {
      final dir = OqsLoader.getExecutableDir();
      expect(dir, isNotEmpty);
      expect(Directory(dir).existsSync(), isTrue);
    });

    test(
      'initialize logs a warning via qryptLogSink when explicit libraryPath is missing',
      () {
        final emptyDir = Directory.systemTemp.createTempSync(
          'qrypt_missing_oqs_',
        );
        final logs = <String>[];
        final prevSink = qryptLogSink;
        qryptLogSink = logs.add;
        addTearDown(() {
          qryptLogSink = prevSink;
          emptyDir.deleteSync(recursive: true);
        });

        final missingLib = p.join(emptyDir.path, 'nonexistent_oqs.bin');
        OqsLoader.initialize(libraryPath: missingLib);

        expect(
          logs.any(
            (m) =>
                m.contains('LibOQS.init() failed') &&
                m.contains('QryptCore.initialize'),
          ),
          isTrue,
        );
      },
    );
  });
}
