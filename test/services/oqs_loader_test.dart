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

    test(
      'Compression.resolveNativeLibBasePath ignores currentDir by default unless explicitly opted in',
      () {
        final root = Directory.systemTemp.createTempSync('qrypt_cwd_guard_');
        addTearDown(() => root.deleteSync(recursive: true));

        final execDir = p.join(root.path, 'app');
        final currentDir = p.join(root.path, 'untrusted_cwd');
        final cwdLibs = p.join(currentDir, 'native_libs');
        Directory(execDir).createSync(recursive: true);
        Directory(cwdLibs).createSync(recursive: true);
        const libs = [
          'eslz4-linux64.so',
          'esbrotli-linux64.so',
          'eszstd-linux64.so',
        ];
        for (final lib in libs) {
          File(p.join(cwdLibs, lib)).writeAsBytesSync(const []);
        }

        final defaultResolved = Compression.resolveNativeLibBasePath(
          execDir: execDir,
          expectedLibs: libs,
          currentDir: currentDir,
        );
        expect(defaultResolved, isNot(equals(cwdLibs)));

        final optedInResolved = Compression.resolveNativeLibBasePath(
          execDir: execDir,
          expectedLibs: libs,
          currentDir: currentDir,
          includeCurrentDirFallback: true,
        );
        expect(optedInResolved, equals(cwdLibs));
      },
    );
  });
}
