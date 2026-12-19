// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:qrypt_core/qrypt_core.dart';

/// Resolves local native compression (`es_compression`) and `liboqs` library
/// directories from environment overrides or the sibling `../qrypt` checkout so
/// `dart test` can exercise native codecs and post-quantum suites without
/// bundling binaries inside `qrypt_core`.
void initializeCoreForTests({
  List<CustomObfuscationProfile> customProfiles = const [],
  bool configureNativeCompression = false,
  bool initializeLibOqs = false,
}) {
  final compressionPaths = <String>[];
  final envNative = Platform.environment['QRYPT_NATIVE_LIBS_DIR'];
  if (envNative != null &&
      envNative.isNotEmpty &&
      Directory(envNative).existsSync()) {
    compressionPaths.add(envNative);
  }
  final siblingNative = p.normalize(p.join('..', 'qrypt', 'native_libs'));
  if (Directory(siblingNative).existsSync()) {
    compressionPaths.add(siblingNative);
  }

  String? libOqsArchiveRoot;
  final envOqs = Platform.environment['QRYPT_LIBOQS_DIR'];
  if (envOqs != null && envOqs.isNotEmpty && Directory(envOqs).existsSync()) {
    libOqsArchiveRoot = envOqs;
  } else {
    final candidateRoots = [
      p.normalize(p.join('..', 'qrypt', 'liboqs-0.17.0')),
      p.normalize(p.join('..', 'oqs', 'liboqs-0.17.0')),
    ];
    for (final candidate in candidateRoots) {
      if (Directory(candidate).existsSync()) {
        libOqsArchiveRoot = candidate;
        break;
      }
    }
  }

  QryptCore.initialize(
    customProfiles: customProfiles,
    configureNativeCompression: configureNativeCompression,
    nativeCompressionSearchPaths: compressionPaths,
    initializeLibOqs: initializeLibOqs,
    libOqsReleaseArchiveRoot: libOqsArchiveRoot,
  );
}
