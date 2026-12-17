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
    final siblingOqs = p.normalize(p.join('..', 'qrypt', 'liboqs-0.16.0'));
    if (Directory(siblingOqs).existsSync()) {
      libOqsArchiveRoot = siblingOqs;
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
