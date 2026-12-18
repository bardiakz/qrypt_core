// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:math';

/// Deterministic inputs shared by the generator (old package) and the
/// compatibility test (new package). Everything here is ASCII, which is all
/// Qrypt ever feeds the obfuscation layer (hex, base64, ':' separators).
List<String> goldenInputs() {
  final r = Random(1234);
  String hex(int n) =>
      List.generate(n, (_) => r.nextInt(16).toRadixString(16)).join();
  return [
    '',
    '0',
    'a',
    '00',
    'deadbeef',
    'a1b2c3d4e5f60789',
    hex(64),
    hex(401),
    '${hex(40)}:${hex(24)}', // legacy AES-GCM layout: ciphertext:iv
    '${hex(40)}:${hex(32)}', // legacy AES-CBC/CTR layout
    'SGVsbG8gV29ybGQ+/w==',
    'AAEC+/8=',
  ];
}
