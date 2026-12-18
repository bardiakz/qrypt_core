// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

/// Thrown when an encryption or decryption operation requires a cryptographic key
/// that was neither supplied nor found in secure storage.
class MissingKeyException implements Exception {
  final String message;

  const MissingKeyException(this.message);

  @override
  String toString() => 'MissingKeyException: $message';
}

/// Thrown when plaintext or compressed data exceeds the maximum payload size
/// supported by RSA-OAEP for the given key size.
class RsaPayloadTooLargeException implements Exception {
  final int maxBytes;
  final int actualBytes;
  const RsaPayloadTooLargeException({
    required this.maxBytes,
    required this.actualBytes,
  });

  @override
  String toString() =>
      'RSA-OAEP-256 can encrypt at most $maxBytes bytes '
      '(your data compressed to $actualBytes bytes). '
      'Use AES-GCM for larger payloads.';
}
