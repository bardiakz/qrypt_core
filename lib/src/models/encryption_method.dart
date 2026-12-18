// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

abstract class Encryption {
  String get tag;
}

enum EncryptionMethod { none, aesCbc, aesCtr, aesGcm, rsa, rsaSign, mlKem }

extension EncryptionMethodName on EncryptionMethod {
  String get displayName {
    switch (this) {
      case EncryptionMethod.none:
        return 'NONE';
      case EncryptionMethod.aesCbc:
        return 'AES-CBC';
      case EncryptionMethod.aesCtr:
        return 'AES-CTR';
      case EncryptionMethod.aesGcm:
        return 'AES-GCM';
      case EncryptionMethod.rsa:
        return 'RSA-OAEP-256';
      case EncryptionMethod.rsaSign:
        return 'RSA-PSS256-OAEP1 (with sign)';
      case EncryptionMethod.mlKem:
        return 'ML-KEM (Kyber)';
    }
  }
}

extension EncryptionMethodHelpers on EncryptionMethod {
  /// Whether this method should be shown in the UI encryption picker.
  /// [rsaSign] is a legacy combined mode kept only for backward-compatible decode.
  bool get isUserSelectable => this != EncryptionMethod.rsaSign;
}
