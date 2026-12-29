// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

abstract class Obfuscation {
  String get tag;
}

enum ObfuscationMethod {
  none,
  en1,
  en2,
  fa1,
  fa2,
  b64,
  rot13,
  xor,
  // reverse,
  en1v2,
  en2v2,
  fa1v2,
  fa2v2,
  custom,
  en2v3,
  fa2v3,
  en3,
  fa3,
}

extension ObfuscationMethodName on ObfuscationMethod {
  String get displayName {
    switch (this) {
      case ObfuscationMethod.none:
        return 'NONE';
      case ObfuscationMethod.en1:
        return 'EN1 (Character-based) (legacy)';
      case ObfuscationMethod.en2:
        return 'EN2 (Word-based) (legacy)';
      case ObfuscationMethod.fa1:
        return 'FA1 (Character-based) (legacy)';
      case ObfuscationMethod.fa2:
        return 'FA2 (Word-based) (legacy)';
      case ObfuscationMethod.b64:
        return 'Base64';
      case ObfuscationMethod.rot13:
        return 'ROT13';
      case ObfuscationMethod.xor:
        return 'XOR';
      case ObfuscationMethod.en1v2:
        return 'EN1 (Character-based)';
      case ObfuscationMethod.en2v2:
        return 'EN2 (Word-based)';
      case ObfuscationMethod.fa1v2:
        return 'FA1 (Character-based)';
      case ObfuscationMethod.fa2v2:
        return 'FA2 (Word-based)';
      case ObfuscationMethod.custom:
        return 'Custom';
      case ObfuscationMethod.en2v3:
        return 'EN2 (Compact Words)';
      case ObfuscationMethod.fa2v3:
        return 'FA2 (Compact Words)';
      case ObfuscationMethod.en3:
        return 'EN3 (Sentences)';
      case ObfuscationMethod.fa3:
        return 'FA3 (Sentences)';
      // case ObfuscationMethod.reverse:
      //   return 'Reverse';
    }
  }

  String get methodType {
    switch (this) {
      case ObfuscationMethod.none:
        return 'None';
      case ObfuscationMethod.custom:
        return 'Custom';
      case ObfuscationMethod.en1:
      case ObfuscationMethod.fa1:
      case ObfuscationMethod.en1v2:
      case ObfuscationMethod.fa1v2:
        return 'Character-based';
      case ObfuscationMethod.en2:
      case ObfuscationMethod.fa2:
      case ObfuscationMethod.en2v2:
      case ObfuscationMethod.fa2v2:
      case ObfuscationMethod.en2v3:
      case ObfuscationMethod.fa2v3:
        return 'Word-based';
      case ObfuscationMethod.en3:
      case ObfuscationMethod.fa3:
        return 'Sentence-based';
      case ObfuscationMethod.b64:
        return 'Encoding';
      case ObfuscationMethod.rot13:
        return 'Caesar Cipher';
      case ObfuscationMethod.xor:
        return 'Bitwise';
      // case ObfuscationMethod.reverse:
      //   return 'String Manipulation';
    }
  }

  String get languageInfo {
    switch (this) {
      case ObfuscationMethod.en1:
      case ObfuscationMethod.en2:
      case ObfuscationMethod.en1v2:
      case ObfuscationMethod.en2v2:
      case ObfuscationMethod.en2v3:
      case ObfuscationMethod.en3:
        return 'English';
      case ObfuscationMethod.fa1:
      case ObfuscationMethod.fa2:
      case ObfuscationMethod.fa1v2:
      case ObfuscationMethod.fa2v2:
      case ObfuscationMethod.fa2v3:
      case ObfuscationMethod.fa3:
        return 'Farsi/Persian';
      case ObfuscationMethod.none:
      case ObfuscationMethod.b64:
      case ObfuscationMethod.rot13:
      case ObfuscationMethod.xor:
      case ObfuscationMethod.custom:
        return 'Language Independent';
      // case ObfuscationMethod.reverse:
      //   return 'Language Independent';
    }
  }

  // Helper to get short name for UI
}

extension ObfuscationMethodDetails on ObfuscationMethod {
  String get detailedDescription {
    switch (this) {
      case ObfuscationMethod.none:
        return 'No obfuscation applied';
      case ObfuscationMethod.custom:
        return 'User-defined custom obfuscation profile (v2 map or positional slot seed)';
      case ObfuscationMethod.en1:
        return 'English character-based substitution cipher';
      case ObfuscationMethod.en2:
        return 'English word-based substitution cipher';
      case ObfuscationMethod.fa1:
        return 'Farsi/Persian character-based substitution cipher';
      case ObfuscationMethod.fa2:
        return 'Farsi/Persian word-based substitution cipher';
      case ObfuscationMethod.b64:
        return 'Base64 encoding obfuscation';
      case ObfuscationMethod.rot13:
        return 'ROT13 Caesar cipher (13-position alphabet shift)';
      case ObfuscationMethod.xor:
        return 'XOR bitwise obfuscation with fixed key';
      case ObfuscationMethod.en1v2:
        return 'English character-based substitution cipher (v2)';
      case ObfuscationMethod.en2v2:
        return 'English word-based substitution cipher (v2)';
      case ObfuscationMethod.fa1v2:
        return 'Farsi/Persian character-based substitution cipher (v2)';
      case ObfuscationMethod.fa2v2:
        return 'Farsi/Persian word-based substitution cipher (v2)';
      case ObfuscationMethod.en2v3:
        return 'English compact positional word obfuscation';
      case ObfuscationMethod.fa2v3:
        return 'Farsi/Persian compact positional word obfuscation';
      case ObfuscationMethod.en3:
        return 'English rotating sentence positional obfuscation';
      case ObfuscationMethod.fa3:
        return 'Farsi/Persian rotating sentence positional obfuscation';
      // case ObfuscationMethod.reverse:
      //   return 'String reversal obfuscation';
    }
  }
}
