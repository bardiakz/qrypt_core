// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:pointycastle/asymmetric/api.dart';

/// Parses an RSA public or private key in PKCS#1 or PKCS#8 PEM format using
/// `asn1lib` (parity replacement for `package:encrypt`'s `RSAKeyParser`).
///
/// Supported headers:
/// - `-----BEGIN RSA PUBLIC KEY-----` (PKCS#1 public)
/// - `-----BEGIN PUBLIC KEY-----` (PKCS#8 SubjectPublicKeyInfo)
/// - `-----BEGIN RSA PRIVATE KEY-----` (PKCS#1 private)
/// - `-----BEGIN PRIVATE KEY-----` (PKCS#8 PrivateKeyInfo)
RSAAsymmetricKey parseRsaPemKey(String pem) {
  final rows = pem
      .trim()
      .split(RegExp(r'\r\n?|\n'))
      .map((row) => row.trim())
      .where((row) => row.isNotEmpty)
      .toList();
  if (rows.length < 3) {
    throw const FormatException('Unable to parse key, invalid PEM structure.');
  }

  final header = rows.first;
  final footer = rows.last;

  final String expectedFooter = switch (header) {
    '-----BEGIN RSA PUBLIC KEY-----' => '-----END RSA PUBLIC KEY-----',
    '-----BEGIN PUBLIC KEY-----' => '-----END PUBLIC KEY-----',
    '-----BEGIN RSA PRIVATE KEY-----' => '-----END RSA PRIVATE KEY-----',
    '-----BEGIN PRIVATE KEY-----' => '-----END PRIVATE KEY-----',
    _ => throw FormatException('Unable to parse key, invalid format.', header),
  };

  if (footer != expectedFooter) {
    throw FormatException(
      'Unable to parse key, mismatched PEM footer.',
      footer,
    );
  }

  final bodyLines = rows.sublist(1, rows.length - 1);
  if (bodyLines.any(
    (row) => row.startsWith('-----BEGIN') || row.startsWith('-----END'),
  )) {
    throw const FormatException('Unable to parse key, nested PEM markers.');
  }

  final keyBytes = Uint8List.fromList(base64.decode(bodyLines.join('')));
  final topLevel = ASN1Parser(keyBytes).nextObject();
  if (topLevel is! ASN1Sequence) {
    throw const FormatException(
      'Unable to parse key, expected ASN.1 sequence.',
    );
  }

  return switch (header) {
    '-----BEGIN RSA PUBLIC KEY-----' => _parsePublicSequence(topLevel),
    '-----BEGIN PUBLIC KEY-----' => _parsePublicSequence(
      _unwrapPkcs8Public(topLevel),
    ),
    '-----BEGIN RSA PRIVATE KEY-----' => _parsePrivateSequence(topLevel),
    '-----BEGIN PRIVATE KEY-----' => _parsePrivateSequence(
      _unwrapPkcs8Private(topLevel),
    ),
    _ => throw FormatException('Unable to parse key, invalid format.', header),
  };
}

RSAPublicKey _parsePublicSequence(ASN1Sequence sequence) {
  if (sequence.elements.length < 2) {
    throw const FormatException('Invalid RSA public key ASN.1 sequence.');
  }
  final modulus = (sequence.elements[0] as ASN1Integer).valueAsBigInteger;
  final exponent = (sequence.elements[1] as ASN1Integer).valueAsBigInteger;
  return RSAPublicKey(modulus, exponent);
}

RSAPrivateKey _parsePrivateSequence(ASN1Sequence sequence) {
  if (sequence.elements.length < 6) {
    throw const FormatException('Invalid RSA private key ASN.1 sequence.');
  }
  final modulus = (sequence.elements[1] as ASN1Integer).valueAsBigInteger;
  final publicExponent =
      (sequence.elements[2] as ASN1Integer).valueAsBigInteger;
  final privateExponent =
      (sequence.elements[3] as ASN1Integer).valueAsBigInteger;
  final p = (sequence.elements[4] as ASN1Integer).valueAsBigInteger;
  final q = (sequence.elements[5] as ASN1Integer).valueAsBigInteger;
  if (p <= BigInt.one || q <= BigInt.one || p * q != modulus) {
    throw const FormatException(
      'RSA private key modulus is inconsistent with p and q.',
    );
  }
  // Validate against Carmichael's totient lambda(n) = lcm(p-1, q-1) rather than
  // PointyCastle's RSAPrivateKey.publicExponent (which uses Euler's totient
  // (p-1)*(q-1) in both 3.9.1 and 4.0.0, diverging on valid RFC 8017 / OpenSSL
  // / Wycheproof keys generated with d = e^-1 mod lcm(p-1, q-1)).
  final pMinus1 = p - BigInt.one;
  final qMinus1 = q - BigInt.one;
  final lambda = (pMinus1 * qMinus1) ~/ pMinus1.gcd(qMinus1);
  if (publicExponent <= BigInt.one ||
      privateExponent <= BigInt.one ||
      (publicExponent * privateExponent) % lambda != BigInt.one) {
    throw const FormatException(
      'RSA private key public exponent is inconsistent with p, q, and d.',
    );
  }
  return RSAPrivateKey(modulus, privateExponent, p, q);
}

ASN1Sequence _unwrapPkcs8Public(ASN1Sequence sequence) {
  if (sequence.elements.length < 2) {
    throw const FormatException('Invalid PKCS#8 public key ASN.1 sequence.');
  }
  final bitString = sequence.elements[1];
  final valueBytes = bitString.valueBytes();
  if (valueBytes.isEmpty) {
    throw const FormatException('Empty PKCS#8 public key bit string.');
  }
  // Skip the ASN.1 BIT STRING unused-bits byte (0x00).
  final inner = ASN1Parser(
    Uint8List.fromList(valueBytes.sublist(1)),
  ).nextObject();
  if (inner is! ASN1Sequence) {
    throw const FormatException('Invalid inner RSA public key ASN.1 sequence.');
  }
  return inner;
}

ASN1Sequence _unwrapPkcs8Private(ASN1Sequence sequence) {
  if (sequence.elements.length < 3) {
    throw const FormatException('Invalid PKCS#8 private key ASN.1 sequence.');
  }
  final octetString = sequence.elements[2];
  final inner = ASN1Parser(octetString.valueBytes()).nextObject();
  if (inner is! ASN1Sequence) {
    throw const FormatException(
      'Invalid inner RSA private key ASN.1 sequence.',
    );
  }
  return inner;
}
