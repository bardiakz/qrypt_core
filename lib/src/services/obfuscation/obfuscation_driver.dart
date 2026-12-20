// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:typed_data';

import 'package:obfuscate/obfuscate.dart' as obfs;

import 'binary_payload_envelope.dart';

/// Unified boundary wrapping both legacy text codecs (`String -> String`) and
/// binary positional slot codecs (`Uint8List -> String`) so `InputHandler` and
/// `TagManager` do not branch across codec internals.
sealed class ObfuscationDriver {
  const ObfuscationDriver();

  String encodeUntagged(String payload);
  String decodeUntagged(String obfuscated);

  String encodeTagged(String rawTagHex, String payload);
  String decodeTagged(String fullObfuscated, {required String expectedTagHex});

  String encodeTagPrefix(String rawTagHex);
}

/// Driver for text-based codecs (`none`, `b64`, `rot13`, `xor`, legacy v1,
/// strict v2, and custom v2 maps).
final class TextObfuscationDriver extends ObfuscationDriver {
  final String Function(String input) _encode;
  final String Function(String input) _decode;

  const TextObfuscationDriver({
    required String Function(String input) encode,
    required String Function(String input) decode,
  }) : _encode = encode,
       _decode = decode;

  @override
  String encodeUntagged(String payload) => _encode(payload);

  @override
  String decodeUntagged(String obfuscated) => _decode(obfuscated);

  @override
  String encodeTagged(String rawTagHex, String payload) =>
      _encode(rawTagHex + payload);

  @override
  String decodeTagged(String fullObfuscated, {required String expectedTagHex}) {
    final prefix = encodeTagPrefix(expectedTagHex);
    if (!fullObfuscated.startsWith(prefix)) {
      throw obfs.DecodingException(
        'Input does not start with expected tag prefix "$prefix".',
      );
    }
    return _decode(fullObfuscated.substring(prefix.length));
  }

  @override
  String encodeTagPrefix(String rawTagHex) => _encode(rawTagHex);
}

/// Driver for binary positional slot codecs (`en2v3`, `fa2v3`, `en3`, `fa3`,
/// and custom `SlotSeedPayload` profiles).
///
/// The 6-char hex routing tag (3 raw bytes) is padded with fixed `0x01` bytes
/// to [tagByteLength], the smallest multiple of [slotCount] that is `>= 3`.
/// Tagged output spans Clauses `0 .. (tagByteLength ~/ slotCount) - 1`
/// (e.g., Clause 0 on 4-slot pools, or Clauses 0–2 on a 1-slot multi-template
/// pool), and [tagTokenCount] equals
/// `codec.estimateOutputWordCount(tagByteLength)`.
final class BinaryObfuscationDriver extends ObfuscationDriver {
  static final RegExp _tagHexPattern = RegExp(r'^[0-9a-f]{6}$');

  final obfs.PositionalSlotCodec codec;

  const BinaryObfuscationDriver(this.codec);

  int get slotCount => codec.template.slotCount;

  /// Smallest multiple of [slotCount] that is `>= 3` (e.g. `3` for 1-slot or
  /// 3-slot templates, `4` for 4-slot templates).
  int get tagByteLength => ((3 + slotCount - 1) ~/ slotCount) * slotCount;

  /// Exact number of whitespace-delimited words emitted for the padded tag
  /// spanning Clauses `0 .. (tagByteLength ~/ slotCount) - 1`.
  int get tagTokenCount => codec.estimateOutputWordCount(tagByteLength);

  /// Converts a 6-char lowercase hex tag into [tagByteLength] bytes by
  /// appending fixed `0x01` pad bytes.
  Uint8List padTag(String rawTagHex) {
    if (!_tagHexPattern.hasMatch(rawTagHex)) {
      throw FormatException(
        'Expected 6 lowercase hex characters for routing tag, got "$rawTagHex".',
      );
    }
    final out = Uint8List(tagByteLength);
    for (var i = 0; i < 3; i++) {
      out[i] = int.parse(rawTagHex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    for (var i = 3; i < tagByteLength; i++) {
      out[i] = 0x01;
    }
    return out;
  }

  @override
  String encodeUntagged(String payload) =>
      codec.obfuscateBytes(BinaryPayloadEnvelope.pack(payload));

  @override
  String decodeUntagged(String obfuscated) =>
      BinaryPayloadEnvelope.unpack(codec.deobfuscateBytes(obfuscated));

  @override
  String encodeTagged(String rawTagHex, String payload) {
    final tagBytes = padTag(rawTagHex);
    final envBytes = BinaryPayloadEnvelope.pack(payload);
    final combined = Uint8List(tagBytes.length + envBytes.length);
    combined.setRange(0, tagBytes.length, tagBytes);
    combined.setRange(tagBytes.length, combined.length, envBytes);
    // Single pass so rotating templates advance seamlessly after the tag.
    return codec.obfuscateBytes(combined);
  }

  @override
  String decodeTagged(String fullObfuscated, {required String expectedTagHex}) {
    final bytes = codec.deobfuscateBytes(fullObfuscated);
    final expectedTag = padTag(expectedTagHex);
    if (bytes.length < expectedTag.length) {
      throw obfs.DecodingException(
        'Decoded message (${bytes.length} bytes) is shorter than tag header '
        '(${expectedTag.length} bytes).',
      );
    }
    var diff = 0;
    for (var i = 0; i < expectedTag.length; i++) {
      diff |= bytes[i] ^ expectedTag[i];
    }
    if (diff != 0) {
      throw obfs.DecodingException(
        'Decoded tag bytes do not match expected tag "$expectedTagHex".',
      );
    }
    return BinaryPayloadEnvelope.unpack(
      Uint8List.sublistView(bytes, expectedTag.length),
    );
  }

  @override
  String encodeTagPrefix(String rawTagHex) =>
      codec.obfuscateBytes(padTag(rawTagHex));

  /// Normalized space-joined token sequence for the padded tag prefix,
  /// matching [codec.normalization] used during decode.
  String normalizedTagKey(String rawTagHex) {
    final prefix = encodeTagPrefix(rawTagHex);
    final tokens = codec.normalization
        .stripInvisible(prefix)
        .trim()
        .split(RegExp(r'\s+'));
    return tokens.map(codec.normalization.normalizeToken).join(' ');
  }
}
