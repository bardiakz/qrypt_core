// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:typed_data';

/// Reversible versioned binary framing between upstream Qrypt string payloads
/// (lowercase hex, AES `ct:iv`, or arbitrary UTF-8) and raw bytes passed to
/// `BinaryObfuscationMethod`.
///
/// Format versions:
/// - `0x01`: Single non-empty, even-length, strictly lowercase hex string:
///   `[0x01, ...rawBytes]`.
/// - `0x02`: Colon-separated list of `2..255` non-empty, even-length, strictly
///   lowercase hex segments (e.g. AES `ct:iv`):
///   `[0x02, segmentCount, ...(unsignedLeb128(chunk.length) + chunk)]`.
/// - `0x03`: Lossless UTF-8 fallback (used for `""`, uppercase/odd-length hex,
///   or arbitrary text): `[0x03, ...utf8Bytes]`.
///
/// Future native-binary stages can add `0x04+` without breaking `0x01..0x03`.
final class BinaryPayloadEnvelope {
  BinaryPayloadEnvelope._();

  static const int versionSingleHex = 0x01;
  static const int versionColonHex = 0x02;
  static const int versionUtf8 = 0x03;

  /// Packs [payload] into its most compact reversible envelope bytes.
  static Uint8List pack(String payload) {
    if (payload.isNotEmpty && _isLowerHexEven(payload)) {
      final raw = _decodeLowerHex(payload);
      final out = Uint8List(1 + raw.length);
      out[0] = versionSingleHex;
      out.setRange(1, out.length, raw);
      return out;
    }

    if (payload.contains(':')) {
      final segments = payload.split(':');
      if (segments.length >= 2 &&
          segments.length <= 255 &&
          segments.every((s) => s.isNotEmpty && _isLowerHexEven(s))) {
        final builder = BytesBuilder(copy: false)
          ..addByte(versionColonHex)
          ..addByte(segments.length);
        for (final segment in segments) {
          final chunk = _decodeLowerHex(segment);
          _writeUnsignedLeb128(builder, chunk.length);
          builder.add(chunk);
        }
        return builder.takeBytes();
      }
    }

    final utf8Bytes = utf8.encode(payload);
    final out = Uint8List(1 + utf8Bytes.length);
    out[0] = versionUtf8;
    out.setRange(1, out.length, utf8Bytes);
    return out;
  }

  /// Unpacks an envelope produced by [pack], throwing [FormatException] on
  /// any malformed, unknown-version, overlong/overflowing varint, truncated,
  /// trailing-byte, or invalid-UTF-8 input.
  static String unpack(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw const FormatException('BinaryPayloadEnvelope input is empty.');
    }

    final version = bytes[0];
    switch (version) {
      case versionSingleHex:
        if (bytes.length < 2) {
          throw const FormatException(
            'BinaryPayloadEnvelope v0x01 requires at least 1 payload byte.',
          );
        }
        return _encodeLowerHex(bytes, 1, bytes.length);

      case versionColonHex:
        if (bytes.length < 2) {
          throw const FormatException(
            'BinaryPayloadEnvelope v0x02 missing segment count byte.',
          );
        }
        final count = bytes[1];
        if (count < 2) {
          throw FormatException(
            'BinaryPayloadEnvelope v0x02 requires >= 2 segments (got $count).',
          );
        }
        final parts = <String>[];
        var offset = 2;
        for (var i = 0; i < count; i++) {
          final (chunkLen, nextOffset) = _readUnsignedLeb128(bytes, offset);
          offset = nextOffset;
          if (chunkLen == 0) {
            throw FormatException(
              'BinaryPayloadEnvelope v0x02 segment $i has zero length.',
            );
          }
          final remaining = bytes.length - offset;
          if (chunkLen > remaining) {
            throw FormatException(
              'BinaryPayloadEnvelope v0x02 segment $i truncated: need '
              '$chunkLen bytes, only $remaining available.',
            );
          }
          parts.add(_encodeLowerHex(bytes, offset, offset + chunkLen));
          offset += chunkLen;
        }
        if (offset != bytes.length) {
          throw FormatException(
            'BinaryPayloadEnvelope v0x02 has ${bytes.length - offset} trailing '
            'unread byte(s).',
          );
        }
        return parts.join(':');

      case versionUtf8:
        return utf8.decode(
          Uint8List.sublistView(bytes, 1),
          allowMalformed: false,
        );

      default:
        throw FormatException(
          'Unknown BinaryPayloadEnvelope version: '
          '0x${version.toRadixString(16).padLeft(2, '0')}.',
        );
    }
  }

  static bool _isLowerHexEven(String s) {
    if (s.length.isOdd) return false;
    for (var i = 0; i < s.length; i++) {
      final c = s.codeUnitAt(i);
      final isDigit = c >= 0x30 && c <= 0x39; // '0'..'9'
      final isLowerHex = c >= 0x61 && c <= 0x66; // 'a'..'f'
      if (!isDigit && !isLowerHex) return false;
    }
    return true;
  }

  static Uint8List _decodeLowerHex(String s) {
    final out = Uint8List(s.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      final hi = _hexNibble(s.codeUnitAt(i * 2));
      final lo = _hexNibble(s.codeUnitAt(i * 2 + 1));
      out[i] = (hi << 4) | lo;
    }
    return out;
  }

  static int _hexNibble(int codeUnit) =>
      codeUnit <= 0x39 ? codeUnit - 0x30 : codeUnit - 0x61 + 10;

  static String _encodeLowerHex(Uint8List bytes, int start, int end) {
    const hexChars = '0123456789abcdef';
    final buffer = StringBuffer();
    for (var i = start; i < end; i++) {
      final b = bytes[i];
      buffer
        ..write(hexChars[(b >> 4) & 0x0F])
        ..write(hexChars[b & 0x0F]);
    }
    return buffer.toString();
  }

  static void _writeUnsignedLeb128(BytesBuilder builder, int value) {
    var v = value;
    while (true) {
      final low = v & 0x7F;
      v = v ~/ 128;
      if (v == 0) {
        builder.addByte(low);
        return;
      }
      builder.addByte(low | 0x80);
    }
  }

  /// Decodes a canonical unsigned 32-bit LEB128 integer using arithmetic
  /// (never signed 32-bit shifts) so `dart2js` matches Dart VM exactly.
  static (int value, int nextOffset) _readUnsignedLeb128(
    Uint8List bytes,
    int startOffset,
  ) {
    var result = 0;
    var multiplier = 1;
    var shift = 0;
    var offset = startOffset;

    while (true) {
      if (offset >= bytes.length) {
        throw const FormatException(
          'Truncated LEB128 varint in BinaryPayloadEnvelope v0x02.',
        );
      }
      if (shift >= 32) {
        throw const FormatException(
          'LEB128 varint overflows 32 bits in BinaryPayloadEnvelope v0x02.',
        );
      }

      final byte = bytes[offset++];
      if (shift == 28 && (byte & 0xF0) != 0) {
        throw const FormatException(
          'LEB128 varint overflows unsigned 32-bit range in '
          'BinaryPayloadEnvelope v0x02.',
        );
      }
      if (shift > 0 && byte == 0) {
        throw const FormatException(
          'Non-canonical overlong LEB128 varint in BinaryPayloadEnvelope v0x02.',
        );
      }

      result += (byte & 0x7F) * multiplier;
      if ((byte & 0x80) == 0) {
        return (result, offset);
      }
      multiplier *= 128;
      shift += 7;
    }
  }
}
