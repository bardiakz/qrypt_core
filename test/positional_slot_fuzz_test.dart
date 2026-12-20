// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:math';
import 'dart:typed_data';

import 'package:qrypt_core/qrypt_core.dart';
import 'package:test/test.dart';

const String _lowerHexChars = '0123456789abcdef';
const String _upperHexChars = '0123456789ABCDEF';
const List<String> _invisibleMarks = [
  '\u200B',
  '\u200E',
  '\u200F',
  '\u2066',
  '\u2069',
  '\uFEFF',
];
const List<String> _sampleChars = [
  'a',
  'Z',
  '0',
  ':',
  ' ',
  '\n',
  'س',
  'ی',
  'ک',
  'ي',
  '🔐',
  'é',
  '!',
  '/',
  '+',
  '=',
];

String _randomLowerHex(Random rng, int bytesLen) {
  final buf = StringBuffer();
  for (var i = 0; i < bytesLen * 2; i++) {
    buf.write(_lowerHexChars[rng.nextInt(16)]);
  }
  return buf.toString();
}

String _randomUtf8(Random rng, int maxLen) {
  final len = rng.nextInt(maxLen + 1);
  final buf = StringBuffer();
  for (var i = 0; i < len; i++) {
    buf.write(_sampleChars[rng.nextInt(_sampleChars.length)]);
  }
  return buf.toString();
}

Uint8List _randomBytes(Random rng, int len) {
  final out = Uint8List(len);
  for (var i = 0; i < len; i++) {
    out[i] = rng.nextInt(256);
  }
  return out;
}

void main() {
  setUpAll(() {
    QryptCore.initialize();
  });

  group('BinaryPayloadEnvelope deterministic fuzz tests', () {
    test('round-trip fuzzing & version selection (600 iterations)', () {
      final rng = Random(0x51525950);

      for (var i = 0; i < 600; i++) {
        late final String input;
        late final int expectedVersion;

        switch (i % 7) {
          case 0:
            // Valid single lowercase even-length hex -> 0x01.
            input = _randomLowerHex(rng, 1 + rng.nextInt(64));
            expectedVersion = BinaryPayloadEnvelope.versionSingleHex;
          case 1:
            // Valid 2..10 segment colon-separated lowercase hex -> 0x02.
            final segCount = 2 + rng.nextInt(9);
            input = [
              for (var s = 0; s < segCount; s++)
                _randomLowerHex(rng, 1 + rng.nextInt(20)),
            ].join(':');
            expectedVersion = BinaryPayloadEnvelope.versionColonHex;
          case 2:
            // Empty string -> 0x03.
            input = '';
            expectedVersion = BinaryPayloadEnvelope.versionUtf8;
          case 3:
            // Uppercase hex -> 0x03.
            final len = 2 * (1 + rng.nextInt(16));
            input =
                'A${List.generate(len - 1, (_) => _upperHexChars[rng.nextInt(16)]).join()}';
            expectedVersion = BinaryPayloadEnvelope.versionUtf8;
          case 4:
            // Odd-length lowercase hex -> 0x03.
            input = '${_randomLowerHex(rng, rng.nextInt(16))}a';
            expectedVersion = BinaryPayloadEnvelope.versionUtf8;
          case 5:
            // 256+ colon segments -> 0x03 fallback.
            final segCount = 256 + rng.nextInt(10);
            input = List<String>.filled(segCount, 'aa').join(':');
            expectedVersion = BinaryPayloadEnvelope.versionUtf8;
          default:
            // Arbitrary UTF-8 text (ASCII, Persian, emojis, colons).
            input = _randomUtf8(rng, 80);
            // If randomly valid hex or colon-hex, accept matching version.
            final packed = BinaryPayloadEnvelope.pack(input);
            expect(BinaryPayloadEnvelope.unpack(packed), equals(input));
            expect(packed[0], anyOf(0x01, 0x02, 0x03));
            continue;
        }

        final packed = BinaryPayloadEnvelope.pack(input);
        expect(
          packed[0],
          equals(expectedVersion),
          reason: 'Wrong envelope version at i=$i',
        );
        expect(
          BinaryPayloadEnvelope.unpack(packed),
          equals(input),
          reason: 'Envelope round-trip mismatch at i=$i',
        );
      }
    });

    test(
      'unpack raw byte fuzzing (1,200 iterations + targeted malformed LEB128)',
      () {
        final rng = Random(0x51525950 ^ 0xABCDEF01);

        final malformedVectors = <List<int>>[
          [],
          [0x00],
          [0x04, 0x01],
          [0xFF],
          [0x01], // empty v0x01
          [0x02], // missing segment count
          [0x02, 0x00], // count < 2
          [0x02, 0x01, 0x01, 0xAA], // count < 2
          [0x02, 0x02], // missing varint
          [0x02, 0x02, 0x80], // truncated varint
          [0x02, 0x02, 0x80, 0x00], // overlong LEB128
          [0x02, 0x02, 0x80, 0x80, 0x80, 0x80, 0x10], // uint32 overflow
          [0x02, 0x02, 0x00, 0x01, 0xAA], // zero-length segment
          [0x02, 0x02, 0x01, 0xAA, 0x05, 0xBB], // truncated chunk
          [0x02, 0x02, 0x01, 0xAA, 0x01, 0xBB, 0xCC], // trailing garbage byte
          [0x03, 0xFF, 0xFE], // invalid UTF-8
          [0x03, 0xC3, 0x28], // invalid 2-byte UTF-8 sequence
        ];

        for (final vec in malformedVectors) {
          expect(
            () => BinaryPayloadEnvelope.unpack(Uint8List.fromList(vec)),
            throwsA(isA<FormatException>()),
            reason: 'Expected FormatException for $vec',
          );
        }

        for (var i = 0; i < 1200; i++) {
          final bytes = _randomBytes(rng, rng.nextInt(257));
          try {
            BinaryPayloadEnvelope.unpack(bytes);
          } on FormatException {
            // Expected for malformed buffers.
          }
        }
      },
    );
  });

  group('TagManager adversarial fuzz tests', () {
    test(
      'handles random strings, giant whitespace, invisible-only & mutated slot tags (350 iterations)',
      () {
        final rng = Random(0x51525950 ^ 0x12345678);
        final sampleSlotTags = [
          ObfuscationService.encodeTagPrefix(
            ObfuscationMethod.en2v3,
            TagManager.tagHashFor(
              CompressionMethod.gZip,
              EncryptionMethod.aesGcm,
              SignMethod.none,
              ObfuscationMethod.en2v3,
            ),
          ),
          ObfuscationService.encodeTagPrefix(
            ObfuscationMethod.en3,
            TagManager.tagHashFor(
              CompressionMethod.gZip,
              EncryptionMethod.aesGcm,
              SignMethod.none,
              ObfuscationMethod.en3,
            ),
          ),
          ObfuscationService.encodeTagPrefix(
            ObfuscationMethod.fa3,
            TagManager.tagHashFor(
              CompressionMethod.gZip,
              EncryptionMethod.aesGcm,
              SignMethod.none,
              ObfuscationMethod.fa3,
            ),
          ),
        ];

        final sw = Stopwatch()..start();
        for (var i = 0; i < 350; i++) {
          final String input;
          switch (i % 5) {
            case 0:
              input = _randomUtf8(rng, 120);
            case 1:
              input = '${' ' * 50000}${_randomUtf8(rng, 32)}';
            case 2:
              final len = 1 + rng.nextInt(40);
              input = List.generate(
                len,
                (_) => _invisibleMarks[rng.nextInt(_invisibleMarks.length)],
              ).join();
            case 3:
              final base = sampleSlotTags[rng.nextInt(sampleSlotTags.length)];
              final cut = rng.nextInt(base.length);
              input = base.substring(0, cut);
            default:
              final base = sampleSlotTags[rng.nextInt(sampleSlotTags.length)];
              final tokens = base.split(RegExp(r'\s+'));
              tokens[rng.nextInt(tokens.length)] = 'mutated${rng.nextInt(999)}';
              input = tokens.join(' ');
          }

          TagManager.matchBuiltInTag(input);
          TagManager.matchCustomTag(input);
          TagManager.matchedTag(input);
          TagManager.hasAnyKnownTagPrefix(input);
        }
        sw.stop();
        expect(sw.elapsedMilliseconds, lessThan(5000));
      },
    );
  });
}
