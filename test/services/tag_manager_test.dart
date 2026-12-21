// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'package:test/test.dart';
import 'package:qrypt_core/qrypt_core.dart';

void main() {
  setUpAll(() {
    QryptCore.initialize();
  });

  group('TagManager Collision & Bijection Invariants', () {
    test(
      'knownTags contains exactly 1680 unique routing tags (zero collision)',
      () {
        final builtInObfs = ObfuscationMethod.values
            .where((m) => m != ObfuscationMethod.custom)
            .toList();
        final totalCombinations =
            CompressionMethod.values.length *
            EncryptionMethod.values.length *
            SignMethod.values.length *
            builtInObfs.length;

        expect(totalCombinations, equals(1680));
        expect(
          TagManager.knownTags.length,
          equals(1680),
          reason:
              'Collision detected in 6-character tag hashes! Multiple algorithm combinations mapped to the same tag.',
        );
      },
    );

    test(
      'every algorithm combination maps bijectively and decodes back to original methods',
      () {
        final seenTags = <String, String>{};
        final builtInObfs = ObfuscationMethod.values
            .where((m) => m != ObfuscationMethod.custom)
            .toList();

        for (final comp in CompressionMethod.values) {
          for (final enc in EncryptionMethod.values) {
            for (final sign in SignMethod.values) {
              for (final obf in builtInObfs) {
                final tagHash = TagManager.tagHashFor(comp, enc, sign, obf);
                final obfsTag = ObfuscationService.encodeTagPrefix(
                  obf,
                  tagHash,
                );

                // Assert uniqueness across combinations
                final comboKey =
                    '${comp.name}_${enc.name}_${sign.name}_${obf.name}';
                if (seenTags.containsKey(obfsTag)) {
                  fail(
                    'Tag collision between "$comboKey" and "${seenTags[obfsTag]}": both produce "$obfsTag"',
                  );
                }
                seenTags[obfsTag] = comboKey;

                // Assert tag exists in loaded knownTags
                expect(
                  TagManager.knownTags.contains(obfsTag),
                  isTrue,
                  reason: 'knownTags missing tag "$obfsTag" for $comboKey',
                );

                // Assert bidirectional resolution
                final resolved = TagManager.getMethodsFromTag(obfsTag);
                expect(
                  resolved,
                  isNotNull,
                  reason:
                      'Failed to resolve methods from tag "$obfsTag" ($comboKey)',
                );
                expect(resolved!.compression, equals(comp));
                expect(resolved.encryption, equals(enc));
                expect(resolved.sign, equals(sign));
                expect(resolved.obfuscation, equals(obf));
              }
            }
          }
        }
      },
    );

    test('setTag populates Qrypt.tag matching expected hash', () {
      final q = Qrypt(
        text: 'hello',
        compression: CompressionMethod.gZip,
        encryption: EncryptionMethod.aesGcm,
        obfuscation: ObfuscationMethod.en2,
        sign: SignMethod.none,
      );

      TagManager.setTag(q);
      final expectedHash = Crypto.generateTagHash('gZipaesGcmen2');
      expect(q.tag, equals(expectedHash));
    });

    test(
      'matchedTag correctly extracts prefix and rejects non-tag strings',
      () {
        final textTag = ObfuscationService.encodeTagPrefix(
          ObfuscationMethod.en2v2,
          TagManager.tagHashFor(
            CompressionMethod.none,
            EncryptionMethod.aesGcm,
            SignMethod.none,
            ObfuscationMethod.en2v2,
          ),
        );
        final payloadWithTag = '$textTag:some_encrypted_body_here';

        final matched = TagManager.matchedTag(payloadWithTag);
        expect(matched, equals(textTag));
        expect(TagManager.hasKnownTagPrefix(payloadWithTag), isTrue);
        expect(TagManager.hasAnyKnownTagPrefix(payloadWithTag), isTrue);

        final slotTag = ObfuscationService.encodeTagPrefix(
          ObfuscationMethod.en3,
          TagManager.tagHashFor(
            CompressionMethod.none,
            EncryptionMethod.aesGcm,
            SignMethod.none,
            ObfuscationMethod.en3,
          ),
        );
        expect(TagManager.matchedTag(slotTag), isNull);
        expect(TagManager.hasKnownTagPrefix(slotTag), isFalse);
        expect(TagManager.hasAnyKnownTagPrefix(slotTag), isTrue);
        expect(
          TagManager.matchBuiltInTag(slotTag)?.methods.obfuscation,
          ObfuscationMethod.en3,
        );
        expect(
          TagManager.getMethodsFromTag(slotTag)?.obfuscation,
          ObfuscationMethod.en3,
        );

        expect(TagManager.matchedTag('not_a_valid_tag_at_all'), isNull);
        expect(TagManager.matchedTag(''), isNull);
        expect(TagManager.matchedTag('123'), isNull);
      },
    );

    test(
      'checkCustomProfileCollisions detects v2 map colliding with built-in slot tag prefix',
      () {
        final slotTag = ObfuscationService.encodeTagPrefix(
          ObfuscationMethod.en2v3,
          TagManager.tagHashFor(
            CompressionMethod.none,
            EncryptionMethod.aesGcm,
            SignMethod.none,
            ObfuscationMethod.en2v3,
          ),
        );
        final slotWords = slotTag.toLowerCase().split(' ');
        expect(slotWords.length, equals(3));

        // Find a custom raw hash whose first 3 hex characters are distinct so
        // a valid prefix-free v2 map emits slotWords as a 3-token prefix.
        String? targetHash;
        for (final comp in CompressionMethod.values) {
          for (final enc in EncryptionMethod.values) {
            for (final sign in SignMethod.values) {
              final h = TagManager.tagHashFor(
                comp,
                enc,
                sign,
                ObfuscationMethod.custom,
              );
              if ({h[0], h[1], h[2]}.length == 3) {
                targetHash = h;
                break;
              }
            }
            if (targetHash != null) break;
          }
          if (targetHash != null) break;
        }
        expect(targetHash, isNotNull);

        final symbols = [
          '0',
          '1',
          '2',
          '3',
          '4',
          '5',
          '6',
          '7',
          '8',
          '9',
          'a',
          'b',
          'c',
          'd',
          'e',
          'f',
          ':',
        ];
        final assigned = <String, String>{
          targetHash![0]: slotWords[0],
          targetHash[1]: slotWords[1],
          targetHash[2]: slotWords[2],
        };
        var filler = 0;
        for (final sym in symbols) {
          assigned.putIfAbsent(sym, () {
            while (true) {
              final candidate = 'zzq${String.fromCharCode(97 + filler++)}';
              if (!assigned.values.any(
                (v) => v.startsWith(candidate) || candidate.startsWith(v),
              )) {
                return candidate;
              }
            }
          });
        }

        final profile = CustomObfuscationProfile(
          name: 'Slot Prefix Clash',
          map: assigned,
        );
        final collision = TagManager.checkCustomProfileCollisions(profile);
        expect(collision, isNotNull);
        expect(collision, contains('conflicts with built-in tag'));
      },
    );
  });
}
