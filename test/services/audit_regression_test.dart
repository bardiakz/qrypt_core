// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:typed_data';

import 'package:qrypt_core/qrypt_core.dart';
import 'package:qrypt_core/src/services/aes/aes_key_codec.dart';
import 'package:test/test.dart';

class _EmptyMlDsaPromptDelegate extends HeadlessPipelinePromptDelegate {
  _EmptyMlDsaPromptDelegate([this._response = '']);
  final String _response;

  @override
  bool get isAvailable => true;

  @override
  Future<String?> promptMlDsaVerifyPublicKey({
    required String title,
    required String message,
  }) async => _response;
}

class _AesKeyPromptDelegate extends HeadlessPipelinePromptDelegate {
  _AesKeyPromptDelegate(this._key);
  final String? _key;
  int promptCount = 0;

  @override
  bool get isAvailable => true;

  @override
  Future<String?> promptAesKey() async {
    promptCount++;
    return _key;
  }
}

void main() {
  setUp(() {
    QryptCore.initialize();
  });

  tearDown(() {
    TagManager.updateCustomTags(const []);
  });

  group('Audit regression tests', () {
    test(
      'TagManager.updateCustomTags skips invalid v2 maps and keeps later valid profiles',
      () {
        final logs = <String>[];
        final prevSink = qryptLogSink;
        qryptLogSink = logs.add;
        addTearDown(() => qryptLogSink = prevSink);

        final invalidProfile = CustomObfuscationProfile(
          id: 'invalid-v2',
          name: 'Broken V2',
          map: const {'0': 'A'}, // incomplete + uppercase
        );
        final validMap = V2MapGenerator.generate(
          'latin',
          random: Sha256Random('audit-valid-v2'),
        );
        final validProfile = CustomObfuscationProfile(
          id: 'valid-v2',
          name: 'Good V2',
          map: validMap,
        );

        TagManager.updateCustomTags([invalidProfile, validProfile]);

        expect(
          logs.any((m) => m.contains('skipped invalid custom v2 profile')),
          isTrue,
        );
        final encodedSample = ObfuscationService.obfuscateCustomTagged(
          validProfile,
          TagManager.tagHashFor(
            CompressionMethod.none,
            EncryptionMethod.aesGcm,
            SignMethod.none,
            ObfuscationMethod.custom,
          ),
          'deadbeef:0123456789abcdef',
        );
        expect(TagManager.matchCustomTag(encodedSample), isNotNull);
        expect(
          TagManager.matchCustomTag(encodedSample)!.match.profile.id,
          equals('valid-v2'),
        );
      },
    );

    test(
      'TagManager.checkCustomProfileCollisions detects raw prefix clash between custom v2 map and built-in slot tag',
      () {
        // Find a built-in en2v3 slot tag whose first word has length >= 6 and
        // no repeated letters in its first 6 characters so a valid single-char
        // custom v2 map can emit that 6-char raw prefix (which is NOT a token
        // prefix unless length == firstWord.length).
        String? firstWordPrefix;
        String? matchedSlotTag;
        for (final enc in EncryptionMethod.values) {
          for (final comp in CompressionMethod.values) {
            for (final sign in SignMethod.values) {
              final slotTag = ObfuscationService.encodeTagPrefix(
                ObfuscationMethod.en2v3,
                TagManager.tagHashFor(comp, enc, sign, ObfuscationMethod.en2v3),
              );
              final fw = slotTag.toLowerCase().split(' ').first;
              if (fw.length > 6 &&
                  fw.substring(0, 6).split('').toSet().length == 6) {
                firstWordPrefix = fw.substring(0, 6);
                matchedSlotTag = slotTag;
                break;
              }
            }
            if (firstWordPrefix != null) break;
          }
          if (firstWordPrefix != null) break;
        }
        // Fallback: also verify built-in text tag prefix check directly.
        if (firstWordPrefix == null) {
          // Verify word-map collision with built-in en2v2 text tag instead.
          expect(TagManager.findPrefixConflicts(), isEmpty);
          return;
        }

        // Find a custom raw hash whose 6 hex chars are all distinct and don't
        // collide with firstWordPrefix[i] (no fixed points).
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
              if (h.split('').toSet().length == 6 &&
                  !List.generate(
                    6,
                    (i) => h[i] == firstWordPrefix![i],
                  ).any((same) => same)) {
                targetHash = h;
                break;
              }
            }
            if (targetHash != null) break;
          }
          if (targetHash != null) break;
        }
        expect(targetHash, isNotNull);
        final assigned = <String, String>{};
        final usedVals = <String>{};
        for (var i = 0; i < 6; i++) {
          assigned[targetHash![i]] = firstWordPrefix[i];
          usedVals.add(firstWordPrefix[i]);
        }
        final pool = kV2CharPools['latin']!;
        for (final sym in V2MapGenerator.symbols) {
          if (assigned.containsKey(sym)) continue;
          final pick = pool.firstWhere(
            (c) => !usedVals.contains(c) && c != sym,
          );
          assigned[sym] = pick;
          usedVals.add(pick);
        }
        expect(ObfuscationService.validateV2Map(assigned), isEmpty);
        final profile = CustomObfuscationProfile(
          name: 'Raw Prefix Single',
          map: assigned,
        );
        expect(matchedSlotTag!.startsWith(firstWordPrefix), isTrue);
        expect(
          TagManager.checkCustomProfileCollisions(profile),
          contains('conflicts with built-in tag'),
        );
      },
    );

    test(
      'RsaCryptoService.normalizePem rejects mismatched headers and nested markers',
      () {
        const rsa = RsaCryptoService();
        const mismatched =
            '-----BEGIN PUBLIC KEY-----\r\nMIIB\r\n-----END PRIVATE KEY-----';
        expect(() => rsa.normalizePem(mismatched), throwsFormatException);

        const nested =
            '-----BEGIN PUBLIC KEY-----\nMIIB\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PUBLIC KEY-----';
        expect(() => rsa.normalizePem(nested), throwsFormatException);

        const valid =
            '  -----BEGIN PUBLIC KEY-----\r\nMIIBIjAN\r\n-----END PUBLIC KEY-----  ';
        expect(
          rsa.normalizePem(valid),
          equals(
            '-----BEGIN PUBLIC KEY-----\nMIIBIjAN\n-----END PUBLIC KEY-----',
          ),
        );
      },
    );

    test(
      'CustomObfuscationProfile.sanitizeName strips controls/BiDi overrides and keeps Persian ZWNJ',
      () {
        expect(
          CustomObfuscationProfile.sanitizeName(
            'My\u202E\u200B\x00\x07\u2066Map\uFEFF\n\tName',
          ),
          equals('My Map Name'),
        );
        expect(
          CustomObfuscationProfile.sanitizeName('نقشه\u200Cسفارشی'),
          equals('نقشه\u200Cسفارشی'),
        );

        final parsed = CustomObfuscationProfile.fromStorageJson({
          'id': 12345, // malformed non-string id
          'kind': 'v2_map',
          'name': 'Recovered',
          'map': builtInEn2V2Map,
        });
        expect(parsed, isNotNull);
        expect(parsed!.id, isNotEmpty);
      },
    );

    test(
      'Compression.gZipDeCompress rejects negative maxBytes even on empty input',
      () {
        expect(
          () => Compression.gZipDeCompress(const [], maxBytes: -1),
          throwsA(isA<DecompressionBombException>()),
        );
      },
    );

    test('hexToBytes explicitly throws FormatException on odd-length hex', () {
      expect(
        () => hexToBytes('abc', errorMessage: 'odd hex test'),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            equals('odd hex test'),
          ),
        ),
      );
    });

    test('Qrypt.withRSA coerces compression to none for mlKem', () {
      final q = Qrypt.withRSA(
        text: '',
        encryption: EncryptionMethod.mlKem,
        obfuscation: ObfuscationMethod.none,
        compression: CompressionMethod.gZip,
        useTag: false,
        rsaKeyPair: RSAKeyPair.empty,
        rsaReceiverPublicKey: 'noPublicKey',
        sign: SignMethod.none,
      );
      expect(q.compression, equals(CompressionMethod.none));
    });

    test(
      'InputHandler rejects empty ML-DSA key returned from prompt',
      () async {
        final handler = InputHandler();
        final q = Qrypt.autoDecrypt(
          text: ObfuscationService.encodeTagPrefix(
            ObfuscationMethod.none,
            TagManager.tagHashFor(
              CompressionMethod.none,
              EncryptionMethod.none,
              SignMethod.mlDsa,
              ObfuscationMethod.none,
            ),
          ),
        );
        await expectLater(
          () => handler.handleDeProcessWithDelegate(
            q,
            true,
            promptDelegate: _EmptyMlDsaPromptDelegate(),
          ),
          throwsA(
            isA<Exception>().having(
              (e) => e.toString(),
              'message',
              contains('No key pair selected'),
            ),
          ),
        );
      },
    );

    test(
      'AES key parsing, validation, and AESKey.byteLength remain consistent',
      () {
        for (final len in [16, 24, 32]) {
          final generated = generateRandomAesKey(length: len);
          expect(validateAesKey(generated), isNull);
          expect(parseAesKey(generated).length, equals(len));
          expect(
            AESKey(
              id: 'k$len',
              name: 'k$len',
              key: generated,
              createdAt: DateTime.utc(2026),
            ).byteLength,
            equals(len),
          );
        }
      },
    );

    test(
      'TagManager handles invisible chars inside slot tokens and giant whitespace prefixes',
      () {
        final en3Tag = ObfuscationService.encodeTagPrefix(
          ObfuscationMethod.en3,
          TagManager.tagHashFor(
            CompressionMethod.none,
            EncryptionMethod.aesGcm,
            SignMethod.none,
            ObfuscationMethod.en3,
          ),
        );
        final parts = en3Tag.split(' ');
        final mangled =
            '${' ' * 10000}${parts[0].substring(0, 1)}\u200B${parts[0].substring(1)} '
            '${parts.sublist(1).join(' ')} extra trailing payload';
        final match = TagManager.matchBuiltInTag(mangled);
        expect(match, isNotNull);
        expect(match!.methods.obfuscation, equals(ObfuscationMethod.en3));
      },
    );

    test(
      'InputHandler routes debug tag logs via qryptLogSink and never logs removed payload text',
      () async {
        final logs = <String>[];
        final prevSink = qryptLogSink;
        qryptLogSink = logs.add;
        addTearDown(() => qryptLogSink = prevSink);

        final handler = InputHandler();
        final enc = await handler.handleProcess(
          Qrypt.withTag(
            text: 'secret-audit-payload',
            encryption: EncryptionMethod.none,
            obfuscation: ObfuscationMethod.none,
            compression: CompressionMethod.none,
            sign: SignMethod.none,
            useTag: true,
          ),
        );
        await handler.handleDeProcess(
          null,
          Qrypt.autoDecrypt(text: enc.text),
          true,
        );
        expect(logs.any((m) => m.startsWith('tag is ')), isTrue);
        expect(logs.any((m) => m.contains('tag removed text')), isFalse);
      },
    );

    test(
      'InputHandler !useTag path honors delegate prompts and missing-key fail-closed behavior',
      () async {
        final handler = InputHandler();
        final aesKey = generateRandomAesKey(length: 32);
        final enc = await handler.handleProcess(
          Qrypt.withTag(
              text: 'untagged delegate test',
              encryption: EncryptionMethod.aesGcm,
              obfuscation: ObfuscationMethod.en2v2,
              compression: CompressionMethod.gZip,
              sign: SignMethod.none,
              useTag: false,
            )
            ..customKey = aesKey
            ..useCustomKey = true,
        );

        // Unavailable delegate with no key fails closed.
        await expectLater(
          () => handler.handleDeProcessWithDelegate(
            Qrypt.withTag(
              text: enc.text,
              encryption: EncryptionMethod.aesGcm,
              obfuscation: ObfuscationMethod.en2v2,
              compression: CompressionMethod.gZip,
              sign: SignMethod.none,
              useTag: false,
            ),
            false,
            promptDelegate: const HeadlessPipelinePromptDelegate(),
          ),
          throwsA(isA<MissingKeyException>()),
        );

        // Unavailable delegate with pre-supplied key succeeds.
        final preSupplied = await handler.handleDeProcessWithDelegate(
          Qrypt.withTag(
              text: enc.text,
              encryption: EncryptionMethod.aesGcm,
              obfuscation: ObfuscationMethod.en2v2,
              compression: CompressionMethod.gZip,
              sign: SignMethod.none,
              useTag: false,
            )
            ..customKey = aesKey
            ..useCustomKey = true,
          false,
          promptDelegate: const HeadlessPipelinePromptDelegate(),
        );
        expect(preSupplied.text, equals('untagged delegate test'));

        // Available delegate prompts for key and decrypts cleanly.
        final promptDelegate = _AesKeyPromptDelegate(aesKey);
        final prompted = await handler.handleDeProcessWithDelegate(
          Qrypt.withTag(
            text: enc.text,
            encryption: EncryptionMethod.aesGcm,
            obfuscation: ObfuscationMethod.en2v2,
            compression: CompressionMethod.gZip,
            sign: SignMethod.none,
            useTag: false,
          ),
          false,
          promptDelegate: promptDelegate,
        );
        expect(prompted.text, equals('untagged delegate test'));
        expect(promptDelegate.promptCount, equals(1));
      },
    );

    test(
      'CompressionStage.decompress preserves non-UTF-8 bytes only when compression and encryption are none',
      () {
        const stage = CompressionStage();
        final invalidUtf8 = Uint8List.fromList([0xFF, 0xFE, 0x80]);

        final uncompressed = Qrypt(
          text: '',
          encryption: EncryptionMethod.none,
          obfuscation: ObfuscationMethod.none,
          compression: CompressionMethod.none,
          sign: SignMethod.none,
        )..deCompressedText = invalidUtf8;
        final res = stage.decompress(uncompressed);
        expect(res.text, isEmpty);
        expect(res.deCompressedText, equals(invalidUtf8));

        for (final enc in [EncryptionMethod.aesCbc, EncryptionMethod.aesCtr]) {
          final encryptedNoneComp = Qrypt(
            text: '',
            encryption: enc,
            obfuscation: ObfuscationMethod.none,
            compression: CompressionMethod.none,
            sign: SignMethod.none,
          )..deCompressedText = Uint8List.fromList(invalidUtf8);
          expect(
            () => stage.decompress(encryptedNoneComp),
            throwsA(
              isA<FormatException>().having(
                (e) => e.message,
                'message',
                contains('not valid UTF-8'),
              ),
            ),
          );
        }

        final compressed = Qrypt(
          text: '',
          encryption: EncryptionMethod.none,
          obfuscation: ObfuscationMethod.none,
          compression: CompressionMethod.gZip,
          sign: SignMethod.none,
        )..deCompressedText = Compression.gZipCompress(invalidUtf8);
        expect(
          () => stage.decompress(compressed),
          throwsA(
            isA<FormatException>().having(
              (e) => e.message,
              'message',
              contains('not valid UTF-8'),
            ),
          ),
        );
      },
    );

    test(
      'TagManager.updateCustomTags skips colliding v2 and slot profiles atomically',
      () {
        final logs = <String>[];
        final prevSink = qryptLogSink;
        qryptLogSink = logs.add;
        addTearDown(() => qryptLogSink = prevSink);

        final map1 = V2MapGenerator.generate(
          'latin',
          random: Sha256Random('atomic-v2-base'),
        );
        final hashA = TagManager.tagHashFor(
          CompressionMethod.none,
          EncryptionMethod.aesGcm,
          SignMethod.none,
          ObfuscationMethod.custom,
        );
        final usedInA = hashA.split('').toSet();
        String? unusedDigit1;
        String? unusedDigit2;
        String? hashB;
        for (final sym in V2MapGenerator.symbols) {
          if (!usedInA.contains(sym)) {
            if (unusedDigit1 == null) {
              unusedDigit1 = sym;
            } else if (unusedDigit2 == null) {
              unusedDigit2 = sym;
              break;
            }
          }
        }
        expect(unusedDigit1, isNotNull);
        expect(unusedDigit2, isNotNull);
        for (final comp in CompressionMethod.values) {
          for (final enc in EncryptionMethod.values) {
            for (final sign in SignMethod.values) {
              final h = TagManager.tagHashFor(
                comp,
                enc,
                sign,
                ObfuscationMethod.custom,
              );
              if (h != hashA &&
                  (h.contains(unusedDigit1!) || h.contains(unusedDigit2!))) {
                hashB = h;
                break;
              }
            }
            if (hashB != null) break;
          }
          if (hashB != null) break;
        }
        expect(hashB, isNotNull);

        // Permute two digits absent from hashA so hashA collides while hashB differs.
        final map2 = Map<String, String>.from(map1);
        final tmp = map2[unusedDigit1!]!;
        map2[unusedDigit1] = map2[unusedDigit2!]!;
        map2[unusedDigit2] = tmp;
        expect(ObfuscationService.validateV2Map(map2), isEmpty);

        final p1 = CustomObfuscationProfile(
          id: 'atomic-v2-1',
          name: 'First V2',
          map: map1,
        );
        final p2 = CustomObfuscationProfile(
          id: 'atomic-v2-2',
          name: 'Colliding V2',
          map: map2,
        );
        final codec1 = ObfuscationService.buildV2Codec(map1);
        final codec2 = ObfuscationService.buildV2Codec(map2);
        expect(codec1.encode(hashA), equals(codec2.encode(hashA)));
        expect(codec1.encode(hashB!), isNot(equals(codec2.encode(hashB))));

        TagManager.updateCustomTags([p1, p2]);
        expect(
          logs.any(
            (m) => m.contains('Colliding V2') && m.contains('skipping profile'),
          ),
          isTrue,
        );
        expect(
          TagManager.matchCustomTag(codec1.encode(hashA))?.match.profile.id,
          equals('atomic-v2-1'),
        );
        expect(TagManager.matchCustomTag(codec2.encode(hashB)), isNull);

        // Slot-seed profile collision also skips the second profile atomically.
        logs.clear();
        final slot1 = CustomObfuscationProfile.fromStorageJson({
          'id': 'atomic-slot-1',
          'kind': 'slot_seed',
          'name': 'First Slot',
          'seed': builtInEn2V3Seed.encode(),
        })!;
        final slot2 = CustomObfuscationProfile.fromStorageJson({
          'id': 'atomic-slot-2',
          'kind': 'slot_seed',
          'name': 'Colliding Slot',
          'seed': builtInEn2V3Seed.encode(),
        })!;
        TagManager.updateCustomTags([slot1, slot2]);
        expect(
          logs.any(
            (m) =>
                m.contains('Colliding Slot') && m.contains('skipping profile'),
          ),
          isTrue,
        );
        final slotTag = ObfuscationService.encodeTagPrefix(
          ObfuscationMethod.en2v3,
          hashA,
        );
        expect(
          TagManager.matchCustomTag(slotTag)?.match.profile.id,
          equals('atomic-slot-1'),
        );
      },
    );

    test(
      'literal BINARY_DATA_PLACEHOLDER round-trips losslessly without sentinel collision',
      () async {
        final handler = InputHandler();
        final enc = await handler.handleProcess(
          Qrypt.withTag(
            text: 'BINARY_DATA_PLACEHOLDER',
            encryption: EncryptionMethod.none,
            obfuscation: ObfuscationMethod.b64,
            compression: CompressionMethod.none,
            sign: SignMethod.none,
            useTag: true,
          ),
        );
        final dec = await handler.handleDeProcess(
          null,
          Qrypt.autoDecrypt(text: enc.text),
          true,
        );
        expect(dec.text, equals('BINARY_DATA_PLACEHOLDER'));
        expect(dec.hasVerifiedBinaryPayload, isFalse);

        dec.hasVerifiedBinaryPayload = true;
        MemoryWiper.wipeQrypt(dec);
        expect(dec.hasVerifiedBinaryPayload, isFalse);
      },
    );

    test(
      'CustomObfuscationProfile validates v2 maps on share import and preserves invalid stored v2 maps as unsupported',
      () {
        final badValues = List<String>.filled(
          V2MapGenerator.symbols.length,
          'dup',
        );
        expect(
          () => CustomObfuscationProfile.fromShareJson({
            'v': 1,
            'n': 'Bad Shared Map',
            'm': badValues,
          }),
          throwsA(
            isA<FormatException>().having(
              (e) => e.message,
              'message',
              contains('Invalid v2 obfuscation map'),
            ),
          ),
        );

        final badStorageJson = {
          'id': 'bad-v2-stored',
          'kind': 'v2_map',
          'name': 'Legacy Invalid Map',
          'map': {for (final sym in V2MapGenerator.symbols) sym: 'dup'},
        };
        final preserved = CustomObfuscationProfile.fromStorageJson(
          badStorageJson,
        );
        expect(preserved, isNotNull);
        expect(preserved!.isSupported, isFalse);
        expect(preserved.payload, isA<UnsupportedCustomPayload>());
        expect(preserved.toStorageJson(), equals(badStorageJson));
      },
    );

    test(
      'decodeFormattedAesKeyBytes rejects Base64 candidates containing embedded whitespace',
      () {
        final valid24 = generateRandomAesKey(length: 16);
        final valid44 = generateRandomAesKey(length: 32);
        expect(decodeFormattedAesKeyBytes(valid24), hasLength(16));
        expect(decodeFormattedAesKeyBytes(valid44), hasLength(32));

        final ws24 = '${valid24.substring(0, 10)} ${valid24.substring(11)}';
        final ws44 = '${valid44.substring(0, 10)}\n${valid44.substring(11)}';
        expect(ws24.length, equals(24));
        expect(ws44.length, equals(44));
        expect(decodeFormattedAesKeyBytes(ws24), isNull);
        expect(decodeFormattedAesKeyBytes(ws44), isNull);
      },
    );

    test(
      'InputHandler wraps invalid Base64 ML-DSA key returned from prompt',
      () async {
        final handler = InputHandler();
        final q = Qrypt.autoDecrypt(
          text: ObfuscationService.encodeTagPrefix(
            ObfuscationMethod.none,
            TagManager.tagHashFor(
              CompressionMethod.none,
              EncryptionMethod.none,
              SignMethod.mlDsa,
              ObfuscationMethod.none,
            ),
          ),
        );
        await expectLater(
          () => handler.handleDeProcessWithDelegate(
            q,
            true,
            promptDelegate: _EmptyMlDsaPromptDelegate('!!!not-base64!!!'),
          ),
          throwsA(
            isA<FormatException>().having(
              (e) => e.message,
              'message',
              contains('Invalid Base64 ML-DSA public key'),
            ),
          ),
        );
      },
    );
  });
}
