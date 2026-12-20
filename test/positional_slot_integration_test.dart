// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:obfuscate/obfuscate.dart' as obfs;
import 'package:qrypt_core/qrypt_core.dart';
import 'package:test/test.dart';

class _PickingPromptDelegate extends HeadlessPipelinePromptDelegate {
  _PickingPromptDelegate(this.profile);
  final CustomObfuscationProfile profile;

  @override
  bool get isAvailable => true;

  @override
  Future<CustomObfuscationProfile?> promptCustomMap({
    required String title,
    required String message,
  }) async => profile;
}

void main() {
  late InputHandler handler;
  late String aesKey256;
  late RSAKeyPair rsaRecipient;
  late RSAKeyPair rsaSender;

  setUpAll(() {
    QryptCore.initialize();
    handler = InputHandler();

    final v59 =
        jsonDecode(
              File(
                'test/compatibility/golden_vectors/v5_9_vectors.json',
              ).readAsStringSync(),
            )
            as Map<String, dynamic>;
    final keys = Map<String, String>.from(v59['keys'] as Map);
    aesKey256 = keys['aes256'] ?? keys.values.first;
    final rec = v59['rsa_recipient'] as Map<String, dynamic>;
    final snd = v59['rsa_sender'] as Map<String, dynamic>;
    rsaRecipient = RSAKeyPair(
      id: 'slot-test-rec',
      name: 'Recipient',
      publicKey: rec['public_key'] as String,
      privateKey: rec['private_key'] as String,
      createdAt: DateTime.utc(2026, 1, 1),
    );
    rsaSender = RSAKeyPair(
      id: 'slot-test-snd',
      name: 'Sender',
      publicKey: snd['public_key'] as String,
      privateKey: snd['private_key'] as String,
      createdAt: DateTime.utc(2026, 1, 1),
    );
  });

  group('Slot pools & lockfile integrity', () {
    test(
      'all 4 built-in pools pass validation with 0 errors and 0 warnings',
      () {
        for (final pool in SlotPoolRegistry.all) {
          final result = obfs.validateSlotPoolTemplates(
            id: pool.id,
            templates: pool.templates,
            normalization: pool.normalization,
            pools: pool.pools,
            revisionLengths: pool.revisionLengths,
            poolAliases: pool.poolAliases,
          );
          expect(result.errors, isEmpty, reason: '${pool.id} errors');
          expect(result.warnings, isEmpty, reason: '${pool.id} warnings');
          expect(pool.warnings, isEmpty, reason: '${pool.id} stored warnings');
        }
      },
    );

    test('built-in slot pools match test/fixtures/slot_pools.lock.json', () {
      final lock =
          jsonDecode(
                File('test/fixtures/slot_pools.lock.json').readAsStringSync(),
              )
              as Map<String, dynamic>;
      final lockPools = lock['pools'] as Map<String, dynamic>;
      for (final pool in SlotPoolRegistry.all) {
        final expected = lockPools[pool.id] as Map<String, dynamic>;
        final expectedLists = (expected['pools'] as List)
            .map((s) => List<String>.from(s as List))
            .toList();
        expect(pool.pools, equals(expectedLists), reason: '${pool.id} drifted');
        expect(
          pool.templates.map((t) => t.pattern).toList(),
          equals(List<String>.from(expected['templates'] as List)),
        );
      }
    });

    test('flat pools avoid sentence glue and built-in v2 map words', () {
      final enGlue = <String>{
        for (final t in SlotPoolRegistry.enS1.templates)
          for (final g in t.glueWords)
            for (final w in g) _normEn(w),
      };
      final faGlue = <String>{
        for (final t in SlotPoolRegistry.faS1.templates)
          for (final g in t.glueWords)
            for (final w in g) _normFa(w),
      };
      final enForbidden = {...enGlue, ...builtInEn2V2Map.values};
      final faForbidden = {...faGlue, ...builtInFa2V2Map.values};

      for (final w in SlotPoolRegistry.enW1.pools.first) {
        expect(enForbidden.contains(w), isFalse, reason: 'en-w1 hit "$w"');
      }
      for (final w in SlotPoolRegistry.faW1.pools.first) {
        expect(faForbidden.contains(w), isFalse, reason: 'fa-w1 hit "$w"');
      }
    });

    test(
      'built-in pools obey strict ASCII a-z (EN) and 32-letter (FA) sets',
      () {
        final asciiLower = RegExp(r'^[a-z]+$');
        final faAllow = {
          for (final c in kV2CharPools['persian']!) c.runes.first,
        };
        for (final pool in [SlotPoolRegistry.enW1, SlotPoolRegistry.enS1]) {
          for (final slot in pool.pools) {
            for (final w in slot) {
              expect(asciiLower.hasMatch(w), isTrue, reason: 'EN word "$w"');
            }
          }
        }
        for (final pool in [SlotPoolRegistry.faW1, SlotPoolRegistry.faS1]) {
          for (final slot in pool.pools) {
            for (final w in slot) {
              for (final r in w.runes) {
                expect(
                  faAllow.contains(r),
                  isTrue,
                  reason: 'FA word "$w" has U+${r.toRadixString(16)}',
                );
              }
            }
          }
        }
      },
    );
  });

  group('BinaryPayloadEnvelope', () {
    test('lossless pack/unpack across 0x01, 0x02, and 0x03', () {
      final cases = [
        ('deadbeef', 0x01),
        ('00ff', 0x01),
        ('deadbeef:0123456789abcdef', 0x02),
        ('aa:bb:cc:dd', 0x02),
        ('', 0x03),
        ('abc', 0x03), // odd length
        ('DEADBEEF', 0x03), // uppercase
        (':deadbeef', 0x03), // empty segment
        ('deadbeef:', 0x03), // empty trailing segment
        ('hello سلام world', 0x03),
      ];
      for (final (input, expectedVersion) in cases) {
        final packed = BinaryPayloadEnvelope.pack(input);
        expect(packed[0], equals(expectedVersion), reason: 'for "$input"');
        expect(BinaryPayloadEnvelope.unpack(packed), equals(input));
      }

      // Multi-byte LEB128 segment length (> 127 bytes).
      final longHex = 'ab' * 300;
      final longPayload = '$longHex:0123456789abcdef';
      final packedLong = BinaryPayloadEnvelope.pack(longPayload);
      expect(packedLong[0], equals(0x02));
      expect(BinaryPayloadEnvelope.unpack(packedLong), equals(longPayload));
    });

    test('fails loud on malformed envelopes and non-canonical LEB128', () {
      final badInputs = <List<int>>[
        [], // empty
        [0x04, 0x00], // unknown version
        [0x01], // empty v0x01
        [0x02], // missing segment count
        [0x02, 0x01, 0x01, 0xaa], // count < 2
        [0x02, 0x02, 0x00, 0x01, 0xaa], // zero-length chunk
        [0x02, 0x02, 0x80, 0x00, 0x01, 0xaa], // overlong LEB128 (0x80 0x00)
        [0x02, 0x02, 0x80, 0x80, 0x80, 0x80, 0x10], // uint32 overflow
        [0x02, 0x02, 0x04, 0xaa, 0xbb], // truncated chunk
        [0x02, 0x02, 0x01, 0xaa, 0x01, 0xbb, 0xff], // trailing byte
        [0x03, 0xFF, 0xFE], // invalid UTF-8
      ];
      for (final raw in badInputs) {
        expect(
          () => BinaryPayloadEnvelope.unpack(Uint8List.fromList(raw)),
          throwsFormatException,
          reason: 'Expected FormatException for $raw',
        );
      }
    });
  });

  group('BinaryObfuscationDriver & compaction', () {
    test(
      'en2v3/fa2v3 use roughly half the words of en2v2/fa2v2 on AES-GCM',
      () async {
        final text =
            'A quick compaction test message for AES-GCM payload sizing.';
        final qV2 = await handler.handleProcess(
          Qrypt.withTag(
              text: text,
              encryption: EncryptionMethod.aesGcm,
              obfuscation: ObfuscationMethod.en2v2,
              compression: CompressionMethod.gZip,
              useTag: true,
              sign: SignMethod.none,
            )
            ..customKey = aesKey256
            ..useCustomKey = true,
        );
        final qV3 = await handler.handleProcess(
          Qrypt.withTag(
              text: text,
              encryption: EncryptionMethod.aesGcm,
              obfuscation: ObfuscationMethod.en2v3,
              compression: CompressionMethod.gZip,
              useTag: true,
              sign: SignMethod.none,
            )
            ..customKey = aesKey256
            ..useCustomKey = true,
        );
        final v2Words = qV2.text.trim().split(RegExp(r'\s+')).length;
        final v3Words = qV3.text.trim().split(RegExp(r'\s+')).length;
        expect(v3Words, lessThan((v2Words * 0.6).ceil()));
      },
    );

    test(
      'tagged en3 message uses template 0 for Clause 0 and template 1 for Clause 1',
      () {
        final driver =
            ObfuscationService.driverFor(ObfuscationMethod.en3)
                as BinaryObfuscationDriver;
        final tag = TagManager.tagHashFor(
          CompressionMethod.none,
          EncryptionMethod.none,
          SignMethod.none,
          ObfuscationMethod.en3,
        );
        final encoded = driver.encodeTagged(tag, 'deadbeef');
        expect(encoded.startsWith('The '), isTrue);
        expect(encoded, contains('. Later, our '));
        expect(driver.decodeTagged(encoded, expectedTagHex: tag), 'deadbeef');
      },
    );

    test('tampered tag bytes or truncated trailing glue fail loudly', () {
      final driver =
          ObfuscationService.driverFor(ObfuscationMethod.en3)
              as BinaryObfuscationDriver;
      final tag = TagManager.tagHashFor(
        CompressionMethod.none,
        EncryptionMethod.none,
        SignMethod.none,
        ObfuscationMethod.en3,
      );
      final wrongTag = tag == '000000' ? '111111' : '000000';
      final encoded = driver.encodeTagged(tag, 'deadbeef01020304');
      expect(
        () => driver.decodeTagged(encoded, expectedTagHex: wrongTag),
        throwsA(isA<obfs.DecodingException>()),
      );

      final faDriver =
          ObfuscationService.driverFor(ObfuscationMethod.fa3)
              as BinaryObfuscationDriver;
      final faTag = TagManager.tagHashFor(
        CompressionMethod.none,
        EncryptionMethod.none,
        SignMethod.none,
        ObfuscationMethod.fa3,
      );
      final faEncoded = faDriver.encodeTagged(faTag, 'deadbeef01020304');
      final tokens = faEncoded.split(' ');
      final truncated = tokens.sublist(0, tokens.length - 1).join(' ');
      expect(
        () => faDriver.decodeTagged(truncated, expectedTagHex: faTag),
        throwsA(isA<obfs.DecodingException>()),
      );
    });
  });

  group('InputHandler round-trips & copy-paste resilience', () {
    for (final obf in [
      ObfuscationMethod.en2v3,
      ObfuscationMethod.fa2v3,
      ObfuscationMethod.en3,
      ObfuscationMethod.fa3,
    ]) {
      for (final useTag in [true, false]) {
        test(
          '${obf.name} (useTag: $useTag): none, AES-GCM/CBC/CTR, RSA, RSA-PSS',
          () async {
            const msg = 'Hello from positional slot pipeline! سلام';

            // 1. None + gZip
            final q1 = await handler.handleProcess(
              Qrypt.withTag(
                text: msg,
                encryption: EncryptionMethod.none,
                obfuscation: obf,
                compression: CompressionMethod.gZip,
                useTag: useTag,
                sign: SignMethod.none,
              ),
            );
            final d1 = useTag
                ? Qrypt.autoDecrypt(text: q1.text)
                : Qrypt.withTag(
                    text: q1.text,
                    encryption: EncryptionMethod.none,
                    obfuscation: obf,
                    compression: CompressionMethod.gZip,
                    useTag: false,
                    sign: SignMethod.none,
                  );
            final r1 = await handler.handleDeProcessWithDelegate(d1, useTag);
            expect(r1.text, equals(msg));
            expect(r1.obfuscation, equals(obf));

            // 2. AES-GCM, AES-CBC, AES-CTR
            for (final enc in [
              EncryptionMethod.aesGcm,
              EncryptionMethod.aesCbc,
              EncryptionMethod.aesCtr,
            ]) {
              final q = await handler.handleProcess(
                Qrypt.withTag(
                    text: msg,
                    encryption: enc,
                    obfuscation: obf,
                    compression: CompressionMethod.none,
                    useTag: useTag,
                    sign: SignMethod.none,
                  )
                  ..customKey = aesKey256
                  ..useCustomKey = true,
              );
              final d = useTag
                  ? (Qrypt.autoDecrypt(text: q.text)
                      ..customKey = aesKey256
                      ..useCustomKey = true)
                  : (Qrypt.withTag(
                        text: q.text,
                        encryption: enc,
                        obfuscation: obf,
                        compression: CompressionMethod.none,
                        useTag: false,
                        sign: SignMethod.none,
                      )
                      ..customKey = aesKey256
                      ..useCustomKey = true);
              final r = await handler.handleDeProcessWithDelegate(d, useTag);
              expect(r.text, equals(msg));
            }

            // 3. RSA + RSA-PSS sign
            final qRsa = await handler.handleProcess(
              Qrypt.withRSA(
                text: 'Short secret',
                encryption: EncryptionMethod.rsa,
                obfuscation: obf,
                compression: CompressionMethod.none,
                useTag: useTag,
                rsaKeyPair: rsaRecipient,
                rsaReceiverPublicKey: rsaRecipient.publicKey,
                sign: SignMethod.rsaPss,
              )..rsaSignKeyPair = rsaSender,
            );
            final dRsa = useTag
                ? (Qrypt.autoDecrypt(text: qRsa.text)
                    ..rsaKeyPair = rsaRecipient
                    ..rsaVerifyPublicKey = rsaSender.publicKey)
                : (Qrypt.withTag(
                      text: qRsa.text,
                      encryption: EncryptionMethod.rsa,
                      obfuscation: obf,
                      compression: CompressionMethod.none,
                      useTag: false,
                      sign: SignMethod.rsaPss,
                    )
                    ..rsaKeyPair = rsaRecipient
                    ..rsaVerifyPublicKey = rsaSender.publicKey);
            final rRsa = await handler.handleDeProcessWithDelegate(
              dRsa,
              useTag,
            );
            expect(rRsa.text, equals('Short secret'));
          },
        );
      }
    }

    test('copy-paste resilience on tagged en3 and fa3 messages', () async {
      final qEn = await handler.handleProcess(
        Qrypt.withTag(
          text: 'Copy paste resilience test',
          encryption: EncryptionMethod.none,
          obfuscation: ObfuscationMethod.en3,
          compression: CompressionMethod.none,
          useTag: true,
          sign: SignMethod.none,
        ),
      );
      final mangledEn =
          '\u200E\u2066${qEn.text.toUpperCase().replaceAll(' ', '\n  ')}\u200B\u200F';
      final rEn = await handler.handleDeProcessWithDelegate(
        Qrypt.autoDecrypt(text: mangledEn),
        true,
      );
      expect(rEn.text, equals('Copy paste resilience test'));

      final qFa = await handler.handleProcess(
        Qrypt.withTag(
          text: 'آزمایش کپی پیست فارسی',
          encryption: EncryptionMethod.none,
          obfuscation: ObfuscationMethod.fa3,
          compression: CompressionMethod.none,
          useTag: true,
          sign: SignMethod.none,
        ),
      );
      final mangledFa =
          '\u200F${qFa.text.replaceAll('ی', '\u064A').replaceAll('ک', '\u0643').replaceAll(' ', '\t\n')}\u200B';
      final rFa = await handler.handleDeProcessWithDelegate(
        Qrypt.autoDecrypt(text: mangledFa),
        true,
      );
      expect(rFa.text, equals('آزمایش کپی پیست فارسی'));
    });
  });

  group('Custom profiles, forward compatibility & TagManager', () {
    test('legacy storage JSON (no kind) migrates as V2MapPayload', () {
      final legacyJson = {
        'id': 'legacy-1',
        'name': 'Old Map',
        'map': builtInEn2V2Map,
        'poolsVersion': kV2PoolsVersion,
        'createdAt': DateTime.utc(2026, 1, 1).toIso8601String(),
      };
      final profile = CustomObfuscationProfile.fromStorageJson(legacyJson);
      expect(profile, isNotNull);
      expect(profile!.isV2Map, isTrue);
      expect(profile.map, equals(builtInEn2V2Map));
      expect(profile.toStorageJson()['kind'], equals('v2_map'));
    });

    test(
      'SlotSeedPayload round-trips storage, v2 share, parseShareInput, and customTemplates',
      () async {
        final seed = obfs.SlotSeed.generate(
          pool: SlotPoolRegistry.enS1,
          secureRandom: Random(1234),
        );
        final customTemplates = [
          'Once, our {0} {1} {2} one {3}.',
          'Next, my {0} {1} {2} that {3}.',
        ];
        final profile = CustomObfuscationProfile.slotSeed(
          name: 'My Custom Sentences',
          seed: seed,
          customTemplates: customTemplates,
        );

        // Storage round-trip (with custom templates).
        final fromStore = CustomObfuscationProfile.fromStorageJson(
          profile.toStorageJson(),
        );
        expect(fromStore, isNotNull);
        expect(fromStore!.isSlotSeed, isTrue);
        expect(fromStore.contentSignature, equals(profile.contentSignature));

        // Explicit null templates treated as absent.
        final nullTmplJson = {
          'id': 'null-t',
          'kind': 'slot_seed',
          'name': 'Null Templates',
          'seed': seed.encode(),
          'templates': null,
        };
        final nullTmplProfile = CustomObfuscationProfile.fromStorageJson(
          nullTmplJson,
        );
        expect(nullTmplProfile!.isSlotSeed, isTrue);
        expect(
          (nullTmplProfile.payload as SlotSeedPayload).customTemplates,
          isNull,
        );

        // v2 share round-trip & bare obfslot: parseShareInput.
        final shareJson = profile.toShareJson();
        expect(shareJson['v'], equals(2));
        expect(shareJson['k'], equals('slot_seed'));
        final importedShare = CustomObfuscationProfile.fromShareJson(shareJson);
        expect(
          importedShare.contentSignature,
          equals(profile.contentSignature),
        );

        final bareSeed = CustomObfuscationProfile.parseShareInput(
          seed.encode(),
        );
        expect(bareSeed.isSlotSeed, isTrue);

        // Pipeline auto-detect & interactive fallback.
        TagManager.updateCustomTags([profile]);
        try {
          final q = await handler.handleProcess(
            Qrypt.withTag(
              text: 'Custom slot sentence check',
              encryption: EncryptionMethod.none,
              obfuscation: ObfuscationMethod.custom,
              compression: CompressionMethod.none,
              useTag: true,
              sign: SignMethod.none,
              customProfile: profile,
            ),
          );
          expect(q.text.startsWith('Once, our '), isTrue);
          expect(TagManager.hasKnownCustomTagPrefix(q.text), isFalse);
          expect(TagManager.hasAnyKnownCustomTagPrefix(q.text), isTrue);

          final auto = await handler.handleDeProcessWithDelegate(
            Qrypt.autoDecrypt(text: q.text),
            true,
          );
          expect(auto.text, equals('Custom slot sentence check'));
          expect(auto.customProfile?.id, equals(profile.id));

          // Interactive delegate fallback when not registered in TagManager.
          TagManager.updateCustomTags(const []);
          final picked = await handler.handleDeProcessWithDelegate(
            Qrypt.autoDecrypt(text: q.text),
            true,
            promptDelegate: _PickingPromptDelegate(profile),
          );
          expect(picked.text, equals('Custom slot sentence check'));

          // Collision check detects self when not excluded and passes when excluded.
          TagManager.updateCustomTags([profile]);
          expect(TagManager.checkCustomProfileCollisions(profile), isNotNull);
          expect(
            TagManager.checkCustomProfileCollisions(
              profile,
              excludeProfileId: profile.id,
            ),
            isNull,
          );

          // MemoryWiper clears customProfile.
          MemoryWiper.wipeQrypt(auto);
          expect(auto.customProfile, isNull);
        } finally {
          TagManager.updateCustomTags(const []);
        }
      },
    );

    test(
      'unsupported/future profiles stay preserved in storage and fail loud on share/use',
      () {
        final futureKindJson = {
          'id': 'future-1',
          'kind': 'markov_v9',
          'name': 'Future Codec',
          'extra': {
            'nested': [1, 2, 3],
          },
        };
        final futureProfile = CustomObfuscationProfile.fromStorageJson(
          futureKindJson,
        )!;
        expect(futureProfile.isSupported, isFalse);
        expect(futureProfile.toStorageJson(), equals(futureKindJson));
        expect(() => futureProfile.toShareJson(), throwsUnsupportedError);
        expect(
          () => handler.handleObfs(
            Qrypt(
              text: 'hi',
              encryption: EncryptionMethod.none,
              obfuscation: ObfuscationMethod.custom,
              compression: CompressionMethod.none,
              sign: SignMethod.none,
              customProfile: futureProfile,
            ),
          ),
          throwsUnsupportedError,
        );

        final futureSeed =
            'obfslot:v99:en-w1:r1:${base64Url.encode(Uint8List(16)).replaceAll('=', '')}';
        final badSeedStore = CustomObfuscationProfile.fromStorageJson({
          'id': 'fs-1',
          'kind': 'slot_seed',
          'name': 'Future Seed',
          'seed': futureSeed,
        })!;
        expect(badSeedStore.isSupported, isFalse);
        expect(badSeedStore.toStorageJson()['seed'], equals(futureSeed));

        final corruptTmplStore = CustomObfuscationProfile.fromStorageJson({
          'id': 'ct-1',
          'kind': 'slot_seed',
          'name': 'Bad Templates',
          'seed': builtInEn3Seed.encode(),
          'templates': [123],
        })!;
        expect(corruptTmplStore.isSupported, isFalse);

        // Import fails loud with FormatException.
        expect(
          () => CustomObfuscationProfile.parseShareInput(futureSeed),
          throwsFormatException,
        );
        expect(
          () => CustomObfuscationProfile.fromShareJson({
            'v': 2,
            'k': 'slot_seed',
            'n': 'Bad',
            's': builtInEn3Seed.encode(),
            't': ['{1} {0}'],
          }),
          throwsFormatException,
        );
      },
    );

    test(
      'TagManager.findPrefixConflicts is empty across all built-in text + slot tags',
      () {
        expect(TagManager.findPrefixConflicts(), isEmpty);
      },
    );

    test('frozen slot_golden_vectors.json decrypts identically', () async {
      final file = File('test/fixtures/slot_golden_vectors.json');
      final doc = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
      final vectors = (doc['vectors'] as List).cast<Map<String, dynamic>>();
      for (final vec in vectors) {
        final r = await handler.handleDeProcessWithDelegate(
          Qrypt.autoDecrypt(text: vec['ciphertext'] as String),
          true,
        );
        expect(r.text, equals(vec['plaintext'] as String), reason: vec['id']);
        expect(r.obfuscation.name, equals(vec['obfuscation']));
      }
    });
  });
}

String _normEn(String w) => obfs.SlotNormalization.english.normalizeToken(w);
String _normFa(String w) => obfs.SlotNormalization.persian.normalizeToken(w);
