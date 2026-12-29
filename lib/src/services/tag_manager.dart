// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'package:obfuscate/obfuscate.dart' as obfs;

import '../models/Qrypt.dart';
import '../models/compression_method.dart';
import '../models/custom_obfuscation_profile.dart';
import '../models/encryption_method.dart';
import '../models/obfuscation_method.dart';
import '../models/sign_method.dart';
import 'core_logger.dart';
import 'crypto.dart';
import 'obfuscation/obfuscation_driver.dart';
import 'obfuscation/obfuscation_service.dart';

typedef TagMethods = ({
  CompressionMethod compression,
  EncryptionMethod encryption,
  SignMethod sign,
  ObfuscationMethod obfuscation,
});

typedef CustomTagMethods = ({
  CompressionMethod compression,
  EncryptionMethod encryption,
  SignMethod sign,
});

typedef CustomTagMatch = ({
  CustomTagMethods methods,
  CustomObfuscationProfile profile,
});

typedef BuiltInTagMatchResult = ({
  String rawTagHex,
  String displayTag,
  TagMethods methods,
  bool isSlot,
});

typedef CustomTagMatchResult = ({
  String rawTagHex,
  String displayTag,
  CustomTagMatch match,
  bool isSlot,
});

typedef CustomProfileTagMatchResult = ({
  String rawTagHex,
  String displayTag,
  CustomTagMethods methods,
  bool isSlot,
});

typedef _SlotTagEntry<T> = ({
  String rawTagHex,
  String displayTag,
  List<String> normalizedTokens,
  T payload,
});

final RegExp _tagWhitespace = RegExp(r'\s+');

/// Tag = first 6 hex chars of an HMAC over the method NAMES, then obfuscated
/// with the message's own obfuscation method.
///
/// For text codecs, `obfuscate(tag + payload).startsWith(obfuscate(tag))`
/// holds and [matchedTag] / [matchedCustomTag] match exact raw prefixes.
///
/// For positional slot codecs (`en2v3`, `fa2v3`, `en3`, `fa3`, and custom
/// `SlotSeedPayload` profiles), the 3 raw tag bytes are padded with `0x01`
/// to `tagByteLength` and encoded together with the `BinaryPayloadEnvelope`
/// in a single pass via [BinaryObfuscationDriver.encodeTagged]. Use
/// [matchBuiltInTag] / [matchCustomTag] / [hasAnyKnownTagPrefix] /
/// [hasAnyKnownCustomTagPrefix] for unified text + slot detection.
class TagManager {
  static Qrypt setTag(Qrypt q) {
    q.tag = tagHashFor(
      q.getCompressionMethod(),
      q.getEncryptionMethod(),
      q.getSignMethod(),
      q.getObfuscationMethod(),
    );
    return q;
  }

  /// Raw (un-obfuscated) 6-hex-char tag hash for a combination.
  static String tagHashFor(
    CompressionMethod comp,
    EncryptionMethod enc,
    SignMethod sign,
    ObfuscationMethod obf,
  ) {
    final signPart = sign.name == 'none' ? '' : sign.name;
    return Crypto.generateTagHash(
      '${comp.name}${enc.name}$signPart${obf.name}',
    );
  }

  static final Map<String, TagMethods> _byTag = {};
  static final Map<String, String> _rawHashByTextTag = {};
  static List<String> _longestFirst = const []; // text-only

  static final Map<
    obfs.SlotNormalization,
    Map<int, Map<String, _SlotTagEntry<TagMethods>>>
  >
  _slotByNormAndLen = {};
  static final List<_SlotTagEntry<TagMethods>> _allBuiltInSlotTags = [];

  /// All canonical obfuscated tags currently recognised (text + slot).
  static Iterable<String> get knownTags => _byTag.keys;

  /// Call AFTER ObfuscationService.rebuild(), and again after any map change.
  static void initializeTags() {
    _byTag.clear();
    _rawHashByTextTag.clear();
    _slotByNormAndLen.clear();
    _allBuiltInSlotTags.clear();
    final textTags = <String>[];

    for (final comp in CompressionMethod.values) {
      for (final enc in EncryptionMethod.values) {
        for (final sign in SignMethod.values) {
          for (final obf in ObfuscationMethod.values) {
            if (!ObfuscationService.isAvailable(obf)) continue;
            final rawHash = tagHashFor(comp, enc, sign, obf);
            final driver = ObfuscationService.driverFor(obf);
            final tag = driver.encodeTagPrefix(rawHash);
            final methods = (
              compression: comp,
              encryption: enc,
              sign: sign,
              obfuscation: obf,
            );

            final clash = _byTag[tag];
            if (clash != null) {
              qryptLog(
                'TagManager: tag clash for "$tag": '
                '${clash.obfuscation.name} vs ${obf.name}; keeping first.',
              );
              continue;
            }
            _byTag[tag] = methods;

            if (driver is BinaryObfuscationDriver) {
              final norm = driver.codec.normalization;
              final key = driver.normalizedTagKey(rawHash);
              final tokens = key.split(' ');
              final entry = (
                rawTagHex: rawHash,
                displayTag: tag,
                normalizedTokens: tokens,
                payload: methods,
              );
              final byLen = _slotByNormAndLen.putIfAbsent(norm, () => {});
              final bucket = byLen.putIfAbsent(tokens.length, () => {});
              if (!bucket.containsKey(key)) {
                bucket[key] = entry;
                _allBuiltInSlotTags.add(entry);
              } else {
                qryptLog(
                  'TagManager: normalized slot tag clash for "$key": '
                  '${bucket[key]!.payload.obfuscation.name} vs ${obf.name}; '
                  'keeping first.',
                );
              }
            } else {
              _rawHashByTextTag[tag] = rawHash;
              textTags.add(tag);
            }
          }
        }
      }
    }

    textTags.sort((a, b) => b.length.compareTo(a.length));
    _longestFirst = textTags;

    if (kQryptDebugMode) {
      final conflicts = findPrefixConflicts();
      if (conflicts.isNotEmpty) {
        qryptLog('TagManager: ${conflicts.length} tag prefix conflicts');
      }
      qryptLog('Loaded ${_byTag.length} tag combinations');
    }
  }

  /// Kept for call-site compatibility.
  static void loadAllTags() => initializeTags();

  /// Pairs (shorter, longer) where one known tag is a proper prefix of
  /// another across text-vs-text, slot-vs-slot (normalized tokens), and
  /// cross text-vs-slot normalized token prefixes. Should be empty.
  static List<(String, String)> findPrefixConflicts() {
    final out = <(String, String)>[];
    final textTags = _longestFirst;

    // 1. Text vs text raw prefix conflicts.
    for (final a in textTags) {
      for (final b in textTags) {
        if (a.length < b.length && b.startsWith(a)) out.add((a, b));
      }
    }

    // 2. Slot vs slot normalized token-prefix conflicts (per normalization).
    for (final byLen in _slotByNormAndLen.values) {
      final lengths = byLen.keys.toList()..sort();
      for (var i = 0; i < lengths.length; i++) {
        final shorterBucket = byLen[lengths[i]]!;
        for (var j = i + 1; j < lengths.length; j++) {
          final longerBucket = byLen[lengths[j]]!;
          for (final s in shorterBucket.values) {
            for (final l in longerBucket.values) {
              if (_isTokenPrefix(s.normalizedTokens, l.normalizedTokens)) {
                out.add((s.displayTag, l.displayTag));
              }
            }
          }
        }
      }
    }

    // 3. Cross text vs slot normalized token-prefix conflicts.
    for (final normEntry in _slotByNormAndLen.entries) {
      final norm = normEntry.key;
      final slotEntries = [
        for (final bucket in normEntry.value.values) ...bucket.values,
      ];
      for (final textTag in textTags) {
        final textTokens = _tokenizeAll(norm, textTag);
        if (textTokens.isEmpty) continue;
        for (final slotEntry in slotEntries) {
          final sTok = slotEntry.normalizedTokens;
          if (sTok.length < textTokens.length &&
              _isTokenPrefix(sTok, textTokens)) {
            out.add((slotEntry.displayTag, textTag));
          } else if (textTokens.length < sTok.length &&
              _isTokenPrefix(textTokens, sTok)) {
            out.add((textTag, slotEntry.displayTag));
          } else if (sTok.length == textTokens.length &&
              _isTokenPrefix(sTok, textTokens)) {
            out.add((textTag, slotEntry.displayTag));
          } else if (slotEntry.displayTag.startsWith(textTag) &&
              slotEntry.displayTag.length > textTag.length) {
            out.add((textTag, slotEntry.displayTag));
          } else if (textTag.startsWith(slotEntry.displayTag) &&
              textTag.length > slotEntry.displayTag.length) {
            out.add((slotEntry.displayTag, textTag));
          }
        }
      }
    }

    return out;
  }

  /// True if [text] starts with a known **text** obfuscated tag (matches
  /// [matchedTag] strictly). For both text and slot tags, use
  /// [hasAnyKnownTagPrefix] or [matchBuiltInTag].
  static bool hasKnownTagPrefix(String text) => matchedTag(text) != null;

  /// True if [text] starts with any known built-in tag (text OR slot).
  static bool hasAnyKnownTagPrefix(String text) =>
      matchBuiltInTag(text) != null;

  /// Text-only prefix match, longest match first. Never returns slot tags so
  /// legacy callers doing `text.substring(tag.length)` cannot mis-slice.
  static String? matchedTag(String text) {
    for (final tag in _longestFirst) {
      if (text.startsWith(tag)) return tag;
    }
    return null;
  }

  /// Unified built-in matcher covering both text codecs and normalized
  /// positional slot codecs (longest token count first).
  static BuiltInTagMatchResult? matchBuiltInTag(String text) {
    final textTag = matchedTag(text);
    if (textTag != null) {
      return (
        rawTagHex: _rawHashByTextTag[textTag]!,
        displayTag: textTag,
        methods: _byTag[textTag]!,
        isSlot: false,
      );
    }

    final slotMatch = _matchInSlotBuckets(_slotByNormAndLen, text);
    if (slotMatch != null) {
      return (
        rawTagHex: slotMatch.rawTagHex,
        displayTag: slotMatch.displayTag,
        methods: slotMatch.payload,
        isSlot: true,
      );
    }
    return null;
  }

  /// O(1) for canonical tags (text or slot) in [knownTags]; falls back to
  /// text-only [matchedTag] and then [matchBuiltInTag].
  static TagMethods? getMethodsFromTag(String tag) {
    final exact = _byTag[tag];
    if (exact != null) return exact;
    final m = matchedTag(tag);
    if (m != null) return _byTag[m];
    return matchBuiltInTag(tag)?.methods;
  }

  // ---- Custom Profile Tag Index ----

  static final List<({String rawHash, CustomTagMethods methods})>
  _customRawHashes = _computeCustomRawHashes();

  static List<({String rawHash, CustomTagMethods methods})>
  _computeCustomRawHashes() {
    final list = <({String rawHash, CustomTagMethods methods})>[];
    for (final comp in CompressionMethod.values) {
      for (final enc in EncryptionMethod.values) {
        for (final sign in SignMethod.values) {
          final rawHash = tagHashFor(comp, enc, sign, ObfuscationMethod.custom);
          list.add((
            rawHash: rawHash,
            methods: (compression: comp, encryption: enc, sign: sign),
          ));
        }
      }
    }
    return List.unmodifiable(list);
  }

  /// Number of raw tag combinations for the custom method (105).
  static int get customCombinationsCount => _customRawHashes.length;

  static final Map<String, CustomTagMatch> _customByTag = {};
  static final Map<String, String> _rawHashByCustomTextTag = {};
  static List<String> _customLongestFirst = const []; // text-only

  static final Map<
    obfs.SlotNormalization,
    Map<int, Map<String, _SlotTagEntry<CustomTagMatch>>>
  >
  _customSlotByNormAndLen = {};
  static final List<_SlotTagEntry<CustomTagMatch>> _allCustomSlotTags = [];

  /// All canonical obfuscated custom tags currently recognised (text + slot).
  static Iterable<String> get knownCustomTags => _customByTag.keys;

  /// Compute the 105 obfuscated tags for a given custom v2 map.
  static Map<String, CustomTagMethods> computeCustomTagsForMap(
    Map<String, String> map,
  ) {
    final codec = ObfuscationService.buildV2Codec(map);
    final mapTags = <String, CustomTagMethods>{};
    for (final item in _customRawHashes) {
      final tag = codec.encode(item.rawHash);
      mapTags[tag] = item.methods;
    }
    return mapTags;
  }

  /// Checks whether [map] has any tag collision with built-in tags or other
  /// custom profiles. Returns collision reason or null if safe.
  static String? checkCustomMapCollisions(
    Map<String, String> map, {
    String? excludeProfileId,
  }) {
    final profile = CustomObfuscationProfile(name: 'check', map: map);
    return checkCustomProfileCollisions(
      profile,
      excludeProfileId: excludeProfileId,
    );
  }

  /// Checks whether [profile] (v2 map or supported slot seed) collides with
  /// built-in tags or other saved custom profiles — including bidirectional
  /// normalized token-prefix conflicts for slot profiles.
  ///
  /// Returns a human-readable collision reason or `null` if safe.
  static String? checkCustomProfileCollisions(
    CustomObfuscationProfile profile, {
    String? excludeProfileId,
  }) {
    if (!profile.isSupported) return null;

    if (profile.isV2Map) {
      final newTags = computeCustomTagsForMap(profile.map);
      for (final tag in newTags.keys) {
        if (_byTag.containsKey(tag)) {
          return 'Tag "$tag" collides with a built-in method tag';
        }
        for (final existing in _longestFirst) {
          if (tag.startsWith(existing) || existing.startsWith(tag)) {
            return 'Tag "$tag" conflicts with built-in text tag "$existing"';
          }
        }
      }
      for (final entry in _customByTag.entries) {
        final existingProfile = entry.value.profile;
        if (excludeProfileId != null &&
            existingProfile.id == excludeProfileId) {
          continue;
        }
        if (newTags.containsKey(entry.key)) {
          return 'Tag "${entry.key}" collides with custom profile '
              '"${existingProfile.name}"';
        }
      }
      for (final existing in _customLongestFirst) {
        final existingProfile = _customByTag[existing]!.profile;
        if (excludeProfileId != null &&
            existingProfile.id == excludeProfileId) {
          continue;
        }
        for (final tag in newTags.keys) {
          if (tag.startsWith(existing) || existing.startsWith(tag)) {
            return 'Tag "$tag" conflicts with custom profile '
                '"${existingProfile.name}"';
          }
        }
      }
      // Also check normalized token-prefix and raw prefix conflicts against
      // built-in and custom slot tags (mirroring the slot-seed branch below).
      for (final normEntry in _slotByNormAndLen.entries) {
        final norm = normEntry.key;
        final builtInSlots = [
          for (final bucket in normEntry.value.values) ...bucket.values,
        ];
        for (final tag in newTags.keys) {
          final textTokens = _tokenizeAll(norm, tag);
          for (final slot in builtInSlots) {
            if (slot.displayTag.startsWith(tag) ||
                tag.startsWith(slot.displayTag) ||
                (textTokens.isNotEmpty &&
                    _tokensConflict(textTokens, slot.normalizedTokens))) {
              return 'Tag "$tag" conflicts with built-in tag '
                  '"${slot.displayTag}"';
            }
          }
        }
      }
      for (final normEntry in _customSlotByNormAndLen.entries) {
        final norm = normEntry.key;
        final customSlots = [
          for (final bucket in normEntry.value.values) ...bucket.values,
        ];
        for (final tag in newTags.keys) {
          final textTokens = _tokenizeAll(norm, tag);
          for (final slot in customSlots) {
            final existingProfile = slot.payload.profile;
            if (excludeProfileId != null &&
                existingProfile.id == excludeProfileId) {
              continue;
            }
            if (slot.displayTag.startsWith(tag) ||
                tag.startsWith(slot.displayTag) ||
                (textTokens.isNotEmpty &&
                    _tokensConflict(textTokens, slot.normalizedTokens))) {
              return 'Tag "$tag" conflicts with custom profile '
                  '"${existingProfile.name}"';
            }
          }
        }
      }
      return null;
    }

    final driver =
        ObfuscationService.buildCustomDriver(profile)
            as BinaryObfuscationDriver;
    final norm = driver.codec.normalization;
    final candidateEntries = <({String displayTag, List<String> tokens})>[];
    for (final item in _customRawHashes) {
      final displayTag = driver.encodeTagPrefix(item.rawHash);
      final tokens = driver.normalizedTagKey(item.rawHash).split(' ');
      candidateEntries.add((displayTag: displayTag, tokens: tokens));
    }

    // 1. Compare against built-in slot tags (exact + bidirectional prefix).
    for (final builtIn in _allBuiltInSlotTags) {
      for (final cand in candidateEntries) {
        if (_tokensConflict(cand.tokens, builtIn.normalizedTokens)) {
          return 'Tag "${cand.displayTag}" conflicts with built-in tag '
              '"${builtIn.displayTag}"';
        }
      }
    }

    // 2. Compare against built-in text tags (exact + normalized token prefix).
    for (final textTag in _longestFirst) {
      final textTokens = _tokenizeAll(norm, textTag);
      for (final cand in candidateEntries) {
        if (textTag == cand.displayTag ||
            cand.displayTag.startsWith(textTag) ||
            textTag.startsWith(cand.displayTag) ||
            (textTokens.isNotEmpty &&
                _tokensConflict(cand.tokens, textTokens))) {
          return 'Tag "${cand.displayTag}" conflicts with built-in text tag '
              '"$textTag"';
        }
      }
    }

    // 3. Compare against other saved custom slot tags.
    for (final existing in _allCustomSlotTags) {
      final existingProfile = existing.payload.profile;
      if (excludeProfileId != null && existingProfile.id == excludeProfileId) {
        continue;
      }
      for (final cand in candidateEntries) {
        if (_tokensConflict(cand.tokens, existing.normalizedTokens)) {
          return 'Tag "${cand.displayTag}" conflicts with custom profile '
              '"${existingProfile.name}"';
        }
      }
    }

    // 4. Compare against other saved custom text tags.
    for (final textTag in _customLongestFirst) {
      final existingProfile = _customByTag[textTag]!.profile;
      if (excludeProfileId != null && existingProfile.id == excludeProfileId) {
        continue;
      }
      final textTokens = _tokenizeAll(norm, textTag);
      for (final cand in candidateEntries) {
        if (textTag == cand.displayTag ||
            cand.displayTag.startsWith(textTag) ||
            textTag.startsWith(cand.displayTag) ||
            (textTokens.isNotEmpty &&
                _tokensConflict(cand.tokens, textTokens))) {
          return 'Tag "${cand.displayTag}" conflicts with custom profile '
              '"${existingProfile.name}"';
        }
      }
    }

    return null;
  }

  /// Updates the in-memory custom tag index for all saved custom profiles.
  /// Skips [UnsupportedCustomPayload] profiles cleanly.
  static void updateCustomTags(List<CustomObfuscationProfile> profiles) {
    _customByTag.clear();
    _rawHashByCustomTextTag.clear();
    _customSlotByNormAndLen.clear();
    _allCustomSlotTags.clear();
    final textTags = <String>[];

    for (final profile in profiles) {
      if (!profile.isSupported) continue;

      if (profile.isV2Map) {
        try {
          final codec = ObfuscationService.buildV2Codec(profile.map);
          final stagedByTag = <String, CustomTagMatch>{};
          final stagedRawHashes = <String, String>{};
          String? clashingTag;
          for (final item in _customRawHashes) {
            final tag = codec.encode(item.rawHash);
            if (_customByTag.containsKey(tag) || stagedByTag.containsKey(tag)) {
              clashingTag = tag;
              break;
            }
            stagedByTag[tag] = (methods: item.methods, profile: profile);
            stagedRawHashes[tag] = item.rawHash;
          }
          if (clashingTag != null) {
            qryptLog(
              'TagManager: custom tag clash for "$clashingTag" in '
              '"${profile.name}"; skipping profile.',
            );
            continue;
          }
          _customByTag.addAll(stagedByTag);
          _rawHashByCustomTextTag.addAll(stagedRawHashes);
          textTags.addAll(stagedByTag.keys);
        } on Object catch (e) {
          qryptLog(
            'TagManager: skipped invalid custom v2 profile '
            '"${profile.name}": $e',
          );
        }
        continue;
      }

      try {
        final driver =
            ObfuscationService.buildCustomDriver(profile)
                as BinaryObfuscationDriver;
        final norm = driver.codec.normalization;
        final existingByLen = _customSlotByNormAndLen[norm];
        final stagedDisplayTags = <String, CustomTagMatch>{};
        final stagedSlotKeys = <String>{};
        final stagedSlotEntries =
            <({int len, String key, _SlotTagEntry<CustomTagMatch> entry})>[];
        String? clashingKey;
        for (final item in _customRawHashes) {
          final displayTag = driver.encodeTagPrefix(item.rawHash);
          final key = driver.normalizedTagKey(item.rawHash);
          final tokens = key.split(' ');
          final stagedKey = '${tokens.length}:$key';
          if (_customByTag.containsKey(displayTag) ||
              stagedDisplayTags.containsKey(displayTag) ||
              (existingByLen?[tokens.length]?.containsKey(key) ?? false) ||
              stagedSlotKeys.contains(stagedKey)) {
            clashingKey = key;
            break;
          }
          final match = (methods: item.methods, profile: profile);
          stagedDisplayTags[displayTag] = match;
          stagedSlotKeys.add(stagedKey);
          stagedSlotEntries.add((
            len: tokens.length,
            key: key,
            entry: (
              rawTagHex: item.rawHash,
              displayTag: displayTag,
              normalizedTokens: tokens,
              payload: match,
            ),
          ));
        }
        if (clashingKey != null) {
          qryptLog(
            'TagManager: custom slot tag clash for "$clashingKey" in '
            '"${profile.name}"; skipping profile.',
          );
          continue;
        }
        _customByTag.addAll(stagedDisplayTags);
        final byLen = _customSlotByNormAndLen.putIfAbsent(norm, () => {});
        for (final staged in stagedSlotEntries) {
          final bucket = byLen.putIfAbsent(staged.len, () => {});
          bucket[staged.key] = staged.entry;
          _allCustomSlotTags.add(staged.entry);
        }
      } on Object catch (e) {
        qryptLog(
          'TagManager: skipped invalid custom slot profile "${profile.name}": $e',
        );
      }
    }

    textTags.sort((a, b) => b.length.compareTo(a.length));
    _customLongestFirst = textTags;
  }

  /// True if [text] starts with a recognised **text** custom tag (matches
  /// [matchedCustomTag] strictly). For both text and slot custom tags, use
  /// [hasAnyKnownCustomTagPrefix] or [matchCustomTag].
  static bool hasKnownCustomTagPrefix(String text) =>
      matchedCustomTag(text) != null;

  /// True if [text] starts with any recognised custom tag (text OR slot).
  static bool hasAnyKnownCustomTagPrefix(String text) =>
      matchCustomTag(text) != null;

  /// Text-only custom tag prefix match. Never returns slot tags.
  static ({String tag, CustomTagMatch match})? matchedCustomTag(String text) {
    for (final tag in _customLongestFirst) {
      if (text.startsWith(tag)) {
        return (tag: tag, match: _customByTag[tag]!);
      }
    }
    return null;
  }

  /// Unified custom tag matcher covering both text v2 maps and positional slot
  /// seed profiles.
  static CustomTagMatchResult? matchCustomTag(String text) {
    final textMatch = matchedCustomTag(text);
    if (textMatch != null) {
      return (
        rawTagHex: _rawHashByCustomTextTag[textMatch.tag]!,
        displayTag: textMatch.tag,
        match: textMatch.match,
        isSlot: false,
      );
    }

    final slotMatch = _matchInSlotBuckets(_customSlotByNormAndLen, text);
    if (slotMatch != null) {
      return (
        rawTagHex: slotMatch.rawTagHex,
        displayTag: slotMatch.displayTag,
        match: slotMatch.payload,
        isSlot: true,
      );
    }
    return null;
  }

  /// Matches [text] against a single caller-selected custom [profile] (either
  /// v2 map or positional slot seed). Throws [UnsupportedError] if [profile]
  /// is unsupported.
  static CustomProfileTagMatchResult? matchCustomProfile(
    CustomObfuscationProfile profile,
    String text,
  ) {
    if (!profile.isSupported) {
      final p = profile.payload as UnsupportedCustomPayload;
      throw UnsupportedError(
        'Custom profile "${profile.name}" (${p.kind}) is unsupported: '
        '${p.reason}',
      );
    }

    if (profile.isV2Map) {
      final codec = ObfuscationService.buildV2Codec(profile.map);
      final candidates = [
        for (final item in _customRawHashes)
          (
            rawHash: item.rawHash,
            tag: codec.encode(item.rawHash),
            methods: item.methods,
          ),
      ]..sort((a, b) => b.tag.length.compareTo(a.tag.length));
      for (final candidate in candidates) {
        if (text.startsWith(candidate.tag)) {
          return (
            rawTagHex: candidate.rawHash,
            displayTag: candidate.tag,
            methods: candidate.methods,
            isSlot: false,
          );
        }
      }
      return null;
    }

    final driver =
        ObfuscationService.buildCustomDriver(profile)
            as BinaryObfuscationDriver;
    final norm = driver.codec.normalization;
    final count = driver.tagTokenCount;
    final leading = _leadingNormalizedTokens(norm, text, count);
    if (leading.length < count) return null;
    final candidateKey = leading.join(' ');

    for (final item in _customRawHashes) {
      if (driver.normalizedTagKey(item.rawHash) == candidateKey) {
        return (
          rawTagHex: item.rawHash,
          displayTag: driver.encodeTagPrefix(item.rawHash),
          methods: item.methods,
          isSlot: true,
        );
      }
    }
    return null;
  }

  static _SlotTagEntry<T>? _matchInSlotBuckets<T>(
    Map<obfs.SlotNormalization, Map<int, Map<String, _SlotTagEntry<T>>>>
    buckets,
    String text,
  ) {
    _SlotTagEntry<T>? bestHit;
    var bestLen = -1;
    for (final normEntry in buckets.entries) {
      final norm = normEntry.key;
      final byLen = normEntry.value;
      if (byLen.isEmpty) continue;

      final descLengths = byLen.keys.toList()..sort((a, b) => b.compareTo(a));
      final maxTokens = descLengths.first;
      final tokens = _leadingNormalizedTokens(norm, text, maxTokens);
      if (tokens.isEmpty) continue;

      for (final len in descLengths) {
        if (len <= bestLen || tokens.length < len) continue;
        final key = tokens.sublist(0, len).join(' ');
        final hit = byLen[len]![key];
        if (hit != null) {
          bestHit = hit;
          bestLen = len;
          break;
        }
      }
    }
    return bestHit;
  }

  static bool _isTagWhitespaceCodeUnit(int codeUnit) {
    if (codeUnit == 0x20 ||
        codeUnit == 0x09 ||
        codeUnit == 0x0A ||
        codeUnit == 0x0D ||
        codeUnit == 0x0B ||
        codeUnit == 0x0C) {
      return true;
    }
    if (codeUnit < 0x80 || (codeUnit >= 0xD800 && codeUnit <= 0xDFFF)) {
      return false;
    }
    return _tagWhitespace.hasMatch(String.fromCharCode(codeUnit));
  }

  /// Scans at most the first [maxTokens] whitespace-separated tokens from
  /// [text] without stripping/splitting the entire string (equivalent to
  /// `norm.stripInvisible(text).trim().split(_tagWhitespace).take(maxTokens)`).
  static List<String> _leadingNormalizedTokens(
    obfs.SlotNormalization norm,
    String text,
    int maxTokens,
  ) {
    if (text.isEmpty || maxTokens <= 0) return const [];
    final stripInv = norm.stripInvisibleFormatting;
    final tokens = <String>[];
    final current = StringBuffer();
    var hasTokenChars = false;

    for (var i = 0; i < text.length; i++) {
      final cu = text.codeUnitAt(i);
      if (stripInv &&
          obfs.SlotNormalization.invisibleFormattingRunes.contains(cu)) {
        continue;
      }
      if (_isTagWhitespaceCodeUnit(cu)) {
        if (hasTokenChars) {
          tokens.add(norm.normalizeToken(current.toString()));
          if (tokens.length == maxTokens) return tokens;
          current.clear();
          hasTokenChars = false;
        }
        continue;
      }
      hasTokenChars = true;
      current.writeCharCode(cu);
    }

    if (hasTokenChars) {
      tokens.add(norm.normalizeToken(current.toString()));
    }
    return tokens;
  }

  static List<String> _tokenizeAll(obfs.SlotNormalization norm, String text) {
    final cleaned = norm.stripInvisible(text).trim();
    if (cleaned.isEmpty) return const [];
    return cleaned.split(_tagWhitespace).map(norm.normalizeToken).toList();
  }

  static bool _isTokenPrefix(List<String> shorter, List<String> longer) {
    if (shorter.length > longer.length) return false;
    for (var i = 0; i < shorter.length; i++) {
      if (shorter[i] != longer[i]) return false;
    }
    return true;
  }

  static bool _tokensConflict(List<String> a, List<String> b) =>
      a.length <= b.length ? _isTokenPrefix(a, b) : _isTokenPrefix(b, a);
}
