// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'package:obfuscate/obfuscate.dart' as obfs;

import '../../models/custom_obfuscation_profile.dart';
import '../../models/obfuscation_method.dart';
import '../../resources/obfuscation/built_in_obfuscation_maps.dart';
import '../../resources/obfuscation/built_in_slot_seeds.dart';
import '../../resources/obfuscation/built_in_v2_maps.dart';
import '../../resources/obfuscation/slot_pools.dart';
import '../../resources/obfuscation/v2_map_pools.dart';
import '../core_logger.dart';
import 'obfuscation_driver.dart';

/// Helpers over Qrypt's [ObfuscationMethod] enum.
///
/// Never rename existing values: `.name` feeds the tag HMAC.
extension ObfuscationMethodX on ObfuscationMethod {
  /// Old per-character, space-delimited, case-insensitive map formats.
  /// Kept ONLY so old messages still decode.
  bool get isLegacyMapped => switch (this) {
    ObfuscationMethod.en1 ||
    ObfuscationMethod.en2 ||
    ObfuscationMethod.fa1 ||
    ObfuscationMethod.fa2 => true,
    _ => false,
  };

  /// Strict v2 formats: the payload alphabet is the 16 hex digits plus the
  /// ':' separator (AES layout `ciphertext:iv` is unchanged), mapped through a
  /// validated 17-entry map. Anything else is rejected on decode.
  bool get isV2Mapped => switch (this) {
    ObfuscationMethod.en1v2 ||
    ObfuscationMethod.en2v2 ||
    ObfuscationMethod.fa1v2 ||
    ObfuscationMethod.fa2v2 => true,
    _ => false,
  };

  /// Binary-native positional slot formats (1 byte -> 1 word per 256-word slot).
  bool get isSlotMapped => switch (this) {
    ObfuscationMethod.en2v3 ||
    ObfuscationMethod.fa2v3 ||
    ObfuscationMethod.en3 ||
    ObfuscationMethod.fa3 => true,
    _ => false,
  };

  /// Upstream payload representation handed to obfuscation is hex (plus ':' for
  /// AES). Includes slot-mapped methods (packed via `BinaryPayloadEnvelope`).
  bool get isHexMapped =>
      isLegacyMapped ||
      isV2Mapped ||
      isSlotMapped ||
      this == ObfuscationMethod.custom;

  /// Returns the modern v2 equivalent for legacy mapped methods (en1->en1v2,
  /// en2->en2v2, fa1->fa1v2, fa2->fa2v2). Non-legacy methods are returned
  /// unchanged.
  ObfuscationMethod get v2Equivalent => switch (this) {
    ObfuscationMethod.en1 => ObfuscationMethod.en1v2,
    ObfuscationMethod.en2 => ObfuscationMethod.en2v2,
    ObfuscationMethod.fa1 => ObfuscationMethod.fa1v2,
    ObfuscationMethod.fa2 => ObfuscationMethod.fa2v2,
    _ => this,
  };
}

typedef _Fn = String Function(String);
typedef _Codec = ({_Fn encode, _Fn decode});

/// Single entry point for every obfuscation operation in Qrypt.
///
/// Call [rebuild] (or [initialize]) after the map repository loads and after
/// any custom-map change, THEN `TagManager.initializeTags()`: tags are
/// themselves obfuscated, so they depend on the maps and slot pools.
class ObfuscationService {
  ObfuscationService._();

  static Map<ObfuscationMethod, Map<String, String>> _legacyMapOverrides =
      const {};

  static final Map<ObfuscationMethod, ObfuscationDriver> _drivers = {};
  static final Map<ObfuscationMethod, String> _unavailable = {};
  static bool _ready = false;

  /// Single-byte XOR key (unchanged from before).
  static const int xorKey = 42;

  static final RegExp _ws = RegExp(r'\s+');

  /// The separator character every v2 payload may contain (AES `ct:iv`).
  static const String separatorKey = ':';

  /// Default for the "Default Preset". Falls back to legacy EN2 if the v2 map
  /// is invalid, so the preset never becomes unusable.
  static ObfuscationMethod get defaultMethod =>
      isAvailable(ObfuscationMethod.en2v2)
      ? ObfuscationMethod.en2v2
      : ObfuscationMethod.en2;

  /// Initializes all built-in obfuscation codecs with optional legacy v1 map
  /// overrides (used to decode older messages encoded with user-customized
  /// legacy maps). Built-in v2 maps and slot seeds are locked and cannot be
  /// overridden.
  static void initialize({
    Map<ObfuscationMethod, Map<String, String>> legacyMapOverrides = const {},
  }) {
    rebuild(legacyMapOverrides: legacyMapOverrides);
  }

  static void rebuild({
    Map<ObfuscationMethod, Map<String, String>>? legacyMapOverrides,
  }) {
    if (legacyMapOverrides != null) {
      _legacyMapOverrides = Map<ObfuscationMethod, Map<String, String>>.from(
        legacyMapOverrides,
      );
    }
    rebuildWith({
      for (final m in ObfuscationMethod.values)
        if (m.isLegacyMapped || m.isV2Mapped) m: _mapFor(m),
    });
  }

  /// Built-in v2 maps are locked and cannot be overridden. Legacy maps accept
  /// optional caller-supplied overrides for decoding older messages.
  static Map<String, String> _mapFor(ObfuscationMethod m) {
    if (m.isV2Mapped) return builtInV2MapForMethod(m);
    if (m.isLegacyMapped) {
      final override = _legacyMapOverrides[m];
      if (override != null && override.isNotEmpty) return override;
      return builtInMapForMethod(m);
    }
    return const {};
  }

  /// Test hook: build from explicit maps (legacy and v2) plus frozen built-in
  /// slot presets, no repository.
  static void rebuildWith(Map<ObfuscationMethod, Map<String, String>> maps) {
    _drivers.clear();
    _unavailable.clear();

    _drivers[ObfuscationMethod.none] = TextObfuscationDriver(
      encode: (s) => s,
      decode: (s) => s,
    );

    const rot13 = obfs.Rot13Codec();
    const b64 = obfs.Base64ObfuscationCodec();
    _drivers[ObfuscationMethod.rot13] = TextObfuscationDriver(
      encode: rot13.obfuscate,
      decode: rot13.deobfuscate,
    );
    _drivers[ObfuscationMethod.b64] = TextObfuscationDriver(
      encode: b64.obfuscate,
      decode: b64.deobfuscate,
    );

    final xor = obfs.XorCodec(xorKey);
    _drivers[ObfuscationMethod.xor] = TextObfuscationDriver(
      encode: xor.obfuscate,
      decode: xor.deobfuscate,
    );

    // Legacy maps: the frozen codec, so old messages decode byte-for-byte.
    for (final m in ObfuscationMethod.values.where((m) => m.isLegacyMapped)) {
      final map = Map<String, String>.unmodifiable(maps[m] ?? const {});
      _drivers[m] = TextObfuscationDriver(
        encode: (s) => obfs.LegacyMapCodec.obfuscate(s, map),
        decode: (s) => obfs.LegacyMapCodec.deobfuscate(s, map),
      );
    }

    // v2: strict, validated. A bad map disables that method (with a reason)
    // instead of crashing the app or producing undecodable messages.
    for (final m in ObfuscationMethod.values.where((m) => m.isV2Mapped)) {
      try {
        final built = _buildV2(maps[m] ?? const {});
        _drivers[m] = TextObfuscationDriver(
          encode: built.encode,
          decode: built.decode,
        );
      } on obfs.ObfuscationException catch (e) {
        _unavailable[m] = e.message;
        qryptLog('Obfuscation method ${m.name} unavailable:\n${e.message}');
      }
    }

    // Positional slot codecs (v3 compact words & rotating sentences).
    for (final m in ObfuscationMethod.values.where((m) => m.isSlotMapped)) {
      try {
        final seed = builtInSlotSeedForMethod(m);
        if (seed == null) {
          throw obfs.ObfuscationException(
            'No built-in SlotSeed configured for "${m.name}".',
          );
        }
        _drivers[m] = BinaryObfuscationDriver(buildSlotCodec(seed));
      } on Object catch (e) {
        _unavailable[m] = e.toString();
        qryptLog('Obfuscation method ${m.name} unavailable:\n$e');
      }
    }

    _ready = true;
  }

  static const List<String> _v2Domain = [
    ...obfs.NibbleCodec.hexAlphabet,
    separatorKey,
  ];

  /// Runes of every vetted letter. Dart has no Unicode normalisation, so a v2
  /// map may only use characters the generator tool already proved safe.
  static final Set<int> _safeRunes = {
    for (final pool in kV2CharPools.values)
      for (final c in pool) c.runes.first,
  };

  static bool _isSingleChar(Map<String, String> map) {
    final hexValues = [
      for (final d in obfs.NibbleCodec.hexAlphabet)
        if (map[d] != null) map[d]!,
    ];
    return hexValues.isNotEmpty && hexValues.every((v) => v.runes.length == 1);
  }

  /// Every rule a v2 map must satisfy; empty list = valid. Used for built-in,
  /// custom and randomly generated maps alike (never save a map that fails).
  static List<String> validateV2Map(Map<String, String> map) {
    final singleChar = _isSingleChar(map);
    final result = obfs.validateMap(
      map,
      kind: singleChar ? obfs.MapKind.substitution : obfs.MapKind.token,
      requiredDomain: _v2Domain,
    );
    final problems = <String>[
      ...result.errors,
      ...result.warnings.map((w) => '(fatal for v2) $w'),
      for (final k in map.keys)
        if (!_v2Domain.contains(k))
          'Unexpected key "$k" (v2 maps have exactly the 16 hex digits and ":").',
    ];
    for (final e in map.entries) {
      final v = e.value;
      if (_ws.hasMatch(v)) {
        problems.add('Value for "${e.key}" contains whitespace.');
      }
      if (v != v.toLowerCase()) {
        problems.add('Value for "${e.key}" must already be lowercase.');
      }
      if (singleChar && v.runes.length != 1) {
        problems.add('Value for "${e.key}" must be a single character.');
      }
      for (final r in v.runes) {
        if (!_safeRunes.contains(r)) {
          problems.add(
            'Value for "${e.key}" contains U+${r.toRadixString(16).toUpperCase().padLeft(4, '0')}, '
            'which is not in the vetted letter pools (it could be altered by '
            'Unicode normalisation or app text handling).',
          );
        }
      }
    }
    if (!singleChar) {
      for (final a in map.entries) {
        for (final b in map.entries) {
          if (a.key != b.key && b.value.startsWith(a.value)) {
            problems.add(
              'Not prefix-free: "${a.value}" (${a.key}) is a prefix of '
              '"${b.value}" (${b.key}).',
            );
          }
        }
      }
    }
    return problems;
  }

  static _Codec _buildV2(Map<String, String> map) {
    final problems = validateV2Map(map);
    if (problems.isNotEmpty) {
      throw obfs.InvalidMapException(problems.join('\n'));
    }
    final singleChar = _isSingleChar(map);

    final obfs.ObfuscationMethod codec = singleChar
        ? obfs.SubstitutionCodec(map, strict: true)
        : obfs.TokenSubstitutionCodec(map);

    final _Fn prep = singleChar
        ? (s) => s.replaceAll(_ws, '').toLowerCase()
        : (s) => s.trim().replaceAll(_ws, ' ').toLowerCase();

    return (encode: codec.obfuscate, decode: (s) => codec.deobfuscate(prep(s)));
  }

  // ---- public API ----

  /// Public builder for custom v2 codecs.
  static ({String Function(String) encode, String Function(String) decode})
  buildV2Codec(Map<String, String> map) => _buildV2(map);

  /// Builds a validated [obfs.PositionalSlotCodec] from [seed] and optional
  /// user-defined [customTemplates].
  static obfs.PositionalSlotCodec buildSlotCodec(
    obfs.SlotSeed seed, {
    List<String>? customTemplates,
  }) {
    final basePool = SlotPoolRegistry.byId(seed.poolId);
    if (basePool == null) {
      throw obfs.ObfuscationException('Unknown slot pool "${seed.poolId}".');
    }
    final pool = customTemplates == null
        ? basePool
        : SlotPoolRegistry.derivePoolWithCustomTemplates(
            basePool,
            customTemplates,
          );
    return obfs.PositionalSlotCodec.fromSeed(seed: seed, pool: pool);
  }

  /// Builds the appropriate [ObfuscationDriver] for a custom [profile].
  ///
  /// Throws [UnsupportedError] for [UnsupportedCustomPayload].
  static ObfuscationDriver buildCustomDriver(CustomObfuscationProfile profile) {
    return switch (profile.payload) {
      final V2MapPayload p => () {
        final built = _buildV2(p.map);
        return TextObfuscationDriver(
          encode: built.encode,
          decode: built.decode,
        );
      }(),
      final SlotSeedPayload p => BinaryObfuscationDriver(
        buildSlotCodec(p.seed, customTemplates: p.customTemplates),
      ),
      final UnsupportedCustomPayload p => throw UnsupportedError(
        'Custom profile "${profile.name}" (${p.kind}) is unsupported: '
        '${p.reason}',
      ),
    };
  }

  /// Returns the registered [ObfuscationDriver] for a built-in [method].
  static ObfuscationDriver driverFor(ObfuscationMethod method) {
    if (method == ObfuscationMethod.custom) {
      throw ArgumentError(
        'ObfuscationMethod.custom requires passing an explicit profile or map; '
        'use buildCustomDriver or buildV2Codec instead.',
      );
    }
    if (!_ready) {
      throw StateError(
        'ObfuscationService not initialised: call initialize()/rebuild() '
        'before obfuscating.',
      );
    }
    final d = _drivers[method];
    if (d == null) {
      throw obfs.InvalidMapException(
        'Obfuscation method "${method.name}" is unavailable: '
        '${_unavailable[method] ?? 'no codec registered'}',
      );
    }
    return d;
  }

  static String obfuscate(ObfuscationMethod method, String text) =>
      driverFor(method).encodeUntagged(text);

  static String deobfuscate(ObfuscationMethod method, String text) =>
      driverFor(method).decodeUntagged(text);

  static String encodeTagPrefix(ObfuscationMethod method, String rawTagHex) =>
      driverFor(method).encodeTagPrefix(rawTagHex);

  static String obfuscateTagged(
    ObfuscationMethod method,
    String rawTagHex,
    String text,
  ) => driverFor(method).encodeTagged(rawTagHex, text);

  static String deobfuscateTagged(
    ObfuscationMethod method,
    String fullText, {
    required String expectedTagHex,
  }) =>
      driverFor(method).decodeTagged(fullText, expectedTagHex: expectedTagHex);

  static String obfuscateCustomUntagged(
    CustomObfuscationProfile profile,
    String text,
  ) => buildCustomDriver(profile).encodeUntagged(text);

  static String deobfuscateCustomUntagged(
    CustomObfuscationProfile profile,
    String text,
  ) => buildCustomDriver(profile).decodeUntagged(text);

  static String obfuscateCustomTagged(
    CustomObfuscationProfile profile,
    String rawTagHex,
    String text,
  ) => buildCustomDriver(profile).encodeTagged(rawTagHex, text);

  static String deobfuscateCustomTagged(
    CustomObfuscationProfile profile,
    String fullText, {
    required String expectedTagHex,
  }) => buildCustomDriver(
    profile,
  ).decodeTagged(fullText, expectedTagHex: expectedTagHex);

  static bool isAvailable(ObfuscationMethod method) =>
      _drivers.containsKey(method);

  static String? unavailableReason(ObfuscationMethod method) =>
      _unavailable[method];

  /// For the ENCRYPT dropdown: never offer legacy formats for new messages; include custom.
  static List<ObfuscationMethod> get selectableForEncrypt => [
    for (final m in ObfuscationMethod.values)
      if (!m.isLegacyMapped &&
          (m == ObfuscationMethod.custom || isAvailable(m)))
        m,
  ];

  /// For the DECRYPT dropdown (manual mode): everything that can decode; include custom.
  static List<ObfuscationMethod> get selectableForDecrypt => [
    for (final m in ObfuscationMethod.values)
      if (m == ObfuscationMethod.custom || isAvailable(m)) m,
  ];
}
