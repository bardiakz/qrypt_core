// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';

import 'package:obfuscate/obfuscate.dart' as obfs;
import 'package:uuid/uuid.dart';

import '../resources/obfuscation/slot_pools.dart';
import '../resources/obfuscation/v2_map_pools.dart';
import '../services/obfuscation/obfuscation_service.dart';
import '../services/obfuscation/v2_map_generator.dart';

/// Discriminated payload union stored inside a [CustomObfuscationProfile].
sealed class CustomObfuscationPayload {
  const CustomObfuscationPayload();
}

/// Legacy/current 17-entry hex+colon v2 custom substitution map payload.
final class V2MapPayload extends CustomObfuscationPayload {
  V2MapPayload({
    required Map<String, String> map,
    this.poolsVersion = kV2PoolsVersion,
  }) : map = Map<String, String>.unmodifiable(map);

  final Map<String, String> map;
  final int poolsVersion;
}

/// Binary positional slot seed payload with optional user-defined rotating
/// sentence templates.
final class SlotSeedPayload extends CustomObfuscationPayload {
  SlotSeedPayload({required this.seed, List<String>? customTemplates})
    : customTemplates = customTemplates == null
          ? null
          : List<String>.unmodifiable(customTemplates);

  final obfs.SlotSeed seed;
  final List<String>? customTemplates;
}

/// Preserved storage placeholder for future/unsupported profile kinds, seeds,
/// or corrupt template payloads so loading never crashes or loses user data.
final class UnsupportedCustomPayload extends CustomObfuscationPayload {
  UnsupportedCustomPayload({
    required this.kind,
    required Map<String, dynamic> rawJson,
    required this.reason,
  }) : rawJson = _deepFreezeMap(rawJson);

  final String kind;
  final Map<String, dynamic> rawJson;
  final String reason;
}

Map<String, dynamic> _deepFreezeMap(Map<String, dynamic> input) {
  final out = <String, dynamic>{};
  input.forEach((key, value) {
    out[key] = _deepFreezeValue(value);
  });
  return Map<String, dynamic>.unmodifiable(out);
}

dynamic _deepFreezeValue(dynamic value) {
  if (value is Map) {
    final out = <String, dynamic>{};
    value.forEach((k, v) {
      out[k.toString()] = _deepFreezeValue(v);
    });
    return Map<String, dynamic>.unmodifiable(out);
  }
  if (value is List) {
    return List<dynamic>.unmodifiable(value.map(_deepFreezeValue));
  }
  return value;
}

class CustomObfuscationProfile {
  /// Source-compatible default constructor creating a [V2MapPayload] profile.
  CustomObfuscationProfile({
    String? id,
    required this.name,
    required Map<String, String> map,
    int poolsVersion = kV2PoolsVersion,
    DateTime? createdAt,
  }) : id = id ?? const Uuid().v4(),
       payload = V2MapPayload(map: map, poolsVersion: poolsVersion),
       createdAt = createdAt ?? DateTime.now();

  /// Creates a [SlotSeedPayload] custom profile.
  CustomObfuscationProfile.slotSeed({
    String? id,
    required this.name,
    required obfs.SlotSeed seed,
    List<String>? customTemplates,
    DateTime? createdAt,
  }) : id = id ?? const Uuid().v4(),
       payload = SlotSeedPayload(seed: seed, customTemplates: customTemplates),
       createdAt = createdAt ?? DateTime.now();

  /// Creates a profile wrapping any [CustomObfuscationPayload] variant.
  CustomObfuscationProfile.fromPayload({
    String? id,
    required this.name,
    required this.payload,
    DateTime? createdAt,
  }) : id = id ?? const Uuid().v4(),
       createdAt = createdAt ?? DateTime.now();

  final String id;
  final String name;
  final CustomObfuscationPayload payload;
  final DateTime createdAt;

  bool get isV2Map => payload is V2MapPayload;
  bool get isSlotSeed => payload is SlotSeedPayload;
  bool get isSupported => payload is! UnsupportedCustomPayload;

  /// Backward-compatible v2 map getter (empty map for non-v2 profiles).
  Map<String, String> get map => switch (payload) {
    final V2MapPayload p => p.map,
    _ => const <String, String>{},
  };

  /// Backward-compatible v2 pools version getter.
  int get poolsVersion => switch (payload) {
    final V2MapPayload p => p.poolsVersion,
    _ => kV2PoolsVersion,
  };

  /// Canonical signature of the v2 map content used by legacy callers.
  String get mapSignature =>
      V2MapGenerator.symbols.map((s) => map[s] ?? '').join('|');

  /// Collision-free content signature across all payload variants for
  /// deduplication.
  String get contentSignature => switch (payload) {
    final V2MapPayload p =>
      'v2_map:${V2MapGenerator.symbols.map((s) => p.map[s] ?? '').join('|')}',
    final SlotSeedPayload p =>
      p.customTemplates == null
          ? 'slot_seed:${p.seed.encode()}'
          : 'slot_seed:${p.seed.encode()}:${jsonEncode(p.customTemplates)}',
    final UnsupportedCustomPayload p => 'unsupported:${jsonEncode(p.rawJson)}',
  };

  /// Sanitize profile name: trim, remove control & BiDi override/isolate
  /// characters (preserving Persian ZWNJ U+200C), clamp to 50 chars.
  static String sanitizeName(String? raw) {
    if (raw == null) return 'Custom Map';
    final cleaned = raw
        .replaceAll(RegExp(r'[\u200B\u202A-\u202E\u2066-\u2069\uFEFF]'), '')
        .replaceAll(RegExp(r'[\x00-\x1F\x7F]'), ' ')
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();
    if (cleaned.isEmpty) return 'Custom Map';
    if (cleaned.length > 50) return cleaned.substring(0, 50).trim();
    return cleaned;
  }

  /// Compact share format:
  /// - v2 map: `{"v": 1, "n": name, "m": [17 values]}`
  /// - slot seed: `{"v": 2, "k": "slot_seed", "n": name, "s": seed, "t"?: [...]}`
  /// - unsupported: throws [UnsupportedError].
  Map<String, dynamic> toShareJson() => switch (payload) {
    final V2MapPayload p => {
      'v': 1,
      'n': sanitizeName(name),
      'm': [for (final s in V2MapGenerator.symbols) p.map[s] ?? ''],
    },
    final SlotSeedPayload p => {
      'v': 2,
      'k': 'slot_seed',
      'n': sanitizeName(name),
      's': p.seed.encode(),
      if (p.customTemplates != null) 't': List<String>.from(p.customTemplates!),
    },
    final UnsupportedCustomPayload p => throw UnsupportedError(
      'Cannot export unsupported custom profile "${p.kind}": ${p.reason}',
    ),
  };

  /// Parses from compact share JSON (`v: 1` v2 map or `v: 2` `slot_seed`).
  ///
  /// Throws [FormatException] on invalid schema, unsupported version/pool/
  /// revision, or invalid custom templates.
  factory CustomObfuscationProfile.fromShareJson(
    Map<String, dynamic> json, {
    String? id,
    int? poolsVersion,
  }) {
    final version = json['v'];
    if (version == 1) {
      final rawName = json['n'];
      final name = sanitizeName(rawName is String ? rawName : null);

      final rawList = json['m'];
      if (rawList is! List || rawList.length != V2MapGenerator.symbols.length) {
        throw FormatException(
          'Invalid map entries: expected ${V2MapGenerator.symbols.length} values',
        );
      }

      final map = <String, String>{};
      for (var i = 0; i < V2MapGenerator.symbols.length; i++) {
        final val = rawList[i];
        if (val is! String || val.isEmpty) {
          throw FormatException(
            'Invalid entry for "${V2MapGenerator.symbols[i]}"',
          );
        }
        map[V2MapGenerator.symbols[i]] = val;
      }

      final problems = ObfuscationService.validateV2Map(map);
      if (problems.isNotEmpty) {
        throw FormatException(
          'Invalid v2 obfuscation map: ${problems.join('; ')}',
        );
      }

      return CustomObfuscationProfile(
        id: id,
        name: name,
        map: Map.unmodifiable(map),
        poolsVersion: poolsVersion ?? kV2PoolsVersion,
      );
    }

    if (version == 2) {
      final kind = json['k'];
      if (kind != 'slot_seed') {
        throw FormatException('Unsupported v2 share payload kind: $kind');
      }
      final rawSeed = json['s'];
      if (rawSeed is! String) {
        throw const FormatException('Missing or invalid slot seed field "s".');
      }

      final seed = _parseAndValidateSeed(rawSeed);
      List<String>? customTemplates;
      if (json.containsKey('t') && json['t'] != null) {
        customTemplates = _parseAndValidateCustomTemplates(
          json['t'],
          seed.poolId,
        );
      }

      final meta = SlotPoolRegistry.metadataFor(seed.poolId)!;
      final rawName = json['n'];
      final name = rawName is String
          ? sanitizeName(rawName)
          : 'Custom ${meta.displayName}';

      return CustomObfuscationProfile.slotSeed(
        id: id,
        name: name,
        seed: seed,
        customTemplates: customTemplates,
      );
    }

    throw FormatException('Unsupported share format version: $version');
  }

  /// Parses either a bare `obfslot:...` seed string or a JSON share payload
  /// (`v: 1` or `v: 2`). Throws [FormatException] on any invalid or unsupported
  /// input.
  factory CustomObfuscationProfile.parseShareInput(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      throw const FormatException('Share input is empty.');
    }
    if (trimmed.startsWith('${obfs.SlotSeed.wirePrefix}:')) {
      final seed = _parseAndValidateSeed(trimmed);
      final meta = SlotPoolRegistry.metadataFor(seed.poolId)!;
      return CustomObfuscationProfile.slotSeed(
        name: 'Custom ${meta.displayName}',
        seed: seed,
      );
    }
    final decoded = jsonDecode(trimmed);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Expected a JSON object or obfslot: seed.');
    }
    return CustomObfuscationProfile.fromShareJson(decoded);
  }

  /// Full persistence format for secure storage.
  Map<String, dynamic> toStorageJson() => switch (payload) {
    final V2MapPayload p => {
      'id': id,
      'kind': 'v2_map',
      'name': sanitizeName(name),
      'map': p.map,
      'poolsVersion': p.poolsVersion,
      'createdAt': createdAt.toIso8601String(),
    },
    final SlotSeedPayload p => {
      'id': id,
      'kind': 'slot_seed',
      'name': sanitizeName(name),
      'seed': p.seed.encode(),
      if (p.customTemplates != null)
        'templates': List<String>.from(p.customTemplates!),
      'createdAt': createdAt.toIso8601String(),
    },
    final UnsupportedCustomPayload p => Map<String, dynamic>.from(p.rawJson),
  };

  /// Deserializes from storage, automatically migrating legacy v2 maps without
  /// `'kind'` and preserving unknown/future/corrupt `slot_seed` or unknown
  /// `'kind'` records as [UnsupportedCustomPayload].
  static CustomObfuscationProfile? fromStorageJson(Map<String, dynamic> json) {
    final id = json['id'] is String ? json['id'] as String : const Uuid().v4();
    final rawName = json['name'];
    final name = sanitizeName(rawName is String ? rawName : null);
    final createdAt = json['createdAt'] is String
        ? DateTime.tryParse(json['createdAt'] as String) ?? DateTime.now()
        : DateTime.now();

    final kind = json['kind'];
    if (kind == null || kind == 'v2_map') {
      try {
        final rawMap = json['map'];
        if (rawMap is! Map) return null;

        final parsedMap = <String, String>{};
        for (final s in V2MapGenerator.symbols) {
          final val = rawMap[s];
          if (val is! String || val.isEmpty) {
            return null; // Structurally incomplete
          }
          parsedMap[s] = val;
        }

        final problems = ObfuscationService.validateV2Map(parsedMap);
        if (problems.isNotEmpty) {
          return _unsupported(
            id,
            name,
            createdAt,
            'v2_map',
            json,
            'Invalid v2 obfuscation map: ${problems.join('; ')}',
          );
        }

        final poolsVersion = (json['poolsVersion'] as int?) ?? kV2PoolsVersion;
        return CustomObfuscationProfile(
          id: id,
          name: name,
          map: Map.unmodifiable(parsedMap),
          poolsVersion: poolsVersion,
          createdAt: createdAt,
        );
      } catch (_) {
        return null;
      }
    }

    if (kind == 'slot_seed') {
      final rawSeed = json['seed'];
      if (rawSeed is! String) {
        return _unsupported(
          id,
          name,
          createdAt,
          'slot_seed',
          json,
          'Missing seed string.',
        );
      }

      final obfs.SlotSeed seed;
      try {
        seed = _parseAndValidateSeed(rawSeed);
      } on FormatException catch (e) {
        return _unsupported(id, name, createdAt, 'slot_seed', json, e.message);
      }

      List<String>? customTemplates;
      if (json.containsKey('templates') && json['templates'] != null) {
        try {
          customTemplates = _parseAndValidateCustomTemplates(
            json['templates'],
            seed.poolId,
          );
        } on FormatException catch (e) {
          return _unsupported(
            id,
            name,
            createdAt,
            'slot_seed',
            json,
            e.message,
          );
        }
      }

      return CustomObfuscationProfile.slotSeed(
        id: id,
        name: name,
        seed: seed,
        customTemplates: customTemplates,
        createdAt: createdAt,
      );
    }

    final kindStr = kind is String ? kind : kind.toString();
    return _unsupported(
      id,
      name,
      createdAt,
      kindStr,
      json,
      'Unsupported custom profile kind "$kindStr".',
    );
  }

  static CustomObfuscationProfile _unsupported(
    String id,
    String name,
    DateTime createdAt,
    String kind,
    Map<String, dynamic> rawJson,
    String reason,
  ) => CustomObfuscationProfile.fromPayload(
    id: id,
    name: name,
    createdAt: createdAt,
    payload: UnsupportedCustomPayload(
      kind: kind,
      rawJson: rawJson,
      reason: reason,
    ),
  );

  static obfs.SlotSeed _parseAndValidateSeed(String rawSeed) {
    final obfs.SlotSeed seed;
    try {
      seed = obfs.SlotSeed.parse(rawSeed);
    } on obfs.ObfuscationException catch (e) {
      throw FormatException('Invalid slot seed: ${e.message}');
    }
    if (seed.codecVersion != obfs.SlotSeed.currentCodecVersion) {
      throw FormatException(
        'Unsupported slot seed codecVersion v${seed.codecVersion}.',
      );
    }
    final pool = SlotPoolRegistry.byId(seed.poolId);
    if (pool == null) {
      throw FormatException('Unknown slot pool "${seed.poolId}".');
    }
    if (!pool.revisionLengths.containsKey(seed.poolRevision)) {
      throw FormatException(
        'Unsupported revision r${seed.poolRevision} for pool "${seed.poolId}".',
      );
    }
    return seed;
  }

  static List<String> _parseAndValidateCustomTemplates(
    dynamic rawTemplates,
    String poolId,
  ) {
    if (rawTemplates is! List) {
      throw const FormatException(
        'Custom templates must be a list of strings.',
      );
    }
    final list = <String>[];
    for (var i = 0; i < rawTemplates.length; i++) {
      final entry = rawTemplates[i];
      if (entry is! String) {
        throw FormatException('Custom template $i must be a string.');
      }
      list.add(entry.trim());
    }
    final basePool = SlotPoolRegistry.byId(poolId)!;
    // Validates count, length, brace syntax, uniform slotCount, and
    // normalization compatibility (throws FormatException on failure).
    SlotPoolRegistry.derivePoolWithCustomTemplates(basePool, list);
    return list;
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is CustomObfuscationProfile && other.id == id);

  @override
  int get hashCode => id.hashCode;
}
