// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'package:obfuscate/obfuscate.dart' as obfs;

import '../../models/obfuscation_method.dart';

/// Frozen built-in `r1` seed strings for Qrypt's positional slot presets.
///
/// NEVER change these seeds: changing any entry breaks decoding of every
/// existing message produced with that built-in method.
final obfs.SlotSeed builtInEn2V3Seed = obfs.SlotSeed.parse(
  'obfslot:v1:en-w1:r1:APJXy6oT43SKY_tasNbbKQ',
);

final obfs.SlotSeed builtInFa2V3Seed = obfs.SlotSeed.parse(
  'obfslot:v1:fa-w1:r1:SO9atC_f80RiQTkEFvoUNg',
);

final obfs.SlotSeed builtInEn3Seed = obfs.SlotSeed.parse(
  'obfslot:v1:en-s1:r1:lCG8HxU1gD46NDoHLSNm4g',
);

final obfs.SlotSeed builtInFa3Seed = obfs.SlotSeed.parse(
  'obfslot:v1:fa-s1:r1:fDSiVuqFg7R46fVl_QQqcQ',
);

/// Returns the frozen built-in [obfs.SlotSeed] for a slot-mapped
/// [ObfuscationMethod], or `null` for non-slot methods.
obfs.SlotSeed? builtInSlotSeedForMethod(ObfuscationMethod method) =>
    switch (method) {
      ObfuscationMethod.en2v3 => builtInEn2V3Seed,
      ObfuscationMethod.fa2v3 => builtInFa2V3Seed,
      ObfuscationMethod.en3 => builtInEn3Seed,
      ObfuscationMethod.fa3 => builtInFa3Seed,
      _ => null,
    };
