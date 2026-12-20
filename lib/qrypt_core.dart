// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

/// Pure-Dart, stateless Qrypt cryptographic engine, wire-format pipeline,
/// obfuscation, compression, and key-generation core.
///
/// This library has zero `package:flutter/*`, `flutter_riverpod`,
/// `flutter_secure_storage`, or persistence-layer dependencies and is usable
/// by the Qrypt Flutter app, `qrypt_cli`, and standalone Dart/Flutter apps.
library;

// Bootstrap
export 'src/services/qrypt_core_init.dart';

// Models & wire-format enums
export 'src/models/Qrypt.dart';
export 'src/models/aes_key.dart';
export 'src/models/compression_method.dart';
export 'src/models/custom_obfuscation_profile.dart';
export 'src/models/encryption_method.dart';
export 'src/models/exceptions.dart';
export 'src/models/kem_key_pair.dart';
export 'src/models/kyber_models.dart';
export 'src/models/ml_dsa_key_pair.dart';
export 'src/models/obfuscation_method.dart';
export 'src/models/obfuscation_profile.dart';
export 'src/models/rsa_key_pair.dart';
export 'src/models/sign_method.dart';

// Built-in obfuscation maps & pools
export 'src/resources/obfuscation/built_in_obfuscation_maps.dart';
export 'src/resources/obfuscation/built_in_slot_seeds.dart';
export 'src/resources/obfuscation/built_in_v2_maps.dart';
export 'src/resources/obfuscation/slot_pools.dart';
export 'src/resources/obfuscation/v2_map_pools.dart';

// Core utilities
export 'src/services/core_logger.dart';
export 'src/services/memory_wiper.dart';

// Crypto, compression, obfuscation, and tagging primitives
export 'src/services/aes/aes_key_utils.dart';
export 'src/services/aes_encryption.dart';
export 'src/services/compression.dart';
export 'src/services/crypto.dart';
export 'src/services/kem/kem_crypto_service.dart';
export 'src/services/ml_dsa/ml_dsa_crypto_service.dart';
export 'src/services/obfuscation/binary_payload_envelope.dart';
export 'src/services/obfuscation/obfuscation_driver.dart';
export 'src/services/obfuscation/obfuscation_service.dart';
export 'src/services/obfuscation/v2_map_generator.dart';
export 'src/services/oqs_bridge.dart';
export 'src/services/oqs_loader.dart';
export 'src/services/rsa/rsa_crypto_service.dart';
export 'src/services/tag_manager.dart';

// Stateless pipeline & orchestration
export 'src/services/input_handler.dart';
export 'src/services/pipeline/aes_key_resolver.dart';
export 'src/services/pipeline/compression_stage.dart';
export 'src/services/pipeline/crypto_stage.dart';
export 'src/services/pipeline/payload_encoding_helpers.dart';
export 'src/services/pipeline/pipeline_prompt_delegate.dart';
export 'src/services/pipeline/signature_stage.dart';
