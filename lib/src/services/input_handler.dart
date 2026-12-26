// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:convert';

import '../models/Qrypt.dart';
import '../models/custom_obfuscation_profile.dart';
import '../models/encryption_method.dart';
import '../models/kem_key_pair.dart';
import '../models/obfuscation_method.dart';
import '../models/sign_method.dart';
import 'core_logger.dart';
import 'obfuscation/obfuscation_driver.dart';
import 'obfuscation/obfuscation_service.dart';
import 'pipeline/aes_key_resolver.dart';
import 'pipeline/compression_stage.dart';
import 'pipeline/crypto_stage.dart';
import 'pipeline/pipeline_prompt_delegate.dart';
import 'pipeline/signature_stage.dart';
import 'tag_manager.dart';

/// Pure-Dart stateless orchestrator for Qrypt's forward
/// (compress -> encrypt -> sign -> tag -> obfuscate) and reverse
/// (deobfuscate/tag -> verify -> decrypt -> decompress) pipelines.
///
/// Interactive prompts and status notifications are delegated through
/// [PipelinePromptDelegate], and optional saved-key AES-GCM trial decryption
/// is delegated through [AesKeyResolver].
class InputHandler {
  final PipelinePromptDelegate? _defaultPromptDelegate;
  final CompressionStage _compressionStage;
  final CryptoStage _cryptoStage;
  final SignatureStage _signatureStage;

  InputHandler({
    AesKeyResolver? aesKeyResolver,
    PipelinePromptDelegate? promptDelegate,
    CompressionStage compressionStage = const CompressionStage(),
    CryptoStage? cryptoStage,
    SignatureStage signatureStage = const SignatureStage(),
  }) : _defaultPromptDelegate = promptDelegate,
       _compressionStage = compressionStage,
       _cryptoStage =
           cryptoStage ?? CryptoStage(aesKeyResolver: aesKeyResolver),
       _signatureStage = signatureStage;

  PipelinePromptDelegate? _resolveDelegate([PipelinePromptDelegate? override]) {
    return override ?? _defaultPromptDelegate;
  }

  void _ensureInteractiveHostAvailable(PipelinePromptDelegate? delegate) {
    if (delegate != null &&
        delegate is! HeadlessPipelinePromptDelegate &&
        !delegate.isAvailable) {
      throw Exception('Decryption cancelled: UI context no longer mounted');
    }
  }

  Qrypt handleCompression(Qrypt qrypt) => _compressionStage.compress(qrypt);

  Future<Qrypt> handleEncrypt(Qrypt qrypt) =>
      _cryptoStage.encryptPayload(qrypt);

  Future<Qrypt> handleSign(Qrypt qrypt) => _signatureStage.sign(qrypt);

  CustomObfuscationProfile _resolveCustomProfile(Qrypt qrypt) {
    final profile = qrypt.customProfile;
    if (profile != null) {
      if (!profile.isSupported) {
        final p = profile.payload as UnsupportedCustomPayload;
        throw UnsupportedError(
          'Custom profile "${profile.name}" (${p.kind}) is unsupported: '
          '${p.reason}',
        );
      }
      return profile;
    }
    final map = qrypt.customMap;
    if (map == null || map.isEmpty) {
      throw StateError(
        'Custom obfuscation selected but no custom map or profile provided',
      );
    }
    return CustomObfuscationProfile(name: 'Custom Map', map: map);
  }

  ObfuscationDriver _resolveDriver(Qrypt qrypt) {
    final method = qrypt.getObfuscationMethod();
    if (method == ObfuscationMethod.custom) {
      return ObfuscationService.buildCustomDriver(_resolveCustomProfile(qrypt));
    }
    return ObfuscationService.driverFor(method);
  }

  Qrypt handleObfs(Qrypt qrypt) {
    final driver = _resolveDriver(qrypt);
    qrypt.text = driver.encodeUntagged(qrypt.text);
    return qrypt;
  }

  Qrypt handleDeObfs(Qrypt qrypt) {
    final driver = _resolveDriver(qrypt);
    qrypt.text = driver.decodeUntagged(qrypt.text);
    return qrypt;
  }

  Future<Qrypt> handleVerify(
    Qrypt qrypt, [
    PipelinePromptDelegate? promptDelegate,
  ]) => handleVerifyWithDelegate(qrypt, _resolveDelegate(promptDelegate));

  Future<Qrypt> handleVerifyWithDelegate(
    Qrypt qrypt, [
    PipelinePromptDelegate? promptDelegate,
  ]) => _signatureStage.verify(
    qrypt,
    promptDelegate: _resolveDelegate(promptDelegate),
  );

  Future<Qrypt> handleDecrypt(
    Qrypt qrypt, [
    PipelinePromptDelegate? promptDelegate,
  ]) => handleDecryptWithDelegate(qrypt, _resolveDelegate(promptDelegate));

  Future<Qrypt> handleDecryptWithDelegate(
    Qrypt qrypt, [
    PipelinePromptDelegate? promptDelegate,
  ]) => _cryptoStage.decryptPayload(
    qrypt,
    promptDelegate: _resolveDelegate(promptDelegate),
  );

  Qrypt handleDeCompression(Qrypt qrypt) => _compressionStage.decompress(qrypt);

  Future<Qrypt> handleProcess(Qrypt qrypt) async {
    qrypt = handleCompression(qrypt);
    qrypt = await handleEncrypt(qrypt);

    if (qrypt.getSignMethod() != SignMethod.none) {
      qrypt = await handleSign(qrypt);
    }
    final driver = _resolveDriver(qrypt);
    if (driver is BinaryObfuscationDriver) {
      qrypt.text = qrypt.tag.isNotEmpty
          ? driver.encodeTagged(qrypt.tag, qrypt.text)
          : driver.encodeUntagged(qrypt.text);
    } else {
      qrypt.text = qrypt.tag + qrypt.text;
      qrypt = handleObfs(qrypt);
    }
    return qrypt;
  }

  Future<Qrypt> handleDeProcess(
    PipelinePromptDelegate? promptDelegate,
    Qrypt qrypt,
    bool useTag,
  ) => handleDeProcessWithDelegate(
    qrypt,
    useTag,
    promptDelegate: _resolveDelegate(promptDelegate),
  );

  Future<Qrypt> handleDeProcessWithDelegate(
    Qrypt qrypt,
    bool useTag, {
    PipelinePromptDelegate? promptDelegate,
  }) async {
    final delegate = promptDelegate ?? _defaultPromptDelegate;

    if (!useTag) {
      qrypt = handleDeObfs(qrypt);
      await _resolveVerificationKeyIfNeeded(qrypt, delegate);
      _ensureInteractiveHostAvailable(delegate);
      if (qrypt.getSignMethod() != SignMethod.none) {
        qrypt = await handleVerifyWithDelegate(qrypt, delegate);
      }
      await _resolveDecryptionKeyIfNeeded(qrypt, delegate);
      _ensureInteractiveHostAvailable(delegate);
      qrypt = await handleDecryptWithDelegate(qrypt, delegate);
      qrypt = handleDeCompression(qrypt);
      return qrypt;
    }

    qrypt = await _resolveTagAndDeobfuscate(qrypt, delegate);
    await _resolveVerificationKeyIfNeeded(qrypt, delegate);

    _ensureInteractiveHostAvailable(delegate);
    if (qrypt.getSignMethod() != SignMethod.none) {
      qrypt = await handleVerifyWithDelegate(qrypt, delegate);
    }

    await _resolveDecryptionKeyIfNeeded(qrypt, delegate);

    _ensureInteractiveHostAvailable(delegate);
    qrypt = await handleDecryptWithDelegate(qrypt, delegate);
    qrypt = handleDeCompression(qrypt);
    return qrypt;
  }

  Future<Qrypt> _resolveTagAndDeobfuscate(
    Qrypt qrypt,
    PipelinePromptDelegate? delegate,
  ) async {
    final builtInMatch = TagManager.matchBuiltInTag(qrypt.text);
    if (builtInMatch != null) {
      if (kQryptDebugMode) {
        qryptLog('tag is ${builtInMatch.displayTag}');
      }
      qrypt.obfuscation = builtInMatch.methods.obfuscation;
      qrypt.encryption = builtInMatch.methods.encryption;
      qrypt.compression = builtInMatch.methods.compression;
      qrypt.sign = builtInMatch.methods.sign;
      if (builtInMatch.isSlot) {
        qrypt.text = ObfuscationService.deobfuscateTagged(
          builtInMatch.methods.obfuscation,
          qrypt.text,
          expectedTagHex: builtInMatch.rawTagHex,
        );
        return qrypt;
      }
      qrypt.text = qrypt.text.substring(builtInMatch.displayTag.length);
      return handleDeObfs(qrypt);
    }

    // Check saved custom profiles (v2 maps & positional slot seeds).
    final customMatch = TagManager.matchCustomTag(qrypt.text);
    if (customMatch != null) {
      final details = customMatch.match;
      if (kQryptDebugMode) {
        qryptLog(
          'custom tag matched: ${customMatch.displayTag} '
          '(profile: ${details.profile.name})',
        );
      }
      qrypt.obfuscation = ObfuscationMethod.custom;
      qrypt.encryption = details.methods.encryption;
      qrypt.compression = details.methods.compression;
      qrypt.sign = details.methods.sign;
      qrypt.customProfile = details.profile;
      if (details.profile.isV2Map) {
        qrypt.customMap = details.profile.map;
      }
      if (customMatch.isSlot) {
        qrypt.text = ObfuscationService.deobfuscateCustomTagged(
          details.profile,
          qrypt.text,
          expectedTagHex: customMatch.rawTagHex,
        );
        return qrypt;
      }
      qrypt.text = qrypt.text.substring(customMatch.displayTag.length);
      return handleDeObfs(qrypt);
    }

    if (delegate != null && delegate.isAvailable) {
      // Fallback: prompt user to pick or import a custom profile.
      final selectedProfile = await delegate.promptCustomMap(
        title: 'Custom Map Required',
        message:
            'No matching built-in or known custom tag found. If this message uses a custom map, please select or import it.',
      );
      if (selectedProfile == null) {
        throw const FormatException('Invalid tag format');
      }
      if (!selectedProfile.isSupported) {
        final p = selectedProfile.payload as UnsupportedCustomPayload;
        throw FormatException(
          'Selected custom profile "${selectedProfile.name}" is unsupported: '
          '${p.reason}',
        );
      }

      final match = TagManager.matchCustomProfile(selectedProfile, qrypt.text);
      if (match != null) {
        qrypt.obfuscation = ObfuscationMethod.custom;
        qrypt.encryption = match.methods.encryption;
        qrypt.compression = match.methods.compression;
        qrypt.sign = match.methods.sign;
        qrypt.customProfile = selectedProfile;
        if (selectedProfile.isV2Map) {
          qrypt.customMap = selectedProfile.map;
        }
        if (match.isSlot) {
          qrypt.text = ObfuscationService.deobfuscateCustomTagged(
            selectedProfile,
            qrypt.text,
            expectedTagHex: match.rawTagHex,
          );
          return qrypt;
        }
        qrypt.text = qrypt.text.substring(match.displayTag.length);
        return handleDeObfs(qrypt);
      } else {
        throw const FormatException(
          'The selected custom map does not match this message.',
        );
      }
    }

    throw const FormatException('Invalid tag format');
  }

  Future<void> _resolveVerificationKeyIfNeeded(
    Qrypt qrypt,
    PipelinePromptDelegate? delegate,
  ) async {
    if (qrypt.sign == SignMethod.rsaPss) {
      final hasKey =
          (qrypt.rsaVerifyPublicKey != null &&
              qrypt.rsaVerifyPublicKey!.isNotEmpty) ||
          (qrypt.rsaSenderPublicKey.isNotEmpty &&
              qrypt.rsaSenderPublicKey != 'noPublicKey');
      if (!hasKey) {
        if (delegate == null || !delegate.isAvailable) {
          throw Exception(
            'Decryption cancelled: No context to select RSA verification key',
          );
        }
        final rsaSenderPublicKey = await delegate.promptRsaVerifyPublicKey(
          title: 'Select RSA Verification Key',
          message:
              'This content was signed with RSA-PSS. Please select or paste the sender\'s public key for verification.',
        );
        if (rsaSenderPublicKey == null || rsaSenderPublicKey.isEmpty) {
          throw Exception('Decryption cancelled: No key selected');
        }
        qrypt.rsaVerifyPublicKey = rsaSenderPublicKey;
      }
    }

    if (qrypt.sign == SignMethod.mlDsa) {
      final hasKey =
          qrypt.dsaVerifyPublicKey != null &&
          qrypt.dsaVerifyPublicKey!.isNotEmpty;
      if (!hasKey) {
        if (delegate == null || !delegate.isAvailable) {
          throw Exception(
            'Decryption cancelled: No context to select ML-DSA key',
          );
        }
        final dsaSenderPublicKey = await delegate.promptMlDsaVerifyPublicKey(
          title: 'Select Verification Key',
          message:
              'This content was signed with DSA. Please select the appropriate key pair for verification.',
        );
        if (dsaSenderPublicKey == null || dsaSenderPublicKey.isEmpty) {
          throw Exception('Decryption cancelled: No key pair selected');
        }
        try {
          qrypt.dsaVerifyPublicKey = base64Decode(dsaSenderPublicKey);
        } on FormatException {
          throw const FormatException('Invalid Base64 ML-DSA public key.');
        }
      }
    }
  }

  Future<void> _resolveDecryptionKeyIfNeeded(
    Qrypt qrypt,
    PipelinePromptDelegate? delegate,
  ) async {
    if (qrypt.encryption == EncryptionMethod.rsa ||
        qrypt.encryption == EncryptionMethod.rsaSign) {
      if (qrypt.rsaKeyPair.privateKey.isEmpty ||
          qrypt.rsaKeyPair.privateKey == 'noPrivateKey') {
        if (delegate == null || !delegate.isAvailable) {
          throw Exception('Decryption cancelled: No context to select RSA key');
        }
        final selection = await delegate.promptRsaDecryptKeyPair(
          title: 'Select Decryption Key',
          message:
              'This content was encrypted with RSA. Please select the appropriate key pair for decryption.',
          publicKeyRequired: qrypt.encryption == EncryptionMethod.rsaSign,
        );
        if (selection == null) {
          throw Exception('Decryption cancelled: No key pair selected');
        }
        if (selection.senderPublicKey != null) {
          qrypt.rsaSenderPublicKey = selection.senderPublicKey!;
        }
        qrypt.rsaKeyPair = selection.keyPair;
      }
    }

    _ensureInteractiveHostAvailable(delegate);

    if (qrypt.encryption == EncryptionMethod.mlKem) {
      if (qrypt.kemKeyPair == null || qrypt.kemKeyPair!.secretKey.isEmpty) {
        if (delegate == null || !delegate.isAvailable) {
          throw Exception(
            'Decryption cancelled: No context to select ML-KEM key',
          );
        }
        final selectedKeyPair = await delegate.promptKemDecryptKeyPair(
          title: 'Select Decryption Key',
          message:
              'This content was encrypted with ML-KEM. Please select the appropriate key pair for decapsulation.',
        );
        if (selectedKeyPair == null) {
          throw Exception('Decryption cancelled: No key pair selected');
        }
        qrypt.kemKeyPair = selectedKeyPair;
      }
    }
  }

  Future<Qrypt> handleKemProcess(Qrypt krypt, String publicKey) =>
      _cryptoStage.encapsulateKem(krypt, publicKey);

  Future<Qrypt> handleKemDeProcess(Qrypt krypt, QryptKEMKeyPair keyPair) =>
      _cryptoStage.decapsulateKem(krypt, keyPair);

  static List<String> parseByColon(String input) => input.split(':');
}
