// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

// Official C2SP Wycheproof v1 Known Answer Tests (KATs) for AES-GCM, RSA-OAEP,
// and RSA-PSS. Vectors extracted unmodified from:
// - https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/aes_gcm_test.json
// - https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/rsa_oaep_2048_sha256_mgf1sha256_test.json
// - https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/rsa_pss_2048_sha256_mgf1_32_test.json
//
// ignore_for_file: lines_longer_than_80_chars

import 'dart:convert';
import 'dart:typed_data';

import 'package:encrypt/encrypt.dart' as encrypt;
import 'package:pointycastle/export.dart' hide Signer;
import 'package:qrypt_core/qrypt_core.dart';
import 'package:test/test.dart';

String _hexFromBytes(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// Sentinel RNG for [ParametersWithSaltConfiguration] during RSA-PSS
/// verification, where PointyCastle requires a [SecureRandom] instance even
/// though it is never invoked.
class _UnusedSecureRandom implements SecureRandom {
  @override
  String get algorithmName => 'Unused';

  Never _unused() =>
      throw UnsupportedError('RNG must not be called during PSS verification');

  @override
  void seed(CipherParameters params) => _unused();

  @override
  int nextUint8() => _unused();

  @override
  int nextUint16() => _unused();

  @override
  int nextUint32() => _unused();

  @override
  BigInt nextBigInteger(int bitLength) => _unused();

  @override
  Uint8List nextBytes(int count) => _unused();
}

const _aesGcmValidVectors =
    <
      ({
        int keyBits,
        int tcId,
        String comment,
        String key,
        String iv,
        String msg,
        String ctWithTag,
      })
    >[
      (
        keyBits: 128,
        tcId: 1,
        comment: '',
        key: '5b9604fe14eadba931b0ccf34843dab9',
        iv: '028318abc1824029138141a2',
        msg: '001d0c231287c1182784554ca3a21908',
        ctWithTag:
            '26073cc1d851beff176384dc9896d5ff0a3ea7a5487cb5f7d70fb6c58d038554',
      ),
      (
        keyBits: 128,
        tcId: 4,
        comment: '',
        key: 'bedcfb5a011ebc84600fcb296c15af0d',
        iv: '438a547a94ea88dce46c6c85',
        msg: '',
        ctWithTag: '960247ba5cde02e41a313c4c0136edc3',
      ),
      (
        keyBits: 128,
        tcId: 5,
        comment: '',
        key: '384ea416ac3c2f51a76e7d8226346d4e',
        iv: 'b30c084727ad1c592ac21d12',
        msg: '35',
        ctWithTag: '547c1e4ae88bb27e5638343cb9fd3f6337',
      ),
      (
        keyBits: 128,
        tcId: 8,
        comment: '',
        key: 'ffdf4228361ea1f8165852136b3480f7',
        iv: '0e1666f2dc652f7708fb8f0d',
        msg: '25b12e28ac0ef6ead0226a3b2288c800',
        ctWithTag:
            'f7bd379d130477176b8bb3cb23dbbbaa1ee6513ce30c7873f59dd4350a588f42',
      ),
      (
        keyBits: 128,
        tcId: 16,
        comment: '',
        key: 'e12260fcd355a51a0d01bb1f6fa538c2',
        iv: '5dfc37366f5688275147d3f9',
        msg:
            'd902deeab175c008329a33bfaccd5c0eb3a6a152a1510e7db04fa0aff7ce4288530db6a80fa7fea582aa7d46d7d56e708d2bb0c5edd3d26648d336c3620ea55e',
        ctWithTag:
            'd33bf6722fc29384fad75f990248b9528e0959aa67ec66869dc3996c67a2d559e7d77ce5955f8cad2a4df5fdc3acccafa7bc0def53d848111256903e5add04208bc833de510863b4b432c3cbf45aa7cc',
      ),
      (
        keyBits: 128,
        tcId: 39,
        comment: 'special case',
        key: '00112233445566778899aabbccddeeff',
        iv: '000000000000000000000000',
        msg: 'ebd4a3e10cf6d41c50aeae007563b072',
        ctWithTag:
            'f62d84d649e56bc8cfedc5d74a51e2f7ffffffffffffffffffffffffffffffff',
      ),
      (
        keyBits: 128,
        tcId: 40,
        comment: 'special case',
        key: '00112233445566778899aabbccddeeff',
        iv: 'ffffffffffffffffffffffff',
        msg: 'd593c4d8224f1b100c35e4f6c4006543',
        ctWithTag:
            '431f31e6840931fd95f94bf88296ff6900000000000000000000000000000000',
      ),
      (
        keyBits: 192,
        tcId: 176,
        comment: 'special case',
        key: '00112233445566778899aabbccddeeff1021324354657687',
        iv: '000000000000000000000000',
        msg: '0b4dbbba8982e0f649f8ba85f3aa061b',
        ctWithTag:
            '3f875c9bd7d8511448459468e398c3b2ffffffffffffffffffffffffffffffff',
      ),
      (
        keyBits: 192,
        tcId: 177,
        comment: 'special case',
        key: '00112233445566778899aabbccddeeff1021324354657687',
        iv: 'ffffffffffffffffffffffff',
        msg: '1ae93688ef7e2650a9342ad4718b2780',
        ctWithTag:
            '210dabea4364c6d5b3429e774332293600000000000000000000000000000000',
      ),
      (
        keyBits: 192,
        tcId: 178,
        comment: '',
        key: '5019eb9fef82e5750b631758f0213e3e5fcca12748b40eb4',
        iv: 'ff0ddb0a0d7b36d219da12b5',
        msg: '',
        ctWithTag: '7971284e6c9e6aac346fe2b7a0a064c2',
      ),
      (
        keyBits: 192,
        tcId: 179,
        comment: '',
        key: '21218af790428f8024d3e7e1428c9fcf578c216636d60e73',
        iv: '34047bc39b9c608384dff5b8',
        msg: 'e3',
        ctWithTag: 'fe2e982e24b81cd120d35a70fe6935e665',
      ),
      (
        keyBits: 192,
        tcId: 182,
        comment: '',
        key: 'bcb6bc5ee6743df1396a34639327b25809ec9c81dd6a0c0e',
        iv: 'be0326d23bdc2c64648d13f4',
        msg: '80474a3a3b809560eee2ce7a7a33ea07',
        ctWithTag:
            '90339dca02ef717f1603994aee6cf6d2e3d33e01ce64f271783147de226228bc',
      ),
      (
        keyBits: 192,
        tcId: 190,
        comment: '',
        key: 'ccbd0f509825a5f358a14aac044ae2826bb2c9eaaaaa077f',
        iv: '9189a71ac359b73c8c08df22',
        msg:
            'a1ed1007b52e36ec0f70109c68da72ee7b675c855e3e4956d2dcf9d12f675d6933f677ddcc58face857699d2e3d90adcb8c6c57c9d88b5dfcf356de4c0b63f0e',
        ctWithTag:
            'e9915bc5aea63c8bc014f2ae6a4986b03115ff1f34ad6c0acd74ffca07c453ec3f3ce6902d5ff338c588a34a1c3b30ef753ec7001572cbfeafe690fd00f59b02fbf19b6b90e2d9df7ead0c3bc6e375a2',
      ),
      (
        keyBits: 256,
        tcId: 93,
        comment: '',
        key: '80ba3192c803ce965ea371d5ff073cf0f43b6a2ab576b208426e11409c09b9b0',
        iv: '4da5bf8dfd5852c1ea12379d',
        msg: '',
        ctWithTag: '4771a7c404a472966cea8f73c8bfe17a',
      ),
      (
        keyBits: 256,
        tcId: 94,
        comment: '',
        key: 'cc56b680552eb75008f5484b4cb803fa5063ebd6eab91f6ab6aef4916a766273',
        iv: '99e23ec48985bccdeeab60f1',
        msg: '2a',
        ctWithTag: '06633c1e9703ef744ffffb40edf9d14355',
      ),
      (
        keyBits: 256,
        tcId: 97,
        comment: '',
        key: '59d4eafb4de0cfc7d3db99a8f54b15d7b39f0acc8da69763b019c1699f87674a',
        iv: '2fcb1b38a99e71b84740ad9b',
        msg: '549b365af913f3b081131ccb6b825588',
        ctWithTag:
            'f58c16690122d75356907fd96b570fca28752c20153092818faba2a334640d6e',
      ),
      (
        keyBits: 256,
        tcId: 105,
        comment: '',
        key: '5b1d1035c0b17ee0b0444767f80a25b8c1b741f4b50a4d3052226baa1c6fb701',
        iv: 'd61040a313ed492823cc065b',
        msg:
            'd096803181beef9e008ff85d5ddc38ddacf0f09ee5f7e07f1e4079cb64d0dc8f5e6711cd4921a7887de76e2678fdc67618f1185586bfea9d4c685d50e4bb9a82',
        ctWithTag:
            'c7d191b601f86c28b6a1bdef6a57b4f6ee3ae417bc125c381cdf1c4dac184ed1d84f1196206d62cad112b038845720e02c061179a8836f02b93fa7008379a6bff15612f6c40f2e0db6dc76fc4822fcfe',
      ),
      (
        keyBits: 256,
        tcId: 128,
        comment: 'special case',
        key: '00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f',
        iv: '000000000000000000000000',
        msg: '561008fa07a68f5c61285cd013464eaf',
        ctWithTag:
            '23293e9b07ca7d1b0cae7cc489a973b3ffffffffffffffffffffffffffffffff',
      ),
      (
        keyBits: 256,
        tcId: 129,
        comment: 'special case',
        key: '00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f',
        iv: 'ffffffffffffffffffffffff',
        msg: 'c6152244cea1978d3e0bc274cf8c0b3b',
        ctWithTag:
            '7cb6fc7c6abc009efe9551a99f36a42100000000000000000000000000000000',
      ),
    ];

const _aesGcmInvalidVectors =
    <
      ({
        int keyBits,
        int tcId,
        String comment,
        String key,
        String iv,
        String ctWithTag,
      })
    >[
      (
        keyBits: 128,
        tcId: 41,
        comment: 'Flipped bit 0 in tag',
        key: '000102030405060708090a0b0c0d0e0f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'eb156d081ed6b6b55f4612f021d87b39d9847dbc326a06e988c77ad3863e6083',
      ),
      (
        keyBits: 128,
        tcId: 48,
        comment: 'Flipped bit 63 in tag',
        key: '000102030405060708090a0b0c0d0e0f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'eb156d081ed6b6b55f4612f021d87b39d8847dbc326a066988c77ad3863e6083',
      ),
      (
        keyBits: 128,
        tcId: 59,
        comment: 'Flipped bit 127 in tag',
        key: '000102030405060708090a0b0c0d0e0f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'eb156d081ed6b6b55f4612f021d87b39d8847dbc326a06e988c77ad3863e6003',
      ),
      (
        keyBits: 128,
        tcId: 63,
        comment: 'all bits of tag flipped',
        key: '000102030405060708090a0b0c0d0e0f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'eb156d081ed6b6b55f4612f021d87b39277b8243cd95f9167738852c79c19f7c',
      ),
      (
        keyBits: 128,
        tcId: 64,
        comment: 'Tag changed to all zero',
        key: '000102030405060708090a0b0c0d0e0f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'eb156d081ed6b6b55f4612f021d87b3900000000000000000000000000000000',
      ),
      (
        keyBits: 128,
        tcId: 65,
        comment: 'tag changed to all 1',
        key: '000102030405060708090a0b0c0d0e0f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'eb156d081ed6b6b55f4612f021d87b39ffffffffffffffffffffffffffffffff',
      ),
      (
        keyBits: 192,
        tcId: 213,
        comment: 'Flipped bit 0 in tag',
        key: '000102030405060708090a0b0c0d0e0f1011121314151617',
        iv: '505152535455565758595a5b',
        ctWithTag:
            '458256842dfd297f30bd2f8f15c92db0b5e44c5b2fe90e4c78f358da0d99cb64',
      ),
      (
        keyBits: 192,
        tcId: 220,
        comment: 'Flipped bit 63 in tag',
        key: '000102030405060708090a0b0c0d0e0f1011121314151617',
        iv: '505152535455565758595a5b',
        ctWithTag:
            '458256842dfd297f30bd2f8f15c92db0b4e44c5b2fe90ecc78f358da0d99cb64',
      ),
      (
        keyBits: 192,
        tcId: 231,
        comment: 'Flipped bit 127 in tag',
        key: '000102030405060708090a0b0c0d0e0f1011121314151617',
        iv: '505152535455565758595a5b',
        ctWithTag:
            '458256842dfd297f30bd2f8f15c92db0b4e44c5b2fe90e4c78f358da0d99cbe4',
      ),
      (
        keyBits: 192,
        tcId: 235,
        comment: 'all bits of tag flipped',
        key: '000102030405060708090a0b0c0d0e0f1011121314151617',
        iv: '505152535455565758595a5b',
        ctWithTag:
            '458256842dfd297f30bd2f8f15c92db04b1bb3a4d016f1b3870ca725f266349b',
      ),
      (
        keyBits: 192,
        tcId: 236,
        comment: 'Tag changed to all zero',
        key: '000102030405060708090a0b0c0d0e0f1011121314151617',
        iv: '505152535455565758595a5b',
        ctWithTag:
            '458256842dfd297f30bd2f8f15c92db000000000000000000000000000000000',
      ),
      (
        keyBits: 192,
        tcId: 237,
        comment: 'tag changed to all 1',
        key: '000102030405060708090a0b0c0d0e0f1011121314151617',
        iv: '505152535455565758595a5b',
        ctWithTag:
            '458256842dfd297f30bd2f8f15c92db0ffffffffffffffffffffffffffffffff',
      ),
      (
        keyBits: 256,
        tcId: 130,
        comment: 'Flipped bit 0 in tag',
        key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'b2061457c0759fc1749f174ee1ccadfa9de8fef6d8ab1bf1bf887232eab590dd',
      ),
      (
        keyBits: 256,
        tcId: 137,
        comment: 'Flipped bit 63 in tag',
        key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'b2061457c0759fc1749f174ee1ccadfa9ce8fef6d8ab1b71bf887232eab590dd',
      ),
      (
        keyBits: 256,
        tcId: 148,
        comment: 'Flipped bit 127 in tag',
        key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'b2061457c0759fc1749f174ee1ccadfa9ce8fef6d8ab1bf1bf887232eab5905d',
      ),
      (
        keyBits: 256,
        tcId: 152,
        comment: 'all bits of tag flipped',
        key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'b2061457c0759fc1749f174ee1ccadfa631701092754e40e40778dcd154a6f22',
      ),
      (
        keyBits: 256,
        tcId: 153,
        comment: 'Tag changed to all zero',
        key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'b2061457c0759fc1749f174ee1ccadfa00000000000000000000000000000000',
      ),
      (
        keyBits: 256,
        tcId: 154,
        comment: 'tag changed to all 1',
        key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        iv: '505152535455565758595a5b',
        ctWithTag:
            'b2061457c0759fc1749f174ee1ccadfaffffffffffffffffffffffffffffffff',
      ),
    ];

const _oaepPrivateKeyPem = """
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCitFGgfQql+W5F
VnFRNVBRSopbRi6+9xcJT6H+6CIk5jf5dG0/fK/TGHjYAyW271oXAPZZA7RpQp6J
1urIhFCXtas5MYnbklEu2KdxGhJT+s0g95wV6CR/PT5C5G5IyY4lSi/pdlMToD7/
jxfhoCk5eh+iao3OJvSQ7YEplhXZgUwi2mEEKOCcfZZYWUJm9cAh0PzsoI2UWhK+
gt5NHs5rTAMUW100ldTtVBHrh42vBf16/D4JraDxEmQi9ZCXWhlpgW9IaYvLuhtN
nK551GDY+fheeXUAXZvCLE5awPfBpF0SVppigH07mgLlpTDncwZvRT0fW0wunPeC
AoP3QrnVAgMBAAECggEAJM3GIxf11ypva6bMljKJmwHR/yiGfXL2FoiZW8hVpOQg
qEBSUAib2xPPjglUOCe3SLnSf7srTZ4gr4xaaoYnltGkzBitFupni8G9SoO7vpxe
V0U7XOc4jkGjukzit3tEOKIp6VT3INrgNT3AiKyKdrJtwnb44beFHd1jmK0W/y54
GVEjubA26UXDjJ0SQ09t92/iI1nrPhrJwBFnj8km+tOuR1pP//9V/rLRR+nIlPTA
4ppZnnYkYkgtlov0J4CUX8DSwxxXPEQxuPT+i4xnvsgVq9RPeobtyhwjCHNzWNLC
rl4uDi2t9zCYAmI3flixO32ZkgYKC8hwzP20qTGe4QKBgQDcQxBQ94LolPtSSCR9
mMt9WLjR4k87VdBBxW5N4Iaw1bsCi9pC7rXSNNVoHlgJ1BXmoomtTPv3j5ePbDWB
T1Duv/HFuApp94joHmurXdqng2nWWdFD7G8X55gTpXXPrZxWkVa5ARPi6REK2ee0
ihyTSKbmUzIRkSkOo2z7OlsY8QKBgQC9GoHnl3+YmBIic64yIrWY6l+xnrTqvDgw
il4yGWYDsuUA/7efW4hoFmEd68Ry+sRVRAcL6wV8lBN4poaK87egPT+YgOxH1eCJ
uU+95UKrqa6NcsVwiNer9bEx85CY97wWD5BTaryUkv1OBvPtcpnUuXuwNncgfZVm
nxQM+8IPJQKBgQCpS1KLKPKRWZEh2RlS/9HH8h18FHnZnUeIhfsWGHDuEhi/CEcm
EtvlSX6NnGUGiOCceGlhrj4sNU3EiuNFFHWcTCPEWISIlh3Aa0FOYcDh5/u9KSPT
FTL+KJ+W2iIHEeWMFAGYCOAEFCdpM7sH5O+5tKmzdlaRcgUgnzPwlRXXwQKBgDrw
5yqTOu8J/yUD33i6/tUxwC/xorxDfFQM3L1K01Q1z1EXY1llQ0gGKbEUyn94D/fv
oy6gy24ADW2eofLvcf2c+ZSEIqFlVX4351Xt/nDZC5IFAutHi8mKY/eIzjoPhW1u
3nJRo4O/qPpICoGpJa97PMU4xLq4yfdZf/toAR2NAoGAJkD7+8/vsWPueoe2SDpm
7kH5VtkPqKeTm/wELuCSSxt5k9BEX3WNUZM+hRecAyCwyWi0ipHDi1vpI+EJfAxW
L4jUIpS2onWbr6VCinTxJwh05F9vzGDyFgLeXszRQ88xJB9ZIbWtOYP7VO8Xvjso
U2flDJmcZyR7VS/kv86UX3s=
-----END PRIVATE KEY-----
""";

const _oaepValidUtf8Vectors = <({int tcId, String comment, String msgHex, String ctB64})>[
  (
    tcId: 1,
    comment: '',
    msgHex: '',
    ctB64:
        'bmK/JNla/2hor+wqkqRFtkWPFvaIwZ/hIS9mpjE3gxZTzt01nYz/TdSF1339VYEsGBNzIB9Uqv1lcw0qME5iNFXVESXYkeZdl/zlI0HK5F+2TDijhKHGIeJxPuZ5RjPwKan9TXdPVlUerCF2Fi4WJkDyXquHOjRRxHVXDxkii87eTGfDcKde1/q8zVOMmBnv8YJIGxDULxqfagU3O4z5txgY1Ge9O466y2GeitQpFuYAwEPv/Os4VbxIpinmCuiG9RsqeHaw5iP7LOaK9LA5JC+WOtsOQkCu0O0H9l8e58DMd9IQ0MLR3BDIG4gaoMnJ6UmWZc8pcNLM/usxkVMXZQ==',
  ),
  (
    tcId: 2,
    comment: '',
    msgHex: '0000000000000000000000000000000000000000',
    ctB64:
        'IHGAw0Bli1FUrkXS5OcyagmXxoOia1leU2opMzxLZhSa+F4CnVQZo546FHsiFRb/2GtrS2bD4MTEn+jFei9cN7hwS5tZK4DbnNeIpO1Rq08KHL7WO9GNHwaiLyJYZrDCxBfLI0c7e6QlCxNTvS5bTw+TfNLv5fo42zwpX3dIuXAIhlfbSqmnbh7m+/8WbsGGHQDQhTJsc4S90bwvQA1PdNvfra8/3EYHPmaFc+AgMLnrWvWOtUDGZnencRlEeewAmNhYoupF0LoeazJEDfusdFAAVU1RoXaEypZLAqdNR58dQy73Y+9AWXFaQ0jP42ohU1lxLyW2l3kDvkrbkv679g==',
  ),
  (
    tcId: 3,
    comment: '',
    msgHex: '54657374',
    ctB64:
        'Xqs/B0HmOYbtZH1T4c1x3wQZhpAIA9D5nGg1XSSaFaR9xbT3ChkUd2VCmeWicx87Tux23qGCYvxpaseU5fZsv83axEcsV44kbCZwdZgFVYRUC4OYNrFATFYRrlWKmEzuj9A2zqkk4L4kdKlA9h4KzBT8rpXr3FmUKpzpr5qcgZmff2gV8Ff/3CUzyxXWOR0eLZXxb5wEIJyImkw1nH0pJtKKZuKwMKQWuSjSglYnmY5RkftJg6bmUCQmLZT8CRh6LXgWISJDMlHRv8yOUH0G66LSKcEAMSYdoyq4zNFfHF+fvwftFYSD1zahEK9LRNak2mDWy1GbRFQhPPnw3FYPKw==',
  ),
  (
    tcId: 4,
    comment: '',
    msgHex: '313233343030',
    ctB64:
        'DaKQsL9xoRQbKtxitbQrB/xSUgywXR85zMp7fCLTeabC8tkxQ9BXBQFAUnoeVjgkOTi1Mew95wFLAVEwHkm5+kM0gqAqvf2UGT3JxwFX5Vd3amne0B7L6sQFEzWVxhFlpCi2KEcppHRrR9K7rKnXQyw7VpNZHP7kiOs8aN22zeDdYc/GlSQj+ZSr7O409Wg3MrKZNKLEmK1IzdMMFJF3GJ9I7v2cxyMt8YvhH/X3469zGeMRWZfFmeLY9/T2Y9zEADLUA0NtMFil6mZHNmDw4ZUoHsbrqZfSqVHKbKXzwRJxXInaHT37IKIZQFlO0QrekO10UrdTdX1yQcuKgDw3Og==',
  ),
  (
    tcId: 5,
    comment: '',
    msgHex: '4d657373616765',
    ctB64:
        'EhGW5Ro/RHa/tq3d/es6JdrXLR6jFdZS8zGkNjGtNnJLPRRTIRDcROQHsRhGGPEVZ3szdR+w6HhroiDPp/w/ziKCLqvdT8J2HH80oE6PE8ECHDGtwSOjLYcfDabNrKucAgIi2lKv1cMHpuVeRWaURAP9pCbuLGyXPMqq/i0IHtjFsdwAZiQk45X67YbJrhmjqVlQyD0qmtXH5/Zw+usSOs7wf+d5WtKYqv5UNQTXgRM2s+LssWIryQWZoYWzRwD49MUqZR1z6lfoz6gOYdnaYfNpUccZSuTe48bme1dXo5aF3T/gHLh2IKVGZv+BMuk9cIHTjdyfB5QxB16WzKePWQ==',
  ),
  (
    tcId: 6,
    comment: '',
    msgHex: '61',
    ctB64:
        'eujk9UlDk74UTYFRfxG69LY0u2iy8OqbMHMQNejL9Cg8DKmRIPYLde9oXpif7Nel3FJMtmKSoKuH68YeZ7rKGortmTUO3uBF390ClAastwfYXeyVVRac9+xRGNjynRgvIF4oWajcxRIr7WQK0O8SjesheF76og+SBn3CFs9AwVvXEw4sCUExkXlQqBbagUxZkPpr7tcJoCGPTdyiRzeW4bRM/21+1gHFdKeE0IZdOv5f7AI+vnG8qIHaVjfj0dFyOMIKW9AHW6wBjweJj3S55twPo9X40LJ03+8+ZyDYOWs0qBrC5k2ls+XXZmMj7XxW6L3RefPGss8FvKxAJRPdhw==',
  ),
  (
    tcId: 11,
    comment: 'Longest valid message size',
    msgHex:
        '78787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878',
    ctB64:
        'fvtp8RN9am6BO3q3W/BACz0HpEK4irBIZ13AawIV/BouAzJj7DGmwdLqxWywRw1pAipIEx0fAAu+1wWGuAz2NWRlyINNrO1+oqX/jvnETVq4KP+/BVamOUdSpKKKcMriAIThI28EL2wp3lyzTvc6y6WrzHzLOiY0JwHfO52qlF2fpb8LmxAwZlXlY3AYP1D7gyH48M0cchFHkfyl3yFmKWtQmwGgspHEYRB4fOvmnUGzseiVkLwvXl1J6iSuDxIH7vGu5UuXYFU+gMVQaoqKdXMukodQJfC/1erXHkNAyKn6FtzVp9yW2MSn3E6R9HppNmRFxGlci61Xj/5Su2cvZQ==',
  ),
  (
    tcId: 21,
    comment: 'seed is all 0',
    msgHex: '313233343030',
    ctB64:
        'jl8B/wwXdYcHFf0DZqh0hTH4sAgD3zXg4jCNtju+xOyk4JM1GHa3lCE7kE5d3ihKgtdKv8v/+UvJqDAL6pnt0H/pfW4LESGfhawVrMQE0309oWgZoUpDjz9y+BeLMSUmIyOG6Riop+Efw49GaMSZoASAz50tdaq8AZjTupujRfupEFxlZN9fbOeW8UEA0Yar/+TYPVeWnByt3Hx6o0C00bqyPZs5gieDKN3r5kj1xSWIc488VqiLPzTIkMA/r8J/SFoXZ3pT6XTcHdhvRjqSf0MorFG7xhcFroq9f0ViiVdIni3v2OBDuVWxGPsqHEB9RYkwBKrg+UXwat0eRbQaAw==',
  ),
  (
    tcId: 22,
    comment: 'seed is all 1',
    msgHex: '313233343030',
    ctB64:
        'UMI+Ktbj87EKVxbL9g78yfZtLG8XvwULoBU7h3uidV6KDVQGADRWImYVV0TvgFR7ivd3sP92T7sSuq5J0CtPbWW2zY8KOXg5EB0yrhY/8uYHJ0jWuAF+XnPjMtU/TpH+YjOoLb9U8xRrSJgDV1xeo3q1Wp6n6uR61PFyfUWCK1ac1uXUtqt1mFCUgYZha12iqaMW9X2Jn5GTS7sn7c36GVMrocAfNyRzja/92IyaGFYuvLxJGFsKgXQHkDR21ELEJMgbY664+dGxhHVuDMCjgeq6Rahci7xncP0Ef/GmQEo4RZn7vWpAshKgZuI/ahXPE+QsDqiMcQ5NcMYSB0lo5Q==',
  ),
];

const _oaepValidBinaryVectors =
    <({int tcId, String comment, String msgHex, String ctB64})>[
      (
        tcId: 7,
        comment: '',
        msgHex:
            'e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff',
        ctB64:
            'CWlYeG7nlyBQ1nqeS2nWxq99t8xnQ4bfcldw3SkSm4JuOVUjMBBMjXHmzDowFN0vYbVBU69RsEONRH7pOfnjwTu4sAo33qagaPbJ0n6Eixvnoe7rPuULeANvupWuRpSMpbE/NW6iTbEPYNwJ5Li62PdmtmjvclJEMggKDOAO1nbW1eNUmEsQeFIEElJYSBVtBvBlJGn5V5G6o9mnmK5TcJT3b5dvrs1cnODJMKdZEMY9rPY0hctLXnvbz02A50A36qGo/ktSkwvsa+mc9qyIz1h42/aFnUVqldvDRlTuxCXehMoqU11RdAOpqtqCfn0Ak+z8l+0FanZSgl6aRcstyw==',
      ),
    ];

const _oaepInvalidVectors = <({int tcId, String comment, String ctB64})>[
  (
    tcId: 12,
    comment: 'first byte of l_hash modified',
    ctB64:
        'KH1xCKHG56GKywBFsgxXzfKsA0VrRJQnZKep6f3z20gdfiAuTI1zO1a5wek9ceeRr4MlyTY994myUqXtDt3Hnnb6QcLLCjVhg5ghejkKXm2Z7tkF1VVNGcHPTjC98cL8xRSLZB1xs/GXe2PSMmSN3ZNeyUmaU6wvvKxV9GLpEGWtqgGKOcRTunWb1otFQHQVNCHiznXPFJ90i1uEdY34pCPRxQyICvhj8qbfPNRlyjaqIVK1dx89UH9KTdn4AG2A7KI1Nwkih5dvIYqQ3x4W2In+MeefcwnzIk9hPptSR5/nO3qtkVMZo7YqWTZkn30BXXsJ9/qfRU94p8PdS/eR4A==',
  ),
  (
    tcId: 13,
    comment: 'last byte of l_hash modified',
    ctB64:
        'i2UGWvgncGJdJJF9E/2XrhMkfK2XkQomUflYABZbdsw0v+Bsv4wxp9erT0HgXEWiW5DGBjeMjknJWhXKEa4355egDxsmgKaVjFQ5a+Thzu3KvFjZ8TazaGei/v5kipdY9JY0v7yqSHF6EWy6WMJ1Ob4QxWkRqr4BPgMpZF6DCEI8OqQuDJsfS19Ubd2fkL9NAH2rUqw4edt1Xk8rlttc8BlQ85B28mH1CxuuE3vlALA87/bqG72AszQk9/q6XMa4ZnD8t9samzxYvf17dbqfPr00rjLTIMdXAgpzJN99OYW8z+DoG7f2G9mMs3IZMSKZtPJ0sskMUqjheQ9S6P3XaA==',
  ),
  (
    tcId: 14,
    comment: 'l_hash changed to all 0',
    ctB64:
        'NW6R25vZMse1cm2iiOJiDNeWZ8Lh16ylYjMc6qbkq0dmUhPtdVeauxR3KLz/YHh8lRB/W+eHxC5xTVFif8yLTqccIywMgM5hY80Pv6ndfowZkBdqvCcF9P/PHVxiOT6rHA7IplOpDyepaN+PSvYi6W9mP87q2LC/Xf9lzWV6crnDMmXFwqj3+cYUucL4qVJGlw5qd4rKSxJVLaR8J0KCrZIF7NImSuPGSVl76qNcFBkQ6EIzd21BlEj1UBmoThmaSGfWi/IT9HsDFtUAedq3cpn7vn/okpkGRhwRA6l8Kz8WM8jvA+gg7GdeMxzR/ajr/t9UHQ8rVx9Oryks4KsUwQ==',
  ),
  (
    tcId: 15,
    comment: 'l_hash changed to all 1',
    ctB64:
        'Wm790tIR1QNmiF4XcZDOFiG6EQ7kZTC9CDunbtSJkthe/Y+bqWTrM+WW4MC8tUX4niyVku0YSV6OXfGGb+MLJ1IqOtnPcSTEqiP3ySWQBhPFC3wYhytFN6dQQZrhKOkT6aLYfCGeLNARMpcimAKOVP45Tvl3nQRUPHLuxMVzLK3/C5VJZHBrxAhXIrDFlRYtEXk6spdUg3v10yTiGBTqJLEv7UQfINIhSLpamHtqp8fUq1ozr45skJbCl3fLDVz+k4pu1dMJNqWo9fxDXfFNHEOdG50nQlTnski9INIdxGUsFgXVopKdsBi9RXlKUjshf+CpprBwQZe6gSb8gxFVbw==',
  ),
  (
    tcId: 16,
    comment: 'first byte of ps modified',
    ctB64:
        'UlguECZGMOFYQVX16XC47akQioc3CGHNoS7nc0Ec9VbbMoyKKhZdEPb5aaxhsXCnWXX735MZ0TyVNfMNYh2xnkHaOgT+QIdMr3ecjwO9XRiS5SklsYPBGERu2aM16cHcRRn7ElMhXl+NjubUnAFnr51cpbGs4GevVz4L6aYb7szaw3sOVPaw9wV2y4pADQETY1eoV26BwRnT3ZHHtcs0NpKoEDYuHm3AbBdG4HGpA6KFa0RG8Q94xnDWF+XiTcXA5Fyq+/j/xK9rPvmY/hv7WarLFtmNfjiWeZOYYaZyLE4pr3MdqZ0XBY16EurQ09V23nlq0q1Zb+raTAkfEHSFNg==',
  ),
  (
    tcId: 17,
    comment: 'all bits in ps flipped',
    ctB64:
        'S0VGRgtUaXvriZtU9HQHkWm09+edAplYbYIb2QkenF0mA7lsGuspJOiHsVshGwemV6hWKZMvl/GKzVqfFWhMmVn6QabRwQ7spot7lReUkugJJ4YLf63OPrTh6GEK3HCeJVgNjHrZWvHeOpS0oJ4weLhuiK6WMDiHEdIOKMgBExzR+STf7d2FqdQE71255qiHhFtapHY/u3LyWZhcz37m/IMpvx3tdOURL4wW34HoA4RD30ussurhsGpI8XjN8iV5QcpYh9tNxRNfCi0FD1aslK2f/UoTklyFUBl2k35yOXnMMf1IxNaNBuTJzuU1F9yxjaYf5DR2WN9JVQjW6p1ygg==',
  ),
  (
    tcId: 18,
    comment: 'ps terminated by 0xff',
    ctB64:
        'P14ANHw2zrefQA7/yuktMxqp9SU5BBxQ27xv0HGRKRJpKhY1M3gnaiwVljWMRvYjJDSpWpnFc9C4Pkpulwpz6ZyhPXNFBuKipWdEsYcr/9UBqAunz1SU32/5tCHLECR+EdGayeYK/g3ah8s1HCG6VU6lC3D27uT/qUmuOGlO+DECDU5ZnG/0ST0Hx7a+BkU7hBQ4E6aN/g+tojF6n0BAo89jCAkLa/rKNgZzEvQbwMTAGsAP21ruQ5WwTN/4LLQzsBzT5w2q/HgHsvdwImaZ51NRJKRT960mU7+3z+ceEg3De6iKW+NHrRNDUcEf8QGbfkLSS3o4kKhCT65ToQwOEQ==',
  ),
  (
    tcId: 19,
    comment: 'ps is all zero',
    ctB64:
        'oWa/e1ws8YlsC5JKaSM6Clhb1H7X8jMGVKpogG3rD/aMZHUFCrRcaRu7zFjbwvXIF3KejhlevTnUi9XhSXerrggpY2gxZVkX+1p1j7Q6jlBdbOWV9iWXBoX37IHLVZIhD11oxuLh7ya074ySv0Twd+HVCZ83nLgSCtGFvweHeXnKgfJR+4G+CtPBT014hfzsSW+AAz/UJ5toMKIMverSfAln4o0eBu9L17qJIQ7A1pYnShh9wvEyEvWt8G6UUOyjmDJc/ac0MQNqwhsIfTc8n1dclB+MsHiWEXbjGFmmHEm6+P9PgXoRAQRI1qDkDc7eGlrDvvpMbp2dZ9jo/Ytt4w==',
  ),
  (
    tcId: 20,
    comment: 'ps replaced by 0xff\'s',
    ctB64:
        'dYKaxNl4SN+6IcFojpNs/HNvU/3luR1TMLY6mWjdT1HC9Sn9jY+E5KkIGW/MXeuiG1xzANc4HgfE4OohhJZRacyUZJM+9ahA2GsdvMlFx1R9nqskW6ZNJJRqdZYRYcK49Bfa8RsWOx5aWwLUU0E4Tzd1Ukj6hx5qgvlIrWKS8RRFvzBZbczOxzpEHOpeXcRwAWMJqDtsjxWFNmh60nNNPqFWLUbiO/6Mq0mNGbCxBNlxgqrPhStts8RnAQm4GvG9mbSD2Ss+S9gT7fpNBRMhTcxbtNp2joYAfCLxHl/m9MtguQmVj7lN6mYNP/8LmdsVwtLmyN90eDMNrejFF7kJdQ==',
  ),
  (
    tcId: 23,
    comment: 'First byte is 1',
    ctB64:
        'P5KmlGYcrjNsrHo8Wm9n4GVdECGKZEWXOauWZPLOxYl4k5US32Iea5L+NCm7IsCLUQPaZIp3GefpWgTmthYBVGlVgl1g9MUXYZ+FF4CtF/G4qVXPjH8aXibKSgzBnMp1HQeQ1W4RQKRwXhknT2OLfBbZ0+Qjp/eH0CaZI14+nk1UOpVPmxvOVBHI69yuhqS7hsZoGKC6tRorADg7MY5T2VUIurGxnjiM1aA83Oug9xdsF4LhnvYs/2k1LURLHODh8znpbYplwHqjf18s8zhn9sSW4Nps15s+IYO1cGTOIaG5IHJwLlVagsrXUQf9/YvV5+pfEZz7vBdw6WL9C3ga/w==',
  ),
  (
    tcId: 24,
    comment: 'm is 0',
    ctB64:
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
  ),
  (
    tcId: 25,
    comment: 'm is 1',
    ctB64:
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ==',
  ),
  (
    tcId: 26,
    comment: 'm is n-1',
    ctB64:
        'orRRoH0KpfluRVZxUTVQUUqKW0YuvvcXCU+h/ugiJOY3+XRtP3yv0xh42AMltu9aFwD2WQO0aUKeidbqyIRQl7WrOTGJ25JRLtincRoSU/rNIPecFegkfz0+QuRuSMmOJUov6XZTE6A+/48X4aApOXofomqNzib0kO2BKZYV2YFMItphBCjgnH2WWFlCZvXAIdD87KCNlFoSvoLeTR7Oa0wDFFtdNJXU7VQR64eNrwX9evw+Ca2g8RJkIvWQl1oZaYFvSGmLy7obTZyuedRg2Pn4Xnl1AF2bwixOWsD3waRdElaaYoB9O5oC5aUw53MGb0U9H1tMLpz3ggKD90K51A==',
  ),
  (
    tcId: 27,
    comment: 'added n to c',
    ctB64:
        'sFbiUTx8Rw2JcDLUBul7WUbcrVLfHBZQ1hodewr1noz67E2eg00G2Bm5Kn1EDSd+UDmriu/yUEPpiyga5s4Kkfjfu9G0mY/lSBZxOBtqOVJEi2F65gbwagFDVhoEDtrzyXLmEb18uBSqR2HTjkoAfKZa+P3m6yXZGdi9knPMp2IphKonmU0ElhJCRUd3XF33VIOWIUNSLQdbjFXqYbBFg+tMA1j5+7kC3t/zC32FkrVwlN9PY0VmivU9GuqG+zbdabRDS6z4/BLBOAL1sDVRuo8gfUBgqfVua34Yx2brgrbObuB0f754XDwcJf5/uH3lADKxchKfpBppw84Od37xDw==',
  ),
  (
    tcId: 28,
    comment: 'ciphertext not reduced',
    ctB64:
        'bqQyC8W8rnCdDkudZ+fwwkimXFvAdikQ4iDqlr3qCI4gzn/7cmqP2H+jYySdwKznX9vgJbJw3XJJDLFkxGg4gRe9lWJL3ftwwfB/mKa5zPnO49K19bPnmmZkVop4iz8QAvyVRtazoPtfPPsU9weF3FQtu7r/uzt5HwpZBqzgkKPCnRI9t2jszlbw2/mZVvBwzi6+ggnC/23mBkrGJH+BxAZJYMUW9oT550CwDzYYRNnBvLFVO+2bKXRi6LrdPUMaCbYsdzsAcajXNKrk3gS6xFt7+FVUcek3sKNvDBvOWV7Js9NmyRCTGaNQEVagjCE5PjH8/6LFGyQtrJ+BPI+WhgA=',
  ),
  (tcId: 29, comment: 'ciphertext is empty', ctB64: ''),
  (
    tcId: 30,
    comment: 'prepended bytes to ciphertext',
    ctB64:
        'AAANopCwv3GhFBsq3GK1tCsH/FJSDLBdHznMynt8ItN5psLy2TFD0FcFAUBSeh5WOCQ5OLUx7D3nAUsBUTAeSbn6QzSCoCq9/ZQZPcnHAVflV3dqad7QHsvqxAUTNZXGEWWkKLYoRymkdGtH0rusqddDLDtWk1kc/uSI6zxo3bbN4N1hz8aVJCP5lKvs7jT1aDcyspk0osSYrUjN0wwUkXcYn0ju/ZzHIy3xi+Ef9ffjr3MZ4xFZl8WZ4tj39PZj3MQAMtQDQ20wWKXqZkc2YPDhlSgexuupl9KpUcpspfPBEnFcidodPfsgohlAWU7RCt6Q7XRSt1N1fXJBy4qAPDc6',
  ),
  (
    tcId: 31,
    comment: 'appended bytes to ciphertext',
    ctB64:
        'DaKQsL9xoRQbKtxitbQrB/xSUgywXR85zMp7fCLTeabC8tkxQ9BXBQFAUnoeVjgkOTi1Mew95wFLAVEwHkm5+kM0gqAqvf2UGT3JxwFX5Vd3amne0B7L6sQFEzWVxhFlpCi2KEcppHRrR9K7rKnXQyw7VpNZHP7kiOs8aN22zeDdYc/GlSQj+ZSr7O409Wg3MrKZNKLEmK1IzdMMFJF3GJ9I7v2cxyMt8YvhH/X3469zGeMRWZfFmeLY9/T2Y9zEADLUA0NtMFil6mZHNmDw4ZUoHsbrqZfSqVHKbKXzwRJxXInaHT37IKIZQFlO0QrekO10UrdTdX1yQcuKgDw3OgAA',
  ),
  (
    tcId: 32,
    comment: 'truncated ciphertext',
    ctB64:
        'opCwv3GhFBsq3GK1tCsH/FJSDLBdHznMynt8ItN5psLy2TFD0FcFAUBSeh5WOCQ5OLUx7D3nAUsBUTAeSbn6QzSCoCq9/ZQZPcnHAVflV3dqad7QHsvqxAUTNZXGEWWkKLYoRymkdGtH0rusqddDLDtWk1kc/uSI6zxo3bbN4N1hz8aVJCP5lKvs7jT1aDcyspk0osSYrUjN0wwUkXcYn0ju/ZzHIy3xi+Ef9ffjr3MZ4xFZl8WZ4tj39PZj3MQAMtQDQ20wWKXqZkc2YPDhlSgexuupl9KpUcpspfPBEnFcidodPfsgohlAWU7RCt6Q7XRSt1N1fXJBy4qAPDc6',
  ),
];

const _pssPublicKeyPem = """
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAorRRoH0KpfluRVZxUTVQ
UUqKW0YuvvcXCU+h/ugiJOY3+XRtP3yv0xh42AMltu9aFwD2WQO0aUKeidbqyIRQ
l7WrOTGJ25JRLtincRoSU/rNIPecFegkfz0+QuRuSMmOJUov6XZTE6A+/48X4aAp
OXofomqNzib0kO2BKZYV2YFMItphBCjgnH2WWFlCZvXAIdD87KCNlFoSvoLeTR7O
a0wDFFtdNJXU7VQR64eNrwX9evw+Ca2g8RJkIvWQl1oZaYFvSGmLy7obTZyuedRg
2Pn4Xnl1AF2bwixOWsD3waRdElaaYoB9O5oC5aUw53MGb0U9H1tMLpz3ggKD90K5
1QIDAQAB
-----END PUBLIC KEY-----
""";

const _pssValidUtf8Vectors = <({int tcId, String comment, String msgHex, String sigB64})>[
  (
    tcId: 1,
    comment: 'valid signature',
    msgHex: '',
    sigB64:
        'TwHgwSsIYl7KyJppIxkG7fgmOA83yVmpZpDQRjFtaP/OnVxHFpT86/xrRVNIZGiSVuT8gceOWD9nXQyUtElkdFHoG+/wGhGlFtXlzj8akQQ3y4o6UJaxn7FfRSSjWyPYnNuhLPW3GqwQR7KMVi33xVQsNM4joYLPfg4jGTSxcpR5nUSHeh1o7xuPBzYZt2GOa3wi2yADDZjPWR/8PU2l9YYT7NXs/DtAodAvQIkcpDaVzUwIiwWoBUyJxZWkfidIFvNThCJvdEWe5j4lob/APDYEkFUuw4ND+KzlAvBlMDsAvA7DIHEbIR/ekuV/65ATw2CTQklewNfKvewh5UrMOA==',
  ),
  (
    tcId: 2,
    comment: 'valid signature',
    msgHex: '0000000000000000000000000000000000000000',
    sigB64:
        'BljGj+CJVkYFbZvKQipk/kiBO04U8MjEEi5W00W2gT3GKG/94BRhfjUcevCg0sDyhd73nLc04eBVol+m/dwcB9oXtLI1xjdBOxhJwkMR+nIzH0wEWMNkpJFt6GGbiE1+NyiPrRKSb8CR9IUWhqBP0KUE2849s3BmOm6mEo/qhsLKlMY+DTTX8shFtdcdml5URFH1JKRRrLhcSbunhk4KNKSGE6gZyvPf0NUQyUDx3yHDNzkVvh81CaVX+k1aTp8nPoVGeWETPiSCwJBzhkVCKPsCRmOGFvwxu7b6fCNhuANZlO7GmpI/TAuwuoaW3+ixQAwjmNezQ/30mLERbI3mAg==',
  ),
  (
    tcId: 3,
    comment: 'valid signature',
    msgHex: '54657374',
    sigB64:
        'QB6wPNtHyogDPjAw9r3susj1yPwd1qE9I9N57ZorMJiR0T10/qnSHRWbnm2PN++iSJli4kVV9W3UNP8dMc5Pn1q9PyLL6otpHWoR5E77g+K8oVXmoWQyXg/eKohlr9XJ9RFhqdYV9ir37C4xs+WrZJwWRJDTHYjPrjW4Sup5JWkPkpoUS20vSOj7iUpS3uzRuaZJaZDE7PFYhpmkLKzRDFOvNQUU5CkeqaBY538QHjLBwM76YdlF97yTH4vRnnujFpNYpg5aiwEjvDGZuf3K/o5RnEG6Z1SRonuF5E7y13J3wQ/hByk8gpAYaRO8mpm2QNjaBBtk8x6rHTWSCYX0pQ==',
  ),
  (
    tcId: 6,
    comment: 'valid signature',
    msgHex: '61',
    sigB64:
        'TmioN14IaZC94F/Eu94tNo+NlqW7zxbZI5/N1FlC12T8IxfZD09i7IAFlJAkC+jzLfwyQUpCfH40viXtDcruaSeIHnl9uXoDQf3eRZucyRXQo0jhXcv+GweARy9SqIf6/8mIqc62d+HPVjjkSp1vJTJBftC95dZ/XckinvHzz9nLRsaVc4/QBsxi0C9d92mWJwIjBg9yUFzPvfTojZYeLndjcFSAM1FI7N0j0SAsJqljhg3HaaQ+RMcihQkrp/JNgYROYSvwP5wt3U5ZYGIvcWcvTkK4qPNsaEegX3BAAgdHHFddapYPrB3oCRGO+1KQPKN/EtQPbedN7LmluKQV1A==',
  ),
  (
    tcId: 8,
    comment: 'special case for hash',
    msgHex: '343236343739373234',
    sigB64:
        'OlK+yEtbQeCTWKf+JLt64Ms5NkN0yRHg0/AR8sTHlmf0PrcA/LM+RFM2VLPv2zfmJ+rxNS0hoYenCoa3myw0rj7vlE4+YdNhw7qkRt1GXy3cCyrnvIvuwXYZIvtdeqbMT6udGgg18VzXHMs/y1fFeKRqcZfatHi30e18YjXeo7EXRywzTDoY+4pXSSL1Edfr8DAgHddFejhgpq9iUt2vkNB9kKygP3A3IjQAwGbbHX/rkdhIFa8kMBkKIXCsfu/4mOvVxMfpvtGaqGKTqiV6mtClFGvoDnzmCByJBtJp0GvwN+NO4Yq6ET3PyY7KcKvtckncmkn5cWSOWNfbIoLtag==',
  ),
  (
    tcId: 9,
    comment: 'special case for hash',
    msgHex: '37313338363834383931',
    sigB64:
        'C0fTv+2siTI87w0nMDVnS5N/QQY1XAuqv2ZkpXswZKeJWS7F7EpjmXtvPdgbBRSni4gk7bKw/69F+K5kMs41Ib934BkS3w2l1vrZ9VSj1ptAKGZSbmkUtceK+EcjPTSCWYFD3W/GWoHfks/hGfOLDU+dGlGpmqVp5CzeybQqBZj18LuqG81EwZx2FCAuCuuq7/9/PRl2NeSQu6gZJ85JGlgQlSWT+P1XqA9gvDwLKnsQoPndSTDbgXK8sWQvbQMzKn2Qzh7cH4BUtb1PR2CZa81WW93SxtyPVPxtpeb+gKIkj5ICFrG7g214haAj2S7a1dILDkfPW+ssuxOTxiTrOg==',
  ),
  (
    tcId: 10,
    comment: 'special case for hash',
    msgHex: '3130333539333331363638',
    sigB64:
        'IMnUR+5lpM94g6tyTfDEVIFAKcgXjd0l6q+rNDRNbgaHfVpxIa8ix+UzPi1PK99CRQt7c1wzXr37Rh97INu3fGjESbeCatFGaOIQO2NrMApnWps7GsqTZCDPP9jesqyK7GUoQJ9kGdjVrJ7CdXrUeB6cvamJEvQwRxDTqJBT6/p6hDU8hrDEjupaVBr0ZE/6Ibdm5zjw2UzHlgBLYl8kT2PEFmayITMX93jw2dfQmhADy+Gyv+9YXxWA+UE5gFmgnsB641u2kHKM6FwuGS1COnG1EwCMKVgrN98fg+QKaZyIBIqt2BIRMis8m7RJrdsDfFU1UdeDXpDVPxoYg3ZtWw==',
  ),
  (
    tcId: 11,
    comment: 'special case for hash',
    msgHex: '33393439343031323135',
    sigB64:
        'fF4TXXZwpX2P16HJx7M6bgelfZV/el2VlCAOqpZHodRgu+vEDgA2p9dmXrrKn/46Fm+hQRxwQEmXWl5GtNT6A62/adGhit9ZUF5tLPu4LV0yt+Pc64VC6e2MesJI+feoSr8/FuhicmpN0YnGHWl52Fupgts6WykD840lWMwRXWSBlSUGGCoJ4E7CV7GSNfbG4sZYe+25BwkpjBQvoxdC9AHyLitLRG+WQrWYz0PU0pvQk09IU+9w7HK5f2v7CE9F6kOcTdgkLQWbw8GoUcZ9lDV/k1hwFLKGDX8ZX3tr+zmvpxIzjGhPaFAcX7mmfbs2VE5rrl9y3MhYFcLU1wtbqg==',
  ),
  (
    tcId: 12,
    comment: 'special case for hash',
    msgHex: '31333434323933303739',
    sigB64:
        'gP9cgli8DHSZPb3AumROBQz0chOmoZvIPV5LIICtzKdjpVkYp+GdhaDaOMXMTAuViIT8eVeNTJG8QDdWxtw1N0DfLQMw8y4cqRE2kz8kkcbn6aAep7zIcIjXhj4Ej+l5bZVex88dFmrDakMeT4WNk9jK68b/YKZ404/8DIjo7g6mVdTBpGNFVW5GM//c5okUx1pV8HHU5ZousNb7b+Tyi2Ot/FkKT1/HKBLazFR/oMSYViDUAZCD7vEV293Wc4R7eVQKS+5txO6N4mcFfjIcRKrgR9e+8jAjac/ykfbvqQ3el2cuw830lT8n8mzmLnclH79Qd/qYbatSE/H5SxnhJw==',
  ),
  (
    tcId: 13,
    comment: 'special case for hash',
    msgHex: '33373036323131373132',
    sigB64:
        'cO3bC5zaz4Kt0MWKFU/ywMpcvih326w+VZbeacaGrCcQp4yq9kkq8YtClWxFDcTrGj5v1mkQDVXgazQoxihSVCkfq5yAY0xvnIdNt3whB9s3cgtDmC2XY88095KDJl3XDwPkRBWOgnCVVdty/X0ToAQpAUDIBRGYX8WtJ1pyq/p6uHjPBD5mlDQOxrPL71co8sPGN0f/dZBmc75TgAp+rBekfeusHFqd027rupwjV1/+HtTM0v06S5kC9WOxfyvZY40jSK8XXhy5GKBoFpGoRER1F1BGMyXr7yxAST8EnGVQd6cL9CC1CReQYxVlcXjnz+YH6cIqI+Z/uIWQt1NBHA==',
  ),
  (
    tcId: 14,
    comment: 'special case for hash',
    msgHex: '333433363838373132',
    sigB64:
        'D/bjepqgM5Hm7IJwuSbBI8fmhT4B5FMDgq4ekGfCxEfy0h6k9rjP/qXN6tDnu/TCbAdBg5f33YX0u6wDdqoJlXTb0xQggUKHYuAJI4gUKzUUg7Z/2Kv7W3PxA4PTP8Ia7txqDm+KPUfxHIsxlCX5doy79Jit7inn1SYR/v+FlrHvIevSAzl9WELKz1cNec8LQwijLQlRp/v3lLhOVAy1K7B2ly8AOtWaNd63r4h77f0mzHsr8zTiQlGJeP8uSCJPiceJRze7g1vDU/TAE5VT06pHItDLFcXgrKX165Hcn0Y5qoExQDg2fCd5ulUhslC1raSOo9K8QaFoCQC8889muw==',
  ),
  (
    tcId: 15,
    comment: 'special case for hash',
    msgHex: '31333531353330333730',
    sigB64:
        'Ir7kUQDyb2TX2ZQYeEHZ7tWuGvBgFgS3LqAF+ubijPCsLd2XYQRu2h7lWUmCDFVFoK8/ztQCvdRj9DBw2opN/0FTGgzgmy6qFLvTcTt5vfAKFEFnzSFC33qoxaJL5pxMGnKM0EQhGDZYcmxXZbNnAfDWHSbQYrrsFutZsVlKGFNj2O/5k6ucbVpYmRmRaa2kS3frpiTFO9e3RbBTxVNV2ojmuD50Bp19flGWSgrWZv8CfsR5LG8Tnxuq7nad68Vavcv9Iv6E1tbHChzRRZfn48IYs2819X1LTa4/HB3uQzJZ6WHPacPgGUOKtg29uuBQUZ/DYg/2d9XOntb8Q4aOGw==',
  ),
  (
    tcId: 16,
    comment: 'special case for hash',
    msgHex: '36353533323033313236',
    sigB64:
        'G0GxAhs71fwYbu1cHSpp9+ZI11oDsPvWIQRELFWnB4Eu9jXHJpz8sST0ZNZTLyiICyb5G08/gmIHwLJUAboe7StIlXNwgAha3oDxNiDCC84AShV+cI9FC8YV/TXB0kjtD5y/3HciLYR/qBQ+hfPt3N27E3vHvbLOq62/+Kre6GqqohejUzk5/vHW9fO1J31/jvHKBxlHMO3uksw/ya3i+qYDEX5auBKtWjdUKeu5E/s3Du7/Nicnyb8pAc3zTG0/A8pa3ISXWewsjdZPokcWr2EHSc5GLxiaXDyUfkzGXWaYPqnvopJ91NkFTC4LlpQosYqrYW0/ldJNinJdJobRDA==',
  ),
  (
    tcId: 17,
    comment: 'special case for hash',
    msgHex: '31353634333436363033',
    sigB64:
        'UkSfFjZ2uagkm2PQNA2CMFzzapIPFzOJ8wQERQOz9du1A7jAnK4goky2JToW0uY1WeB0bwXG3dj9ZXw0wt5v7mLP0tTGxCWLE4t+gnMmEQgSsaBFc5iblpx2nSnIiOHmRUZBnRehbOmr68K8APiCJAHuHs+5quOfNXkjOPYHeRrNPX39PmtYTck4L1WJkGB9JvH0YcW1eHnSsNG29Q2Lojs3AV2lWcQfrUujYHtctA0YwhMQkRAqQpVVXqN+nOksx90vQbtesw0CwwURbA9lRk6OlYTRdX9L4qooFM5rOHzdeueKoAMq1ZNddNTVZlnoBDQq6jp4XWv7cMDLRIl5Aw==',
  ),
  (
    tcId: 18,
    comment: 'special case for hash',
    msgHex: '34343239353339313137',
    sigB64:
        'M8dt8Hqa5zNfXjGz0U10Esx5yHYf/H+1UoreLlCI074+JpliCI81aDD227RgxzpSYFfVdkjLxwnBTCPYX4XBGtXGzH4861I4vp6DgL14kQbNEOA0A2hzunuKyUcKAc9ASLSIeCWH4uXXtNIRbjS5T5w9IpgxFcD+lrQgY7T2/vWUP7yJGjIPCeYvNssabYN1KhxPprYoma//URivcQLhI/6ceypRzzBWZwhIJAvpOqoDhe0JPadjyRcm3rrxu5pI30vjQqPLnDNdKz75mdpOq5TRW6N7B9BJ+IVXL0fn3DO11IG1zho/izpCN7778E8BWpchfa5rFufYVblBPXwicQ==',
  ),
  (
    tcId: 19,
    comment: 'special case for hash',
    msgHex: '3130393533323631333531',
    sigB64:
        'La661dw0/ZGRZOPvlbutUO/KDvI2S221Xd3I/XA80EbhLS0hgQAtPmx5o2ceLHzhgBdsNIK6rMkAdtp3J8mwyVisQPVHN2tE5PJm3zVBl3mk/TBgPABC/Ec9SjfKPwaakV0tCrlbgb7lNmwFO5nRVswxsvPWiw6l+Y2khI64pN/Oi6HhZ8ugriWEdX5cHkY5jUaV3XqWQS4uHH5is0daZonFqAzGt8S+AaPM5gRaQ6q3MlMImOYPVa/0J6+yAehWlLYege6G5YlZoXTqh91/JE0pxha4XLQm50c79WiiZJ8e/EBZK3AEmTFLyAnU2WaJRtYOJ6+FLAL2xyENv5asgg==',
  ),
  (
    tcId: 20,
    comment: 'special case for hash',
    msgHex: '35393837333530303431',
    sigB64:
        'XEeZ6GxpjT4J2MgGEEyj58tgTZItQ3PXEZMk6Vvv2gZpcyKUZm6QCfnHcRsTDOUxsc0WyloUdJCjn4cms0gss/JoOooU0E7VkBIAXfedJQBzA2Df1A9tf5DsccEBpobwLPOMWY78M6YL1dnG1LLAhCWPhluOd+gC3IX6jC9Z1FMPvR4q7gBcPURv+PWcgH8GZOXmLzju576bLuo/j5jrK0SghIpwdiccqYbehZmDClmhKJc0d0EYqWfnD2PfG7gjdKGgj9kSIux3EX8q+XBqu5EjCwbVAi4qh4SRk0RkejsmYMtaaJ8GKshMNhMngEO+kgSkI5Fp/RT6BcNNimpuZA==',
  ),
  (
    tcId: 21,
    comment: 'special case for hash',
    msgHex: '33343633303036383738',
    sigB64:
        'MnU8Hw//EbGq5iDyH0sl7jLrUxlBPCAacdoFA9Mgd8kR5A+uihTZRLxXs2sF2FqbTi2S8mD2zeZ3ObbSUuSADI5clJn2A+ztf5dlHh7oeGVMC7IFujm1koWmlWGZY/fzbf23ogQFUrun/xPQR9Jz8Pwco4kudpJgnUOtwN5uMZHy7ljzBpUxUJqU3hE/wQw+XUyIYQg5SlXbwvpLqrBiPbNHzQ9uYwaviXPw8WZVjDGQHJRY7ydDMsFe2cSm/43wkL7LeEHOXNxAcFt5kneCXwKVgushiQ4jcSg3CIgmwQg0ECjJa0xqDdezfe/NgmIr3mSi1U5HSbBl232lpRXv9g==',
  ),
  (
    tcId: 22,
    comment: 'special case for hash',
    msgHex: '39383137333230323837',
    sigB64:
        'oiJgFvhI2WRC+Cu8M7+/CYxMrYWweRXcvDI7qtR5vZcfgfqkmwY3dhR8RIIQ1K3vfwb+9Eut3GclAeBET+iij4cfSfbsY0v09J0T5Pc8gyyXi9InvB6FgEEiFXiFyHRNMfd3FoqM2+ekdCNmzc8LzlCg9VDMFynyCJySeZDZT3PMliryXXCh/E2m34RX3bWklpv8pNKxlkuuiCJqsRBH2ntuet+PltvXcnR/Kb2bk2EkSgS3VY32LYSCj3qtLlYvIwapaXOgaLF2AIsMdTTuvwrp95eaCQIhLU4g3PFiq1HNVZRNm8B2kjSPgwbKkKgDBtQE0hckoo773SKOIIDciQ==',
  ),
  (
    tcId: 23,
    comment: 'special case for hash',
    msgHex: '33323232303431303436',
    sigB64:
        'a5pF7FF7+DilNe2T+za7AnRxsR0g0L9rHtqu76JbzN9YgfNECaBC2tvkp7PEG/JKvmbB9/N7krllj1nFX6iKoWMkZbqCRcXwyY0IL8q7Xp+4NNcno1T4+Kf8240yMHJUcqak7Lbz2XVAdz5T60U4OsvkvIEWjiRP52mxp9UiDbyvgx5GyT9up8ou4wzpKB3ZZ0/M3Hlv1hR75L2ZxToS6s/UubAJcrBTnj2UuFkRaU6pjydJa1Z6Kf0wh4QroBQCkB0bsbprPHkx8TKf9WRJib3B9wJQWdDQaVF/u2gsC+BJ7H44thSvHPnMN+q3TiDmvKRo+T0/E3SVV7cBKe+V5Q==',
  ),
  (
    tcId: 24,
    comment: 'special case for hash',
    msgHex: '36363636333037313034',
    sigB64:
        'AZJsv5IZD+fM1/hYwmADanqdVUv2NqgtQ+3T0s8PX3AGwuDW3EPHxCfkmUDNxcOX32aEGJfT4RjPqG9RiMVECf/BaejxksOoSJaTHZiuip6DB15tq+TSilbwqSgkMlEasJoaDtQgvmZVIZNqHJg0pFaZfA5eLB/FarRZJ7YELTVxFjulnZlLkCql7UFs7/QxP7HGczTte+cV0ulsBF1sC/0g8vUEDgn7sHegH5gjhMzYg8+i+iXTUyB0ZyiuUwu3lvWubsLDaq0zRM5pBFt5MFLPOlaSk6LSMuqzeIU9xAMLkeHwjDE0giS3dOi3Gn4j53QDyybR8rG7gAx3KGBFHQ==',
  ),
  (
    tcId: 25,
    comment: 'special case for hash',
    msgHex: '31303335393531383938',
    sigB64:
        'NjyiPsfZgKg6XzZ8uj6aIiWzo+yvZDS1o0fjuqXOXqJ4JP7HJ+x7O6LUHNyXI/XP8+ddx/e5IAuqosArTYOZsXYKEBEjHismutkyYgTFB5rBwTA6wI+65C9qQDJAfoeRX6N1nEOynKB6GjJZ++5CdLY6UoYMY1Ekb4wchFOOXm9q3X/2FSrMpN7d2rFGolu98AduKHns+TuvnWR7Ms8yqeYnGO7Fmc17UVEKcP2YmndCYEkJJiHCOGqCdxsGpMW4a8KP3WMOdv5D8hxdIvpjAB2jAO+Xd8ncQSEViEC9CEOU1gCm2yhLHncRErVrYzZPAHzXFmaQLKxWMjxuVJTVDA==',
  ),
  (
    tcId: 26,
    comment: 'special case for hash',
    msgHex: '31383436353937313935',
    sigB64:
        'Si3CBduJnVFEe2idOtYBAD6vtwpRBRrk5XDFElr65mQnBW/CyfcbxCYQ74W6D0michJH1Kd8bcnwFCnC2bkJ/ITfsEm9NRhyMBp3NhlVlqHEnMsbNnVEoZDRiOTmZ0lzGnYNdqoRb6ShiWZamJdbfsgD4mlf70Lq58f44nTk+xyZqw7rx2rWvI12jS39WWkYHniz7nL6kAwxUQ8HGh2ot1ieSeJU3ohQ2wKxvoQa9HgEWoR/LbkSakKBiH4CvrWPHwu+Z8nHrPtJteTsT8du8wZUtdP/z833zJEsXh8rINkb3WEU0lQFq2UhXAXErStvrmZirlEw0XZSzkLAzobBUw==',
  ),
  (
    tcId: 27,
    comment: 'special case for hash',
    msgHex: '33313336303436313839',
    sigB64:
        'RaJVCJOCCtUR6rrjUDmhNFc1DffsIc7cFIRTDcN60zKhcK+LswXkvW2njPpDggRd374kmaGdUYOLOlU9eoScSeKECT4fL+SyaSladfEtzQ5yennB8OnNKonilaNVpS2n7h3CVH+kPZar7xo7USG8pnz0UM0IfJ2QTPeXg0BXM094jJZ2Ok/wqJkGg2NiHZATbrUwwyBB7z7el6RL4TfQjCpwGfMfjifhVuUJInhgxyPjrvGWhaXjoQt432azjymdYLIzi8apQ7wbL5Jhl3704I0ba0LeF8TGUgmdN3p6uYP/mDw7u8qZ95yBSPKvqbDxvuUeMi/8BbBR4X0TKm6QxA==',
  ),
  (
    tcId: 28,
    comment: 'special case for hash',
    msgHex: '32363633373834323534',
    sigB64:
        'JY0WkyKpVGyqK2gIm0gb04NIFZ+p7RktLrYIOQKVUqQg1bJGRMM4Gl/78u1GByl0kY13fxxTrVH5zoqRr/ldvNgX9Q7xPr/J77bDaYffqqluN6qJ3XoyNIkGvMIvTQtRBMQhgfdpdGUePO0g1UEvcEZ9g0y0mxt+FTL/QX+R3PZT8YxDpq2f9EaWAIkPg2xVOWO8I3nVvXmtM4A19/Sqaif72SS1vI2LU3Pef0zax1y+C4q9OWHbF7gZ1GzLTM7dzbNjYwnWdUxtgqYfXZub+r0MlId3JkwROMb7YGT91aeX5VHB0OVF0dMtY+Hr38t4J1aSy1BxeRAxLamRcFLPUw==',
  ),
  (
    tcId: 29,
    comment: 'special case for hash',
    msgHex: '31363532313030353234',
    sigB64:
        'gk0DcsQCl+OgBZI2qT9g2z0lFN7+QJv6ookPTQTLIQQ7oYcbg3T6UfHE1zktDiRCIrHszRGACeRrv9KoS6yehN3FEC60UI9bnXdFD3rtMcv1tqQDK7RP2Ai61APot4rzdW9HJWPgUFJlJ968HsSez11cEPJ50Gpdu3zKGIuiEr6f02x+74sYdAXaUN/qFAxLYE3DE/KJQfLERHFDoUILMc0jZjJS7AQmyEZa3lXOy7m5z0+I4rS3yGzF4sak+yXFWDWi7KF4D727izVLpRLUEuhOc3ZOBVUU4Q1+oyrX4aPCDfxTcy2F+uQMqVG1/Bj5qyHJAB2uZ8YgC5z8bRQlZQ==',
  ),
  (
    tcId: 30,
    comment: 'special case for hash',
    msgHex: '35373438303831363936',
    sigB64:
        'g2eJPVrXe+JKc5z/2qe9QU1mRCNX25uzOafOhitAA2PZ5wFKoc7TqMMdZfJH6WulZJ32Nvt1nfBLemLaJ6ZAJbu5cZx6sddNY9KtWjJNuHGHQuVDi3gK5jBJm+oGXiIV35MT/UWleUHpYyzmb+E6U1mQCgrV3pJhrvahHDuYvnZclKbST7fIj97J1vpS/+l1kX07PWh5TG/ImbD2kBFz+pE0XfFfHQjbqg7XfmkvnegNZnCpW84bAUvuundUO69AkvSyFYofJ7Ys7bC9PyzdOB2aRrrhqjTCuMNqZdTkT6Wqsc0YjUICIn1v1Td3aYDr5jbdgdO8B3W6sjzNliPUIw==',
  ),
  (
    tcId: 31,
    comment: 'special case for hash',
    msgHex: '36333433393133343638',
    sigB64:
        'mfFJ6ZQNKm6y6CS0iDjVbzg+RQPOpx6ezsrypunWFsHpQfwPiZSgNzymMl9t4rdr4EPkgS02HYnM4WbnwPSujgwsiqBT6+RWjgxUNKy2U1kC3ROQFEajjXkF7vpRoiu1sqBbJCsGFkOosVOMNCJVQ41GgkxDxd8fuEYxFHucxonXuCjyvVq/tIvUChsP9oZurf2ViKA2HZvGoHa5eLn4VaNnMiB4FsizxCaRTHPJYTylPvgmH8MNx6Fc98hYYJJllGYmAAoUZdQbB2rJ3tk7huld5YwaTStc/tXTEbbyTL8lf7A8R+RDyrrx52YWf1JOb7Zl5C7gRhRPJVRNRtNO+g==',
  ),
  (
    tcId: 32,
    comment: 'special case for hash',
    msgHex: '31353431313033353938',
    sigB64:
        'INBE8EW93bC/6ZSjS1Q35hRG+VaPPH0JE3Qwz6F+OSmri4Sex81jIHmoj5lMD0oM4j8pdlld8Zi08UMSBcKbP6HTeYCFVEbSUyfuZpMkw2ZgIsAQDPG/hVyHdPOqSJjaznoWaTxhTqwAyzN/BewliPZwNww+5A8p6OkA2hbR3Siq6wmPjzuRjFYvjCUSryOO1Oyzvkrjk3TrY4sCFBmj4AiQpO/3CHb6vXTuob1W3gXcogiSjUNOc0LpF5Rx6VjiNaKY817c+a13QR+CTVxTtDCM0IsEQ7WPxahoOZU45SlNy9LpTQLHGaqRrBLDg5vqR87GSWILcyNfNo/V2XfgMw==',
  ),
  (
    tcId: 33,
    comment: 'special case for hash',
    msgHex: '3130343738353830313238',
    sigB64:
        'TI1krqvS4SyPLj0xrD9Lhhcjq4+aUsuJELKY+jpzW/kShOmtkr7zmVoQWP2w9pYUPZKpnGnCM/YPZIc4gsHJyo5UzQM1CASqwxl0fFy47G5C9hAEdBWBEbMFSFGeAq6as5UH7+ULiyEsqoIwXZ8tLEOy91xVOLD/6UI+EES1+gW9Z14a++bSLnPO2N3bOgDvNyERNoOL/NN2VSA78sgwpi8scHAw4rlkRD3x6iSrEnH9BrPWwat4sTN0wIbtqzYmesBlv1rXmdLyem9LrnCL4RA4QaryH/VHR0Y06Ux//si0vfgc0Azw8ObyNM8tII4q8uL+wAGUTpREsAXI7ZGZAw==',
  ),
  (
    tcId: 34,
    comment: 'special case for hash',
    msgHex: '3130353336323835353638',
    sigB64:
        'DpfilFg/Uor2MeRMAlYzRGV+1HeDwRmp0o1sDzm26+pA4YR7ny/icIvt9E0gN+9Lp0ZMYwuOpb/hxm1LhymyD/0i+1chGZ6ISzsxTtGmuKvxHHIxTc43WsodAqq3c9iIMNG1bob0WxhiSCJC2f9XoUc4dsR2wz+4IoQg86ajH4W3euw6jWCzg+7U8H263hAg9a/MCBMtBCMxnoX1EjW0ql4WwLGD4P1lPllMaxfyXQVbQQt4yJDynHlmqAlswkiQYIQXbgkK9QDJxdkjWi018jG6503rm4YKVB0ruTP/CiAMz/jqNkLjNQVizyncLBEAQBqa4MD14eZCCyGeNEFiVA==',
  ),
  (
    tcId: 35,
    comment: 'special case for hash',
    msgHex: '393533393034313035',
    sigB64:
        'gKqU5J7oJBkQUMi7qnOzUv6iMRiT2LjgDmGi0UcBeD02ThX8CQNUgnR3EfofpyYpRg+v2yNHRWRSdEfgwFviuoleLdGFO55gea/BRk98homyrXT4zSu7x2kMkb/iZxvz/bGkOSfF5zEj9NzduN/58GvyVMos2goDmTnOry4ZbyyyaO6jfFFdAILl6bSoJxnG9d3W5qd5BUMlwaxF1sJZnyyD3vUIgc2dOoUIdJZGySlq4kKalvWA18/FSy8Icm7TyvfD5as30yr/MJsfNMG4134tppthnjgErmzkOeeW+GNA3Qu75+qCOFfZ5Osa63YE+hb0sGg/eKglPQD+21tgJA==',
  ),
  (
    tcId: 36,
    comment: 'special case for hash',
    msgHex: '393738383438303339',
    sigB64:
        'HhDkE1eWRD/zqBW+TIc/n2FnXIUTf/Q5f2APT1/3ljSqT/3iGVQZ/Hisgut74gb5FEOxLXQ0V89/2/rG1/Zvq+JvukZNf5hMalArGcjUtjTN7ZHUKJvYTqey/fLmIpv0e0D+s2hpL2Anfu+cAii9MVoyN0WBB8j7/egw+MMqzE0XLo7sz6wZ6ZAhz4EiSH+TF1mBv5t5f/hpFTuK3artHxhKZ3/WlNiO4O2jlZuzoNj2bDYWWDWesRfqqR8CxsCIn2n5oU+tkdL6RD0rsX86qkGShUbhY+wtCexcyXWMfNoS+ylpLwmruYehNYkvF6+seAFGJCmLGveaUj/Ay96xIA==',
  ),
  (
    tcId: 37,
    comment: 'special case for hash',
    msgHex: '33363130363732343432',
    sigB64:
        'c+OUaKVkBxi7VvJpOcoYQGmVATzRCnpy5l0uax3y6EHBpzlBNc4OXaSoML36rFvFstjdvmtQmKPZ3pbMY5gj96GyP3aboY0NR3LB6YmJGk1gqVvNQhYKeJMTYVItoc4fECBPV8UZoQwsye4xRaCirDHDezteVXKq/9pVnwWmhEArtcOyjGoq4mMhQHOZlQjZapbDC/Av3j3hYtk3xPKzH/3rxC+SZ+YhhV/Rjrl8DPpJd8GjdltOvOlVqchxMLrvGFNJdAexkivi9Dtt6veRDW+Pv6l9hw8W4Xo7nBM74TkehH4QMJb+5JBfJG+su+jJX2LRXzAssn6NS2nsJJr0vQ==',
  ),
  (
    tcId: 38,
    comment: 'special case for hash',
    msgHex: '31303534323430373035',
    sigB64:
        'QONQQoTFliDK8UXdnyQlw5xmu04Ner3daUuBC+Sp4vco1wZTEBnn4HKTBm3g3Wx8aMzzL/LZHep0xZLFBJFhSFUcmd3V5OoKkGUANBsff2oDxJAYJ/q93/rx8CgTnbUpJVQYa4Z6ASUg1VS7xCsdc9UrOXp8MQ59GVA38V+x/nKfV30YR4lENrmCjspP6IGUXBo4pAgFNl3d9s93CMuilIoVt1Z1fWJG2tkJhSIuS67MeCPk5+mdVoqdoUSltVYiCq4wuKjZFqBQqGnHA2hgfdAJLKm1oAhl07we4OwG31P5goMnEn8zqXeW9rCyVfHO40Moz9LKHqPmktCpTkV+zQ==',
  ),
  (
    tcId: 39,
    comment: 'special case for hash',
    msgHex: '35313734343438313937',
    sigB64:
        'cvf0vwGmeE+s59MbGcGbocdbFu/0GfgbOcHBfNSJ7K//2y3+szBFz2eaRVM2vWhprmEQkENocpO/mO960Dr+bnHOTUMxl0PAfDE7EqcoyKmCVr0f1zUVLR0sg94ri1fPm+1Gka3hXqvSYTd8jia6sD0NoFUIbcTKWHC9zZ7z5+CXO+hxc4o+OJ13TV0E1xrgo74DdGqkt/IK+7OkTZFjy/TmdeNtAfAWCH1OfGiy4wIPb602OUiASwSU17ONKtTuEoi/xRZrWa49ssLAOXH9QtBOb+y9NsumOQ/dh4tnosZWWngmZxFEcSEI43rb6BmKK7OjcckNjGiA28yUjLT3dQ==',
  ),
  (
    tcId: 40,
    comment: 'special case for hash',
    msgHex: '31393637353631323531',
    sigB64:
        'CEz2Yo+Plq2EIQUZi8MKcrw+pKpLsBF2eA84T59O8tybWR0ELFbImOSNRoImqaNhqcjgsnmG/mSZES2fQl4Ix3jQHTsiHcEQQRAGNz/5A9eGeLWwQxm1+WrRTROV3vpKUX1cpzB5g6eBkZKufYeCjtpVORREz7c3iJ9HlDcRKxpFxoelY6B2YCI9f6GZ4JJNa4DqGN4gGm2OCKgN3QlUAyzT+c4NhdAYCgiojYE8btKJ3s8/HBUUre+almIzTW5Rd9Pc0koqFwplVdIYqjBjiiBrF4Pt70OutvZBkvL+xS4vgvTf4jcmcZ4Wo++HOuN0iESWNIM+8rdLR2b0zP/rKg==',
  ),
  (
    tcId: 41,
    comment: 'special case for hash',
    msgHex: '33343437323533333433',
    sigB64:
        'SlEN1u3H6up+6TArAHhEQzsBDcp75K0SqBZdqT+4/3TuW4NnaWCKHiB+IIp9f7JgbJ8L3PcTke1RcRAKtzjlTQGApilwbbOe+4i2kHg8qa0lI0vNbOCSCgH3TJr682UAQ0UZr7Po7StlqUcpgQGnUbpGy37lHDeQPWD2rIp/O8cm85Tf1bU8EtVwP9cZqslYkEb59AZIU/3kySN0wdpPrSek9gPPI6nsTuR4Z38ADOGP63kbEwwDfUNHq+NpAVhnKPs7CSYszQ/reaph6zUDKD69tJUxaBSnTHT1gZsWXi0O/WXVPk8ec9dtoYR/j4uVVnhDe0WEv22KiikWhKGpmw==',
  ),
  (
    tcId: 42,
    comment: 'special case for hash',
    msgHex: '333638323634333138',
    sigB64:
        'ErBt8o29uMbDRhDryoxqcwVY9mab8WC4CDtKGKTWQcMz13DQPFpqFl2wcwXA0N62chNV1MWWOgthS/CtUizi8zn+wwHGG9NUDQp78pXNZ6ergUAeOvHGblrE136VyLXQC/Eo3R9HqEereK3iL23bFY5tpGlQwT7rEJIb3ztYGFBtY1AggQU12wPikcUDkC8lzWfi0vcxEi2fGMcRjs42mtqs4cdCIrRwRkdtb0iRCn1rbcT6UoGZ1UpHKC5ZlI6ma9xSud+tbSrTTxkBey+SnOVoSrWdMOAlK5bHYph8Ncd+ua805Wj7eiwsf2mM1IevGFLhevG8KyX+/9MTFabOrQ==',
  ),
  (
    tcId: 43,
    comment: 'special case for hash',
    msgHex: '33323631313938363038',
    sigB64:
        'KcAZhyZqwBRIfiYFLBnN2WWJZkRBlwJb2ijI1Hpn9wF9zjid7GGdYcAffxdY+NVQ+dSqmNar/qau2BQ/pBQ8hT1K8ro8XF3x8YEdMVHTXGurCeyUq6AZg4PjJpVaHOVNBkxtc081urexjT020f8KzkZwHH2wBLdctEuhvNLc0sx20bRs/ZHSsvWwMpYiSo5ORQAxoyq++GwfBqAItWscPEmbjrlRzLzJQE08vGjgsCksTRQQMNbz2xiADJh8NHMOaJpD8ENv8AIjPafovlskKrsTI42yR7CzmvMGQGbT1rRNoGWskAXqIaGs4rjKJyn13i9Xn2byAekbzDHVtDDjIg==',
  ),
  (
    tcId: 44,
    comment: 'special case for hash',
    msgHex: '39363738373831303934',
    sigB64:
        'QAAmRA3Dj2HIc/Dk7KFS1y5CN6aFymkJG3GTjK0iWfoEWvgdmo5Wj3Gy9CubX9uoa8PV1d2F368sEoIAv3hrognHg9mpzNwM3fz+9Xn2yavEqktO9B85E2/h2WAEd3j+KXEr9rJ4FwaVVKwQ8oU8vIJYgr+tmEXvMEwX4lh+EkxpeUJ6O+gJZbJbbtJYeHWM8zdsfsfCu47PJSlHXtJKsuN76sMwf7wrwNUbOQBdqf6H2EjLwfhiXUfX3YVazRsfx07fB3j+ZJiS8el1ARCt3n42BvMlUVM4RaXEVFPpwX1LgS3tHJzLpwKh0hSMZFR/a1O4zfhUufyexJPFKDDXaQ==',
  ),
  (
    tcId: 45,
    comment: 'special case for hash',
    msgHex: '34393538383233383233',
    sigB64:
        'Xqd6KY0kaClidG0R3FTBOKea2hxOFDG9BrrZesTQQkpQC3Uyo1QLZX+TSnIy+YjuZZwCQzN9eqrVNL8V6qxXNRRM/9oZ6WWZ8dHh4YfabaX74vnOfBJAo9Kqo8Y5xeuO275Or2mujfRShvhdrCfu0WKof3Hc1OcKmWDnBuak47XFr+ANdBqXQY6J8PO8RBN/BpNcdnuwQzij3sWRc1HGUlHXSvXlaYJI60mNz99Jiq4D6ozIhZO5izSYhBe6aXvf1BkAEhblexgngdB9Ov0DceHeZABPr6U4wB5gQJJrsZPDTzuoIDMfj87v2H54+gmwev0NEWmT7FScs7fxBDymBQ==',
  ),
  (
    tcId: 46,
    comment: 'special case for hash',
    msgHex: '383234363337383337',
    sigB64:
        'ZWf6OpdsRyVV5FRyu4puz+x+DoDoAtWLpTolVmkQHT02LmTMNGCULWH75hd3LTgd00W3P0vTdnM3WCOAG/xtG+ouDpzOXmB6/D5mw9olyyniM1nNk2Ju/P8ennmwp87bdbrbaeEKDMCeJrNoTqEePEPTrwQNqHzOWx4wvb3Nx73+u+W+VULhi2KTWwwr+LPPJQeq8r7SCb9Of6sfze7UfJ9+Kw3S5LC407K62TaPWMbeDOYe7vubO5jc/niB6B5n6OiQimxxAR/2nOIfzDE5ipmATJq0j1C8vKgBBKi2eoADiAzcsRTBMlXXsdHc1/CK7qrQZjeqoFHLDq/60kIN9A==',
  ),
  (
    tcId: 47,
    comment: 'special case for hash',
    msgHex: '3131303230383333373736',
    sigB64:
        'dC6b7kYu7P7z56BdJMSYJZ5Wxb250KUqqiTgfWjJ79zWTfpdPUTOc8GXGIqRaOx6raBaOq+40+jEWy0glPKy+d9hJenwpcEp8z2xOH3693JM/VSPCKlFk4k1WMNNnmbTMbsHGfxzFSJB8+MF0adgQyjBLmW+NCwPSdBlDksyvY22W4Z0wyhFSdS2hT2zIMqw0Bkoeor68khtdJuLvdgDeEVREtXVQmXF6UzD3rqsgKbj8LpH5YMRvQ8EB6yQs11mqKpDL3vFnPD2/xNIUqM/mXokxzeBfJDImyLPMT0w2bna3kE3H41qvsY6jgFTK01MUE/E54q6vfMllw9Nxhfk0Q==',
  ),
  (
    tcId: 48,
    comment: 'special case for hash',
    msgHex: '313333383731363438',
    sigB64:
        'JQc3Pyt/NfWNnqMcreSC8ToGb03InzipNZ9catuLQRnwpi+tEUQXQxpkCIaaIzE4bc7eaWf84woGIW8UZLKobxMLTrZO5j7eSJaHyC1XjDMEb2UwsfJ9ZdAm+UmECfyEWPeqYDLWT2ksFj2urhJLLvh5xTYNeJhTJ/tvINuMzMMu3ogj7QUxPko8x3hOoCmkKxENBxhjOOmtz+4ngm0EFQ5dgbsCyxpdeglQaI8hOpVe8nA6PdRwKrzbap6oWmx2S6Ynr6NU3dmNIQigW9w/bUdAqyTy3DBsHtmlX+ckUHrVGFX8grhu5gAO70mRgAA4H3F+EramlC/rExPKxSVxLg==',
  ),
  (
    tcId: 49,
    comment: 'special case for hash',
    msgHex: '333232313434313632',
    sigB64:
        'gtTUrP972wc8T5IwuB+RD9kZ3R+Hleem6Ls7lov5L7LWK1kggMO8bjvLwUM6Lzu08VSOeK2Gup580fEbAxfv9MPn6seb+/Fb/TiWtTev3T9BARzrcW7bfPY/Xbd0w/UGVbE+XFh2BuvWAE7cFptoAkJeIKOC4k5U93z0tq3w6FaM8si1iL7l/8/JAX5nqr5zFlME6INjUYLRn0iVlvfpB5wm+petngLuQXFxebwMo7OA+eY5BSrDYIUUojU4e1k/1kcKOu5W+bjXO1cHzrb2ySbsxLjtnNdbjZqJMfciUeNmQVNy+o+8zkLXfDU8qSb7PxL2BUMRHL29sYQjgvrSWg==',
  ),
  (
    tcId: 50,
    comment: 'special case for hash',
    msgHex: '3130363836363535353436',
    sigB64:
        'e+WGFgDTGWvWEkFhwycqs2FntBN7BwW2SOk8ucrYpL43EHsqtEn0If1XpVvD/pxvtrgp3W1vy+iO7Km7k0M3ZP0KiBExVaZ6X7UU+yEBNy5tz+k0HJU42Gc0cqDnXAKMzaSqLhD3k80OEBYhZ6mMm/aICnhlH3d3TrIDOfOWjpz6t02sImHe0RHAR8yxh+Ed3yVdNpXiUZKGPWMiV0RNXkafzw7Yj9yVTulBZNcCGO8DPMWYupdNilO8vQHeMz1OGF+vhbhqz/ZbKfFdlzId3CH5r6zKZ07Mzn/OEoe6UIzCpVxTSixdZ4uSuG3QLeZBaEx8iw8Uhjz67D1+uEMEhg==',
  ),
  (
    tcId: 51,
    comment: 'special case for hash',
    msgHex: '3632313535323436',
    sigB64:
        'YCRAq6mprdRxZVX9odvGqTQiTGt2JDNIXhYGIP7hYH6QeesmXdu/r3X6JmsZ11K3ch1OpSA+4tyoQPB42tdRfqI5IULkqQhkAbw/8Z7Vt2KDkLAXW8mCZo/Ibi+rM6zxfzrCKdEqt83Cn/uYZJZprj5kQ9CRa2EUiclkLTVsob/TruNdlr+bx6m2c0vl93+W3fK5yzZmUGGcU9xbW+rcfVgV57NrWPPO3i1H/yKMrM4nibjYde2u+bCRm9zLnPkKe16057mWIVyUPAF+JNHyrYw72ERmjQ3rVm1YfjeMONVH+KpHNGX63shiT9/x+YDJUGyhLrmZ8rjxjw9cmyv0YA==',
  ),
  (
    tcId: 52,
    comment: 'special case for hash',
    msgHex: '37303330383138373734',
    sigB64:
        'G/ZbElzPIeyIlFdrtGYqOepONOO9ospIcYxWcZ0ewNmgZF0GRAwtvpax+F/SAgawASea0nPhpla1VP7KsD1Yiq+oy+lXpdWMl2+F//vhVbrPePejl4gCehy948AceVf2vSuXCKxdZhGoLkPxNj9y7PRYOjLJyIf/WvGnCw8IFds9ifbbovBsvLGc/EmFGwIggygJoViumoqkUIiA8RaaMB5wlqt03UR3s/G2JC+LxlkeYbtG2HHvoLdINvzezzccBM94bJiZ2MDLR6y2eQMn9rTtzOSx/2UfumHERCrj5NmiNgHKj4rqjGBVw7HK6P5LUGdxpLFeyNLB0UHc7S2Qig==',
  ),
  (
    tcId: 53,
    comment: 'special case for hash',
    msgHex: '35393234353233373434',
    sigB64:
        'n7EZ/7rqsfM46zyNta/x4TMQFyz7e5dzYgqftuhFTwKYQMiK5PM/hVWKgqm5vCuapM5tSfU0P3kBH2fywvRux7eHKZuPudDEahiszjUwybiBUwIpZNh9/b+nR5T1Bno5vz5EXM7TWL9Xu8RbeinlULX73AqpHRtNt0sR2Z6ZW6LhrHbA+6SW+pUBa4yVRBBTKLFLOj8c1FMUq2fdh1jfTU5moB3IncVB6dRv7sbRRphGx3jYiT05ozfTF/Zu13JRlq9uh41TZj4FuMbqIVJk0siXQkr5wwruUCEIa2y220u+J72pnpKUad+Rkrvf26VyhksV9GiRbyX3u4fT0C85wg==',
  ),
  (
    tcId: 54,
    comment: 'special case for hash',
    msgHex: '31343935353836363231',
    sigB64:
        'd1kMFDe1ZX1N84XAxjng5O7PFN8m6J1nMDOUTFk4u2sXcrWprv35HBlkHB/cqYg2vqHcghnAHtyerJavovBFh7duhSh/eFGM8/vh6Eq1dKk1jBsK4/WoQzgvqtFtCn9Yp/1zho5Kwt+lf4umknNKaJ/AtOsnCkJaaf09/Kf6MOCZlmhNvn+VnfYCVknBtFsGlzFbmP1m5YftCavUPwzPTf962DqKKacBvnf/h5gsO4KLSEELe8J6oB1lnoiq5vCd3DsiH60VI/cuCATzRRjSE8ZbR/I1/WJkGe3QyTc06vEakcC/jEw+epyVyPZvCmkObX73W2uzCA23Wo7MO+hoUw==',
  ),
  (
    tcId: 55,
    comment: 'special case for hash',
    msgHex: '34303035333134343036',
    sigB64:
        'jPAtGdfcXwDsKTgiC/QAvvogRP1AM+h03e5bmx9xlhuxUeZwdD428WfgKoxJsieTDiNuCc7CPbQX7KGHQPeMdS6Fh5wywbPiETnvkp6ZFJ/LDs8OM08kJCeAJz6e8Ik99YmWvBVnea+q596lYyiHXNhbAwyLTLT0Zqh8RJkm2RM/RS/3UQ/c39ZvD8punRqEsvuafQAYhfUu1jruOiIFmWPfEetqZ/EQMNKEHNuQ06CWc582/+0etTjBsJX4Fy38sbWjJUaPeKm6EeAo4fymd1juD2anxwAvnUsxeEuT6Z6DjETv7YgXVsWTR5i5uTS3UdQ0Nib/xodWdvQ3MFE1HQ==',
  ),
  (
    tcId: 56,
    comment: 'special case for hash',
    msgHex: '33303936343537353132',
    sigB64:
        'DkQ4TX6WUhNAyfAq5+MgY25oXpZXgOGR+ba4nfjByPaACMFpGz5wbgFZEbUZ8IgTv4+lN34uwquFgje529RYonfl5CuuDg3tOffIxPlf70YEQhfS5KZGMnQce4TgBjoTvpI4Ckb9Q/Z2TO/7XYoy6wvzr3r5o7TgfOViYqTqPqLzq9Sl63GEmCADH2EzXk+4JpucIByPbKZi0irhvJtYNKKRyrhkyayn4RIN3MZZfv7l/j/yvI9we2VnYDtTa40X0/DwvZznSlNcIBL68La7ulRKN2rzOPglFlujG7xfiPqGuousAvQDXq7UcIznlyVjJyKWCXoTKWiqNwMK+OPF5w==',
  ),
  (
    tcId: 57,
    comment: 'special case for hash',
    msgHex: '32373834303235363230',
    sigB64:
        'kFgB+hHzBmyJ0JdqMD8h+X8ELasBAqBmdj3akHrIIqI/m7mak9qi1BTfTnEi90zerllw3BMs0P8UHFaY7s9D3G7RyT7W9qv4tfBW9nTpbcmmnik1EAGVFd7PPBOWzYT1qOputqgqkZfcivGP1HFa4k8GOO380cEsX7r2x8mycOkYRXs6+wuaS+HyOEEOhb3XBy7WhLHbLZbgrwK3OIYkEHEyx+EgBB/fC6RqfwwS4YuOctz6Gik805mJPgUwgHc6W55wPm1r67+4H6I9qBRTKf3u63LWATC/BXg5znWM5hNrxGfaqO6NydfP25ZqlruuFaMxZ8EB8/vdwWTNwOlOBA==',
  ),
  (
    tcId: 58,
    comment: 'special case for hash',
    msgHex: '32363138373837343138',
    sigB64:
        'Nmq3rg/Ch1P3zI5xETmLeMgyPecXflH5tmeah4iIc/nlUKq6n9fdJfLbK1IkZk1ec4r7mMv3suhtLsmhDmjPyCKK34ZvfKzgxtvNOB6mLc9OI5ore7/xuD21eQ3wnyuL2qv0jDi8XQCRSWGu6nPG5wO954uAbdQQR9F5m6it1xYNar5Giu1h94yrLcc5uV9f8rnaOiyrsBKeHgZK8X03oZQTPgSY1/LIMZwB7yCsb0uB6qA3yGEEvNA9w9jlzdZa985V1sSDUgUhOZqt9/LENIOAZ6JV4e5+NWQbGZeDbwEJAszzsrFnSOyHvFLbLmWDUMEQqlC9x0JCInDTor0xWw==',
  ),
  (
    tcId: 59,
    comment: 'special case for hash',
    msgHex: '31363432363235323632',
    sigB64:
        'koMjKMEoB1FN3NkZY2ub0SUZLKmIgwabLKjt+/sNQiXbOmIb0DpxFvm5GbFrJWiol6eT0g6cQyit1xqyogRceKscPLdpq5V68qO1crO/LARTvuELu5+n78YGBSFZiZedfuVyT3POhccQqgDySWHlRE8JqDqC6v44OfjcP6XiemyxIq00+AsYEUL3Yqh/346Od7QrNBZQIVjMZtwtzjTinxyevenWDHlpty2ehBEQ4DWAfipvhc3NuHWzv446sfbQX0rbPXOOmWXFLYE4fNCnAquFV2pQByqZTxPH5pHD6x/ExGZSpaP0gv+PwliIFUzIoTSJE9HNDBnXfFW25G5Q+Q==',
  ),
  (
    tcId: 60,
    comment: 'special case for hash',
    msgHex: '36383234313839343336',
    sigB64:
        'P8F95BHJkkOg5dSv1RMfF3vLTtzgNMka2d+ofjwx3t6mdVdOkXlUgyYI2rxyVEcp+8+R/dHxFMpD3wr3PiImtzoXl/3n2qPOprCGIX1lZ5j5q95KVj5ajeIDSAtCrxLmNv+vfHLS3XkRZc485LHiHot0nPjpG3j1YYZ8iSNhwVKcLJ7ngLanm3K0R2Oc7VtKBP09LXFpI7yv15PNFFRxDaXHhezSxEysL3lSC83tbT0n+dKnE3po5pw00VWS6WP5FeiLgDDLfydaO+SYslMQq0z7p73AdWqtz9OUSmCcQLlTHP7VXn+faRTVPMF9vx2XB/xX3ta8BPaQUZzbK9zqKQ==',
  ),
  (
    tcId: 61,
    comment: 'special case for hash',
    msgHex: '343834323435343235',
    sigB64:
        'Rn1GbLjhV7nPP1GSCxjx2yQB9NLDl+xYvTxt2x1enZQUWDU0BgdzoTOC+T8NiFL+0gjk/1YOzCAwdylVAiqllHZyYt0C8aiaxIv096LDTox2TjKzm5+dHYVxZP2s6oqT40VvTf2WWAgOPkXA8Xu1mcRW4s9ZRhQNRndV7qvq/u9EDHInKvCKSkoTkdltdQIRNh5ft46UOcPjs54BrGbkDYRyeQjbTdfKdCwUVHYrICLcpeG7HKXQUViZiDNr1TNPctEv6e6Fqcd61OCeQYOShmHnLP8cC0gCFbmvrvJgE5mkf+YoasxxCFC3wi0nbpASGQKKKW7fg7/V7yFZjl+1Wg==',
  ),
  (
    tcId: 73,
    comment: 'salt is all 0',
    msgHex: '313233343030',
    sigB64:
        'FZGudDxYzrcjp29QLiH/amXCTKv19Se6tabypp8gx3b9IlHkOtIuCbFIbOsZNbLcKt6V4jPylswOWor4EJZZvna2v9834Ug3/Ww0v+0fGeydIfl0uYT+TUdziW68x/uGL9ZBzQ13F4SFxwwtaLTZvh2GP28lS3eZH8kFP11UFdGqdLqQZ+LmYH+2UWOMnMBDCkDJtpGXe1V6MdlaKQqVtW7y7I5DE2hqnF70gjWRKyEP3SxQqvrCgTEQTHlcQq51gQsChLLSV+geysQkBiLrwmGri87u6+gPHPpw8Y14Kuu5fYA+o6iVvlQb5pQd8QPqqr2HCEi/r1jNr2zs3VoQvw==',
  ),
  (
    tcId: 74,
    comment: 'salt is all 1',
    msgHex: '313233343030',
    sigB64:
        'by9lCsENWqLBZwP2VyM9qMA12mem6elQ39A5E5naOobKeDfdfPI+hk2c/KH+d9rkWgG6IdI92RjKe7oJSq43YQAZj1mDQ5bslC/P/dfWpElT9pvGApGx7tWSGgQ02LiVO+udHhsV/cpwkPpcZGhHwLdZ6U8FaRGtGI1LDMOZyMNFdX1QIvGjiSbeDL2oZIp6/9nwMSYrEHmjaB1YJJGG/sT26YvxUcm2gKRriNram0LMo2XPkI7QUBzSHgKlvEwGdfI+zlCYe3A0me65S2xAtc3yIpl3b+MIAPiHod//GM2KfajCOIBg3LeMklxUtOYgzT/nVGrM+zu66d4IuohgCQ==',
  ),
];

const _pssValidBinaryVectors =
    <({int tcId, String comment, String msgHex, String sigB64})>[
      (
        tcId: 7,
        comment: 'valid signature',
        msgHex:
            'e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff',
        sigB64:
            'i91tuQMj878mo2pKtbkhgMlogb0ytmMXxLSMK6FCH4Q0AAwGrd5CZMbqLVNGRoxtXpfLE9PLky5SOsV7WcgU+gOXym3Mm+xL4RR9d6vNMYpquhr0bt4vVkDaBlEaAG/RvV+44EviJ4mVatxHu+x5iL5HcVD5skoH3/UVMOjwwUz+99JcoUH1EpOZh7frCCVjPUGkh0K9f1bU25cz2SrA82tAQfUTMmlfVR7JEHbaIwESDEOOuewZfL4xjUVxtreQmNF+3tDKR3R6FD40+IKtbj9JDzpxD/fsG//OAiAnFl2WKB5ZMYDGf0Su2pzmYF5rjl6sE0dpXashGpZbs9P5KA==',
      ),
    ];

const _pssInvalidVectors = <({int tcId, String comment, String msgHex, String sigB64})>[
  (
    tcId: 62,
    comment: 'first byte of m_hash modified',
    msgHex: '313233343030',
    sigB64:
        'Z9HRwKOYFIYlMXw/XkS3OL30YcJ6WVlLOeuyrr7yM8eAk3nlRBFBG4LS56yI+Ym1g3PVMsdYuuoSGHjOl1lEFzjRIYgcH6LQRCHwLdVlsSdw2ERhHtGHOgtk2CJwmmt41tOJKylEBLzmcRAB1sOlRUbHah0XgZZ0sL6QRJeiM7Rm/kvsyDLe50D5q3nlufXbCw+arACEugXOv0IwO1yirZXj1hsp7WR1VFwC6T57DhGK+S9c3bH66yy8I8nmnBIOKd9/4xmR6Iezsp53aIxg6AvmXMzz14YaehTDnmpuVkVWjizF5KF7ddsd1BWq20XhEqm1grL/boKkPXpzR7e1bQ==',
  ),
  (
    tcId: 63,
    comment: 'first byte of m_hash modified',
    msgHex: '313233343030',
    sigB64:
        'hCNI8rLN1Mcs2n2+wPuLEU5BnL/B7ht85dcOxWqDPE68jBFNw8khZLE/RpLyNta4jlYYsjr5+pef6bXY6yKLHv0NqOR7TEBCllyLnwjrn2/ffkcsiPUy1NhRYjtL+Z4CHoLvMTx9kxea+BC3Cq+SmjleznE9X+wzOeOUIQtW8e3ybe37BAg70k6w08oRd2HzgxnDuXqUU5k9r9PS3YwBzWMRf4/aRvUlZeTX3p9xjx8jJUxPnud60UFK9NTc+Vmom+9DgylRbMm3kUnbBY0gbm18ATPnyHAzXwSQuMVp14dEPEqE/2ZdvG9DU97Gb5xIij+RBxzhlVOnwVYCXx+Bsg==',
  ),
  (
    tcId: 64,
    comment: 'last byte of m_hash modified',
    msgHex: '313233343030',
    sigB64:
        'd8ndd4bwtcvnbyCr8kNh+JedOmxsEi55jtqQawuXAM0t0m5Sht3TnQe3wkN5y0D4NQNUo2sHWb+t5h09dwcCtYIYxdxk3dDV/OQFoW+8TeOl++dzcDJgXAasguF0YZwwBNJLvyK9GrPk1DK0rjbCNXPLrYRcFqGELl3ho7+i8S00lqMRT9qDDdYGHPU4pFcf4IjMA91+h2L7CLhFAYQ/XwNipPsJfW/puWlwwMUF0vall1TEJoSQhif6jHNOzVh8Fh3nt73WmSTAtNBst9sqcN2SV4dtHaHtjMAPpoJ5Ulw0a3JWyRbM8d+Thv+dHrJ/Cl2DoAonOPotv6pQC66niQ==',
  ),
  (
    tcId: 65,
    comment: 'last byte of m_hash modified',
    msgHex: '313233343030',
    sigB64:
        'RVIhw4X3af7dEjr6N6QrdHfWw+2WjORNSYLEGtKaP1m66ytWbbrMkbQj+67DcfOAnCDK1q/MK433guRyyVTN7/yklVP27KWHgYlMZ/7R2TJqU0IvlkIDG2n/ReaoJtGOQkG1IUIx99JS1MZAOGoXwqGDm6nFo06UsrjzD7JZ+nUjOfE05UN1qaTzpdvV8/uTw4tZ/DOnfb3qm4+rfCCeb0A9GIlYtfpUgb0iWyZr7mdhEyEEiQyMJfBFgwhOsBwmbMvKQBYXEgxho4jMaD/dXRlcjc1I9NGpvoDAdyf3ihDNJjWcjdHYdhT4rKwVBsW7p5swwK90XIckM/F+ilKpTg==',
  ),
  (
    tcId: 66,
    comment: 'all bits in m_hash flipped',
    msgHex: '313233343030',
    sigB64:
        'XR9bOtqNRQenRHgp8mdkufeUzLTCh4cLXFqsZJ+Scvu+IvBky3Xls4E7+HTGl33Chu8d7d7uGoSpMC+7ycj4bsRe7VRpu4Xu2GGO/a8p6kvAqc0MC+cegr2rbxWp96Y38pfgta1MeIW9J7ifSlJFLwF23z0mb5wT/ETT/MPnHjzF7eP+JVX/K/K3KiGYr3CeKcL29c5EmXwC6nrryaM9DGCf8PWG51Plhe5QUqC/L3EkfPQ6wkSBjIQ0dmIzg4TWwaTJuevBT5EttojmWNRTuyCCyN70xECmsl4D6kRZwcm9VJXizpNDQ5y78Dr/ymOFbMUJNtSc8tz8c2ecmqMuVg==',
  ),
  (
    tcId: 67,
    comment: 's_len changed to 0',
    msgHex: '313233343030',
    sigB64:
        'XpG13L8C1vGWIdQag9yPFeqDwO24N2XvApsKysLh7IkYsdKv4frfEcSNJ1lMucAf7XnZDl1agIXEOEUBEap9n6OcI0WxT8PCyzQSj4bbXrAL343+ONYfKaQf4xNC56rvy0sSLrXWPC9cJjyN+EUOlCj/75dNU1gY1R3AOn1gyLLRbJma5G1zq0BRX+YB2bibHQnG1gzVFjmpfB0hHgl2CbpejDGcb70hs0pjTsj7iXHFquIccLhHpFOcwQ3DFN3YqWKeig5RxmwMth/R9yKMAcZ2kZCr6brJo4l4AAUAFDWFlOD7INu0WLEqoTRoJsyffpxTUrBz1ihT2v53yEjLHw==',
  ),
  (
    tcId: 68,
    comment: 's_len changed to 1',
    msgHex: '313233343030',
    sigB64:
        'kv/lRO3roiE+19VEiEMtzXzBxx/ZWKzcVsQfu8jxwWtWWxWV/TuIxI7M4YH5z2vP70Y2wjmKwG74CI4Uy8l0JqUBwFqnGlSjMpqlOk8lnDKZdWpCmnuqelD3jagBLk/CMu7GIxRTiNN8QebPvbGvqr444x2zgQIqQos1PSx/N0xY8QxVFBmxw7xFW29mt1wmtQaIYfj5bzcA6jfLwLTT/2YDocYwhAnQQK6+rCpmH5SUASKs7xdx1ExcqyRVU1QhRRu4HQZWYF+N8tD/KaB3Zgkt/y+iDPaP/uV0u0srCj+ChnD+k9LeEA/wyUQzGexyg8JCphfqs9RFtlW6Z0aH4A==',
  ),
  (
    tcId: 69,
    comment: 's_len changed to 20',
    msgHex: '313233343030',
    sigB64:
        'V+jMHcAMBzg9iaebXI5PW94qK6VaPHIBsykcTYBbGy6zb48ya1QjQtoYCr5Qhmm7bMLdVOMnvHDB4xe6k6D9Ief84ioMWXx0INHVYCrEPZNIuj66Vh8lDjAauVWw3DPkq94ylGubPobIvwekRkbKWVlgu5iP7wSygkln6dqLAmTx2gZZNzk1MTpXS1OA8LVM4bwN3kI706VPauX6+ncqVcHETrbt/+zxPm5eHtr4ennjOFdzBBQfvETw6e6yhvVT+Hmt3W4S5Db6OvUa1Tpy8mefDtEC1QTuCHBv4RHq7knYgNGguRkks7eZaO0Pm/9EbawZnuibFYwHSSfSe4ZEmA==',
  ),
  (
    tcId: 70,
    comment: 's_len changed to 31',
    msgHex: '313233343030',
    sigB64:
        'XYw2RODhjanYG6P9M0NuQ3nTw/qBJ7QfLrkBg2sxp48JVNMofUUoh+46KFcBqSCw9vuNoOAXx7y+Wcub9dWqyxAyzcTd2FSSwGOFGaRpT2hudzBdE4udNJFGD0CKu4q/1+NiKv9aSpazg/+HVg6b6WKqRpa+NmhkXmpDtGCxjJOvBXio3jtNL8ZXN2x+yaI8RzqBrFfaEmK0cgTBP1vvwM4rQzm4OZnL7a+jNN3HNiTq6LcALAgtjKcGS2ljtEOuMrKhb820rV6Mm4BzMFrEwU/gwpUUMg0JtuSN3qnz4CzzJz9ctYcaC7gak1YGt/5Wvr5BDFr+paivPEJrcs0pGg==',
  ),
  (
    tcId: 71,
    comment: 's_len changed to 33',
    msgHex: '313233343030',
    sigB64:
        'Vj6UER6t6VJtHy6T2hbuFxJzKRq/uQrrlK57lfFjlZSe89PwmUhS3gNc6/jNACt2V50HWDJcZ1D/yRe+QZF00lWit5jOKH9iQKl9T8rkfogwhliJjON0B+loTKyhl8RuyfZqC6Tors9qeudJME/d8exBVaF95dARF6PL8qNPp30FVqOUUbaXyGnm+rMoNUGBa9bHUgtesO5rWSoZMx/8zNyqQD9PJecyqEf/Jg7EDs+1KrxvZfldIXFazSwNrbI9fhwPqMrD5gxvGbQw+cJSzh85LNL3vIekvgpNwLf5Ca+nwl7Rtb5hG/hqZIWSeGOF8Cw0Xq7dA8Swu1u3WCVNnQ==',
  ),
  (
    tcId: 72,
    comment: 's_len changed to 222',
    msgHex: '313233343030',
    sigB64:
        'CaFmCSeZ4NzJtOdYIjASFizA2FYLd4M0EsG9N8iw7lJg/XniWl3R+mp4E0smyFtGQ/iZKpM5kPFQXQMJveorxBQY4y+ZZhY3MNgF+miOk/OqWo8B3BCVVWthIhiTLuFfcstgM9PN+0TWf+U6vyVRgKUh99U5LDsOqGTE2u0mzpAD8bYs+oMzyiAaWrO3iViktwakV2MVLit7cAaZHqgKfwaqG37SPnKp6g9NmHWIGJEkZHMYvuKn8KQgoh1cd2O1DS8f/Go9aSyED+YARwepmQwpuw4GmwNwKo0l9NT1S5Vop/+W0HjZwq2bUbYluWiJPGa5LZYDHUoQqVuYu83q6w==',
  ),
  (
    tcId: 75,
    comment: 'byte 0 in zero padding modified',
    msgHex: '313233343030',
    sigB64:
        'N0h7lI2slaHle/GsQIiLjgdM+ducmCXntyZ9OxBajGfLmzPA5f1kGDZ5j0G4sfAksTJD2k+l5ScJgzflysQeBSOij7E1rgYOfB5OuVViIrxDvxZZ9loqLbEIrJt8mUKlZY/LylYiwRXjTq2IPqTvA/f2KZDygvp5GwRIkFN3EymkgkZ8uooTrZjyf/e2HCSkUuCF1DITC3JZ5ZsoZuVTIBGbIePHBvNZbsF0UXxDzb6VfgErVzlhsfqSU3OUWrMgmhAH0Zfh6TAd0K+khaz2ZDugWHpp98RL3x5Twy8Fo7ltsMRiUJwpLX3gmmx46/ETFFPTerA3F2ARKWcw9Xzalw==',
  ),
  (
    tcId: 76,
    comment: 'byte 7 in zero padding modified',
    msgHex: '313233343030',
    sigB64:
        'JBo6dWkhCke4MSX7ZwOaaNmFm5caSa9iv9S94B47lVqxZrulFlZX+/pRlXMCfvGg9Az3Uz+UHWTgn8/MNc3VZMHuCCMWbfwFTtk+AcWDHANpIDNdi42qMiIN1cC2oHHwjRlBHGQYqqmIM3VYexnwcg558YRTXX7YxTYOZnreVBwd2/nAYpJV2NKG6uje/TTwAKO+H6f+plpM1PZLEcZBgG+lfWe0xre0mJLzjcXROr2r+qbLke1gItT7RnzbYEaxP8yBQql7w07d0EV5b04ZsYhdBMUfU+W8DCcmeJkK6lChJCdM3wSOzbcHTKhvNoQaet6AqK7GplOgKSyCobXGeA==',
  ),
  (
    tcId: 77,
    comment: 'all bytes in zero padding modified',
    msgHex: '313233343030',
    sigB64:
        'SE1xvkUdHzZn4B8+fxqA25dk91HKh//GNSlTp3P2UZ6KDyENbUO0F2cNnAzjwRpmjMgzlKXi17zUrpjlDtJsCrZrQa0uKPpwPy2gTbCWOHWELZCneJlkLcKXzzenb9sAepkMW3r4PiZL6TIxSftoCstpoZ4MWqlJwglOChir+hsZm3M2NlRjjYb5q+c6Z4/wpB9rcCtw6hrtsoet15uaf0qXU10NtGwFmDBySB2+Q/5t/jMinKGuxC4Zr+tb018eRCZMH8bBj93JX63xsWdvGF5bVfmiv+a21AKJ8kBjNROCinuWd0i78MzR0/ufYkDzF5CnidjHCcJ43bsPcGd4tQ==',
  ),
  (
    tcId: 78,
    comment: 'first byte of hash h modified',
    msgHex: '313233343030',
    sigB64:
        'Pyfg+vxXYpzMBDKCcYd2ajBTfoIaL81fEIgQDU2Lamqc6VD1EQLjtVFn1LSeC2owbg/fkIN9BjCFkJPpCpT6Vkt6SoL0zLdyN34HorWmhz2Yv2Zckt8c58vbWDzag5R7PJw99bOAe0cPI/jQjfn7p44T1rY1+fWdLUuqNIMdxsPlopaVZFse1Q86M4np4Rnedl5tfar/C0VOrdEPRF5AK/PPTRT00Wwtnk+1VxzqeSnVMBnUFNEY6C1JG/P7O9dCer1utIoO0nciHEKEDqof1efOZY93YwmcHVlDHkmMtYNXplmuqOGB7A+1rYpV0cDxKVAKJbhcvMhzP6PfqeowpA==',
  ),
  (
    tcId: 79,
    comment: 'first byte of hash h modified',
    msgHex: '313233343030',
    sigB64:
        'AG4/NDsi+/XM6Bbvv+BmNsFhljJmVZH5sf0r0Kqsmg93bFAdeiMv0u3MEqxjs7VqoSroeYLBmX5axf1Q9qXDUOboT8F9IUlUe6vEgw+MLu8YheS/sVybczIraT6nTqv0PlBQxHfA517Pdc/kh/QfSi30lyoW4FgNV5RtUE+wc/I+ppEIblvEDisuHdZT8qsgGtYJ/QaYOlzruYZ4wDkVBWP2yUS9ZVi0It4luXIIh9l+9js0ze4BOTkcSFWJQbqUvcDCLmBd2crmaUBsPds2F4fsZDfIemiLDGTwKQsbwM4XRmWSpIuDsn8EQr2xXvdTrVbqq+sIuzt6zn+WIP6hEw==',
  ),
  (
    tcId: 80,
    comment: 'last byte of hash h modified',
    msgHex: '313233343030',
    sigB64:
        'g40K008jk67FNoLtSPk3pFijIhanTcxKHlkaU4EZw7VsrXixxLcilINzxRwEpQ5G+18wNPQ8XSYDZGF+bwOvfXXWa689+hypTnXnfTBMY+pQFc3X+x4c371rXr7ysq3faX8UyXz5tcuxurf2ErOkKNMs77t4i9twcp5T1bjNFPWGqiuUELuuLQk70R9JFGlHnrZAhHUU1yJpzdq0hNiCqql2GDmsqYUbPUCSEd6D33QmdNYwXMOnEUP6UHe86dPI2h9toN9cJx8Ei6WJ5cNKI+8SdHKZ2dxCmViTZPITes5ZeB4/AQEa4UWl4a8gx0UW4LVtcp5Js94xDBl+enYO+g==',
  ),
  (
    tcId: 81,
    comment: 'last byte of hash h modified',
    msgHex: '313233343030',
    sigB64:
        'axmgPHdOHDwk6oibVS6Z/gBops2gItXMttdaRHz6Cxa1sUQgjdQH5EAjD/qtTxKgdG2hCNq11PFivcmyTcaKLp4HfvVwJHLEzqqJwpysQbR4K5L2yH4BTfJINYDK3ytFX4I/4SyceaFV6jKp8e0SD+DxOxCrR5L9lLmeCqb/0nwE73CI48uTVDZSllCJT+5rW3jgu1qlnue7svtGr3hOLDPrdqEs3X0Ah6CB2C0+Rmo4HdN9JdO0qSdWcjyx8fSdBIHRK6oh/3fAKR+QJoIibZnXfTa/5Y0YJZiMl9nQDhWrSMmRlYP9YFk/qTqxyo59q6qRL2U1u7Begrv6qFN7Dg==',
  ),
  (
    tcId: 82,
    comment: 'all bytes of h replaced by 0',
    msgHex: '313233343030',
    sigB64:
        'aCZz18mK5wA56fJZJ1yITafHcTbgbUfor3L4KglhSgjtElxtOoD3AaYdwq2WfpY3Ziv0C0hUPltiDa834wiNKlSoxRR++ZInzVz9CkeNH9HsYsSVy4kEbfdWkIYhCZkTqkFCw9uipi3mqImfCsx5MuM1gdQQICBCOpmHZ3fFkpLVl0KPULhGo51wnTjDqEL5qVMfJtwqEfUYlQ7uklYPtrZmehEyN6Pm172uSLr8kKdqaDm5fmMB5Ub1sTb/I9ZiWT90kg3MtW1H/qVXrcpLNoIEaUJc3UBxrefFwU82W6Tg2pfN1izsZv3HJNPzCbYpfByECRp01la0sDB4ffWTsA==',
  ),
  (
    tcId: 83,
    comment: 'all bits of h replaced by 1s',
    msgHex: '313233343030',
    sigB64:
        'FFLO9PTg1GyoyvOmKAdPftCsr9ChbExMQjzTYc1hMZ1ekSsWK7K3Mm5W4g1fmBTWM54MxE2puhvijkc4gLYnaoa4zf2R0vX6gwAkuEKDS88tQlxItaWEZLejER9VreLTuc25WDku/VWfa2E2zRWOFX+qS37oajRX3NvYd7gtU8I9bnFIjlVFdLePC+ctqNQWCu5oDOSF+fpURWKhKokyhWCnc/8lE43s9CAOJVjjtaNkpDcs0fZPsliHuMKzk4rKENhydTXQ6wtzryt61wZW+XxcGpfT4sLRzScyxf6P3Fum9VS9UZClR0IxOmF12yp3020kk03AVtZsxr2Dq6xh4A==',
  ),
  (
    tcId: 84,
    comment: 'all bits in hash h flipped',
    msgHex: '313233343030',
    sigB64:
        'L1qwQeh7dMD/pvWwpMXsjQ7j0jV6D9L6ziddvGtQojDyEItLN/pF1bsSEfsmuW0xXOyTkdGYrXcT+vPE+2CAbL5jeMegjC51pnhIypjICgJoBlDtqY/wyBjx56+f86MjYVBpmkyQDDlMKgDqZbOf6oc1BImMb87V5FIL89aaEd69PmataBt9A7vKlA+8gJ8D+ZB50PJPMc3Havq3PsC09br/RDewowSoiTz1k7z0ey9jpAHxtFbxdBs7NkHjFU5vS8A1cj/DUy7iLU9lo5Y8GyeMGpqM5+BIdujDJ6cEY+N4W5papbSlDLTjXZIIUXKmHMVAevJ1KlnQa1iiQpJjKA==',
  ),
  (
    tcId: 85,
    comment: 'hash of salt missing',
    msgHex: '313233343030',
    sigB64:
        'g9P0sY0mUxiVcudem0RkKSymSVkagrFWnOE4OMJF2mc3Gx6njkIV66jecTQR/wYKmAQF8LrZlUaYkVMBejgPnHtWZQD91aFYMOsMX0cj40E5EmiTOkExHpgys0DvvCz/tLqpxd1HeD6sgaQePWM2Vy04sDTf5e9LlOXD+QPPPo4KPCxZz9E/mfaWsPv+cTaM2lodKLrRrzyJduP2wbrAhwfSaE9tVcLtS0M8nv3pGyBuCELlNL5+iPohl2O5YNnVpDpHmZCqlzJmFpO55NqJp7td2oeK5D9eGhGUT3pcbvrWAN3ROhSMH8j9JXS5ZnNCxz8qi5ZRGl91yxzkhrnfgQ==',
  ),
  (
    tcId: 86,
    comment: 'first byte of ps modified',
    msgHex: '313233343030',
    sigB64:
        'Mc58pZf3arldR1Y/co/5O/Q9mGTlvRIpuCSuJrWhPHn295VyF7N+GvBTf+qBYWGH/wig1cmKktqNumG8XBTaMyH9EUbYPCy9DsBofYH21zSfWgyrCEDiLL+oPwKnnTIf+Igw1H1IQsCwMsJ6GBrAakLNC/7a918tqlP2Tqy1mGVFvPFQuNQz5mtpjyVT+dolm+wxnYwM7AXZwyDnMARj1B6wdwKMHgp9bYfU3d9UxbeNahXkUn43EQubmtLzst0NtZEifUHMnybyNJWB3YngumOdDPn4yG/oGdutxohSK1jXKEyqv4Q+cUM5UlXpoNcQ/772rRP2qTYeINL29aQU9Q==',
  ),
  (
    tcId: 87,
    comment: 'last byte of ps modified',
    msgHex: '313233343030',
    sigB64:
        'V5h4UYeRBwNoDLIQn0ksPwqRtKjxHT2ndauoke7ew9dv0wqTn116K69ykMVz6IbOyOzsCxWY8s0WnVO0q/iszAlwkYfzKhLID9tC7ZjZ6YsJI4KPDjiswzgjT3t6DuN3ZEplX0iBbqSlv/D21jw5Rdw6r5IelASGRZS8MjwfPvQvk2HtbLj8/ymUKT4Xhl4vrS2IUnclH6JNfnqs68SNYcO0gEfdfJmCazEF0vggzWJATK1ddY2kYa9nZ3455VCG2PpS6gM0vDt3+VGR/6zSjq0Ho05Gcld8TGW1u51fnKtuHxJCIWKRtpoMmHFEUvAfN3Iv8mWJc0z2AgxayRljdA==',
  ),
  (
    tcId: 88,
    comment: 'all bytes of ps changed to 0xff',
    msgHex: '313233343030',
    sigB64:
        'N0fHwRbPMFZ+JP1CE8Em7IQ2aibrMEpl0UTdm0UwVN9OUDbIYbWAcTeTSxzvNRQR5AZUuuXfb748QtdjQH8nPT2+BZ/GQSo2Z3VgPgZLFWGljnCGDt+VTb5mb4/kT0T4ffOw4/PhnJBJZq2lLwCAb5dfJW1KhVzulz4g8zwx+fKzeS/PMm8HX4byddjvjfLdCrrIPUkdSF/BZ81A84AvZgNt9P1k/EQayKJbQF1e+WASdiPCacqDZnGmamvy85wHktreF1ZNMYY8fgFh7gu4hSKsDJBUvrzttgOi0Y3bD2SpHKWi8Ahq/Q2MB8sMHn8k0S+GbNzeRtZjwdTcf3xvYg==',
  ),
  (
    tcId: 89,
    comment: 'all bytes of ps changed to 0x80',
    msgHex: '313233343030',
    sigB64:
        'E3fUmXwD2IXkuV8DULHICRpNm+75Uz3Gq9GUoUOcODYiudylpJ2iR81VwCGGgp9pXrsAfvBTXEdXuq0FfXv3bc/jfLkYGwwpDbFtCrxR/zLQO2qOVuzScNrCMcgeUMfgID0iuZEpH+xlC5kEslOaijMBcoQ7z/DPRvBuMvVb7B9ac05w7I5OiIPjwi6rdWHZx2c3AlNStcn6nHbqrLkJ0j0NfXtvEJTM7IupTxSfgZRvrts5rFV8wogXyRFKiab3INhJ+QyyOtIC7UaCA2s8twtv1d8CJZAOrseiHjn9Qz0yAK7Uu0q8O1MTk/pGL7ySDJGPGTjTPKhufKO78dNNdA==',
  ),
  (
    tcId: 90,
    comment: 'ps followed by 0',
    msgHex: '313233343030',
    sigB64:
        'fQ8867Q3JWno8C359CIiFRzDFlnfjVB46e6OkQMHNdJ+ZtqMhwOaJ6woWI6EMdetFYNTToVwMYy7JVTAcBa/sC/lmvAFdreQgob0sn4292ihGMPzoc6u/+4DobZycMPkiczlxfEXHgqHNFU0AwR/r/aA281wvw/B8PRGG9TmjGwJeNo0kKE33dj2K9ecah2vcPepo+kAVszUHGLwSRW/Eo902rzEfLqFsPrkegTaMuF3mcoVCBTSd5OBbmoZg5DDXR81q/aBZ2Gl/wwoseYO7tJEsfJJNBdKHSxGlHXz64hC659cYiQ4aZSv+VefJup9c8ZooRPvfe6LK9pXYTXUUg==',
  ),
  (
    tcId: 91,
    comment: 'ps followed by 0xff',
    msgHex: '313233343030',
    sigB64:
        'U/LbJiNYwheS7KY1gG6hwa0EHZM06XeiXB3g/IIz7G8Bc3rc8ftNvtvQB4QG7K2SHjfHfUWFtetezHTAetoYZKPBOsq6k3L4Uq71X/LcQsCq73S7ZWuOC+zLe56uWH/fO1LrZ4rxAy5grRIyHJwQxEVEjfUjhWrSYiCKBriBfuIp34JfCApy1eGkPyIiFYJKjqbUVcgLJWPGW+HqoEVXFK5XauZ+RtAGk0zwwTe4yZAK+e1xY5HOluxDKW6DpaEDkO2R8uZ1PtAlTwKQrYmUYrO3r0LDxfCJOGOjteYFLTpt7lVHRpYKB/tuzfeB5HuWAjugHP3kxyFGEaG+VzXi/Q==',
  ),
  (
    tcId: 92,
    comment: 'shifted salt',
    msgHex: '313233343030',
    sigB64:
        'EeiTgjiiDw5pRwFZhzgN/YihZhYGvQW75CmPR0boHju/NK7OulNg8YOe4NfX/j5XjKzC0ksV7v4gZO2x/QT/mkTApgDr8A9k+7Hq1CRuX/utDCJEHtBzRi8m4wthoKkUK0+ZPRsm+jLhE4LaM7nrWFXO9nNr7C9PW8a/gv332mI0ak2WlsU+HPp4lme3IfMvd3na99+FR0CWqemnKRr8dt86ZseguZe0G/tx/tvbTmUJXv4agdNbZr5VQy4KbjOQVHW0apTgW85/7oRkX1ANjr18AoLDXyJ3TnCJJiIQ+D7Uhc0rBFrNXWK0u1PcvrJYjcZTVRgYnLAiCnyUBuRU1g==',
  ),
  (
    tcId: 93,
    comment: 'including garbage',
    msgHex: '313233343030',
    sigB64:
        'OajpR8kZ7PrX7ii7cIwfnoJQNjdOoPYQv1Ux2JuBPVBv0AvcFYULJQrFD8VWpnbIlPtkHcZQmZ62I5uR4sdVEmu7n+9Xg6Wrg04K2Rxg5yDoDglsCRFnoqHa6Dihb+Drqo77NXPImsXY4FhLXsTiFo7wl/k37w8NKi+WSo5qgQ3RW5wnsjTXiK88T1TclwNWV/8Z8oNVVduv0CxO08dmVPqGi6u3FTS/6EZ07t2/wrJ6UX9ma9A6J9gXO7koJqIxzZokHBcURbQWk06+xffupPtBphk32amPYbL9HKjivhJehcyNFtVTsRSrcjlehv6lL1Tt2FPpxRVlV+OPYhuXWg==',
  ),
  (
    tcId: 94,
    comment: 'bit 7 of masked_db not cleared',
    msgHex: '313233343030',
    sigB64:
        'nBPYd6wr2MAsEeKf/MDBBG28mHAXfoQ8MLSZwr9/0J2qQ0acryuMPpVd7ZXk1iIJ91cbtFWT9M2LDHvJRwqKaTg3JItaeFTcjjfnUtlJR5JyZCmUGCBh16+AsKxvbphIdMjNxqXX0X3J6d5a0SEgzbn2wNCcDhG4ezQj43upQ3pPdsweYSRXnl95gyuJcQ3hlozkbj5p+hhcCpJOjLX5lu5ZY/aCbdN3FN4mTXVUXoUJyvhzUzDN5+1CKOV3lHGCe4N1fEZgIhF8RdWY9aSn/te+ThtNMg+JSHkGGnXRpB79jcrzxhcz7YyizC+DcU+P28epfNbWuX6j0269aYkGMw==',
  ),
  (
    tcId: 95,
    comment: 'first byte of masked_db changed to 0',
    msgHex: '313233343030',
    sigB64:
        'AFZslVJK0Jle2n1mj6COj3W+qGi2CXLWSIy+iTm73mj6UgbmcfNVVfYo+nB857oPRoz6i5c34O9k4OI8kB5JZcyq7vqbhDY6MDfPX54ETilf5X8ywRJcpwxjmyJzKqTEs+VWJpC8HX5+dN0BxnQhLctjxY+iMzPUXh5Mz/pdGGRDzHhcXs4/LXqJleJd5qFxy8lgwnLCiZ9vh86tty7qG+CFJFZprAiZNZHnK7mv+LwpOIs1yZ8bp0d6+dFnVIlKUNTK6kvIDirvLO0n9KHIi+KEu7QMuK4nm044pM2KUakqJ5p5mzMWwpOOE4YEOuerHYYFzTENcjnIBaB6GcexfQ==',
  ),
  (
    tcId: 96,
    comment: 'last byte in em modified',
    msgHex: '313233343030',
    sigB64:
        'K0agqrX1c+Mv+8tBHNmdL5Cqmxq7xgCwzaDYJPeQIKq0eiSUyuog/JMBfne5nrc6H4pVC2EeJ0etKSB3cmKcLsQJGMB63vHJDJmhXN256siJVbQJOp50PSQgtGR+Fnv/jdsHzhl9uJ2KfT8ycFikHMRZ7U9tXSPfwBVHnZXhldo39bH8MYo/dKCsX+K5Vpx/2ZuOs+05Z6XtodJGo7IlVI9n/4YCAgM+cWTUuZ3PlfQjLRinkT9yWKMxeRM6b7SrWkk3tkLqy5KQjPeUlXRavFg1JMsCNvv63Sx+iwpllwF5ErRzf8AUMmJaUINVhpZwvvJdMq/mdTw4z9luw4lT+w==',
  ),
  (
    tcId: 97,
    comment: 'last byte in em modified',
    msgHex: '313233343030',
    sigB64:
        'O2WXU1erKkEML65/LwOB5sQJUSYEUfLv8F8Nxwer0BOplvwQZYppY/Rih3qAj2GtA2K59kB1Cxnevz1ZaSE041ekntNpP1CSS3yKGCTMr8tLk/dnndiSgjzUeYldQf0cQPuJ+x2hm8H9xy6wOHgvJLozJkKM+xZqR1qf0n+U0aDKb6DmoNLCiD2z7rLApZR02jYhFpX7gRuei8fwXMsfUNJtcaLdIJsNJppzZhDH3B9zQ6Rzb6K4wngn38rUm8SoaCLN4Ved+9ZGR08R4aYPXkrC8qOlQhp7qp3qXSS+A8tv7ncd2Ai2f4hrN75aMA9lUdfnY26Zl7MlXO7VGH68wA==',
  ),
  (
    tcId: 98,
    comment: 'last byte in em modified',
    msgHex: '313233343030',
    sigB64:
        'RRbIo5uFRNHGXZZHL+oLJ1MGAzDnbm+Q9BqzSZU9Jqsblf2HSEU1towK/PFUKpuWapv5i4mlO7KId7NNFopLqCASFcVfnobTC3FZCTUXaC5ulWB4lH5U4/OnedoDKvfca8qxwLKmaT/g7rneDRWLzBJSk6bxDMrxSZtq2RLtWRJTfjw8XxjrCrjnAQVte5c7i2GvkYhYuHFStsQGcb+Wc1qxoRKXI0bncefNlIL29Z0yC4eYonHPIXeXR/lkKBr6EwMULrPhhBdy3oJbS15oAk3qAUGTxOHCBr3GEhqPLUGDe+PRODPtYV1bnfSsTIbNJTRP4QIt8K2r/i1G99nw0A==',
  ),
  (
    tcId: 99,
    comment: 'signature is 0',
    msgHex: '313233343030',
    sigB64:
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
  ),
  (
    tcId: 100,
    comment: 'signature is 1',
    msgHex: '313233343030',
    sigB64:
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ==',
  ),
  (
    tcId: 101,
    comment: 'signature is n-1',
    msgHex: '313233343030',
    sigB64:
        'orRRoH0KpfluRVZxUTVQUUqKW0YuvvcXCU+h/ugiJOY3+XRtP3yv0xh42AMltu9aFwD2WQO0aUKeidbqyIRQl7WrOTGJ25JRLtincRoSU/rNIPecFegkfz0+QuRuSMmOJUov6XZTE6A+/48X4aApOXofomqNzib0kO2BKZYV2YFMItphBCjgnH2WWFlCZvXAIdD87KCNlFoSvoLeTR7Oa0wDFFtdNJXU7VQR64eNrwX9evw+Ca2g8RJkIvWQl1oZaYFvSGmLy7obTZyuedRg2Pn4Xnl1AF2bwixOWsD3waRdElaaYoB9O5oC5aUw53MGb0U9H1tMLpz3ggKD90K51A==',
  ),
  (
    tcId: 102,
    comment: 'signature is n',
    msgHex: '313233343030',
    sigB64:
        'orRRoH0KpfluRVZxUTVQUUqKW0YuvvcXCU+h/ugiJOY3+XRtP3yv0xh42AMltu9aFwD2WQO0aUKeidbqyIRQl7WrOTGJ25JRLtincRoSU/rNIPecFegkfz0+QuRuSMmOJUov6XZTE6A+/48X4aApOXofomqNzib0kO2BKZYV2YFMItphBCjgnH2WWFlCZvXAIdD87KCNlFoSvoLeTR7Oa0wDFFtdNJXU7VQR64eNrwX9evw+Ca2g8RJkIvWQl1oZaYFvSGmLy7obTZyuedRg2Pn4Xnl1AF2bwixOWsD3waRdElaaYoB9O5oC5aUw53MGb0U9H1tMLpz3ggKD90K51Q==',
  ),
  (
    tcId: 103,
    comment: 'signature is not reduced',
    msgHex: '313233343030',
    sigB64:
        'Z17mmA2Sq20nwp+7iKa5E8sKQrpPK9+jWAgWbEVOcIzR4afjDY4OToFO8QevxdDQ4YMbzNyAkplcFWqNJHsmqgwUU4Qj5IBL4i/SFAwUNRX7mryCinVl6Lu5hNjP0h+i5aiXB0Q32vAyTRjSsmQ9ZnovxPKGv2DD59U+Sj8vP7EDAJjGc8Gai0Zg/ZNOcCwPqKiv8VT27hmvx+psx2dQArm/c/BcApRK7N1fPDcfGhPB1fMSjSp1R4KVigWzQdGFwdb/UMpodkuJZt2widTGa9HXr96wH9D8e0bfM1XI22wz3L0SX+5U7qhgqUzK3+eJVIJW6zbKSBJHcZJ4KZ9WBgA=',
  ),
  (
    tcId: 104,
    comment: 'prepending 0\'s to signature',
    msgHex: '313233343030',
    sigB64:
        'AABoyvB+ce5lT/q/B9NC/EBZ3rT35ZcHRsQjsej2aNUzInXMNethJwrr0nhVsegNWd70f+iIKGf9M8IwjJGXa6oLHflSyqeNtIKKuB55lJvxRcvf0cSYftA2+B6EQggQFvIPpLWHV0iEym9gRZWc41Aa58ArGQLsHSQe8o3uNWwNMNKKlQ8fvGg+59mq0msEjBNCb+OXXVY4r+tbnBqZ0WLTpYEOiwdNei6uK+UrV3FR924fc0sKlW708ivmTcIKga0TFuT3nf9fxB/AiiC8YSKDqIQV1BWVv+pm1Z3nrBLiMPciRK2ZBa7w6tP6Qe1wv0IYhj1fBBKS8tFM4KcnHG02',
  ),
  (
    tcId: 105,
    comment: 'appending 0\'s to signature',
    msgHex: '313233343030',
    sigB64:
        'aMrwfnHuZU/6vwfTQvxAWd609+WXB0bEI7Ho9mjVMyJ1zDXrYScK69J4VbHoDVne9H/oiChn/TPCMIyRl2uqCx35UsqnjbSCirgeeZSb8UXL39HEmH7QNvgehEIIEBbyD6S1h1dIhMpvYEWVnONQGufAKxkC7B0kHvKN7jVsDTDSipUPH7xoPufZqtJrBIwTQm/jl11WOK/rW5wamdFi06WBDosHTXourivlK1dxUfduH3NLCpVu9PIr5k3CCoGtExbk953/X8QfwIogvGEig6iEFdQVlb/qZtWd56wS4jD3IkStmQWu8OrT+kHtcL9CGIY9XwQSkvLRTOCnJxxtNgAA',
  ),
  (
    tcId: 106,
    comment: 'truncated signature',
    msgHex: '313233343030',
    sigB64:
        'aMrwfnHuZU/6vwfTQvxAWd609+WXB0bEI7Ho9mjVMyJ1zDXrYScK69J4VbHoDVne9H/oiChn/TPCMIyRl2uqCx35UsqnjbSCirgeeZSb8UXL39HEmH7QNvgehEIIEBbyD6S1h1dIhMpvYEWVnONQGufAKxkC7B0kHvKN7jVsDTDSipUPH7xoPufZqtJrBIwTQm/jl11WOK/rW5wamdFi06WBDosHTXourivlK1dxUfduH3NLCpVu9PIr5k3CCoGtExbk953/X8QfwIogvGEig6iEFdQVlb/qZtWd56wS4jD3IkStmQWu8OrT+kHtcL9CGIY9XwQSkvLRTOCnJxw=',
  ),
  (tcId: 107, comment: 'empty signature', msgHex: '313233343030', sigB64: ''),
  (
    tcId: 108,
    comment: 'PKCS #1 v1.5 signature with SHA-256',
    msgHex: '313233343030',
    sigB64:
        'F1jrlFiOb8T1DBvhr8qkECeGnzBMrVE7H7EsL0RtY83AXEgwp+PmMNp7LaT3hnzBc79kIPlzIncoJZbeQd7TLiHQzDFEEXTah2X1dBnHdk6nWPVbwXZG6xAMQ10awO7W/Hum3l+DIJTuL0eZeXZeBayZdniNs8JBqeMqDahk8AGah2RrpiPWP0QRr13uG+nsSIx+PhsjFHnecLmsX3ihex9BIK7ORfJsB+e7NF/f6wXhS8qsxhRnKkZfxSNiTLGfZvnGw/ZCuDLKRMslF21nnw4FYGw/7QIsrCTCv5YKQG1IgY4+t+1TsERgMkaQR9/tlfwYCIyS2R2TcixH+IFjqA==',
  ),
];

void main() {
  group('Wycheproof AES-GCM KATs (96-bit IV, 128-bit tag, empty AAD)', () {
    for (final v in _aesGcmValidVectors) {
      test('valid AES-${v.keyBits}-GCM tcId=${v.tcId} (${v.comment})', () {
        final key = encrypt.Key.fromBase16(v.key);
        final iv = encrypt.IV.fromBase16(v.iv);
        final expectedMsg = Aes.fromHex(v.msg);

        // Encrypt direction against fixed Wycheproof IV.
        final encrypter = encrypt.Encrypter(
          encrypt.AES(key, mode: encrypt.AESMode.gcm),
        );
        final encrypted = encrypter.encryptBytes(expectedMsg, iv: iv);
        expect(_hexFromBytes(encrypted.bytes), equals(v.ctWithTag));

        // Decrypt direction via Qrypt's Aes.decryptAesGcm.
        final decrypted = Aes.decryptAesGcm(v.ctWithTag, v.iv, key);
        expect(decrypted, isNotNull);
        expect(Uint8List.fromList(decrypted!), equals(expectedMsg));
      });
    }

    for (final v in _aesGcmInvalidVectors) {
      test(
        'rejects invalid AES-${v.keyBits}-GCM tcId=${v.tcId} (${v.comment})',
        () {
          final key = encrypt.Key.fromBase16(v.key);
          expect(Aes.decryptAesGcm(v.ctWithTag, v.iv, key), isNull);
        },
      );
    }
  });

  group('Wycheproof RSA-OAEP-2048-SHA256-MGF1SHA256 KATs (empty label)', () {
    final rsaService = RsaCryptoService();

    for (final v in _oaepValidUtf8Vectors) {
      test('valid UTF-8 tcId=${v.tcId} (${v.comment})', () async {
        final decrypted = await rsaService.decryptWithPrivateKey(
          v.ctB64,
          _oaepPrivateKeyPem,
        );
        expect(decrypted, equals(utf8.decode(Aes.fromHex(v.msgHex))));
      });
    }

    for (final v in _oaepValidBinaryVectors) {
      test('valid binary tcId=${v.tcId} (${v.comment})', () {
        final parser = encrypt.RSAKeyParser();
        final privateKey = parser.parse(_oaepPrivateKeyPem) as RSAPrivateKey;
        final cipher = OAEPEncoding.withSHA256(RSAEngine());
        cipher.init(false, PrivateKeyParameter<RSAPrivateKey>(privateKey));
        final decrypted = cipher.process(base64.decode(v.ctB64));
        expect(decrypted, equals(Aes.fromHex(v.msgHex)));
      });
    }

    for (final v in _oaepInvalidVectors) {
      test('rejects invalid tcId=${v.tcId} (${v.comment})', () async {
        await expectLater(
          rsaService.decryptWithPrivateKey(v.ctB64, _oaepPrivateKeyPem),
          throwsA(anything),
        );
      });
    }
  });

  group('Wycheproof RSA-PSS-2048-SHA256-salt32 KATs', () {
    final rsaService = RsaCryptoService();

    for (final v in _pssValidUtf8Vectors) {
      test('valid UTF-8 tcId=${v.tcId} (${v.comment})', () async {
        final msg = utf8.decode(Aes.fromHex(v.msgHex));
        final ok = await rsaService.verifyWithPublicKey(
          msg,
          v.sigB64,
          _pssPublicKeyPem,
        );
        expect(ok, isTrue);

        // Tampering with the message must fail verification.
        final tamperedOk = await rsaService.verifyWithPublicKey(
          '${msg}x',
          v.sigB64,
          _pssPublicKeyPem,
        );
        expect(tamperedOk, isFalse);
      });
    }

    for (final v in _pssValidBinaryVectors) {
      test('valid binary tcId=${v.tcId} (${v.comment})', () {
        final parser = encrypt.RSAKeyParser();
        final publicKey = parser.parse(_pssPublicKeyPem) as RSAPublicKey;
        final verifier = PSSSigner(RSAEngine(), SHA256Digest(), SHA256Digest());
        verifier.init(
          false,
          ParametersWithSaltConfiguration(
            PublicKeyParameter<RSAPublicKey>(publicKey),
            _UnusedSecureRandom(),
            32,
          ),
        );
        final ok = verifier.verifySignature(
          Aes.fromHex(v.msgHex),
          PSSSignature(base64.decode(v.sigB64)),
        );
        expect(ok, isTrue);
      });
    }

    for (final v in _pssInvalidVectors) {
      test('rejects invalid tcId=${v.tcId} (${v.comment})', () async {
        final msg = utf8.decode(Aes.fromHex(v.msgHex));
        final ok = await rsaService.verifyWithPublicKey(
          msg,
          v.sigB64,
          _pssPublicKeyPem,
        );
        expect(ok, isFalse);
      });
    }
  });
}
