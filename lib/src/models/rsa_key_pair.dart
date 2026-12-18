// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

class RSAKeyPair {
  final String id;
  final String name;
  final String publicKey;
  final String privateKey;
  final DateTime createdAt;

  static final RSAKeyPair empty = RSAKeyPair(
    id: '',
    name: '',
    publicKey: '',
    privateKey: '',
    createdAt: DateTime.fromMillisecondsSinceEpoch(0),
  );

  RSAKeyPair({
    required this.id,
    required this.name,
    required this.publicKey,
    required this.privateKey,
    required this.createdAt,
  });

  Map<String, dynamic> toJson() => {
    'id': id,
    'name': name,
    'publicKey': publicKey,
    'privateKey': privateKey,
    'createdAt': createdAt.toIso8601String(),
  };

  factory RSAKeyPair.fromJson(Map<String, dynamic> json) => RSAKeyPair(
    id: json['id'],
    name: json['name'],
    publicKey: json['publicKey'],
    privateKey: json['privateKey'],
    createdAt: DateTime.parse(json['createdAt']),
  );

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is RSAKeyPair && runtimeType == other.runtimeType && id == other.id;

  @override
  int get hashCode => id.hashCode;
}
